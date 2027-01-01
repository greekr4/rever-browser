//! The HTML report of one scan. Pure: it takes a [`ReportInput`] and returns one
//! self-contained HTML string. No script, no network, no file IO.
//!
//! A report is for a Red Team scan or for an API scan ([`ReportKind`]).
//!
//! Every string from the scan (paths, hosts, summaries, findings) is untrusted: a
//! scanned page can steer what a model writes. Text is escaped and the findings
//! Markdown goes through [`markdown`], which shows raw HTML as text and keeps only
//! web and mail links.

mod analysis;
mod export;
mod markdown;
mod source;
mod svg;

pub use analysis::check_name;
pub use source::{SOURCE_MAP, location, place_in, place_of};

use rever_analysis::source_scan::{SourceEndpoint, SourceFindings};
use rever_cli_spec::cli_spec::CliCommand;
use rever_cli_spec::shelf::ShelfEndpoint;
use rever_core::call_kind::CallKind;
use rever_core::traffic::HELD;
use rever_scope::findings_dedupe::DedupableFinding;
use rever_tools_redteam::findings::{
    Finding, ReportBucket, merge_reported, report_bucket, reported,
};
use rever_ui_kit::i18n::Lang;

/// What the header shows about the scan.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReportMeta {
    /// The version of Rever that ran the scan, e.g. `0.3.7`.
    pub version: String,
    /// The scanned origin, e.g. `127.0.0.1:8780`.
    pub target: String,
    /// Already formatted by the caller, e.g. `2026-12-09 15:42`.
    pub generated_at: String,
    pub intensity: String,
    pub pages: usize,
    pub duration_secs: u64,
    pub fenced: bool,
    /// The model or models that answered in the scan, when one did.
    pub model: Option<String>,
    /// The model that wrote the summaries, when one did.
    pub summary_model: Option<String>,
}

/// What the model said one endpoint does.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub purpose: String,
    pub detail: String,
}

/// One endpoint the scan saw: a row of the API map with its shelf structure and summary.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EndpointRow {
    /// Host and port, e.g. `127.0.0.1:8780`.
    pub host: String,
    pub method: String,
    /// The path template, e.g. `/api/product/{id0}`.
    pub path: String,
    pub kind: CallKind,
    pub calls: usize,
    pub statuses: Vec<u16>,
    /// The Client shelf structure, when the app could join it.
    pub shelf: Option<ShelfEndpoint>,
    pub summary: Option<Summary>,
    /// Last seen before the scan started: a call of an earlier session.
    pub earlier_session: bool,
    /// No page called it, and a script or an answer names it here: `/assets/app.js line 12`.
    pub named_in: Option<String>,
    /// A framework or static file or a preflight: a plain row the report keeps
    /// out of its counts, map and exports and shows only when its switch is on.
    pub framework: bool,
    /// What the captured calls show of its input and its answer, as tables the card
    /// draws under the summary. Every cell is report text already: masked, cut and
    /// in the report's language.
    pub params: Vec<Table>,
}

/// A small table of a card. With no heading it is a note line: its caption alone.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Table {
    pub caption: String,
    pub head: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

/// What the calls of each host of an API scan sent as a credential, and where each
/// came from. Report text already: in the report's language, with a value only where
/// the app prints one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CredentialsPart {
    pub heading: String,
    /// Each host by its title, with its tables.
    pub hosts: Vec<(String, Vec<Table>)>,
}

/// What an analyst of an API scan suspects from reading. Nothing was sent to test it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Suspicion {
    /// `GET 127.0.0.1:8780/api/me`, `host 127.0.0.1:8780` or
    /// `/static/app.js line 120`.
    pub place: String,
    /// What could be wrong, in a few words.
    pub check: String,
    pub parameter: Option<String>,
    pub why: String,
    /// The part of the script or the answer that shows it, masked.
    pub quote: Option<String>,
    /// Which analyst says so.
    pub by: String,
}

/// What the analysts of an API scan read. No model was asked when there is none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Analysis {
    pub suspicions: Vec<Suspicion>,
    /// Calls a model read in the scripts that the static pass could not.
    pub calls: Vec<SourceEndpoint>,
}

/// Which scan a report is for. It picks the overview tiles and the last sections. It
/// also picks the heading and the table of contents that go with them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ReportKind {
    /// The Red Team scan. The report ends with the security findings.
    #[default]
    RedTeam,
    /// An API scan ends with the CLI export section.
    ApiScan,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReportInput {
    pub meta: ReportMeta,
    pub endpoints: Vec<EndpointRow>,
    pub findings: Vec<Finding>,
    /// The Markdown report `export_findings` wrote.
    pub findings_markdown: String,
    /// Why no summary was made, shown above the endpoint cards when none has one.
    pub summary_missing: Option<String>,
    /// Which scan the report is for.
    pub kind: ReportKind,
    /// What an API scan's static pass read from the page's scripts. `None` leaves the
    /// section out; a Red Team report ignores it.
    pub source: Option<SourceFindings>,
    /// What an API scan's analysts suspect. A Red Team report ignores it.
    pub analysis: Analysis,
    /// What the scan left out (pages, hidden files, endpoints with no command), one
    /// sentence each in the report's language, shown under the overview.
    pub notes: Vec<String>,
    /// The label of the switch that shows the framework rows, in the report's
    /// language, with `{n}` for their count. Empty means `apiScan.report.frameworkFiles`.
    pub framework_label: String,
    /// An API scan's Credentials part, after the endpoints. A Red Team report ignores it.
    pub credentials: Option<CredentialsPart>,
    /// One sentence shown at the top, under the header: the report holds live credentials.
    pub notice: Option<String>,
    /// What an API scan sent to the user's own site: the heading and the tables of a part
    /// before the Credentials. A Red Team report ignores it.
    pub sent: Option<(String, Vec<Table>)>,
}

/// The findings that point at one endpoint.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Badge {
    /// The worst severity among them, as a CSS class name.
    pub(crate) severity: Option<&'static str>,
    /// How many are not recon: what the map flags.
    pub(crate) issues: usize,
}

/// The text of `key` with a value for each `{name}` in it.
pub(crate) fn say(lang: Lang, key: &'static str, values: &[(&str, &str)]) -> String {
    values
        .iter()
        .fold(lang.t(key).to_owned(), |text, (name, value)| {
            text.replace(&format!("{{{name}}}"), value)
        })
}

/// [`say`] for `n` things: the key for one of them, or the key for more.
pub(crate) fn count(lang: Lang, n: usize, [one, more]: [&'static str; 2]) -> String {
    say(
        lang,
        if n == 1 { one } else { more },
        &[("n", &n.to_string())],
    )
}

/// The whole report as one HTML document, in English.
pub fn render(input: &ReportInput) -> String {
    render_in(input, Lang::En)
}

/// The whole report as one HTML document, with its frame in `lang`. What the scan found and
/// what `input` brings as report text stays as it is.
pub fn render_in(input: &ReportInput, lang: Lang) -> String {
    let records = reported(&input.findings);
    // Each weakness once, as the Markdown report lists and counts it.
    let findings = merge_reported(records.clone()).merged;
    let badges: Vec<Badge> = input
        .endpoints
        .iter()
        .map(|ep| badge(ep, &findings, &records))
        .collect();
    let target = esc(&input.meta.target);
    let name = report_name(input.kind, lang);
    let code = match lang {
        Lang::En => "en",
        Lang::Ko => "ko",
    };
    // Only a report with the export sections carries their style rules.
    let export_css = match input.kind {
        ReportKind::RedTeam => "",
        ReportKind::ApiScan => export::CSS,
    };
    let source = input
        .source
        .as_ref()
        .filter(|_| input.kind == ReportKind::ApiScan);
    let source_css = if source.is_some() { source::CSS } else { "" };
    let mut out = String::with_capacity(16_384 + input.endpoints.len() * 2_048);
    out.push_str(&format!(
        "<!doctype html>\n<html lang=\"{code}\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">\n\
         <title>{name} {target}</title>\n<style>{CSS}{export_css}{source_css}</style>\n</head>\n<body>\n<div class=\"wrap\">\n"
    ));
    header(
        &mut out,
        &input.meta,
        input.kind,
        source.is_some(),
        analysis::has_section(&input.analysis),
        lang,
    );
    if let Some(notice) = &input.notice {
        out.push_str(&format!("<p class=\"note\">{}</p>\n", esc(notice)));
    }
    framework_switch(&mut out, input, lang);
    let repeats = records.len() - findings.len();
    overview(&mut out, input, &findings, repeats, lang);
    out.push_str(&format!(
        "<section id=\"map\">\n<h2>{}</h2>\n<p class=\"note\">{}</p>\n",
        lang.t("report.map.title"),
        lang.t("report.map.note"),
    ));
    if input.endpoints.iter().all(|ep| ep.framework) {
        out.push_str(&format!(
            "<p class=\"note\">{}</p>\n",
            lang.t("report.endpoints.none")
        ));
    } else {
        out.push_str("<figure class=\"map\">\n");
        svg::map(
            &mut out,
            &input.meta.target,
            &input.endpoints,
            &badges,
            lang,
        );
        out.push_str("</figure>\n");
    }
    out.push_str("</section>\n");
    endpoints(&mut out, input, &badges, lang);
    match input.kind {
        ReportKind::RedTeam => findings_section(&mut out, &input.findings_markdown, lang),
        ReportKind::ApiScan => {
            if let Some((heading, tables)) = &input.sent {
                sent_section(&mut out, heading, tables);
            }
            if let Some(part) = &input.credentials {
                credentials_section(&mut out, part);
            }
            if let Some(found) = source {
                source::section(&mut out, found, lang);
            }
            analysis::section(&mut out, &input.analysis, lang);
            export::sections(&mut out, input, lang);
        }
    }
    footer(&mut out, input, source.is_some(), lang);
    out
}

/// What an API scan sent to the user's own site.
fn sent_section(out: &mut String, heading: &str, tables: &[Table]) {
    out.push_str(&format!(
        "<section id=\"sent\">\n<h2>{}</h2>\n",
        esc(heading)
    ));
    for table in tables {
        param_table(out, table);
    }
    out.push_str("</section>\n");
}

/// An API scan's Credentials part: one heading and table per host.
fn credentials_section(out: &mut String, part: &CredentialsPart) {
    out.push_str(&format!(
        "<section id=\"credentials\">\n<h2>{}</h2>\n",
        esc(&part.heading)
    ));
    for (host, tables) in &part.hosts {
        out.push_str(&format!("<h3 class=\"mono\">{}</h3>\n", esc(host)));
        for table in tables {
            param_table(out, table);
        }
    }
    out.push_str("</section>\n");
}

/// The last section of a Red Team report: the Markdown findings as the scan wrote them,
/// without their line of counts, which the overview has.
fn findings_section(out: &mut String, markdown: &str, lang: Lang) {
    out.push_str(&format!(
        "<section id=\"findings\" class=\"findings\">\n<h2>{}</h2>\n\
         <p class=\"note\">{}</p>\n<div class=\"md\">\n",
        lang.t("report.findings.title"),
        lang.t("report.findings.note"),
    ));
    if markdown.trim().is_empty() {
        out.push_str(&format!("<p>{}</p>\n", lang.t("report.findings.none")));
    } else {
        let counts = |line: &str| {
            line.starts_with("**") && line.contains(" confirmed · ") && line.contains(" recon**")
        };
        let list: String = markdown
            .split_inclusive('\n')
            .filter(|line| !counts(line))
            .collect();
        out.push_str(&markdown::to_html(&list));
    }
    out.push_str("</div>\n</section>\n");
}

fn footer(out: &mut String, input: &ReportInput, source: bool, lang: Lang) {
    let red_team = input.kind == ReportKind::RedTeam;
    let summaries = input
        .endpoints
        .iter()
        .any(|ep| !ep.framework && ep.summary.is_some());
    let from = if red_team {
        "report.footer.redTeam"
    } else {
        "report.footer.api"
    };
    let mut says = vec![lang.t(from).to_owned()];
    if source && !red_team {
        says.push(lang.t("report.footer.source").to_owned());
    }
    if summaries {
        says.push(lang.t("report.footer.summaries").to_owned());
    }
    says.push(match &input.notice {
        _ if red_team => lang.t("report.footer.noValue").to_owned(),
        Some(notice) => esc(notice),
        None => lang.t("report.footer.examples").to_owned(),
    });
    out.push_str(&format!(
        "<footer>\n<p>{}</p>\n</footer>\n</div>\n</body>\n</html>\n",
        says.join(" ")
    ));
}

/// What the page calls itself: its title and its heading.
fn report_name(kind: ReportKind, lang: Lang) -> &'static str {
    lang.t(match kind {
        ReportKind::RedTeam => "report.name.redTeam",
        ReportKind::ApiScan => "report.name.api",
    })
}

fn header(
    out: &mut String,
    meta: &ReportMeta,
    kind: ReportKind,
    source: bool,
    suspected: bool,
    lang: Lang,
) {
    let secs = meta.duration_secs;
    let duration = match secs / 3600 {
        0 => format!("{}:{:02}", secs / 60, secs % 60),
        h => format!("{h}:{:02}:{:02}", secs / 60 % 60, secs % 60),
    };
    let one = |key, name, value: &str| say(lang, key, &[(name, &esc(value))]);
    let fence = if meta.fenced {
        "report.head.fenceOn"
    } else {
        "report.head.fenceOff"
    };
    let mut facts = vec![
        format!("Rever {}", esc(&meta.version)),
        one("report.head.generated", "when", &meta.generated_at),
        // An API scan has one purpose of its own; a Red Team scan has a level.
        match kind {
            ReportKind::RedTeam => one("report.head.intensity", "level", &meta.intensity),
            ReportKind::ApiScan => lang.t("report.head.purpose").to_owned(),
        },
        one("report.head.pages", "n", &meta.pages.to_string()),
        one("report.head.duration", "time", &duration),
        lang.t(fence).to_owned(),
    ];
    let model = meta.model.iter();
    facts.extend(model.map(|model| one("report.head.model", "name", model)));
    let by = meta.summary_model.iter();
    facts.extend(by.map(|model| one("report.head.summaries", "name", model)));
    let facts: String = facts
        .iter()
        .map(|fact| format!("<span>{fact}</span>"))
        .collect();
    let links: String = [
        (true, "overview", "report.overview.title"),
        (true, "map", "report.map.title"),
        (true, "endpoints", "report.endpoints.title"),
        (
            kind == ReportKind::RedTeam,
            "findings",
            "report.nav.findings",
        ),
        (
            kind == ReportKind::ApiScan && source,
            "source",
            "report.nav.source",
        ),
        (
            kind == ReportKind::ApiScan && suspected,
            "suspected",
            "report.nav.suspected",
        ),
        (kind == ReportKind::ApiScan, "cli", "report.cli.title"),
    ]
    .iter()
    .filter(|(there, ..)| *there)
    .map(|(_, id, key)| format!("<a href=\"#{id}\">{}</a>", lang.t(key)))
    .collect();
    out.push_str(&format!(
        "<header class=\"top\">\n<h1>{} <span class=\"mono\">{}</span></h1>\n\
         <div class=\"meta\">{facts}</div>\n<nav class=\"toc\">{links}</nav>\n</header>\n",
        report_name(kind, lang),
        esc(&meta.target),
    ));
}

/// The switch that shows the framework rows: a checkbox that starts off every time the
/// file opens, and a CSS rule, since the page runs no script. It sits before the
/// sections, so the rule reaches them as its later siblings.
fn framework_switch(out: &mut String, input: &ReportInput, lang: Lang) {
    let n = input.endpoints.iter().filter(|ep| ep.framework).count();
    if n == 0 {
        return;
    }
    let label = match input.framework_label.as_str() {
        "" => lang.t("apiScan.report.frameworkFiles"),
        label => label,
    };
    out.push_str(&format!(
        "<input type=\"checkbox\" id=\"show-fw\" class=\"fwbox\" autocomplete=\"off\" \
         aria-controls=\"fw-rows\">\
         <label for=\"show-fw\" class=\"fwlabel\">{}</label>\n",
        esc(&label.replace("{n}", &n.to_string()))
    ));
}

/// `repeats` is how many records of the store say the same as one of `findings`.
fn overview(
    out: &mut String,
    input: &ReportInput,
    findings: &[DedupableFinding],
    repeats: usize,
    lang: Lang,
) {
    let shown: Vec<EndpointRow> = input
        .endpoints
        .iter()
        .filter(|ep| !ep.framework)
        .cloned()
        .collect();
    let eps = &shown;
    let calls: usize = eps.iter().map(|e| e.calls).sum();
    let mut hosts: Vec<&str> = eps.iter().map(|e| e.host.as_str()).collect();
    hosts.sort_unstable();
    hosts.dedup();
    let host_count = count(lang, hosts.len(), ["apimap.host", "apimap.hosts"]);
    let (note, middle): (String, Vec<(usize, &'static str)>) = match input.kind {
        ReportKind::RedTeam => {
            let (mut confirmed, mut candidate, mut recon) = (0, 0, 0);
            for f in findings {
                match bucket(f) {
                    ReportBucket::Confirmed => confirmed += 1,
                    ReportBucket::Candidate => candidate += 1,
                    ReportBucket::Recon => recon += 1,
                }
            }
            let listed = count(lang, eps.len(), ["apimap.endpoint", "apimap.endpoints"]);
            let times = ["report.overview.time", "report.overview.times"];
            let mut note = say(
                lang,
                "report.overview.redTeam",
                &[
                    ("endpoints", &listed),
                    ("hosts", &host_count),
                    ("times", &count(lang, calls, times)),
                ],
            );
            if repeats > 0 {
                let keys = ["report.overview.repeat", "report.overview.repeats"];
                note = format!("{note} {}", count(lang, repeats, keys));
            }
            (
                note,
                vec![
                    (confirmed, "report.tile.confirmed"),
                    (candidate, "report.tile.toVerify"),
                    (recon, "report.tile.recon"),
                ],
            )
        }
        ReportKind::ApiScan => {
            let (reads, writes) = export::effect_counts(eps);
            let keys = ["report.overview.apiOne", "report.overview.api"];
            (
                count(lang, calls, keys).replace("{hosts}", &host_count),
                vec![(reads, "report.tile.reads"), (writes, "report.tile.writes")],
            )
        }
    };
    let summarized = eps.iter().filter(|e| e.summary.is_some()).count();
    out.push_str(&format!(
        "<section id=\"overview\">\n<h2>{}</h2>\n<p class=\"note\">{note}</p>\n\
         <div class=\"tiles\">\n",
        lang.t("report.overview.title")
    ));
    let mut tiles = vec![
        (eps.len().to_string(), "report.endpoints.title"),
        (calls.to_string(), "report.tile.calls"),
    ];
    tiles.extend(middle.iter().map(|(n, key)| (n.to_string(), *key)));
    if summarized > 0 {
        tiles.push((
            format!("{summarized} / {}", eps.len()),
            "report.tile.summarized",
        ));
    }
    for (value, label) in tiles {
        out.push_str(&format!(
            "<div class=\"tile\"><b>{value}</b><span>{}</span></div>\n",
            lang.t(label)
        ));
    }
    out.push_str("</div>\n");
    for note in &input.notes {
        out.push_str(&format!("<p class=\"note\">{}</p>\n", esc(note)));
    }
    out.push_str("</section>\n");
}

fn endpoints(out: &mut String, input: &ReportInput, badges: &[Badge], lang: Lang) {
    let eps = &input.endpoints;
    out.push_str(&format!(
        "<section id=\"endpoints\">\n<h2>{}</h2>\n",
        lang.t("report.endpoints.title")
    ));
    let mut note = if eps.iter().all(|ep| ep.framework) {
        // Framework rows alone, behind the switch, are not an endpoint the scan saw.
        lang.t("report.endpoints.none").to_owned()
    } else if eps.iter().any(|e| e.summary.is_some()) {
        lang.t("report.endpoints.summary").to_owned()
    } else {
        match &input.summary_missing {
            Some(reason) => say(
                lang,
                "report.endpoints.noSummaries",
                &[("reason", &esc(reason))],
            ),
            None => lang.t("report.endpoints.notMade").to_owned(),
        }
    };
    if input.kind == ReportKind::ApiScan && eps.iter().any(|e| e.shelf.is_some()) {
        note = format!("{note} {}", lang.t("report.endpoints.name"));
    }
    out.push_str(&format!("<p class=\"note\">{note}</p>\n"));
    cards(out, input, badges, false, lang);
    if eps.iter().any(|ep| ep.framework) {
        out.push_str("<div class=\"fw\" id=\"fw-rows\">\n");
        cards(out, input, badges, true, lang);
        out.push_str("</div>\n");
    }
    out.push_str("</section>\n");
}

/// The cards of the framework rows (`framework`) or of the others, host by host.
fn cards(out: &mut String, input: &ReportInput, badges: &[Badge], framework: bool, lang: Lang) {
    let eps = &input.endpoints;
    let mut order: Vec<usize> = (0..eps.len())
        .filter(|&i| eps[i].framework == framework)
        .collect();
    if order.is_empty() {
        return;
    }
    order.sort_by(|&a, &b| (&eps[a].host, tag(&eps[a])).cmp(&(&eps[b].host, tag(&eps[b]))));
    let many_hosts = order.iter().any(|&i| eps[i].host != eps[order[0]].host);
    out.push_str("<div class=\"eps\">\n");
    let mut last: Option<(&str, &str)> = None;
    for i in order {
        let ep = &eps[i];
        let group = (ep.host.as_str(), tag(ep));
        if many_hosts && last.is_none_or(|(h, _)| h != group.0) {
            out.push_str(&format!(
                "<div class=\"host mono\">{}</div>\n",
                esc(group.0)
            ));
        }
        if last != Some(group) {
            let heading = match ep.shelf {
                Some(_) => esc(group.1),
                None => lang.t("report.card.other").to_owned(),
            };
            out.push_str(&format!("<div class=\"tag\">{heading}</div>\n"));
        }
        last = Some(group);
        card(out, i, ep, badges[i], input.kind, lang);
    }
    out.push_str("</div>\n");
}

fn tag(e: &EndpointRow) -> &str {
    e.shelf.as_ref().map_or("other", |s| s.tag.as_str())
}

fn card(out: &mut String, i: usize, ep: &EndpointRow, badge: Badge, kind: ReportKind, lang: Lang) {
    let method = esc(&ep.method);
    out.push_str(&format!(
        "<article class=\"ep\" id=\"ep-{i}\">\n<div>\n<div class=\"line\">\
         <span class=\"method {method}\">{method}</span><span class=\"path mono\">{}</span>",
        esc(&ep.path)
    ));
    if !ep.kind.is_call() {
        out.push_str(&format!(
            "<span class=\"effect\">{}</span>",
            lang.t(ep.kind.text_key())
        ));
    }
    if let Some(shelf) = &ep.shelf {
        out.push_str(&format!(
            "<span class=\"effect\">{}</span>",
            lang.t(shelf.command.effect.text_key())
        ));
    }
    if let Some(sev) = badge.severity {
        out.push_str(&format!("<span class=\"sev {sev}\">{sev}</span>"));
    }
    let of_site = |status: &u16| *status > 0 && *status != HELD;
    // The shelf may have a status of an older scan, or the 204 of a call that was held.
    let all_held = ep.statuses.contains(&HELD) && !ep.statuses.iter().any(of_site);
    let last_status = match &ep.shelf {
        Some(_) if all_held => None,
        Some(shelf) => Some(shelf.last_status).filter(of_site),
        None => ep.statuses.iter().rev().copied().find(of_site),
    };
    let calls = match &ep.named_in {
        Some(place) => {
            let place = source::place_in(place, lang);
            esc(&say(lang, "apiScan.map.namedIn", &[("place", &place)]))
        }
        None => count(lang, ep.calls, ["apimap.call", "apimap.calls"]),
    };
    out.push_str(&format!("</div>\n<div class=\"kv\">{calls}."));
    if let Some(status) = last_status {
        let last = say(
            lang,
            "report.card.lastStatus",
            &[("n", &status.to_string())],
        );
        out.push_str(&format!(" {last}"));
    } else if ep.statuses.contains(&HELD) {
        out.push_str(&format!(" {}", lang.t("status.heldNote")));
    }
    if ep.earlier_session {
        out.push_str(&format!(" {}", lang.t("report.card.earlier")));
    }
    out.push_str("</div>\n");
    if let Some(shelf) = &ep.shelf {
        // Only an API scan's report has an export that names the command.
        if kind == ReportKind::ApiScan {
            out.push_str(&format!(
                "<span class=\"tool\">{}</span>\n",
                esc(&shelf.command.name)
            ));
        }
        params(out, shelf, lang);
    }
    out.push_str("</div>\n");
    match (&ep.summary, &ep.shelf) {
        (Some(s), _) => {
            out.push_str(&format!(
                "<div class=\"summary\"><p class=\"purpose\">{}</p>",
                esc(&s.purpose)
            ));
            if !s.detail.is_empty() {
                out.push_str(&format!("<p class=\"detail\">{}</p>", esc(&s.detail)));
            }
            out.push_str("</div>\n");
        }
        // It says in English what the line under the address says already.
        (None, Some(shelf)) if lang == Lang::En => out.push_str(&format!(
            "<div class=\"summary\"><p class=\"detail\">{}</p></div>\n",
            esc(&shelf.command.desc)
        )),
        (None, _) => {}
    }
    for table in &ep.params {
        param_table(out, table);
    }
    out.push_str("</article>\n");
}

/// One table of a card, in a box that scrolls sideways on a narrow window.
fn param_table(out: &mut String, table: &Table) {
    if table.head.is_empty() {
        out.push_str(&format!("<p class=\"pnote\">{}</p>\n", esc(&table.caption)));
        return;
    }
    let cells = |tag: &str, cells: &[String]| {
        cells
            .iter()
            .map(|cell| format!("<{tag}>{}</{tag}>", esc(cell)))
            .collect::<String>()
    };
    out.push_str(&format!(
        "<div class=\"ptable\"><table><caption>{}</caption><thead><tr>{}</tr></thead><tbody>",
        esc(&table.caption),
        cells("th", &table.head)
    ));
    for row in &table.rows {
        out.push_str(&format!("<tr>{}</tr>", cells("td", row)));
    }
    out.push_str("</tbody></table></div>\n");
}

fn params(out: &mut String, shelf: &ShelfEndpoint, lang: Lang) {
    let c = &shelf.command;
    let mut chips = flag_chips(c, lang);
    for name in &c.session_headers {
        chips.push(format!(
            "<span class=\"chip\"><b>{}</b>{}</span>",
            lang.t("report.chip.session"),
            esc(name)
        ));
    }
    for key in &c.response_pointers {
        chips.push(format!(
            "<span class=\"chip out\"><b>{}</b>{}</span>",
            lang.t("report.chip.returns"),
            esc(key)
        ));
    }
    if !chips.is_empty() {
        out.push_str(&format!("<div class=\"params\">{}</div>\n", chips.concat()));
    }
}

/// The flags of a command as chips: path then query then body. A card shows them next
/// to its session headers and response keys. The export tables show them alone.
pub(crate) fn flag_chips(c: &CliCommand, lang: Lang) -> Vec<String> {
    let body = c.body.iter().flat_map(|b| [&b.json, &b.form]);
    let flags = [
        ("apiScan.params.path", Some(&c.params)),
        ("apiScan.params.query", Some(&c.query)),
    ];
    flags
        .into_iter()
        .chain(body.map(|fields| ("apiScan.params.body", fields.as_ref())))
        .flat_map(|(kind, fields)| {
            let kind = lang.t(kind);
            fields.into_iter().flatten().map(move |(name, param)| {
                format!(
                    "<span class=\"chip\"><b>{kind}</b>{} {}</span>",
                    esc(name),
                    param.seen()
                )
            })
        })
        .collect()
}

fn bucket(f: &DedupableFinding) -> ReportBucket {
    report_bucket(&f.category, &f.severity, &f.status)
}

/// The severity as a fixed class name, so a stored value never reaches the markup.
fn severity_class(severity: &str) -> Option<(&'static str, u8)> {
    Some(match severity {
        "critical" => ("critical", 5),
        "high" => ("high", 4),
        "medium" => ("medium", 3),
        "low" => ("low", 2),
        "info" => ("info", 1),
        _ => return None,
    })
}

/// The mark of `ep`: the `findings` that name it. One of the `records` behind them can
/// name another address than the finding it joined, and its endpoint keeps a mark.
fn badge(ep: &EndpointRow, findings: &[DedupableFinding], records: &[DedupableFinding]) -> Badge {
    let issues = |list: &[DedupableFinding]| {
        list.iter()
            .filter(|f| points_at(f, ep) && bucket(f) != ReportBucket::Recon)
            .count()
    };
    let mut out = Badge {
        issues: issues(findings).max(issues(records).min(1)),
        severity: None,
    };
    let mut worst = 0;
    for f in records.iter().filter(|f| points_at(f, ep)) {
        if let Some((class, rank)) = severity_class(&f.severity)
            && rank > worst
        {
            worst = rank;
            out.severity = Some(class);
        }
    }
    out
}

/// Whether a finding's `url` (and `method`, when it has one) names this endpoint.
fn points_at(f: &DedupableFinding, ep: &EndpointRow) -> bool {
    let text = |key: &str| f.extra.get(key).and_then(|it| it.as_str()).unwrap_or("");
    let method = text("method");
    if !method.is_empty() && !method.eq_ignore_ascii_case(&ep.method) {
        return false;
    }
    let url = text("url");
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let path = path.split(['?', '#']).next().unwrap_or_default();
    host.eq_ignore_ascii_case(&ep.host) && path_matches(&ep.path, path)
}

/// `/api/order/{id0}/cancel` (shelf) and `/api/order/:id/cancel` (map) match
/// `/api/order/42/cancel`, and `{id0}.json` and `:id.json` match `42.json`.
fn path_matches(template: &str, path: &str) -> bool {
    fn segs(p: &str) -> Vec<&str> {
        p.split('/').filter(|s| !s.is_empty()).collect()
    }
    // What a slot keeps behind the id.
    fn ending(slot: &str) -> Option<&str> {
        slot.strip_prefix(":id")
            .or_else(|| Some(slot.strip_prefix('{')?.split_once('}')?.1))
    }
    let (t, p) = (segs(template), segs(path));
    t.len() == p.len()
        && t.iter()
            .zip(&p)
            .all(|(t, p)| t == p || ending(t).is_some_and(|end| p.ends_with(end)))
}

/// Escapes text for an HTML element or a quoted attribute.
pub(crate) fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Hex values of `rever_ui_apimap::api_map_panel::method_color`, so the file matches the app.
pub(crate) fn method_color(method: &str) -> &'static str {
    match method {
        "GET" => "#1f9d55",
        "POST" => "#c2691a",
        "PUT" => "#2f6fed",
        "PATCH" => "#8b5cf6",
        "DELETE" => "#e5484d",
        _ => "#6b7280",
    }
}

const CSS: &str = r#"
:root { color-scheme: light; --bg:#ffffff; --fg:#1c1c1e; --dim:#6b7280; --line:#e5e7eb; --soft:#f6f7f9; --accent:#1c56bd;
  --get:#1f9d55; --post:#c2691a; --put:#2f6fed; --patch:#8b5cf6; --delete:#e5484d;
  --critical:#c81e1e; --high:#e8590c; --medium:#b7791f; --low:#1f9d55; --info:#4a8fff; }
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--fg); font:14px/1.55 -apple-system, "Segoe UI", "Apple SD Gothic Neo", "Noto Sans KR", sans-serif; }
.wrap { max-width:1160px; margin:0 auto; padding:0 16px 48px; }
code, .mono { font-family:Menlo, Consolas, "Liberation Mono", monospace; }
code { font-size:12px; background:var(--soft); padding:1px 5px; border-radius:4px; }
a { color:var(--accent); text-decoration:none; }
a:hover { text-decoration:underline; }
header.top { padding:28px 0 14px; border-bottom:1px solid var(--line); }
header.top h1 { margin:0 0 4px; font-size:22px; }
header.top .meta { color:var(--dim); font-size:13px; }
header.top .meta span { margin-right:18px; }
nav.toc { display:flex; gap:16px; padding:10px 0; font-size:13px; }
section { padding-top:30px; }
h2 { margin:0 0 4px; font-size:17px; }
.note { color:var(--dim); font-size:12.5px; margin:0 0 14px; }
.tiles { display:grid; grid-template-columns:repeat(auto-fit, minmax(140px, 1fr)); gap:10px; }
.tiles + .note { margin-top:14px; }
.tile { border:1px solid var(--line); border-radius:8px; padding:10px 12px; }
.tile b { display:block; font-size:22px; font-weight:600; }
.tile span { color:var(--dim); font-size:12px; }
figure.map { margin:0; border:1px solid var(--line); border-radius:8px; padding:8px; overflow-x:auto; }
.mapbox { position:relative; min-width:760px; }
.mapbox svg { display:block; width:100%; height:auto; }
.row { position:absolute; height:28px; margin-top:-14px; white-space:nowrap; font:12px/28px Menlo, Consolas, "Liberation Mono", monospace; }
.row > * { position:absolute; top:0; }
.row .m { left:0; font-weight:700; }
.row .p { overflow:hidden; text-overflow:ellipsis; }
.row .pre { color:#9aa1ab; }
.row .bar { top:8px; height:12px; border-radius:3px; }
.row .n { color:#6b7280; }
.row .issues { color:#c81e1e; font-weight:700; background:var(--bg); padding-left:6px; }
.eps { border:1px solid var(--line); border-radius:8px; overflow:hidden; }
.host { padding:8px 12px; font-weight:600; font-size:13px; border-top:1px solid var(--line); }
.tag { padding:8px 12px; background:var(--soft); font-weight:600; font-size:13px; border-top:1px solid var(--line); }
/* The box is drawn by the label, centered on its text in a flex row: a native checkbox
   sits on the baseline differently in each engine. The input stays for the rule below. */
.fwbox { position:absolute; width:1px; height:1px; margin:0; opacity:0; }
.fwlabel { display:flex; align-items:center; gap:7px; width:max-content; margin:0 0 14px;
  color:var(--dim); font-size:12.5px; line-height:18px; cursor:pointer; }
.fwlabel::before { content:""; flex:none; box-sizing:border-box; width:14px; height:14px;
  border:1.5px solid #9aa1ab; border-radius:3px; background:var(--bg);
  display:flex; align-items:center; justify-content:center;
  color:#fff; font-size:11px; font-weight:700; line-height:1; }
#show-fw:checked + .fwlabel::before { content:"\2713"; background:var(--accent); border-color:var(--accent); }
#show-fw:focus-visible + .fwlabel::before { outline:2px solid var(--accent); outline-offset:2px; }
#show-fw:not(:checked) ~ section .fw { display:none; }
.fw { margin-top:14px; }
.eps > :first-child { border-top:0; }
.ep { padding:12px 14px; border-top:1px solid var(--line); display:grid; grid-template-columns:minmax(260px, 38%) 1fr; gap:4px 22px; }
.ep:hover { background:#fbfcfe; }
/* Baseline, not center: the method, the path and the chips are three fonts and sizes. */
.ep .line { display:flex; flex-wrap:wrap; align-items:baseline; gap:6px 10px; }
.method { display:inline-block; min-width:52px; font-weight:700; font-size:12px; color:var(--dim); }
.method.GET { color:var(--get); } .method.POST { color:var(--post); } .method.PUT { color:var(--put); }
.method.PATCH { color:var(--patch); } .method.DELETE { color:var(--delete); }
.ep .path { font-size:13px; word-break:break-all; }
.ep .kv { color:var(--dim); font-size:12.5px; }
.sev { display:inline-block; border-radius:10px; padding:0 8px; font-size:12px; font-weight:600; color:#fff; }
.sev.high { background:var(--high); } .sev.medium { background:var(--medium); } .sev.low { background:var(--low); }
.sev.critical { background:var(--critical); } .sev.info { background:var(--info); }
.effect { display:inline-block; border:1px solid var(--line); border-radius:4px; padding:0 6px; font-size:11.5px; color:var(--dim); }
.summary { grid-column:2; }
.ptable, .pnote { grid-column:1 / -1; }
.ptable { overflow-x:auto; margin:6px 0 2px; }
.ptable table { border-collapse:collapse; font-size:12.5px; }
.ptable caption { text-align:left; color:var(--dim); padding:0 0 4px; }
.ptable th, .ptable td { text-align:left; padding:3px 10px 3px 0; border-bottom:1px solid var(--line); white-space:nowrap; vertical-align:top; }
#credentials .ptable td:nth-child(3), .ep .ptable td:nth-child(5) { white-space:normal; overflow-wrap:anywhere; min-width:16em; }
#sent .ptable td:nth-child(2) { white-space:normal; overflow-wrap:anywhere; min-width:10em; }
.pnote { margin:4px 0 0; color:var(--dim); font-size:12.5px; }
.summary .purpose { margin:0; }
.summary .detail { margin:2px 0 0; color:var(--dim); font-size:12.5px; }
.params { margin-top:6px; display:flex; flex-wrap:wrap; gap:4px 6px; }
.chip { display:inline-block; border:1px solid var(--line); border-radius:4px; padding:0 6px; font-size:11.5px; }
.chip b { font-weight:600; color:var(--dim); margin-right:4px; }
.chip.out { border-style:dashed; }
.md h3 { margin:22px 0 8px; font-size:15px; }
.md h4 { margin:16px 0 2px; font-size:14px; }
.md p { margin:6px 0; }
.md pre { background:var(--soft); border-radius:6px; padding:8px 10px; overflow-x:auto; font-size:12px; margin:6px 0; }
.md pre code { background:none; padding:0; }
.md ul { margin:0; padding-left:20px; }
.md li { margin:2px 0; }
footer { margin-top:34px; padding-top:12px; border-top:1px solid var(--line); color:var(--dim); font-size:12px; }
@media print {
  nav.toc { display:none; }
  section { break-inside:avoid-page; }
  .ep { break-inside:avoid; }
  a { color:inherit; }
}
"#;

#[cfg(test)]
mod tests {
    use rever_ui_apimap::api_map_panel::{Tokens, method_color as app_color};

    use super::method_color;

    #[test]
    fn method_colors_match_the_app_map() {
        for method in ["GET", "POST", "PUT", "PATCH", "DELETE"] {
            let c = app_color(method, &Tokens::light());
            let byte = |v: f32| (v * 255.0).round() as u8;
            let hex = format!("#{:02x}{:02x}{:02x}", byte(c.r), byte(c.g), byte(c.b));
            assert_eq!(method_color(method), hex, "{method}");
        }
    }
}
