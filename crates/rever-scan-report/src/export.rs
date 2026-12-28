//! The CLI export section of an API scan report, grouped by host.

use rever_cli_spec::cli_spec::{CliCommand, CliData, CliEffect, export_curl, slug_site};
use rever_cli_spec::shelf::ShelfEndpoint;
use rever_ui_kit::i18n::Lang;

use crate::{EndpointRow, ReportInput, esc, flag_chips, say};

fn none(lang: Lang) -> String {
    format!("<span class=\"dim\">{}</span>", lang.t("report.cli.none"))
}

/// Styles for the export section and the command name on a card. Only an API
/// scan's report carries them. A Red Team report stays byte for byte the same.
/// A column of names stays at least 11rem wide. A long name or path breaks after a
/// slash or a hyphen. A section wider than the window scrolls on its own.
pub(crate) const CSS: &str = r#"
.tool { display:inline-block; margin-top:6px; padding:0 6px; border-radius:4px; background:#eef3fd; color:var(--accent); font-size:11.5px; font-family:Menlo, Consolas, "Liberation Mono", monospace; }
.dim { color:var(--dim); }
.exports { display:grid; grid-template-columns:repeat(auto-fit, minmax(220px, 1fr)); gap:10px; margin:0 0 16px; }
.export { border:1px solid var(--line); border-radius:8px; padding:10px 12px; }
.export b { display:block; font-family:Menlo, Consolas, "Liberation Mono", monospace; font-size:12.5px; }
.export span { color:var(--dim); font-size:12.5px; }
table.list { width:100%; border-collapse:collapse; font-size:12.5px; margin:0 0 14px; }
table.list th { text-align:left; color:var(--dim); font-weight:600; padding:6px 10px; border-bottom:1px solid var(--line); }
table.list td { padding:6px 10px; border-bottom:1px solid var(--line); vertical-align:baseline; }
table.list td.m { font-family:Menlo, Consolas, "Liberation Mono", monospace; font-size:12px; min-width:11rem; overflow-wrap:anywhere; }
pre.script { background:var(--soft); border:1px solid var(--line); border-radius:8px; padding:10px 12px; overflow-x:auto; margin:0 0 14px; white-space:pre; font:12px/1.55 Menlo, Consolas, "Liberation Mono", monospace; }
#cli { overflow-x:auto; }
"#;

/// How many endpoints have a read command and how many a write one.
pub(crate) fn effect_counts(endpoints: &[EndpointRow]) -> (usize, usize) {
    endpoints
        .iter()
        .filter_map(|ep| ep.shelf.as_ref().map(|shelf| shelf.command.effect))
        .fold((0, 0), |(reads, writes), effect| match effect {
            CliEffect::Read => (reads + 1, writes),
            CliEffect::Write => (reads, writes + 1),
            CliEffect::Unknown => (reads, writes),
        })
}

/// Each host gets a table and script in the same order as its exported commands.
pub(crate) fn sections(out: &mut String, input: &ReportInput, lang: Lang) {
    let joined: Vec<(&EndpointRow, &ShelfEndpoint)> = input
        .endpoints
        .iter()
        .filter_map(|ep| Some((ep, ep.shelf.as_ref()?)))
        .collect();
    let mut hosts: Vec<&str> = Vec::new();
    for (endpoint, _) in &joined {
        if !hosts.contains(&endpoint.host.as_str()) {
            hosts.push(&endpoint.host);
        }
    }
    let groups: Vec<Vec<Row<'_>>> = hosts
        .iter()
        .map(|host| {
            joined
                .iter()
                .filter(|(endpoint, _)| endpoint.host == *host)
                .map(|&(endpoint, shelf)| Row { endpoint, shelf })
                .collect()
        })
        .collect();
    cli(out, &groups, lang);
}

/// The heading of a host's part of a section, when the report has more than one host.
fn host_heading(out: &mut String, groups: &[Vec<Row<'_>>], rows: &[Row<'_>]) {
    if let (true, Some(first)) = (groups.len() > 1, rows.first()) {
        out.push_str(&format!("<h3>{}</h3>\n", esc(&first.endpoint.host)));
    }
}

/// A compiled command and its endpoint.
struct Row<'a> {
    endpoint: &'a EndpointRow,
    shelf: &'a ShelfEndpoint,
}

fn cli(out: &mut String, groups: &[Vec<Row<'_>>], lang: Lang) {
    out.push_str(&format!(
        "<section id=\"cli\">\n<h2>{}</h2>\n<p class=\"note\">{}</p>\n",
        lang.t("report.cli.title"),
        lang.t("report.cli.note"),
    ));
    let Some(first) = groups.first().and_then(|rows| rows.first()) else {
        out.push_str(&format!(
            "<p class=\"note\">{}</p>\n</section>\n",
            lang.t("report.cli.nothing")
        ));
        return;
    };
    let code = |text: &str| format!("<code>{text}</code>");
    let list = code("rever api list api.json");
    let call = code(&format!(
        "rever api call api.json {}",
        esc(&first.shelf.command.name)
    ));
    out.push_str("<div class=\"exports\">\n");
    for (name, key, command) in [
        ("api.json", "report.cli.file.json", list.as_str()),
        ("api.curl.sh", "report.cli.file.curl", ""),
        ("openapi.json", "report.cli.file.openapi", ""),
        ("rever api call", "report.cli.file.call", call.as_str()),
        ("secrets.json", "report.cli.file.secrets", ""),
    ] {
        out.push_str(&format!(
            "<div class=\"export\"><b>{name}</b><span>{}</span></div>\n",
            say(lang, key, &[("command", command)])
        ));
    }
    out.push_str("</div>\n");
    for rows in groups {
        host_heading(out, groups, rows);
        cli_host(out, rows, lang);
    }
    out.push_str("</section>\n");
}

/// One host's table and script of the CLI export section.
fn cli_host(out: &mut String, rows: &[Row<'_>], lang: Lang) {
    let head: String = [
        "report.cli.command",
        "report.cli.request",
        "report.cli.flags",
        "report.cli.sessionHeaders",
        "report.cli.effect",
    ]
    .iter()
    .map(|key| format!("<th>{}</th>", lang.t(key)))
    .collect();
    out.push_str(&format!(
        "<table class=\"list\">\n<thead><tr>{head}</tr></thead>\n<tbody>\n"
    ));
    for row in rows {
        let command = &row.shelf.command;
        let headers = if command.session_headers.is_empty() {
            none(lang)
        } else {
            esc_seams(&command.session_headers.join(", "))
        };
        out.push_str(&format!(
            "<tr><td class=\"m\">{}</td>{}<td>{}</td><td class=\"m\">{headers}</td><td>{}</td></tr>\n",
            esc_seams(&command.name),
            request(command),
            chips(flag_chips(command, lang), lang),
            lang.t(command.effect.text_key()),
        ));
    }
    out.push_str("</tbody>\n</table>\n");
    // shortcut: the report knows the host of the API and not its origin. The first line
    // of the script names the host where the saved api.curl.sh names the origin.
    let host = &rows[0].endpoint.host;
    let data = CliData {
        site: slug_site(host),
        title: host.clone(),
        base_url: host.clone(),
        commands: rows.iter().map(|row| row.shelf.command.clone()).collect(),
        writes: false,
    };
    out.push_str(&format!(
        "<pre class=\"script\">{}</pre>\n",
        esc(&export_curl(&data))
    ));
}

/// The method and path of a command.
fn request(command: &CliCommand) -> String {
    let method = esc(&command.method);
    format!(
        "<td class=\"m\"><span class=\"method {method}\">{method}</span> {}</td>",
        esc_seams(&command.path)
    )
}

/// `text` escaped with a break allowed after each slash and hyphen but the first
/// character's. A long name or path then wraps at its own seams inside a narrow table
/// column. `esc` writes no slash and no hyphen. A break never lands inside an entity.
fn esc_seams(text: &str) -> String {
    let mut out = esc(text);
    let seams: Vec<usize> = out
        .char_indices()
        .rev()
        .filter(|&(i, c)| i > 0 && matches!(c, '/' | '-'))
        .map(|(i, _)| i + 1)
        .collect();
    for i in seams {
        out.insert_str(i, "<wbr>");
    }
    out
}

/// The chips of a cell. The word none when there is no flag.
fn chips(flags: Vec<String>, lang: Lang) -> String {
    if flags.is_empty() {
        none(lang)
    } else {
        flags.concat()
    }
}
