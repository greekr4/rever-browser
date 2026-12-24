//! The CLI export section of an API scan report, grouped by host.

use rever_cli_spec::cli_spec::{CliCommand, CliData, CliEffect, export_curl, slug_site};
use rever_cli_spec::shelf::ShelfEndpoint;

use crate::{EndpointRow, ReportInput, esc, flag_chips};

const NO_COMMANDS: &str =
    "No command was compiled for the endpoints of this scan. There is nothing to export.";
const NONE: &str = "<span class=\"dim\">none</span>";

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
pub(crate) fn sections(out: &mut String, input: &ReportInput) {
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
    cli(out, &groups);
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

fn cli(out: &mut String, groups: &[Vec<Row<'_>>]) {
    out.push_str(
        "<section id=\"cli\">\n<h2>CLI export</h2>\n<p class=\"note\">Each command is one \
         curl line. BASE is the site origin and the flags are placeholders. Captured secrets \
         and cookie values are not in the script. Save the files from the Scan dialog with \
         Export CLI.</p>\n",
    );
    let Some(first) = groups.first().and_then(|rows| rows.first()) else {
        out.push_str(&format!(
            "<p class=\"note\">{NO_COMMANDS}</p>\n</section>\n"
        ));
        return;
    };
    out.push_str(&format!(
        "<div class=\"exports\">\n\
         <div class=\"export\"><b>api.json</b><span>List commands and flags with \
         <code>rever api list api.json</code>.</span></div>\n\
         <div class=\"export\"><b>api.curl.sh</b><span>The script below. One curl line per \
         command.</span></div>\n\
         <div class=\"export\"><b>openapi.json</b><span>The same API as OpenAPI 3.1. Import \
         it into Postman or Insomnia.</span></div>\n\
         <div class=\"export\"><b>rever api call</b><span>Runs one command from a shell. \
         <code>rever api call api.json {}</code></span></div>\n\
         <div class=\"export\"><b>secrets.json</b><span>Only when you tick Include my \
         sign-in. Its values are never shown in this report.</span></div>\n\
         </div>\n",
        esc(&first.shelf.command.name),
    ));
    for rows in groups {
        host_heading(out, groups, rows);
        cli_host(out, rows);
    }
    out.push_str("</section>\n");
}

/// One host's table and script of the CLI export section.
fn cli_host(out: &mut String, rows: &[Row<'_>]) {
    out.push_str(
        "<table class=\"list\">\n<thead><tr><th>Command</th><th>Request</th><th>Flags</th>\
         <th>Session headers</th><th>Effect</th></tr></thead>\n<tbody>\n",
    );
    for row in rows {
        let command = &row.shelf.command;
        let headers = if command.session_headers.is_empty() {
            NONE.to_owned()
        } else {
            esc_seams(&command.session_headers.join(", "))
        };
        out.push_str(&format!(
            "<tr><td class=\"m\">{}</td>{}<td>{}</td><td class=\"m\">{headers}</td><td>{}</td></tr>\n",
            esc_seams(&command.name),
            request(command),
            chips(flag_chips(command)),
            command.effect,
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
fn chips(flags: Vec<String>) -> String {
    if flags.is_empty() {
        NONE.to_owned()
    } else {
        flags.concat()
    }
}
