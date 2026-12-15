//! The CLI export and MCP export sections of an API scan's report. Both describe the
//! export from what the report already holds: the command of each endpoint. The bundle
//! files the sections name are written by the app when the user exports. Nothing is
//! written here.

use rever_cli_spec::cli_spec::{CliCommand, CliData, CliEffect, export_curl, slug_site};
use rever_cli_spec::shelf::ShelfEndpoint;
use rever_cli_spec::tool_spec::tool_names;

use crate::{EndpointRow, ReportInput, esc, flag_chips, plural};

/// The most characters of one line of a model-written summary in a tool description.
/// A summary is model-written text. It is cut to one line before an agent reads it.
const SUMMARY_LINE_MAX: usize = 200;

const NO_COMMANDS: &str =
    "No command was compiled for the endpoints of this scan. There is nothing to export.";
const NONE: &str = "<span class=\"dim\">none</span>";

/// The style rules of the two sections and of the command name on a card. Only an API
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
.rules { border:1px solid var(--line); border-left:4px solid var(--info); border-radius:6px; padding:8px 14px; }
.rules p { margin:5px 0; }
#cli, #mcp { overflow-x:auto; }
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

/// The two sections. CLI export comes first. Each host is exported on its own, so
/// each has its own table, script and tool names, in the order of the rows.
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
            let mine: Vec<&(&EndpointRow, &ShelfEndpoint)> = joined
                .iter()
                .filter(|(endpoint, _)| endpoint.host == *host)
                .collect();
            // A tool name depends on every command before it in its bundle.
            let tools = tool_names(mine.iter().map(|(_, shelf)| &shelf.command));
            mine.into_iter()
                .zip(tools)
                .map(|(&(endpoint, shelf), tool)| Row {
                    endpoint,
                    shelf,
                    tool,
                })
                .collect()
        })
        .collect();
    // A bundle lets write commands run only when it says so.
    let writes = input.mcp.as_ref().is_some_and(|info| info.writes);
    cli(out, &groups, writes);
    mcp(out, input, &groups, writes);
}

/// The heading of a host's part of a section, when the report has more than one host.
fn host_heading(out: &mut String, groups: &[Vec<Row<'_>>], rows: &[Row<'_>]) {
    if let (true, Some(first)) = (groups.len() > 1, rows.first()) {
        out.push_str(&format!("<h3>{}</h3>\n", esc(&first.endpoint.host)));
    }
}

/// One endpoint that has a command: a row of both tables.
struct Row<'a> {
    endpoint: &'a EndpointRow,
    shelf: &'a ShelfEndpoint,
    /// The command's name as the MCP server serves it.
    tool: String,
}

fn cli(out: &mut String, groups: &[Vec<Row<'_>>], writes: bool) {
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
         <div class=\"export\"><b>api.json</b><span>The same commands as data. The MCP server \
         and the CLI runner read this one file.</span></div>\n\
         <div class=\"export\"><b>api.curl.sh</b><span>The script below. One curl line per \
         command.</span></div>\n\
         <div class=\"export\"><b>rever api call</b><span>Runs one command from a shell. \
         <code>rever api call api.json {}</code></span></div>\n\
         <div class=\"export\"><b>secrets.json</b><span>Only when you tick Include my \
         sign-in. Its values are never shown in this report.</span></div>\n\
         </div>\n",
        esc(&first.shelf.command.name),
    ));
    for rows in groups {
        host_heading(out, groups, rows);
        cli_host(out, rows, writes);
    }
    out.push_str("</section>\n");
}

/// One host's table and script of the CLI export section.
fn cli_host(out: &mut String, rows: &[Row<'_>], writes: bool) {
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
        writes,
    };
    out.push_str(&format!(
        "<pre class=\"script\">{}</pre>\n",
        esc(&export_curl(&data))
    ));
}

fn mcp(out: &mut String, input: &ReportInput, groups: &[Vec<Row<'_>>], writes: bool) {
    let rows: usize = groups.iter().map(Vec::len).sum();
    let (reads, write_tools) = effect_counts(&input.endpoints);
    out.push_str(
        "<section id=\"mcp\">\n<h2>MCP export</h2>\n<p class=\"note\">One tool per endpoint. \
         Each tool is named after its command. The server is rever itself. It reads api.json \
         and sends each call to the site. Reads answer at once. Writes stay off until you \
         turn them on.</p>\n",
    );
    if rows == 0 {
        out.push_str(&format!(
            "<p class=\"note\">{NO_COMMANDS}</p>\n</section>\n"
        ));
        return;
    }
    match input.mcp.as_ref().filter(|info| !info.attach.is_empty()) {
        Some(info) => {
            // The server serves the most called endpoints only. A big site has fewer
            // tools than endpoints.
            if info.tools < rows {
                out.push_str(&format!(
                    "<p class=\"note\">{} of these {} endpoints are served as tools: the ones \
                     with the most calls. The rest stay in api.json.</p>\n",
                    info.tools, rows,
                ));
            }
            out.push_str(&format!(
                "<pre class=\"script\">{}</pre>\n",
                esc(&info.attach)
            ));
        }
        None => out.push_str(
            "<p class=\"note\">Export MCP from the Scan dialog to get the command that \
             attaches the server to a client.</p>\n",
        ),
    }
    for rows in groups {
        host_heading(out, groups, rows);
        out.push_str(
            "<table class=\"list\">\n<thead><tr><th>Tool</th><th>Request</th><th>Effect</th>\
             <th>Description the agent reads</th><th>Inputs</th></tr></thead>\n<tbody>\n",
        );
        for row in rows {
            let command = &row.shelf.command;
            out.push_str(&format!(
                "<tr><td class=\"m\">{}</td>{}<td>{}</td><td>{}</td><td>{}</td></tr>\n",
                esc_seams(&row.tool),
                request(command),
                command.effect,
                esc(&describe(row, writes)),
                chips(flag_chips(command)),
            ));
        }
        out.push_str("</tbody>\n</table>\n");
    }
    out.push_str("<div class=\"rules\">\n");
    if reads > 0 {
        out.push_str(&format!(
            "<p><b>Reads</b> {reads} {} answer at once.</p>\n",
            plural(reads, "tool", "tools")
        ));
    }
    if write_tools > 0 {
        let tools = plural(write_tools, "tool", "tools");
        let on = "<code>\"writes\": true</code> is set in api.json.";
        let rule = if writes {
            format!("<p><b>Writes</b> {write_tools} {tools} run. {on}</p>\n")
        } else {
            format!("<p><b>Writes</b> {write_tools} {tools} answer with an error until {on}</p>\n")
        };
        out.push_str(&rule);
    }
    out.push_str(
        "<p><b>Sign-in</b> Never in api.json. A call behind a login fails until the runner \
         is given your sign-in.</p>\n\
         <p><b>Reach</b> The server sends to the site's origin only. A request that would \
         leave it is refused.</p>\n</div>\n</section>\n",
    );
}

/// The request cell of both tables: the method and the path.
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

/// The description the server gives the tool in `tools/list`: the summary when there is
/// one and the compiler's line when there is none. The effect and the request follow.
/// shortcut: a second copy of `rever_api_export::bundle::describe`. That one is private
/// and sits behind rmcp. Move it next to `tool_names` in `rever-cli-spec` if the two
/// drift.
fn describe(row: &Row<'_>, writes: bool) -> String {
    let command = &row.shelf.command;
    let mut parts: Vec<String> = row
        .endpoint
        .summary
        .iter()
        .flat_map(|summary| [&summary.purpose, &summary.detail])
        .filter_map(|line| sentence(one_line(line)))
        .collect();
    if parts.is_empty() {
        parts.push(command.desc.clone());
    }
    parts.push(effect_note(command.effect, writes).to_owned());
    parts.push(format!("{} {}.", command.method, command.path));
    parts.join(" ")
}

/// `text` as one line: no control characters and at most [`SUMMARY_LINE_MAX`] characters.
fn one_line(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .take(SUMMARY_LINE_MAX)
        .collect()
}

/// The line with a full stop when it has none. `None` when it is empty.
fn sentence(line: String) -> Option<String> {
    if line.is_empty() {
        None
    } else if line.ends_with('.') {
        Some(line)
    } else {
        Some(format!("{line}."))
    }
}

/// What a call of the endpoint does and whether the bundle lets it.
fn effect_note(effect: CliEffect, writes: bool) -> &'static str {
    match (effect, writes) {
        (CliEffect::Read, _) => "Read.",
        (CliEffect::Write, true) => "Write.",
        (CliEffect::Write, false) => "Write. Off until writes are enabled.",
        (CliEffect::Unknown, true) => "Effect unknown.",
        (CliEffect::Unknown, false) => "Effect unknown. Off until writes are enabled.",
    }
}
