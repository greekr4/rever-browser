//! The "Found in source" section of an API scan's report: what the static pass read
//! from the page's scripts, next to what the scan saw in traffic. Secrets arrive
//! masked; this module never sees a full value.

use rever_analysis::source_scan::{SourceFindings, UNKNOWN_METHOD};

use crate::esc;

/// Only a report with the section carries these rules.
pub(crate) const CSS: &str = r#"
.src { display:inline-block; padding:0 6px; border-radius:4px; font-size:11.5px; white-space:nowrap; }
.src.seen { background:#e8f5ec; color:#1d7a3e; }
.src.unsent { background:#f1f1f4; color:#5b5b66; border:1px dashed #b9b9c4; }
.src.commented { background:#fdf3e4; color:#9a5b00; }
#source h3, #suspected h3 { font-size:14px; margin:16px 0 6px; }
#source, #suspected { overflow-x:auto; }
"#;

/// `http://h:1/static/api.js` as `/static/api.js`. An inline script, whose URL ends
/// in `#inline-script-<n>-L<start>`, as the page line of `line`. The query is left
/// out: it can carry a token.
pub fn location(script: &str, line: usize) -> String {
    let path = script
        .split_once("://")
        .and_then(|(_, rest)| rest.find('/').map(|at| &rest[at..]))
        .unwrap_or(script);
    let (path, tag) = path
        .split_once("#inline-script-")
        .map_or((path, None), |(path, tag)| (path, Some(tag)));
    let path = path.split(['?', '#']).next().unwrap_or(path);
    let inline = tag.and_then(|tag| {
        let (n, start) = tag.split_once("-L")?;
        let start: usize = start.parse().ok()?;
        Some(format!(
            "{path} line {} (inline script {n})",
            start + line.saturating_sub(1)
        ))
    });
    inline.unwrap_or_else(|| format!("{path} line {line}"))
}

/// Rows one table shows. A generated client can name thousands of paths.
const MAX_ROWS: usize = 300;

pub(crate) fn table(out: &mut String, heading: &str, columns: &[&str], rows: Vec<Vec<String>>) {
    if rows.is_empty() {
        return;
    }
    out.push_str(&format!(
        "<h3>{heading}</h3>\n<table class=\"list\"><thead><tr>"
    ));
    for column in columns {
        out.push_str(&format!("<th>{column}</th>"));
    }
    out.push_str("</tr></thead><tbody>\n");
    let more = rows.len().saturating_sub(MAX_ROWS);
    for row in rows.into_iter().take(MAX_ROWS) {
        out.push_str("<tr>");
        for cell in row {
            out.push_str(&cell);
        }
        out.push_str("</tr>\n");
    }
    out.push_str("</tbody></table>\n");
    if more > 0 {
        out.push_str(&format!("<p class=\"note\">{more} more not shown.</p>\n"));
    }
}

pub(crate) fn mono(text: &str) -> String {
    format!("<td class=\"m\">{}</td>", esc(text))
}

pub(crate) fn section(out: &mut String, found: &SourceFindings) {
    out.push_str(
        "<section id=\"source\">\n<h2>Found in source</h2>\n<p class=\"note\">Read from the \
         page's scripts and its inline scripts without running them. No model was used. \
         These rows are not captured calls and are not in the API map. \
         <span class=\"src unsent\">not sent</span> marks a call the scan did not send in this \
         session. Secrets are masked.</p>\n",
    );
    if found.is_empty() {
        out.push_str("<p class=\"note\">The scripts name nothing more.</p>\n</section>\n");
        return;
    }
    // What the scan did not send comes first, so the cap of the table does not hide it.
    let mut endpoints: Vec<_> = found.endpoints.iter().collect();
    endpoints.sort_by_key(|e| e.commented || e.seen);
    let endpoints = endpoints.into_iter().map(|e| {
        let (class, label) = match (e.commented, e.seen) {
            (true, _) => ("commented", "commented out"),
            // Another method of the path can be the one that was sent.
            (false, true) if e.method == UNKNOWN_METHOD => {
                ("unsent", "path in traffic (method not known)")
            }
            (false, true) => ("seen", "in traffic"),
            (false, false) => ("unsent", "not sent"),
        };
        vec![
            mono(&e.method),
            mono(&e.url),
            format!("<td><span class=\"src {class}\">{label}</span></td>"),
            mono(&location(&e.script, e.line)),
        ]
    });
    table(
        out,
        "Endpoints",
        &["Method", "URL", "Seen", "Where"],
        endpoints.collect(),
    );
    let constants = found.constants.iter().map(|c| {
        vec![
            mono(&c.name),
            mono(&c.value),
            mono(&location(&c.script, c.line)),
        ]
    });
    table(
        out,
        "URL constants",
        &["Name", "Value", "Where"],
        constants.collect(),
    );
    let sockets = found.sockets.iter().map(|s| {
        let note = if s.commented { "commented out" } else { "" };
        vec![
            mono(&s.url),
            format!("<td>{note}</td>"),
            mono(&location(&s.script, s.line)),
        ]
    });
    table(
        out,
        "WebSocket URLs",
        &["URL", "Note", "Where"],
        sockets.collect(),
    );
    let params = found.comment_params.iter().map(|p| {
        vec![
            mono(&p.param),
            mono(p.path.as_deref().unwrap_or("")),
            mono(&location(&p.script, p.line)),
        ]
    });
    table(
        out,
        "Parameters named only in comments",
        &["Parameter", "Near path", "Where"],
        params.collect(),
    );
    let secrets = found
        .secrets
        .iter()
        .map(|s| vec![mono(&s.kind), mono(&s.masked), mono(&s.location)]);
    table(
        out,
        "Secrets",
        &["Type", "Masked value", "Where"],
        secrets.collect(),
    );
    out.push_str("</section>\n");
}

#[cfg(test)]
mod tests {
    use rever_analysis::source_scan::{SourceEndpoint, SourceSecret};

    use super::*;

    #[test]
    fn location_names_the_page_line_of_an_inline_script() {
        assert_eq!(
            location("http://127.0.0.1:8120/#inline-script-2-L49", 12),
            "/ line 60 (inline script 2)"
        );
        assert_eq!(
            location("http://127.0.0.1:8120/static/api.js", 25),
            "/static/api.js line 25"
        );
    }

    #[test]
    fn location_leaves_the_query_out() {
        assert_eq!(
            location("http://h.test/static/api.js?sig=made-up-sig-0011", 3),
            "/static/api.js line 3"
        );
        assert_eq!(
            location(
                "http://h.test/page?token=made-up-tok#inline-script-2-L10",
                2
            ),
            "/page line 11 (inline script 2)"
        );
    }

    #[test]
    fn a_long_table_stops_at_its_cap_and_says_how_many_are_left() {
        let found = SourceFindings {
            endpoints: (0..MAX_ROWS + 7)
                .map(|n| SourceEndpoint {
                    method: "GET".to_owned(),
                    url: format!("/api/item{n}"),
                    script: "/a.js".to_owned(),
                    line: 1,
                    seen: n < 7,
                    ..SourceEndpoint::default()
                })
                .collect(),
            ..SourceFindings::default()
        };
        let mut out = String::new();
        section(&mut out, &found);
        assert_eq!(out.matches("<tr><td").count(), MAX_ROWS);
        // Those that the scan sent.
        assert!(out.contains(&format!("/api/item{}<", MAX_ROWS + 6)));
        assert!(!out.contains("/api/item6<"));
        assert!(out.contains("<p class=\"note\">7 more not shown.</p>"));
    }

    #[test]
    fn section_marks_unsent_rows_and_escapes_text() {
        let found = SourceFindings {
            endpoints: vec![
                SourceEndpoint {
                    method: "PUT".to_owned(),
                    url: "/api/<profile>".to_owned(),
                    script: "/static/api.js".to_owned(),
                    line: 46,
                    ..SourceEndpoint::default()
                },
                SourceEndpoint {
                    method: UNKNOWN_METHOD.to_owned(),
                    url: "/api/cart".to_owned(),
                    seen: true,
                    ..SourceEndpoint::default()
                },
            ],
            secrets: vec![SourceSecret {
                kind: "bearer-token".to_owned(),
                location: "/ response-body".to_owned(),
                masked: "Bear…1a2b (35 chars)".to_owned(),
            }],
            ..SourceFindings::default()
        };
        let mut out = String::new();
        section(&mut out, &found);
        assert!(out.contains("<span class=\"src unsent\">not sent</span></td>"));
        assert!(out.contains(">path in traffic (method not known)</span></td>"));
        assert!(!out.contains(">in traffic</span>"));
        assert!(!out.contains(">static<"));
        assert!(out.contains("/api/&lt;profile&gt;"));
        assert!(out.contains("Bear…1a2b (35 chars)"));
        assert!(!out.contains("WebSocket URLs"));
    }
}
