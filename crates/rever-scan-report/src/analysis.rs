//! The "Suspected, not tested" section of an API scan's report: what model sessions that
//! only read think is worth a look. An API scan sends no request of its own, so nothing
//! here was tried.

use crate::source::{location, mono, table};
use crate::{Analysis, esc};

/// Whether there is anything to show.
pub(crate) fn has_section(found: &Analysis) -> bool {
    !found.suspicions.is_empty() || !found.calls.is_empty()
}

pub(crate) fn section(out: &mut String, found: &Analysis) {
    if !has_section(found) {
        return;
    }
    out.push_str(
        "<section id=\"suspected\">\n<h2>Suspected, not tested</h2>\n<p class=\"note\">Written by a \
         model that read the endpoints, the answers and the scripts. Nothing was sent to test \
         it, so each row is a place to look at and not a finding.</p>\n",
    );
    let cell = |text: &str| format!("<td>{}</td>", esc(text));
    let suspicions = found.suspicions.iter().map(|s| {
        vec![
            mono(&s.place),
            cell(&s.check),
            mono(s.parameter.as_deref().unwrap_or("")),
            cell(&s.why),
            mono(s.quote.as_deref().unwrap_or("")),
        ]
    });
    table(
        out,
        "Suspicions",
        &["Where", "What", "Parameter", "Why", "What shows it"],
        suspicions.collect(),
    );
    let calls = found.calls.iter().map(|call| {
        vec![
            mono(&call.method),
            mono(&call.url),
            mono(&location(&call.script, call.line)),
        ]
    });
    table(
        out,
        "Calls a model read in the scripts",
        &["Method", "URL", "Where"],
        calls.collect(),
    );
    out.push_str("</section>\n");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Suspicion;

    #[test]
    fn a_report_without_suspicions_has_no_section() {
        let mut out = String::new();
        section(&mut out, &Analysis::default());
        assert_eq!(out, "");
    }

    #[test]
    fn a_suspicion_says_it_was_not_tested_and_escapes_the_models_text() {
        let mut out = String::new();
        let found = Analysis {
            suspicions: vec![Suspicion {
                place: "GET a.test/api/orders/{id}".to_owned(),
                check: "Another user's data".to_owned(),
                why: "The id <b>alone</b> names the order.".to_owned(),
                ..Suspicion::default()
            }],
            ..Analysis::default()
        };
        section(&mut out, &found);
        assert!(
            out.contains("not tested") && out.contains("&lt;b&gt;alone") && !out.contains("<b>"),
            "{out}"
        );
    }
}
