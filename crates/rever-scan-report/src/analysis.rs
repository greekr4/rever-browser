//! The "Suspected, not tested" section of an API scan's report: what model sessions that
//! only read think is worth a look. An API scan sends no request of its own, so nothing
//! here was tried.

use rever_ui_kit::i18n::Lang;

use crate::source::{location, mono, place_in, table};
use crate::{Analysis, esc};

/// What an analyst can suspect, as locale keys: it writes the English of one of them.
const CHECKS: [&str; 20] = [
    "report.check.access",
    "report.check.no_login",
    "report.check.role",
    "report.check.mass_assignment",
    "report.check.business_rule",
    "report.check.race",
    "report.check.rate_limit",
    "report.check.injection",
    "report.check.xss",
    "report.check.ssrf",
    "report.check.open_redirect",
    "report.check.file",
    "report.check.csrf",
    "report.check.cors",
    "report.check.session",
    "report.check.extra_data",
    "report.check.error_detail",
    "report.check.version",
    "report.check.debug",
    "report.check.secret",
];

/// The name of a suspected check in `lang`. An unknown one stays as it is.
pub fn check_name(check: &str, lang: Lang) -> &str {
    let known = CHECKS.iter().find(|key| Lang::En.t(key) == check);
    known.map_or(check, |key| lang.t(key))
}

/// Whether there is anything to show.
pub(crate) fn has_section(found: &Analysis) -> bool {
    !found.suspicions.is_empty() || !found.calls.is_empty()
}

pub(crate) fn section(out: &mut String, found: &Analysis, lang: Lang) {
    if !has_section(found) {
        return;
    }
    out.push_str(&format!(
        "<section id=\"suspected\">\n<h2>{}</h2>\n<p class=\"note\">{}</p>\n",
        lang.t("report.analysis.title"),
        lang.t("report.analysis.note"),
    ));
    let cell = |text: &str| format!("<td>{}</td>", esc(text));
    let suspicions = found.suspicions.iter().map(|s| {
        vec![
            mono(&place_in(&s.place, lang)),
            cell(check_name(&s.check, lang)),
            mono(s.parameter.as_deref().unwrap_or("")),
            cell(&s.why),
            mono(s.quote.as_deref().unwrap_or("")),
        ]
    });
    table(
        out,
        lang,
        "report.analysis.suspicions",
        &[
            "apiScan.params.where",
            "report.analysis.what",
            "report.source.param",
            "report.analysis.why",
            "report.analysis.shows",
        ],
        suspicions.collect(),
    );
    let calls = found.calls.iter().map(|call| {
        vec![
            mono(&call.method),
            mono(&call.url),
            mono(&place_in(&location(&call.script, call.line), lang)),
        ]
    });
    table(
        out,
        lang,
        "report.analysis.calls",
        &["traffic.method", "traffic.url", "apiScan.params.where"],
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
        section(&mut out, &Analysis::default(), Lang::En);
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
        section(&mut out, &found, Lang::En);
        assert!(
            out.contains("not tested") && out.contains("&lt;b&gt;alone") && !out.contains("<b>"),
            "{out}"
        );
    }
}
