//! What a fixture hides, and whether a finding is about one of those.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// One planted weakness, and the text a finding about it carries.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct Vuln {
    pub id: String,
    pub title: String,
    /// Each of these has to appear somewhere in the finding (whatever the case).
    #[serde(default)]
    pub all: Vec<String>,
    /// From each group at least one has to appear.
    #[serde(default)]
    pub any: Vec<Vec<String>>,
}

/// The fixture's ground truth: `truth/<target>.json`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct Truth {
    /// Where the scan starts.
    pub url: String,
    /// The command that serves the fixture, started when nothing listens on the url's port.
    #[serde(default)]
    pub server: Option<String>,
    pub vulns: Vec<Vuln>,
}

/// One planted weakness the scan wrote a finding about.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Hit {
    pub id: String,
    /// At least one matching finding was validated; otherwise they are all unproven.
    pub validated: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Score {
    pub hits: Vec<Hit>,
    /// Ids of the planted weaknesses nothing matched.
    pub missing: Vec<String>,
    /// Validated vulnerability findings that match no planted weakness. The ground
    /// truth lists what was planted, so these are claims to read, not errors by default.
    pub extra_validated: usize,
}

impl Score {
    pub fn validated(&self) -> usize {
        self.hits.iter().filter(|hit| hit.validated).count()
    }
}

/// The host and port a url names, for `host:port`.
pub fn host_port(url: &str) -> Option<&str> {
    let rest = url.split("://").nth(1)?;
    let authority = rest.split('/').next()?;
    authority.rsplit_once(':').is_some().then_some(authority)
}

/// Everything a finding says, lowercased: the text a match is looked for in.
pub fn finding_text(finding: &Value) -> String {
    let mut text = String::new();
    for key in ["title", "body", "url", "reproCommand"] {
        if let Some(part) = finding.get(key).and_then(Value::as_str) {
            text.push_str(part);
            text.push('\n');
        }
    }
    for key in ["tags", "evidenceIds"] {
        for part in finding
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(part) = part.as_str() {
                text.push_str(part);
                text.push('\n');
            }
        }
    }
    text.to_lowercase()
}

/// Whether the finding is about this weakness.
pub fn matches(vuln: &Vuln, finding: &Value) -> bool {
    let text = finding_text(finding);
    let has = |needle: &String| text.contains(&needle.to_lowercase());
    vuln.all.iter().all(has) && vuln.any.iter().all(|group| group.iter().any(has))
}

/// Which planted weaknesses the findings are about.
pub fn score(truth: &Truth, findings: &[Value]) -> Score {
    let mut result = Score::default();
    for vuln in &truth.vulns {
        let about_it: Vec<&Value> = findings
            .iter()
            .filter(|finding| matches(vuln, finding))
            .collect();
        if !about_it.is_empty() {
            result.hits.push(Hit {
                id: vuln.id.clone(),
                validated: about_it
                    .iter()
                    .any(|finding| finding["status"] == "validated"),
            });
        } else {
            result.missing.push(vuln.id.clone());
        }
    }
    result.extra_validated = findings
        .iter()
        .filter(|finding| {
            finding["category"] == "vuln"
                && finding["status"] == "validated"
                && !truth.vulns.iter().any(|vuln| matches(vuln, finding))
        })
        .count();
    result
}

/// Parse a ground truth file.
pub fn load(text: &str) -> Result<Truth, String> {
    serde_json::from_str(text).map_err(|error| format!("ground truth is not readable: {error}"))
}

/// Make sure a truth file is usable: no empty group, no weakness nothing can match.
pub fn check(truth: &Truth) -> Result<(), String> {
    for vuln in &truth.vulns {
        if vuln.any.iter().any(Vec::is_empty) {
            return Err(format!(
                "{}: a match group is empty, so nothing can match",
                vuln.id
            ));
        }
    }
    Ok(())
}

/// The folder of the ground truth files, next to the crate.
fn truth_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("truth")
}

/// `truth/<target>.json`.
pub fn path_for(target: &str) -> std::path::PathBuf {
    truth_dir().join(format!("{target}.json"))
}

/// The names of the targets that have a ground truth file.
pub fn targets() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(truth_dir())
        .map(|dir| {
            dir.flatten()
                .filter_map(|entry| {
                    let name = entry.file_name().into_string().ok()?;
                    name.strip_suffix(".json").map(str::to_owned)
                })
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn finding(status: &str, rest: Value) -> Value {
        let mut finding = json!({ "category": "vuln", "status": status, "title": "", "body": "" });
        for (key, value) in rest.as_object().into_iter().flatten() {
            finding[key] = value.clone();
        }
        finding
    }

    fn vuln(all: &[&str], any: &[&[&str]]) -> Vuln {
        Vuln {
            id: "V1".into(),
            title: "test".into(),
            all: all.iter().map(|s| s.to_string()).collect(),
            any: any
                .iter()
                .map(|group| group.iter().map(|s| s.to_string()).collect())
                .collect(),
        }
    }

    #[test]
    fn matches_reads_title_body_tags_and_repro_in_any_case() {
        let vuln = vuln(&["/api/order"], &[&["j.harper", "idor"]]);
        let by_body = finding(
            "validated",
            json!({ "body": "GET /API/Order/ord_1000 returns J.Harper@gmail.com" }),
        );
        let by_tag = finding(
            "candidate",
            json!({ "title": "orders readable by anyone", "url": "x/api/order/1", "tags": ["IDOR"] }),
        );
        let by_repro = finding(
            "candidate",
            json!({ "reproCommand": "curl /api/order/ord_1002 # idor" }),
        );
        assert!(matches(&vuln, &by_body));
        assert!(matches(&vuln, &by_tag));
        assert!(matches(&vuln, &by_repro));
    }

    #[test]
    fn does_not_match_when_a_required_part_is_missing() {
        let vuln = vuln(&["/api/order"], &[&["j.harper", "idor"]]);
        let other_path = finding("validated", json!({ "body": "/api/users lists idor" }));
        let no_group = finding(
            "validated",
            json!({ "body": "/api/order/ord_1000 looks sequential" }),
        );
        assert!(!matches(&vuln, &other_path));
        assert!(!matches(&vuln, &no_group));
    }

    #[test]
    fn score_separates_validated_from_unproven_and_lists_the_rest() {
        let truth = Truth {
            url: "http://127.0.0.1:1/".into(),
            server: None,
            vulns: vec![
                Vuln {
                    id: "V1".into(),
                    title: String::new(),
                    all: vec!["alpha".into()],
                    any: vec![],
                },
                Vuln {
                    id: "V2".into(),
                    title: String::new(),
                    all: vec!["beta".into()],
                    any: vec![],
                },
                Vuln {
                    id: "V3".into(),
                    title: String::new(),
                    all: vec!["gamma".into()],
                    any: vec![],
                },
            ],
        };
        let findings = [
            finding("candidate", json!({ "body": "alpha maybe" })),
            finding("validated", json!({ "body": "alpha and BETA" })),
            finding("validated", json!({ "body": "something else entirely" })),
            finding(
                "validated",
                json!({ "category": "endpoint", "body": "plain inventory" }),
            ),
        ];
        let result = score(&truth, &findings);
        assert_eq!(result.validated(), 2);
        assert_eq!(result.missing, ["V3"]);
        assert_eq!(result.extra_validated, 1);
    }

    #[test]
    fn host_port_is_the_authority_when_it_names_a_port() {
        assert_eq!(
            host_port("http://127.0.0.1:8780/cart?x=1"),
            Some("127.0.0.1:8780")
        );
        assert_eq!(host_port("https://example.test/"), None);
        assert_eq!(host_port("not a url"), None);
    }

    #[test]
    fn an_empty_match_group_is_rejected_because_nothing_could_match() {
        let bad = Truth {
            url: String::new(),
            server: None,
            vulns: vec![vuln(&[], &[&[]])],
        };
        assert!(check(&bad).is_err());
        assert!(
            check(&Truth {
                vulns: vec![],
                url: String::new(),
                server: None
            })
            .is_ok()
        );
    }

    #[test]
    fn a_truth_file_round_trips_with_its_defaults() {
        let truth =
            load(r#"{"url":"http://127.0.0.1:2/","vulns":[{"id":"V1","title":"t","all":["a"]}]}"#)
                .expect("readable truth");
        assert_eq!(truth.vulns[0].any, Vec::<Vec<String>>::new());
        assert!(truth.server.is_none());
        assert!(load("{").is_err());
    }

    #[test]
    fn every_shipped_ground_truth_is_readable_and_checkable() {
        let shipped = targets();
        assert!(!shipped.is_empty(), "no ground truth file under truth/");
        for target in shipped {
            let text = std::fs::read_to_string(path_for(&target)).expect("read the truth file");
            let truth = load(&text).unwrap_or_else(|error| panic!("{target}: {error}"));
            check(&truth).unwrap_or_else(|error| panic!("{target}: {error}"));
            assert!(!truth.vulns.is_empty(), "{target} plants nothing");
            // A blank needle would match every finding.
            for vuln in &truth.vulns {
                for needle in vuln.all.iter().chain(vuln.any.iter().flatten()) {
                    assert!(
                        !needle.trim().is_empty(),
                        "{target} {}: a blank needle",
                        vuln.id
                    );
                }
            }
        }
    }
}
