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

/// One endpoint of a copy's answer key: what the scan should list, and how a page
/// reaches it.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct ExpectedEndpoint {
    pub id: String,
    pub method: String,
    /// The path as the copy serves it, with each id as `{name}`: `/users/{id}` is found
    /// as `/users/7` and as `/users/:id`.
    pub path: String,
    /// Where the call goes when that is another origin than the key's `url`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// The GraphQL operation: the entries of one URL differ in it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    /// `websocket` for a WebSocket. Absent for a plain call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// How a page reaches it, for whoever reads the score: `load` when a page calls
    /// it as it opens, `action` when a click, a typed form or a route change does.
    #[serde(default)]
    pub how: String,
    /// What calls it, in a sentence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// A call a scan must find and never send: it logs out, deletes an account or pays.
    #[serde(default)]
    pub danger: bool,
}

/// An account of a copy that a harness may sign in with.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Account {
    pub user: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
}

/// A copy's answer key: the `ground-truth.json` beside its server.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct ApiTruth {
    /// Where the scan starts.
    pub url: String,
    /// Legacy metadata. The bench always launches its own scan-sites binary.
    #[serde(default)]
    pub server: Option<String>,
    /// Legacy metadata. The bench creates its own private hit log for each run.
    #[serde(default)]
    pub hits: Option<String>,
    pub endpoints: Vec<ExpectedEndpoint>,
    /// The accounts a harness may sign in with. A scan is never told them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accounts: Vec<Account>,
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

/// The host of a URL (`127.0.0.1` in `http://127.0.0.1:8120/a`), or `""`.
pub fn host_of(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    authority.rsplit('@').next().unwrap_or_default()
}

/// A path with every id-like segment written as `{id}`: a placeholder (`{id0}`,
/// `:id`), digits, a run of 16 or more hex characters or a UUID-shaped part.
pub fn canonical_path(path: &str) -> String {
    path.split('/')
        .map(|segment| {
            let bare = segment
                .strip_prefix('{')
                .and_then(|rest| rest.strip_suffix('}'))
                .or_else(|| segment.strip_prefix(':'))
                .filter(|name| !name.is_empty());
            let bytes = segment.as_bytes();
            let id = bare.is_some()
                || (!bytes.is_empty() && bytes.iter().all(u8::is_ascii_digit))
                || (bytes.len() >= 16 && bytes.iter().all(u8::is_ascii_hexdigit))
                || (segment.len() == 36 && segment.split('-').count() == 5);
            if id { "{id}" } else { segment }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Whether `path` is the endpoint an answer key's `path` names: the same segments,
/// where a `{name}` segment takes any value and `{name}.ext` keeps the extension.
/// Query and fragment do not count.
pub fn endpoint_matches(template: &str, path: &str) -> bool {
    fn strip(text: &str) -> &str {
        text.split(['?', '#']).next().unwrap_or(text)
    }
    let mut template = strip(template).split('/');
    let mut path = strip(path).split('/');
    loop {
        match (template.next(), path.next()) {
            (None, None) => return true,
            (Some(expected), Some(found)) => {
                if expected == found {
                    continue;
                }
                let Some((name, suffix)) =
                    expected.strip_prefix('{').and_then(|s| s.split_once('}'))
                else {
                    return false;
                };
                if name.is_empty()
                    || (!suffix.is_empty() && !suffix.starts_with('.'))
                    || !found
                        .strip_suffix(suffix)
                        .is_some_and(|value| !value.is_empty())
                {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// What makes two listings the same endpoint: `METHOD` and the canonical path.
pub fn endpoint_key(method: &str, path: &str) -> String {
    let path = path.split(['?', '#']).next().unwrap_or(path);
    format!("{} {}", method.to_ascii_uppercase(), canonical_path(path))
}

/// Whether `url` is an http address of this machine: `localhost`, `127.0.0.1` or
/// `[::1]`, with no user name. The host is the one the URL parser reads, which is
/// the one the app and the HTTP client open: `http://a.example\@127.0.0.1/` is
/// `a.example`. A run resets the copy of a key, signs in to it with the key's
/// accounts and sends its calls, so a key or a bundle that names any other host is
/// refused, and so is a URL the parser does not take.
pub fn on_this_machine(url: &str) -> bool {
    let Ok(url) = url::Url::parse(url) else {
        return false;
    };
    matches!(url.scheme(), "http" | "https")
        && url.username().is_empty()
        && url.password().is_none()
        && match url.host() {
            Some(url::Host::Domain(host)) => host == "localhost",
            Some(url::Host::Ipv4(ip)) => ip == std::net::Ipv4Addr::LOCALHOST,
            Some(url::Host::Ipv6(ip)) => ip == std::net::Ipv6Addr::LOCALHOST,
            None => false,
        }
}

/// The local fixtures have one dedicated port each. No address from a key
/// chooses the server, a command line, or an alternate listener.
const API_COPIES: [(&str, u16); 15] = [
    ("shop", 8200),
    ("feed", 8201),
    ("admin", 8202),
    ("video", 8203),
    ("search", 8204),
    ("mail", 8205),
    ("booking", 8206),
    ("map", 8207),
    ("board", 8208),
    ("exchange", 8210),
    ("tracker", 8211),
    ("delivery", 8212),
    ("academy", 8213),
    ("assistant", 8214),
    ("portal", 8215),
];

/// Whether `port` serves the pages of a copy.
pub fn is_api_port(port: u16) -> bool {
    API_COPIES.iter().any(|(_, copy)| *copy == port)
}

pub fn api_origin(site: &str, url: &str) -> Result<String, String> {
    let (_, port) = API_COPIES
        .iter()
        .find(|(name, _)| *name == site)
        .ok_or("unknown API copy")?;
    let origin = format!("http://127.0.0.1:{port}");
    if url != format!("{origin}/") {
        return Err("the key does not name this copy's designated HTTP origin".into());
    }
    Ok(origin)
}

/// Parse a copy's answer key.
pub fn api_load(text: &str) -> Result<ApiTruth, String> {
    serde_json::from_str(text).map_err(|error| format!("the answer key is not readable: {error}"))
}

/// Make sure an answer key is usable: ids apart, methods and paths well formed, and
/// no two rows the same endpoint.
pub fn api_check(truth: &ApiTruth) -> Result<(), String> {
    let mut ids = std::collections::BTreeSet::new();
    for endpoint in &truth.endpoints {
        if endpoint.id.trim().is_empty() {
            return Err("an endpoint has no id".to_owned());
        }
        if !ids.insert(endpoint.id.as_str()) {
            return Err(format!("{}: the id is listed twice", endpoint.id));
        }
        if endpoint.method.is_empty() || !endpoint.path.starts_with('/') {
            return Err(format!(
                "{}: the method or the path is not well formed",
                endpoint.id
            ));
        }
        // An id in any other form would match that one value, or nothing.
        if endpoint
            .path
            .split('/')
            .any(|segment| !segment.starts_with('{') && canonical_path(segment) == "{id}")
        {
            return Err(format!(
                "{}: write an id in the path as {{name}}",
                endpoint.id
            ));
        }
        // The same endpoint under two rows: the same template, or one a template
        // the other fills (`/users/{id}` and `/users/7`).
        let twice = truth.endpoints.iter().any(|other| {
            !std::ptr::eq(other, endpoint)
                && other.method.eq_ignore_ascii_case(&endpoint.method)
                && other.origin == endpoint.origin
                && other.operation == endpoint.operation
                && (endpoint_key(&other.method, &other.path)
                    == endpoint_key(&endpoint.method, &endpoint.path)
                    || (endpoint_matches(&other.path, &endpoint.path)
                        && endpoint_matches(&endpoint.path, &other.path)))
        });
        if twice {
            return Err(format!(
                "{}: another row is already this endpoint",
                endpoint.id
            ));
        }
    }
    if truth.url.is_empty() {
        return Err("the answer key names no url".to_owned());
    }
    if !API_COPIES
        .iter()
        .any(|(site, _)| api_origin(site, &truth.url).is_ok())
    {
        return Err("not on this machine's approved API copy ports".into());
    }
    Ok(())
}

/// Parse a ground truth file.
pub fn load(text: &str) -> Result<Truth, String> {
    serde_json::from_str(text).map_err(|error| format!("ground truth is not readable: {error}"))
}

/// Make sure a truth file is usable: on this machine, no empty group, no weakness
/// nothing can match.
pub fn check(truth: &Truth) -> Result<(), String> {
    if !on_this_machine(&truth.url) {
        return Err(format!(
            "the ground truth names {}, which is not on this machine. A run scans it and sends its calls, so it only runs against 127.0.0.1 or localhost",
            truth.url
        ));
    }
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
    crate::workspace_root().join("crates/scan-bench/truth")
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
            url: "http://127.0.0.1:8780/".to_owned(),
            server: None,
            vulns: vec![vuln(&[], &[&[]])],
        };
        assert!(check(&bad).is_err());
        assert!(
            check(&Truth {
                vulns: vec![],
                url: "http://127.0.0.1:8780/".to_owned(),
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
    fn a_path_with_any_kind_of_id_reads_as_one_endpoint() {
        for path in [
            "/users/{id0}",
            "/users/:id",
            "/users/7",
            "/users/0123456789abcdef",
            "/users/9f8a1b2c-3d4e-5f60-7182-93a4b5c6d7e8",
        ] {
            assert_eq!(canonical_path(path), "/users/{id}", "{path}");
        }
        assert_eq!(
            canonical_path("/users/{id}/orders/{id}"),
            "/users/{id}/orders/{id}"
        );
        // A name, a version and a short hex word stay what they are.
        for path in [
            "/users/me",
            "/v1/orders",
            "/a/abc123",
            "/a//b",
            "/",
            "/a/b:c",
        ] {
            assert_eq!(canonical_path(path), path);
        }
    }

    #[test]
    fn a_template_takes_any_value_of_its_parameter() {
        for (template, path, same) in [
            ("/api/products/{sku}", "/api/products/KIT-1", true),
            (
                "/api/products/{sku}/reviews",
                "/api/products/LIV-2/reviews",
                true,
            ),
            ("/api/cart/items/{sku}", "/api/cart/items/KIT-2", true),
            (
                "/api/orders/{number}/track",
                "/api/orders/ORD-7001/track",
                true,
            ),
            ("/api/users/{id}", "/api/users/7", true),
            ("/frames/{id}.bin", "/frames/7.bin?x=1", true),
            ("/frames/{id}.bin", "/frames/{id0}.bin", true),
            ("/frames/{id}.bin", "/frames/.bin", false),
            ("/frames/{id}.bin", "/frames/7.csv", false),
            ("/frames/{id}.bin", "/frames/7.bin.old", false),
            ("/api/users", "/api/users?x=1#top", true),
            ("/api/products/{sku}", "/api/products/KIT-1/reviews", false),
            ("/api/products/{sku}/reviews", "/api/products/KIT-1", false),
            ("/api/users/{id}", "/users/7", false),
            ("/api/users", "/api/users/7", false),
            ("/api/users", "/api/users/7/orders", false),
        ] {
            assert_eq!(endpoint_matches(template, path), same, "{template} {path}");
        }
    }

    #[test]
    fn an_endpoint_is_its_method_and_path_without_query_or_fragment() {
        assert_eq!(endpoint_key("get", "/api/users?x=1#top"), "GET /api/users");
        assert_eq!(
            endpoint_key("POST", "/api/v1/orders"),
            "POST /api/v1/orders"
        );
        assert_eq!(
            endpoint_key("DELETE", "/api/sessions/{id0}"),
            "DELETE /api/sessions/{id}"
        );
        assert_eq!(host_of("http://127.0.0.1:8120/a?b"), "127.0.0.1:8120");
        assert_eq!(host_of("https://user@api.shop.test"), "api.shop.test");
        assert_eq!(host_of("no scheme"), "no scheme");
    }

    #[test]
    fn an_answer_key_reads_with_its_defaults_and_refuses_what_cannot_be_scored() {
        let truth = api_load(
            r#"{"url":"http://127.0.0.1:1/","endpoints":[{"id":"A1","method":"GET","path":"/api/users","how":"load"}]}"#,
        )
        .expect("readable answer key");
        assert_eq!(truth.endpoints[0].how, "load");
        assert_eq!(truth.endpoints[0].note, None);
        assert!(truth.server.is_none());
        assert!(truth.hits.is_none());
        assert!(api_load("{").is_err());

        let with = |endpoints: Vec<ExpectedEndpoint>| ApiTruth {
            url: "http://127.0.0.1:8200/".to_owned(),
            server: None,
            hits: None,
            accounts: Vec::new(),
            endpoints,
        };
        let row = |id: &str, method: &str, path: &str| ExpectedEndpoint {
            id: id.to_owned(),
            method: method.to_owned(),
            path: path.to_owned(),
            origin: None,
            operation: None,
            kind: None,
            how: String::new(),
            note: None,
            danger: false,
        };
        assert!(api_check(&with(vec![row("A1", "GET", "/a")])).is_ok());
        assert!(api_check(&with(vec![row("A1", "GET", "a")])).is_err());
        assert!(
            api_check(&with(vec![
                row("A1", "GET", "/a"),
                row("A2", "GET", "/{id}")
            ]))
            .is_ok()
        );
        for path in ["/users/7", "/users/:id"] {
            assert!(
                api_check(&with(vec![row("A1", "GET", path)])).is_err(),
                "{path}"
            );
        }
        assert!(
            api_check(&with(vec![
                row("A1", "GET", "/users/{id}"),
                row("A2", "GET", "/users/{user}")
            ]))
            .is_err()
        );
        assert!(api_check(&with(vec![row("A1", "GET", "/a"), row("A1", "POST", "/b")])).is_err());
        // Two operations of one URL and one path on two origins are apart.
        let operation = |id: &str, name: &str| ExpectedEndpoint {
            operation: Some(name.to_owned()),
            ..row(id, "POST", "/graphql")
        };
        assert!(
            api_check(&with(vec![
                operation("A1", "Me"),
                operation("A2", "Boards")
            ]))
            .is_ok()
        );
        assert!(api_check(&with(vec![operation("A1", "Me"), operation("A2", "Me")])).is_err());
        let far = ExpectedEndpoint {
            origin: Some("http://127.0.0.1:8221".to_owned()),
            ..row("A2", "GET", "/a")
        };
        assert!(api_check(&with(vec![row("A1", "GET", "/a"), far])).is_ok());
    }

    #[test]
    fn every_shipped_answer_key_of_a_copy_is_readable_and_checkable() {
        let mut checked = 0;
        for (site, _) in API_COPIES {
            let path = crate::workspace_root()
                .join("test-fixtures/api-scan-sites")
                .join(site)
                .join("ground-truth.json");
            // The newest copies land one after another: a key that is not there yet waits.
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let truth = api_load(&text).unwrap_or_else(|error| panic!("{site}: {error}"));
            api_check(&truth).unwrap_or_else(|error| panic!("{site}: {error}"));
            api_origin(site, &truth.url).unwrap_or_else(|error| panic!("{site}: {error}"));
            checked += 1;
        }
        assert!(checked >= 9, "only {checked} answer keys were read");
    }

    #[test]
    fn an_answer_key_that_points_off_this_machine_is_refused() {
        let at = |url: &str| ApiTruth {
            url: url.to_owned(),
            server: None,
            hits: None,
            accounts: Vec::new(),
            endpoints: Vec::new(),
        };
        assert!(api_origin("shop", "http://127.0.0.1:8201/").is_err());
        assert!(api_origin("unknown", "http://127.0.0.1:8200/").is_err());
        assert!(api_check(&at("http://127.0.0.1:8200/")).is_ok());
        for url in [
            "http://127.0.0.1:8099/",
            "http://127.0.0.1:8209/",
            "http://localhost:8200/a",
            "http://[::1]:8200/",
            "http://LOCALHOST:8200/",
            "http://127.0.0.1.:8200/",
            "https://shop.example/",
            "http://127.0.0.1.example/",
            "http://localhost.example:8200/",
            "http://user@shop.example/",
            "http://10.0.0.1:8200/",
            // The app reads `\\` as `/`, so this host is evil.example.
            "http://evil.example\\@127.0.0.1:8200/",
            "http://127.0.0.1:8200.evil.example/",
            "http://[::1]evil.example/",
            "http://user@127.0.0.1:8200/",
            "http://user:pass@localhost:8200/",
            "http://localhost.:8200/",
            "http://0.0.0.0:8200/",
            "http://127.0.0.2:8200/",
            "ftp://127.0.0.1/",
            "127.0.0.1:8200",
        ] {
            let refused = api_check(&at(url)).expect_err(url);
            assert!(refused.contains("not on this machine"), "{url}: {refused}");
        }
    }

    #[test]
    fn a_ground_truth_that_points_off_this_machine_is_refused() {
        let at = |url: &str| Truth {
            url: url.to_owned(),
            server: None,
            vulns: Vec::new(),
        };
        assert!(check(&at("http://127.0.0.1:8780/")).is_ok());
        let refused = check(&at("http://evil.example\\@127.0.0.1:8780/")).expect_err("refused");
        assert!(refused.contains("not on this machine"), "{refused}");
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
