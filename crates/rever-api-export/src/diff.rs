//! What changed between two exports of one API. A bundle holds what pages called, so
//! this compares what was seen, by names and types: it cannot say that the site took an
//! endpoint away, only that the newer export has none.

use std::fmt;

use rever_cli_spec::cli_spec::{CliEffect, CliParam, Record, saved_effect};
use url::Url;

use crate::bundle::{ApiBundle, ApiEndpoint};
use crate::openapi::{json_types, shape, text_types};
use crate::pick::one_line as plain;

/// The sign-in headers an export from before 0.3.8 names. Of any other it says nothing.
const FIRST_NAMED: [&str; 3] = ["cookie", "authorization", "x-api-key"];

/// What changed from an old export to a new one. An endpoint is a line with its method,
/// its path and its command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApiDiff {
    /// The hosts of the old and the new export when they are not the same. No endpoint
    /// is the same then.
    pub hosts: Option<(String, String)>,
    /// The endpoints only the new export has.
    pub new: Vec<String>,
    /// The endpoints only the old export has.
    pub gone: Vec<String>,
    /// The endpoints of both that differ, each with a line per difference.
    pub changed: Vec<(String, Vec<String>)>,
    /// What differs in the headers the sign-in of the site is sent in.
    pub sign_in: Vec<String>,
    /// Why the sign-in, or a header of it, was not compared: only one export can name it.
    pub sign_in_not_compared: Option<String>,
    /// The new writes that are not counted as a change: the old export may only have missed a
    /// word in a value, and no export has a value to judge again.
    pub effect_not_compared: Option<String>,
    /// How many endpoints of both are the same with the same number of calls. The app
    /// counts on from one export to the next, so no page may have called them since.
    pub not_called_again: usize,
}

/// What changed from `old` to `new`. An endpoint is the same when its method, its host
/// and its path are, whatever the slots of the path are named.
pub fn compare(old: &ApiBundle, new: &ApiBundle) -> ApiDiff {
    let hosts = (host(&old.base_url), host(&new.base_url));
    let mut diff = ApiDiff::default();
    let partners = if hosts.0 == hosts.1 {
        partners(old, new)
    } else {
        diff.hosts = Some(hosts);
        vec![None; new.endpoints.len()]
    };
    // The Client tab signs its exports from that version on, so one without a version is older.
    let every_type = [old, new]
        .iter()
        .all(|bundle| version(bundle).is_some_and(|it| it >= [0, 3, 9]));
    let every_word = version(old).is_some_and(|it| it >= [0, 3, 12]);
    let mut in_doubt = Vec::new();
    for (endpoint, partner) in new.endpoints.iter().zip(&partners) {
        let Some(older) = partner.map(|at| &old.endpoints[at]) else {
            diff.new.push(line(endpoint));
            continue;
        };
        let mut changes = changes(older, endpoint, every_type);
        let (before, now) = (
            saved_effect(&older.command),
            saved_effect(&endpoint.command),
        );
        let doubt = !every_word && (before, now) == (CliEffect::Read, CliEffect::Write);
        if doubt {
            in_doubt.push(line(endpoint));
        } else if before != now {
            changes.insert(0, format!("effect: {now}, was {before}"));
        }
        if !changes.is_empty() {
            diff.changed.push((line(endpoint), changes));
        } else if !doubt && older.calls == endpoint.calls {
            diff.not_called_again += 1;
        }
    }
    if !in_doubt.is_empty() {
        diff.effect_not_compared = Some(format!(
            "The old export calls these a read and the new one a write. A Rever before 0.3.12 knew fewer words of a write, so this is not counted as a change:\n  {}",
            in_doubt.join("\n  ")
        ));
    }
    diff.gone = old
        .endpoints
        .iter()
        .enumerate()
        .filter(|(at, _)| !partners.contains(&Some(*at)))
        .map(|(_, endpoint)| line(endpoint))
        .collect();
    let names = |bundle: &ApiBundle| -> Option<Vec<String>> {
        let headers = bundle.auth.env.as_ref()?.keys();
        Some(headers.map(|name| plain(name)).collect())
    };
    // An export that names no header may be of a site without a sign-in, may carry the
    // sign-in in a file, or may come from the Client tab, which does not look for one.
    let one_sided = |which: &str, names: &[String]| {
        Some(format!(
            "Only the {which} export names the headers of the sign-in ({}), so the sign-in is not compared.",
            names.join(", ")
        ))
    };
    match (names(old), names(new)) {
        (Some(mut before), Some(mut now)) => {
            if written_before(old, [0, 3, 8]) || written_before(new, [0, 3, 8]) {
                let (had, has) = (before.clone(), now.clone());
                let compared = |name: &String| {
                    FIRST_NAMED.contains(&name.as_str())
                        || (had.contains(name) && has.contains(name))
                };
                let left_out: Vec<&str> = had
                    .iter()
                    .chain(&has)
                    .filter(|name| !compared(name))
                    .map(String::as_str)
                    .collect();
                if !left_out.is_empty() {
                    diff.sign_in_not_compared = Some(format!(
                        "An export from before Rever 0.3.8 names no sign-in header but {}, so this is not compared: {}.",
                        FIRST_NAMED.join(", "),
                        left_out.join(", ")
                    ));
                }
                before.retain(compared);
                now.retain(compared);
            }
            diff.sign_in = moved("sign-in header", before, now);
        }
        (Some(before), None) => diff.sign_in_not_compared = one_sided("old", &before),
        (None, Some(now)) => diff.sign_in_not_compared = one_sided("new", &now),
        (None, None) => {}
    }
    diff
}

impl ApiDiff {
    /// Whether nothing that is compared changed. The last status, the fields of an answer
    /// and the kind of a call are not.
    pub fn is_same(&self) -> bool {
        self.new.is_empty()
            && self.gone.is_empty()
            && self.changed.is_empty()
            && self.sign_in.is_empty()
    }
}

/// The text `rever api diff` prints.
impl fmt::Display for ApiDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut blocks = Vec::new();
        if let Some((old, new)) = &self.hosts {
            blocks.push(format!(
                "The old export is of {old} and the new one of {new}, so they have no endpoint in common."
            ));
        }
        let mut list = |title: &str, lines: &[String]| {
            if !lines.is_empty() {
                blocks.push(format!(
                    "{title}: {}\n  {}",
                    lines.len(),
                    lines.join("\n  ")
                ));
            }
        };
        list("New endpoints", &self.new);
        list("Endpoints that are not in the new export", &self.gone);
        let changed: Vec<String> = self
            .changed
            .iter()
            .map(|(endpoint, changes)| format!("{endpoint}\n    {}", changes.join("\n    ")))
            .collect();
        list("Changed endpoints", &changed);
        list("Changed sign-in", &self.sign_in);
        if self.is_same() && self.hosts.is_none() && self.effect_not_compared.is_none() {
            blocks.push("No endpoint, flag, effect or credential header changed.".to_owned());
        }
        blocks.extend(self.sign_in_not_compared.clone());
        blocks.extend(self.effect_not_compared.clone());
        if !self.gone.is_empty() && self.hosts.is_none() {
            blocks.push(
                "An export has what pages called. An endpoint that is not in it may still be there."
                    .to_owned(),
            );
        }
        if self.not_called_again > 0 {
            blocks.push(format!(
                "{} endpoint(s) are the same with the same number of calls. The app counts on from one export to the next, so in two exports of the app no page called them in between.",
                self.not_called_again
            ));
        }
        f.write_str(&blocks.join("\n\n"))
    }
}

/// The version of the Rever that wrote `bundle`, by the `rever 0.3.7` it is signed with.
fn version(bundle: &ApiBundle) -> Option<[u32; 3]> {
    let signed = bundle.generator.strip_prefix("rever ")?;
    let numbers: Vec<u32> = signed
        .split(['.', '-', '+'])
        .map_while(|part| part.parse().ok())
        .take(3)
        .collect();
    numbers.try_into().ok()
}

/// Whether `bundle` is signed by a Rever before `than`.
fn written_before(bundle: &ApiBundle, than: [u32; 3]) -> bool {
    version(bundle).is_some_and(|it| it < than)
}

/// `host[:port]` of a base URL, without the scheme: a site that moved to https has the
/// same API.
pub(crate) fn host(base_url: &str) -> String {
    let url = Url::parse(base_url).ok();
    let host = url.as_ref().and_then(|url| {
        let host = url.host_str()?;
        Some(match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        })
    });
    host.unwrap_or_else(|| plain(base_url))
}

/// For each endpoint of `new`, the place of the same endpoint in `old`. Commands that
/// have a method and a path in common are paired by their names first.
fn partners(old: &ApiBundle, new: &ApiBundle) -> Vec<Option<usize>> {
    let key = |endpoint: &ApiEndpoint| {
        let command = &endpoint.command;
        (command.method.to_ascii_uppercase(), shape(&command.path))
    };
    let olds: Vec<_> = old.endpoints.iter().map(key).collect();
    let news: Vec<_> = new.endpoints.iter().map(key).collect();
    let mut free = vec![true; olds.len()];
    let mut found = vec![None; news.len()];
    for by_name in [true, false] {
        for (at, key) in news.iter().enumerate() {
            if found[at].is_some() {
                continue;
            }
            let name = &new.endpoints[at].command.name;
            found[at] = (0..olds.len()).find(|&other| {
                free[other]
                    && olds[other] == *key
                    && (!by_name || old.endpoints[other].command.name == *name)
            });
            if let Some(other) = found[at] {
                free[other] = false;
            }
        }
    }
    found
}

/// The method, the path and the command of `endpoint`.
pub(crate) fn line(endpoint: &ApiEndpoint) -> String {
    let command = &endpoint.command;
    plain(&format!(
        "{} {}  {}",
        command.method, command.path, command.name
    ))
}

/// Whether two exports say the same of the types of a flag. One from before Rever 0.3.9
/// has only the first type that was seen, and `string` for a null: without `every_type`
/// that is no other type than the ones the newer export names.
fn same_types(was: &[&str], now: &[&str], every_type: bool) -> bool {
    let among = |few: &[&str], all: &[&str]| {
        few.iter()
            .all(|kind| all.contains(kind) || (*kind == "string" && all.contains(&"null")))
    };
    was == now || (!every_type && (among(was, now) || among(now, was)))
}

/// What the endpoint `new` does otherwise than `old`, a line for each. `every_type` says
/// that both exports name each type a flag was seen with, and the form beside a JSON body.
/// The effect is not among them.
fn changes(old: &ApiEndpoint, new: &ApiEndpoint, every_type: bool) -> Vec<String> {
    let mut changes = Vec::new();
    let (mut before, mut now) = (flags(old), flags(new));
    // A Rever before 0.3.9 wrote no form for a call that also takes JSON.
    let has =
        |flags: &Record<_>, place: &str| flags.keys().any(|flag: &String| flag.starts_with(place));
    if !every_type
        && has(&before, "json ")
        && has(&now, "json ")
        && has(&before, "form ") != has(&now, "form ")
    {
        for flags in [&mut before, &mut now] {
            flags.retain(|flag, _| !flag.starts_with("form "));
        }
    }
    for (flag, types) in &now {
        let kind = types.join(" or ");
        match before.get(flag) {
            None => changes.push(format!("new flag: {flag} {kind}")),
            Some(was) if !same_types(was, types, every_type) => {
                let was = was.join(" or ");
                // A capture has the type of a JSON field. Of any other flag it has text.
                let read = match flag.starts_with("json ") {
                    true => "",
                    false => " (read off one value)",
                };
                changes.push(format!("flag type: {flag} {kind}, was {was}{read}"));
            }
            Some(_) => {}
        }
    }
    for (flag, types) in before.iter().filter(|(flag, _)| !now.contains_key(*flag)) {
        let kind = types.join(" or ");
        changes.push(format!("flag not in the new export: {flag} {kind}"));
    }
    let names = |endpoint: &ApiEndpoint| {
        let headers = endpoint.command.session_headers.iter();
        headers.map(|name| plain(name)).collect()
    };
    changes.extend(moved("credential header", names(old), names(new)));
    changes
}

/// The flags of `endpoint` by where they go and their name, each with its types. The path
/// has none here: its slots are the same whatever they are named, and every one is text.
fn flags(endpoint: &ApiEndpoint) -> Record<Vec<&'static str>> {
    let command = &endpoint.command;
    let body = command.body.as_ref();
    let groups = [
        ("query", Some(&command.query)),
        ("header", Some(&command.headers)),
        ("json", body.and_then(|body| body.json.as_ref())),
        ("form", body.and_then(|body| body.form.as_ref())),
    ];
    let mut flags = Record::new();
    for (place, fields) in groups {
        for (name, param) in fields.into_iter().flatten() {
            let types = types(endpoint, place, name, param);
            flags.insert(format!("{place} --{}", plain(name)), types);
        }
    }
    flags
}

/// The JSON Schema types of a flag that goes to `place`.
fn types(endpoint: &ApiEndpoint, place: &str, name: &str, param: &CliParam) -> Vec<&'static str> {
    match place {
        "json" => json_types(endpoint, name, param),
        _ => text_types(param),
    }
}

/// A line for each name only `now` has, then for each only `before` has.
fn moved(what: &str, before: Vec<String>, now: Vec<String>) -> Vec<String> {
    let new = now.iter().filter(|name| !before.contains(name));
    let gone = before.iter().filter(|name| !now.contains(name));
    new.map(|name| format!("new {what}: {name}"))
        .chain(gone.map(|name| format!("{what} not in the new export: {name}")))
        .collect()
}

#[cfg(test)]
mod tests {
    use rstest::rstest;
    use serde_json::{Value, json};

    use super::*;
    use crate::test_support::{bundle_with, endpoint};

    const SITE: &str = "https://a.test";

    /// `GET /items/{id0}`, seen `calls` times.
    fn item(calls: u32) -> Value {
        let mut item = endpoint("get-items-id0", "GET", "/items/{id0}");
        item["calls"] = json!(calls);
        item
    }

    /// `endpoint` with `value` at the JSON pointer `at`.
    fn with(mut endpoint: Value, at: &str, value: Value) -> Value {
        let (parent, key) = at.rsplit_once('/').expect("a pointer");
        endpoint.pointer_mut(parent).expect("it is there")[key] = value;
        endpoint
    }

    fn flag(kind: &str) -> Value {
        json!({ "kind": kind, "required": false })
    }

    /// The bundle of `endpoints` that `generator` wrote.
    fn signed_by(generator: &str, endpoints: Vec<Value>) -> ApiBundle {
        let mut bundle = bundle_with(SITE, endpoints);
        bundle.generator = generator.to_owned();
        bundle
    }

    /// What an endpoint that differs is listed with.
    fn changed(lines: &[&str]) -> ApiDiff {
        ApiDiff {
            changed: vec![(
                "GET /items/{id0}  get-items-id0".to_owned(),
                lines.iter().map(|line| (*line).to_owned()).collect(),
            )],
            ..ApiDiff::default()
        }
    }

    fn lines(lines: &[&str]) -> Vec<String> {
        lines.iter().map(|line| (*line).to_owned()).collect()
    }

    #[rstest]
    #[case::the_same_export(
        vec![item(3)],
        vec![item(3)],
        ApiDiff { not_called_again: 1, ..ApiDiff::default() }
    )]
    #[case::called_again_and_the_same(vec![item(3)], vec![item(4)], ApiDiff::default())]
    #[case::another_slot_name_is_the_same_endpoint(
        vec![item(3)],
        vec![endpoint("get-items-slug", "get", "/items/{slug}")],
        ApiDiff::default()
    )]
    #[case::a_new_endpoint(
        vec![item(3)],
        vec![item(3), endpoint("get-orders", "GET", "/orders")],
        ApiDiff {
            new: lines(&["GET /orders  get-orders"]),
            not_called_again: 1,
            ..ApiDiff::default()
        }
    )]
    #[case::another_method_is_another_endpoint(
        vec![item(3)],
        vec![item(3), endpoint("delete-items-id0", "DELETE", "/items/{id0}")],
        ApiDiff {
            new: lines(&["DELETE /items/{id0}  delete-items-id0"]),
            not_called_again: 1,
            ..ApiDiff::default()
        }
    )]
    #[case::an_endpoint_that_is_not_in_the_new_export(
        vec![item(3), endpoint("get-orders", "GET", "/orders")],
        vec![item(4)],
        ApiDiff { gone: lines(&["GET /orders  get-orders"]), ..ApiDiff::default() }
    )]
    #[case::another_effect(
        vec![item(3)],
        vec![with(item(4), "/command/effect", json!("write"))],
        changed(&["effect: write, was read"])
    )]
    #[case::a_change_counts_with_the_same_number_of_calls(
        vec![item(3)],
        vec![with(item(3), "/command/effect", json!("write"))],
        changed(&["effect: write, was read"])
    )]
    #[case::flags_by_name_place_and_type(
        vec![with(
            item(3),
            "/command/query",
            json!({ "sig": flag("string"), "page": flag("int"), "q": flag("string") })
        )],
        vec![with(
            with(
                item(4),
                "/command/query",
                json!({ "page": flag("string"), "q": flag("string"), "draft": flag("bool") })
            ),
            "/command/headers",
            json!({ "x-tenant": flag("string") })
        )],
        changed(&[
            "flag type: query --page string, was integer (read off one value)",
            "new flag: query --draft boolean",
            "new flag: header --x-tenant string",
            "flag not in the new export: query --sig string",
        ])
    )]
    #[case::a_json_field_by_the_type_the_bundle_states(
        vec![with(
            with(item(3), "/command/body", json!({ "json": { "zip": flag("int") } })),
            "/jsonTypes",
            json!({ "zip": "string" })
        )],
        vec![with(item(4), "/command/body", json!({ "json": { "zip": flag("int") } }))],
        changed(&["flag type: json --zip number, was string"])
    )]
    #[case::a_field_that_moved_from_a_form_to_json(
        vec![with(item(3), "/command/body", json!({ "form": { "q": flag("string") } }))],
        vec![with(item(4), "/command/body", json!({ "json": { "q": flag("string") } }))],
        changed(&["new flag: json --q string", "flag not in the new export: form --q string"])
    )]
    #[case::credential_headers(
        vec![with(item(3), "/command/sessionHeaders", json!(["x-csrf-token"]))],
        vec![with(item(4), "/command/sessionHeaders", json!(["x-xsrf-token"]))],
        changed(&[
            "new credential header: x-xsrf-token",
            "credential header not in the new export: x-csrf-token",
        ])
    )]
    #[case::two_commands_of_one_path_are_paired_by_name(
        vec![
            endpoint("post-a", "POST", "/graphql"),
            with(endpoint("post-b", "POST", "/graphql"), "/command/effect", json!("write")),
        ],
        vec![
            endpoint("post-c", "POST", "/graphql"),
            with(endpoint("post-b", "POST", "/graphql"), "/command/effect", json!("write")),
            endpoint("post-a", "POST", "/graphql"),
        ],
        ApiDiff {
            new: lines(&["POST /graphql  post-c"]),
            not_called_again: 2,
            ..ApiDiff::default()
        }
    )]
    fn two_exports_of_a_site(
        #[case] old: Vec<Value>,
        #[case] new: Vec<Value>,
        #[case] expected: ApiDiff,
    ) {
        assert_eq!(
            compare(&signed_by("rever 0.3.12", old), &bundle_with(SITE, new)),
            expected
        );
    }

    /// The field `parent` of a site as an export of `generator` has it.
    fn parent(generator: &str, field: Value) -> ApiBundle {
        let body = json!({ "json": { "parent": field } });
        let mut bundle = bundle_with(SITE, vec![with(item(3), "/command/body", body)]);
        bundle.generator = generator.to_owned();
        bundle
    }

    /// An export of Rever 0.3.8 has the first type of a field alone. That the new one names
    /// more is no change of the site.
    #[rstest]
    #[case::one_of_the_types("rever 0.3.8", flag("int"), &["int", "null"], None)]
    #[case::a_null_was_written_as_a_string("rever 0.3.8", flag("string"), &["int", "null"], None)]
    #[case::a_field_that_was_only_null("rever 0.3.8", flag("string"), &["null"], None)]
    #[case::another_type(
        "rever 0.3.8",
        flag("bool"),
        &["int", "null"],
        Some("flag type: json --parent number or null, was boolean")
    )]
    #[case::an_export_of_the_client_tab_without_a_version("", flag("int"), &["int", "null"], None)]
    #[case::two_exports_that_name_every_type(
        "rever 0.3.9",
        flag("int"),
        &["int", "null"],
        Some("flag type: json --parent number or null, was number")
    )]
    fn an_older_export_that_names_one_type_shows_no_change(
        #[case] generator: &str,
        #[case] old: Value,
        #[case] types: &[&str],
        #[case] change: Option<&str>,
    ) {
        let old = parent(generator, old);
        let new = json!({ "kind": "int", "required": false, "types": types });
        let new = parent("rever 0.3.9", new);
        let expected = change.map_or_else(
            || ApiDiff {
                not_called_again: 1,
                ..ApiDiff::default()
            },
            |line| changed(&[line]),
        );
        assert_eq!(compare(&old, &new), expected);
    }

    #[rstest]
    #[case::an_older_export_has_the_json_alone("rever 0.3.8", true)]
    #[case::both_would_name_the_form("rever 0.3.9", false)]
    fn a_form_beside_a_json_body_is_no_new_flag_of_the_site(
        #[case] generator: &str,
        #[case] same: bool,
    ) {
        let old = parent(generator, flag("string"));
        let mut new = parent("rever 0.3.9", flag("string"));
        let body = new.endpoints[0].command.body.as_mut().expect("a body");
        body.form = body.json.clone();
        for (old, new) in [(&old, &new), (&new, &old)] {
            assert_eq!(compare(old, new).is_same(), same);
        }
    }

    /// The site did not change: only a Rever after 0.3.11 knows a change in a joined word.
    #[rstest]
    #[case::in_the_path(endpoint("ask-it", "GET", "/deleteuser"))]
    #[case::in_the_name_of_an_input(with(
        endpoint("ask-it", "GET", "/ajax.php"),
        "/command/query",
        json!({ "deleteuser": flag("string") })
    ))]
    fn a_write_that_an_older_export_calls_a_read_is_no_change(#[case] old: Value) {
        let new = with(old.clone(), "/command/effect", json!("write"));
        let old = signed_by("rever 0.3.11", vec![old]);
        let diff = compare(&old, &bundle_with(SITE, vec![new]));
        assert!(diff.is_same(), "{diff}");
    }

    /// A Rever before 0.3.13 calls these a read. The path alone says it, so both files are judged by
    /// it and no version has to be asked.
    #[rstest]
    #[case::two_parts("/cart/clear")]
    #[case::a_slot_between("/cart/{id0}/clear")]
    #[case::one_name("/clear-history")]
    fn a_change_that_only_a_newer_rever_sees_in_the_path_is_no_change(#[case] path: &str) {
        let [old, new] = ["read", "write"].map(|effect| {
            let command = endpoint("clear-it", "GET", path);
            with(command, "/command/effect", json!(effect))
        });
        let diff = compare(
            &signed_by("rever 0.3.12", vec![old]),
            &bundle_with(SITE, vec![new]),
        );
        assert!(diff.is_same(), "{diff}");
        assert_eq!(diff.effect_not_compared, None);
    }

    /// No export says which value made the call a write.
    #[rstest]
    #[case::an_older_one_may_have_missed_it("rever 0.3.11", true)]
    #[case::one_without_a_version_is_older("", true)]
    #[case::one_that_knows_every_word("rever 0.3.12", false)]
    fn a_write_by_a_value_is_no_change_when_the_old_export_may_have_missed_it(
        #[case] generator: &str,
        #[case] missed: bool,
    ) {
        let old = signed_by(generator, vec![item(3)]);
        let new = with(item(3), "/command/effect", json!("write"));
        let diff = compare(&old, &bundle_with(SITE, vec![new]));
        assert_eq!(diff.is_same(), missed, "{diff}");
        assert_eq!(diff.not_called_again, 0, "{diff}");
        let text = diff.to_string();
        assert_eq!(text.contains("effect: write, was read"), !missed, "{text}");
        // The note names an effect, so nothing above it says that none changed.
        assert!(!text.contains("No endpoint, flag, effect"), "{text}");
        assert_eq!(
            text.contains("not counted as a change:\n  GET "),
            missed,
            "{text}"
        );
    }

    #[rstest]
    #[case::another_scheme("http://a.test", None)]
    #[case::the_port_of_the_scheme("https://a.test:443/", None)]
    #[case::another_port("https://a.test:8443", Some("a.test:8443"))]
    #[case::another_host("https://b.test", Some("b.test"))]
    fn an_endpoint_of_another_host_is_another_endpoint(
        #[case] base_url: &str,
        #[case] other: Option<&str>,
    ) {
        let diff = compare(
            &bundle_with(SITE, vec![item(3)]),
            &bundle_with(base_url, vec![item(3)]),
        );
        assert_eq!(
            (diff.hosts, diff.new.len(), diff.gone.len()),
            match other {
                Some(other) => (Some(("a.test".to_owned(), other.to_owned())), 1, 1),
                None => (None, 0, 0),
            }
        );
    }

    #[test]
    fn a_new_sign_in_header_is_named_when_both_exports_name_theirs() {
        let mut old = bundle_with(SITE, vec![item(3)]);
        let mut new = old.clone();
        let env = |names: &[&str]| {
            let names = names.iter();
            Some(
                names
                    .map(|name| ((*name).to_owned(), "V".to_owned()))
                    .collect(),
            )
        };
        new.auth.env = env(&["cookie", "authorization"]);
        // The old one names none: that is said and is no change.
        for (diff, which) in [(compare(&old, &new), "new"), (compare(&new, &old), "old")] {
            assert!(diff.is_same(), "{diff:?}");
            let said = format!(
                "Only the {which} export names the headers of the sign-in (cookie, authorization)"
            );
            assert!(diff.to_string().contains(&said), "{diff}");
        }
        old.auth.env = env(&["cookie"]);
        let diff = compare(&old, &new);
        assert_eq!(diff.sign_in, lines(&["new sign-in header: authorization"]));
        assert!(!diff.is_same());
    }

    /// The bundle a `generator` wrote of a site whose calls sent the headers `sent`.
    fn signed(generator: &str, sent: &[&str]) -> ApiBundle {
        let mut bundle = bundle_with(SITE, vec![item(3)]);
        bundle.generator = generator.to_owned();
        let named = sent.iter();
        bundle.auth.env = Some(
            named
                .map(|name| ((*name).to_owned(), "V".to_owned()))
                .collect(),
        );
        bundle
    }

    #[rstest]
    #[case::the_old_one_is_older("rever 0.3.7", "rever 0.3.8", true)]
    #[case::the_new_one_is_older("rever 0.3.8", "rever 0.2.10", true)]
    #[case::none_is_older("rever 0.3.8", "rever 0.10.0", false)]
    #[case::a_test_build_of_the_version("rever 0.3.8-rc.1", "rever 0.3.8", false)]
    #[case::nobody_signed_them("", "", false)]
    fn a_sign_in_header_an_older_export_cannot_name_is_no_change(
        #[case] old: &str,
        #[case] new: &str,
        #[case] older: bool,
    ) {
        let diff = compare(
            &signed(old, &["cookie"]),
            &signed(new, &["cookie", "x-auth-token"]),
        );
        let (change, note) = (
            lines(&["new sign-in header: x-auth-token"]),
            "An export from before Rever 0.3.8 names no sign-in header but cookie, authorization, x-api-key, so this is not compared: x-auth-token.",
        );
        assert_eq!(
            (
                diff.is_same(),
                diff.sign_in,
                diff.sign_in_not_compared.as_deref()
            ),
            match older {
                true => (true, lines(&[]), Some(note)),
                false => (false, change, None),
            }
        );
    }

    #[test]
    fn a_sign_in_header_every_export_can_name_is_a_change_in_an_older_one_too() {
        let old = signed("rever 0.3.7", &["cookie", "x-auth-token"]);
        let new = signed("rever 0.3.8", &["authorization", "x-auth-token"]);
        let diff = compare(&old, &new);
        assert_eq!(
            diff.sign_in,
            lines(&[
                "new sign-in header: authorization",
                "sign-in header not in the new export: cookie",
            ])
        );
        assert_eq!(diff.sign_in_not_compared, None);
    }

    #[test]
    fn the_text_lists_each_group_and_counts_what_was_not_called_again() {
        let old = vec![
            item(3),
            endpoint("get-orders", "GET", "/orders"),
            endpoint("get-me", "GET", "/me"),
        ];
        let new = vec![
            with(item(4), "/command/effect", json!("write")),
            endpoint("get-me", "GET", "/me"),
            endpoint("post-orders", "POST", "/orders"),
        ];
        let old = signed_by("rever 0.3.12", old);
        let text = compare(&old, &bundle_with(SITE, new)).to_string();
        assert_eq!(
            text,
            "New endpoints: 1\n  POST /orders  post-orders\n\n\
             Endpoints that are not in the new export: 1\n  GET /orders  get-orders\n\n\
             Changed endpoints: 1\n  GET /items/{id0}  get-items-id0\n    effect: write, was read\n\n\
             An export has what pages called. An endpoint that is not in it may still be there.\n\n\
             1 endpoint(s) are the same with the same number of calls. The app counts on from one export to the next, so in two exports of the app no page called them in between."
        );
    }

    #[test]
    fn the_text_of_two_equal_exports_says_so() {
        let bundle = bundle_with(SITE, vec![]);
        assert_eq!(
            compare(&bundle, &bundle).to_string(),
            "No endpoint, flag, effect or credential header changed."
        );
    }

    #[test]
    fn a_captured_name_cannot_write_to_the_terminal() {
        let hostile = with(
            item(4),
            "/command/query",
            json!({ "a\u{1b}[2J\nb": flag("string") }),
        );
        let text = compare(
            &bundle_with(SITE, vec![item(3)]),
            &bundle_with(SITE, vec![hostile]),
        )
        .to_string();
        assert!(
            text.contains("new flag: query --a [2J b string"),
            "{text:?}"
        );
    }
}
