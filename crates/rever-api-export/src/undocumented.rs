//! Which calls of an export are not in an OpenAPI file of the site. A call is said to be in
//! the file only when that is certain, so that no call nobody wrote down is hidden. An
//! export has what pages called: it says nothing of the other operations of the file.

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;

use rever_cli_spec::cli_spec::{Record, decode_uri_component, looks_like_value};
use rever_core::call_kind::CallKind;
use rever_core::endpoint_path::{id_ending, is_area};
use rever_core::traffic::file_ending;
use serde_json::{Value, json};
use url::Url;

use crate::bundle::{ApiBundle, ApiEndpoint, LoadError, swept};
use crate::diff::{host, line};
use crate::folder::dropped_note;
use crate::openapi::{METHODS, shape};
use crate::pick::one_line as plain;

/// What the calls of an export are to an OpenAPI file. A call is a line with its method, its
/// path, its commands and the last status of each.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Undocumented {
    /// The calls that are not in the file.
    pub calls: Vec<String>,
    /// The calls of which that is not certain, each with the reason.
    pub unsure: Vec<(String, String)>,
    /// How many calls are in the file.
    pub documented: usize,
    /// How many operations of the file no call fits.
    pub only_in_file: usize,
    /// What else there is to know of the comparison.
    pub notes: Vec<String>,
}

/// Which calls of the export at `export` are not in the OpenAPI file at `file`. `None` when
/// that one is no OpenAPI file.
pub fn of_files(file: &Path, export: &Path) -> Result<Option<Undocumented>, LoadError> {
    let Some(described) = load(file)? else {
        return Ok(None);
    };
    let found = compare(&described, &ApiBundle::load(export)?);
    found.map(Some).map_err(|message| LoadError {
        path: file.to_owned(),
        message,
    })
}

/// The OpenAPI file at `path`. `None` when it is another file or none that can be read, of
/// which [`ApiBundle::load`] says why.
fn load(path: &Path) -> Result<Option<Value>, LoadError> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Ok(None);
    };
    let text = text.trim_start_matches('\u{feff}');
    match serde_json::from_str::<Value>(text) {
        Ok(file) => {
            let is_one = ["openapi", "swagger"]
                .iter()
                .any(|key| file.get(key).is_some());
            Ok(is_one.then_some(file))
        }
        Err(_) if is_yaml(path, text) => Err(LoadError {
            path: path.to_owned(),
            message: "it is YAML. rever api diff reads an OpenAPI file as JSON only, so convert it to JSON first.".to_owned(),
        }),
        Err(_) => Ok(None),
    }
}

/// Whether `text`, which is no JSON, is YAML by the name of its file or by its first key.
fn is_yaml(path: &Path, text: &str) -> bool {
    path.extension().is_some_and(|ending| {
        ending.eq_ignore_ascii_case("yaml") || ending.eq_ignore_ascii_case("yml")
    }) || text
        .lines()
        .any(|line| line.starts_with("openapi:") || line.starts_with("swagger:"))
}

/// Which calls of `export` are not in the OpenAPI `file`, by method and path. `Err` says what
/// in the file cannot be read.
fn compare(file: &Value, export: &ApiBundle) -> Result<Undocumented, String> {
    let mut unread = BTreeSet::new();
    let mut operations = operations(file, &export.base_url, &mut unread)?;
    let mut found = Undocumented::default();

    let here = host(&export.base_url);
    let places = || operations.iter().flat_map(|operation| &operation.places);
    if operations.is_empty() {
        let why = "The file has no operation, so no call of the export can be in it.";
        found.notes.push(why.to_owned());
    } else if places().any(|(host, _)| *host == here) {
        for operation in &mut operations {
            operation.places.retain(|(host, _)| *host == here);
        }
        operations.retain(|operation| !operation.places.is_empty());
    } else {
        let hosts: BTreeSet<&str> = places().map(|(host, _)| host.as_str()).collect();
        let hosts: Vec<&str> = hosts.into_iter().filter(|host| !host.is_empty()).collect();
        let why = match hosts.is_empty() {
            true => "No server of the file can be read".to_owned(),
            false => format!(
                "The file is of {} and the export of {here}",
                hosts.join(", ")
            ),
        };
        found
            .notes
            .push(format!("{why}, so only methods and paths were compared."));
    }
    if !unread.is_empty() {
        let unread: Vec<String> = unread.into_iter().collect();
        found.notes.push(format!(
            "Left out are the servers of the file whose address cannot be read or has a variable without a default: {}",
            unread.join(", ")
        ));
    }

    // GraphQL has a command for each operation, all with one method and one path.
    let mut calls: Record<Vec<&ApiEndpoint>> = Record::new();
    for endpoint in &export.endpoints {
        let command = &endpoint.command;
        let method = command.method.to_ascii_uppercase();
        let call = format!("{method} {}", shape(&command.path));
        calls.entry(call).or_default().push(endpoint);
    }
    let mut called = vec![false; operations.len()];
    for endpoints in calls.values() {
        let command = &endpoints[0].command;
        let path = segments(&command.path);
        let fits: Vec<(usize, Vec<String>)> = operations
            .iter()
            .enumerate()
            .filter(|(_, operation)| operation.takes(&command.method))
            .filter_map(|(at, operation)| Some((at, operation.conditions(&path)?)))
            .collect();
        let certain = fits.iter().any(|(_, conditions)| conditions.is_empty());
        for (at, conditions) in &fits {
            called[*at] |= conditions.is_empty() || !certain;
        }
        if certain {
            found.documented += 1;
            continue;
        }
        let line = call_line(endpoints);
        let nearest = fits.iter().min_by_key(|(_, conditions)| conditions.len());
        let reason = match nearest {
            Some((at, conditions)) => {
                let Operation { method, path, .. } = &operations[*at];
                let method = method.to_ascii_uppercase();
                let conditions = conditions.join(" and ");
                Some(format!(
                    "It is {method} {path} of the file only if {conditions}."
                ))
            }
            None => no_place(endpoints),
        };
        match reason {
            Some(reason) => found.unsure.push((line, plain(&reason))),
            None => found.calls.push(line),
        }
    }
    found.only_in_file = called.iter().filter(|called| !**called).count();
    if !calls.is_empty() && !called.is_empty() && !called.contains(&true) {
        found.notes.push(
            "No call of the export fits the file. Check that the file is of this API and that its servers name the right base path.".to_owned(),
        );
    }
    found.notes.push(dropped_note(export.dropped_endpoints));
    found.notes.retain(|note| !note.is_empty());
    for note in &mut found.notes {
        *note = plain(note);
    }
    Ok(found)
}

/// The text `rever api diff` prints for an OpenAPI file and an export.
impl fmt::Display for Undocumented {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut blocks = Vec::new();
        if !self.calls.is_empty() {
            blocks.push(format!(
                "Calls that are not in the file: {}\n  {}",
                self.calls.len(),
                self.calls.join("\n  ")
            ));
        }
        if !self.unsure.is_empty() {
            let unsure = self.unsure.iter();
            let unsure: Vec<String> = unsure
                .map(|(call, reason)| format!("{call}\n    {reason}"))
                .collect();
            blocks.push(format!(
                "Not sure: {}\n  {}",
                unsure.len(),
                unsure.join("\n  ")
            ));
        }
        blocks.push(format!(
            "{} of {} call(s) of the export are in the file.",
            self.documented,
            self.documented + self.unsure.len() + self.calls.len()
        ));
        if self.only_in_file > 0 {
            blocks.push(format!(
                "The file has {} more operation(s) that are not in the export. An export has only what pages called, so this says nothing about whether the site still has them.",
                self.only_in_file
            ));
        }
        blocks.extend(self.notes.iter().cloned());
        f.write_str(&blocks.join("\n\n"))
    }
}

/// The line of the calls `endpoints`, which have one method and one path.
fn call_line(endpoints: &[&ApiEndpoint]) -> String {
    let mut text = line(endpoints[0]);
    for endpoint in &endpoints[1..] {
        text.push_str(&format!(", {}", endpoint.command.name));
    }
    let seen: BTreeSet<u16> = endpoints.iter().map(|it| it.last_status).collect();
    let seen: Vec<String> = seen
        .iter()
        .filter(|status| **status != 0)
        .map(u16::to_string)
        .collect();
    text.push_str(&match seen.is_empty() {
        true => "  (no status was seen)".to_owned(),
        false => format!("  (last status {})", seen.join(", ")),
    });
    plain(&text)
}

/// Why it says little that the calls `endpoints` fit no operation of the file.
fn no_place(endpoints: &[&ApiEndpoint]) -> Option<String> {
    let all = |test: fn(&ApiEndpoint) -> bool| endpoints.iter().all(|endpoint| test(endpoint));
    if all(|it| it.command.kind == CallKind::WebSocket && !it.command.also_called) {
        return Some("An OpenAPI file has no place for a WebSocket.".to_owned());
    }
    let method = &endpoints[0].command.method;
    if !METHODS.contains(&method.to_ascii_lowercase().as_str()) {
        return Some(format!(
            "An OpenAPI file has no place for the method {method}."
        ));
    }
    all(|it| swept(&it.command))
        .then(|| "Rever's own path sweep asks this path, so perhaps no page called it.".to_owned())
}

/// One operation of an OpenAPI file.
struct Operation<'a> {
    method: &'a str,
    /// Its path as the file writes it.
    path: &'a str,
    /// The `?` or the `#` part of that path, which the standard does not know. Files tell two
    /// calls of one address apart with it.
    part: &'a str,
    /// Its host and its path at each of its servers. The host is empty when none can be read.
    places: Vec<(String, Vec<Segment>)>,
}

impl Operation<'_> {
    /// Whether it says something of a call with `method`: a site that answers GET answers
    /// HEAD too.
    fn takes(&self, method: &str) -> bool {
        self.method.eq_ignore_ascii_case(method)
            || (self.method == "get" && method.eq_ignore_ascii_case("head"))
    }

    /// What has to hold for a call of `path` to be this one, and nothing when it is for
    /// certain. `None` when it is another.
    fn conditions(&self, path: &[Segment]) -> Option<Vec<String>> {
        let places = self.places.iter();
        let mut conditions = places
            .filter_map(|(_, place)| conditions(place, path))
            .min_by_key(Vec::len)?;
        if !self.part.is_empty() {
            conditions.push(format!("it is the one with {}", self.part));
        }
        Some(conditions)
    }
}

/// The operations of the OpenAPI `file`, at their servers as a browser at `base_url` reads
/// them. A server that cannot be read is left out and goes to `unread`.
fn operations<'a>(
    file: &'a Value,
    base_url: &str,
    unread: &mut BTreeSet<String>,
) -> Result<Vec<Operation<'a>>, String> {
    let paths = file
        .get("paths")
        .and_then(Value::as_object)
        .ok_or("it has no \"paths\", so there is nothing to compare.")?;
    let base = Url::parse(base_url)
        .map_err(|error| format!("the address of the export cannot be read: {error}"))?;
    // Swagger 2.0 has one server, in two parts. No server at all is the site of the file.
    let part = |key| file.get(key).and_then(Value::as_str);
    let root = part("basePath").unwrap_or_default().trim_start_matches('/');
    let origin = part("host").map_or_else(String::new, |host| format!("//{host}"));
    let own = vec![json!({ "url": format!("{origin}/{root}") })];
    let of_file = servers(file).unwrap_or(&own);
    let mut operations = Vec::new();
    for (path, item) in paths.iter().filter(|(path, _)| path.starts_with('/')) {
        let items = items(file, path, item).map_err(|error| plain(&error))?;
        let of_path = items
            .iter()
            .find_map(|item| servers(item))
            .unwrap_or(of_file);
        let (bare, part) = path.split_at(path.find(['?', '#']).unwrap_or(path.len()));
        for method in METHODS {
            let mut stated = items.iter().filter_map(|item| item.get(method));
            let Some(operation) = stated.find(|it| it.is_object()) else {
                continue;
            };
            let mut places = Vec::new();
            for server in servers(operation).unwrap_or(of_path) {
                match address(server, &base) {
                    Some((host, root)) => places.push((host, segments(&format!("{root}{bare}")))),
                    None => {
                        let url = server.get("url").and_then(Value::as_str);
                        unread.insert(url.map_or_else(|| server.to_string(), str::to_owned));
                    }
                }
            }
            if places.is_empty() {
                places.push((String::new(), segments(bare)));
            }
            operations.push(Operation {
                method,
                path,
                part,
                places,
            });
        }
    }
    Ok(operations)
}

/// The `servers` of a file, a path or an operation, when it names any.
fn servers(of: &Value) -> Option<&Vec<Value>> {
    let servers = of.get("servers")?.as_array()?;
    (!servers.is_empty()).then_some(servers)
}

/// What the `file` says of `path`: its `item`, and the one that points to. That is followed
/// once, since an item can point at itself.
fn items<'a>(file: &'a Value, path: &str, item: &'a Value) -> Result<Vec<&'a Value>, String> {
    let Some(target) = item.get("$ref").and_then(Value::as_str) else {
        return Ok(vec![item]);
    };
    let Some(pointer) = target.strip_prefix('#') else {
        return Err(format!(
            "the path {path} is in another file. Bundle the OpenAPI file into one JSON file first."
        ));
    };
    let pointer = decode_uri_component(pointer).unwrap_or_else(|| pointer.to_owned());
    match file.pointer(&pointer) {
        Some(found) if found.is_object() && found.get("$ref").is_none() => Ok(vec![item, found]),
        _ => Err(format!(
            "the path {path} points to {target}, where no path is written out. Write it out in the file first."
        )),
    }
}

/// The host of `server` and the start of its paths, joined onto `base` like a link.
fn address(server: &Value, base: &Url) -> Option<(String, String)> {
    let mut parts = server.get("url")?.as_str()?.split('{');
    let mut text = parts.next()?.to_owned();
    for part in parts {
        let (name, rest) = part.split_once('}')?;
        // shortcut: a variable counts with its default alone. Take its `enum` too when a file
        // with several versions behind one variable comes up.
        let default = server.get("variables")?.get(name)?.get("default")?;
        text.push_str(default.as_str()?);
        text.push_str(rest);
    }
    let url = base.join(&text).ok()?;
    url.host_str()?;
    let path = url.path();
    Some((
        host(url.as_str()),
        path.strip_suffix('/').unwrap_or(path).to_owned(),
    ))
}

/// A segment of a path.
struct Segment {
    /// As the path has it.
    text: String,
    /// The texts around its slots, unescaped: `["", ".json"]` of `{id}.json`, and one text
    /// where there is no slot.
    fixed: Vec<String>,
}

/// The segments of `path`. A slash at its end does not count.
fn segments(path: &str) -> Vec<Segment> {
    let segment = |text: &str| {
        let readable = |part: &str| decode_uri_component(part).unwrap_or_else(|| part.to_owned());
        // The slots are found first: an escaped brace in a captured path is none.
        let (mut fixed, mut rest) = (Vec::new(), text);
        while let Some((before, after)) = rest
            .split_once('{')
            .and_then(|(before, slot)| Some((before, slot.split_once('}')?.1)))
        {
            fixed.push(readable(before));
            rest = after;
        }
        fixed.push(readable(rest));
        Segment {
            text: text.to_owned(),
            fixed,
        }
    };
    let path = path.strip_suffix('/').unwrap_or(path);
    path.split('/').map(segment).collect()
}

/// What has to hold for a call of the path `call` to be one of the path `file`, and nothing
/// when it is for certain. `None` when it is another path.
fn conditions(file: &[Segment], call: &[Segment]) -> Option<Vec<String>> {
    let mut conditions = Vec::new();
    if file.len() != call.len() {
        return None;
    }
    for (at, (file, call)) in file.iter().zip(call).enumerate() {
        match fit(at, file, call) {
            Fit::Yes => {}
            Fit::If(condition) => conditions.push(condition),
            Fit::No => return None,
        }
    }
    Some(conditions)
}

/// Whether a segment of a call is the one the file has at its place.
enum Fit {
    Yes,
    /// Only if this holds.
    If(String),
    No,
}

/// How `call`, the segment at the place `at` of the path of a call, fits the one of the `file`.
fn fit(at: usize, file: &Segment, call: &Segment) -> Fit {
    if file.fixed == call.fixed {
        return Fit::Yes;
    }
    match (&file.fixed[..], &call.fixed[..]) {
        ([word], [called]) if word.eq_ignore_ascii_case(called) => Fit::If(format!(
            "the site reads {} and {} alike",
            call.text, file.text
        )),
        ([_], [_]) => Fit::No,
        (fixed, [called]) => match values(fixed, called) {
            Some(values) if values.iter().all(|value| is_value(value)) && !is_area(at, called) => {
                Fit::Yes
            }
            Some(_) => Fit::If(format!("{} is a value of {}", call.text, file.text)),
            None => Fit::No,
        },
        // The slot of an export stands for every value that pages used, `2` and `3` alike, and
        // keeps no more of them than the ending of a file: `<uuid>:cancel` is `{id0}` too.
        ([.., tail], [.., ending]) => {
            let has_slot = file.fixed.len() > 1;
            let a_value = has_slot || looks_like_value(tail) || id_ending(tail).is_some();
            let ends_alike =
                (has_slot && tail.is_empty()) || file_ending(tail) == file_ending(ending);
            match a_value && ends_alike {
                true => Fit::If(format!("{} stands for {}", call.text, file.text)),
                false => Fit::No,
            }
        }
        _ => Fit::No,
    }
}

/// What the slots between the `fixed` texts hold when the whole is `text`, one character or
/// more each. `None` when it cannot be that, or when there is no slot.
fn values<'a>(fixed: &[String], text: &'a str) -> Option<Vec<&'a str>> {
    let [first, middle @ .., last] = fixed else {
        return None;
    };
    let mut rest = text.strip_prefix(first.as_str())?;
    rest = rest.strip_suffix(last.as_str())?;
    let mut values = Vec::new();
    for fixed in middle {
        let from = rest.chars().next()?.len_utf8();
        let at = from + rest[from..].find(fixed.as_str())?;
        values.push(&rest[..at]);
        rest = &rest[at + fixed.len()..];
    }
    values.push(rest);
    (!rest.is_empty()).then_some(values)
}

/// Whether `text` is a value for certain: an id by the rule that makes the slots of an export,
/// or a number without a letter, such as `37.5`. Any other word can be the name of a call
/// nobody wrote down: `/users/export`, `/users/2fa`, `/users/getNotificationPreferences`.
fn is_value(text: &str) -> bool {
    id_ending(text) == Some("")
        || (text.contains(char::is_numeric) && !text.contains(char::is_alphabetic))
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;
    use crate::openapi::openapi;
    use crate::test_support::{bundle as fixture, bundle_with, endpoint};

    const SITE: &str = "https://a.test";

    /// An OpenAPI file of [`SITE`] with `operations`, each a method and a path.
    fn file(operations: &[(&str, &str)]) -> Value {
        let mut paths = json!({});
        for (method, path) in operations {
            paths[*path][*method] = json!({ "responses": {} });
        }
        json!({ "openapi": "3.1.0", "paths": paths })
    }

    /// An export of [`SITE`] with `calls`, each a method and a path.
    fn export(calls: &[(&str, &str)]) -> ApiBundle {
        let calls = calls.iter().enumerate();
        let endpoints = calls.map(|(at, (method, path))| {
            let name = format!("call-{at}");
            endpoint(&name, method, path)
        });
        bundle_with(SITE, endpoints.collect())
    }

    fn found(file: &Value, export: &ApiBundle) -> Undocumented {
        compare(file, export).expect("the file can be read")
    }

    const OTHER: Option<&str> = None;
    const CERTAIN: Option<&str> = Some("");

    #[rstest]
    #[case::the_same_words("/api/users", "/api/users", CERTAIN)]
    #[case::the_top("/", "/", CERTAIN)]
    #[case::a_slash_at_the_end_of_the_file("/users/", "/users", CERTAIN)]
    #[case::a_slash_at_the_end_of_the_call("/users", "/users/", CERTAIN)]
    #[case::slots_with_other_names("/users/{id}/orders/{no}", "/users/{id0}/orders/{id1}", CERTAIN)]
    #[case::letters_that_are_escaped_in_the_capture(
        "/\u{c0c1}\u{c810}/{id}",
        "/%EC%83%81%EC%A0%90/{id0}",
        CERTAIN
    )]
    #[case::a_number("/users/{id}", "/users/7", CERTAIN)]
    #[case::an_id_of_a_name_and_a_number("/orders/{id}", "/orders/ORD-7001", CERTAIN)]
    #[case::two_slots_in_a_segment("/at/{lat},{lng}", "/at/37.5,127.03", CERTAIN)]
    #[case::two_slots_and_one_value("/at/{lat},{lng}", "/at/37.5", OTHER)]
    #[case::an_ending("/users/{id}.json", "/users/{id0}.json", CERTAIN)]
    #[case::a_method_behind_a_colon("/orders/{id}:cancel", "/orders/7:cancel", CERTAIN)]
    #[case::more_segments("/users/{id}", "/users/{id0}/orders", OTHER)]
    #[case::fewer_segments("/users/{id}", "/users", OTHER)]
    #[case::another_word("/users", "/orders", OTHER)]
    // A word in the place of a slot can be the name of a call nobody wrote down.
    #[case::a_word("/users/{id}", "/users/export", Some("export is a value of {id}"))]
    #[case::two_words(
        "/hats/{slug}",
        "/hats/blue-shirt",
        Some("blue-shirt is a value of {slug}")
    )]
    #[case::a_word_with_a_digit("/users/{id}", "/users/2fa", Some("2fa is a value of {id}"))]
    #[case::a_version("/api/{name}", "/api/v2", Some("v2 is a value of {name}"))]
    #[case::a_long_word(
        "/users/{id}",
        "/users/getNotificationPreferences",
        Some("getNotificationPreferences is a value of {id}")
    )]
    #[case::an_area_of_the_site("/{shop}/orders", "/m1/orders", Some("m1 is a value of {shop}"))]
    #[case::a_file(
        "/files/{id}.json",
        "/files/report.json",
        Some("report.json is a value of {id}.json")
    )]
    #[case::a_word_for_each_slot(
        "/repos/{owner}/{repo}/issues",
        "/repos/octo/hats/issues",
        Some("octo is a value of {owner} and hats is a value of {repo}")
    )]
    #[case::an_escaped_brace_is_no_slot(
        "/users/{id}",
        "/users/%7Bx%7D",
        Some("%7Bx%7D is a value of {id}")
    )]
    // The slot of an export stands for every value that pages used there.
    #[case::a_number_of_the_file("/api/2/issue", "/api/{id0}/issue", Some("{id0} stands for 2"))]
    #[case::words_that_could_be_a_value(
        "/users/reset-password",
        "/users/{id0}",
        Some("{id0} stands for reset-password")
    )]
    #[case::a_word_that_is_no_value("/users/me", "/users/{id0}", OTHER)]
    #[case::a_file_with_a_number(
        "/f/7.json",
        "/f/{id0}.json",
        Some("{id0}.json stands for 7.json")
    )]
    #[case::a_file_with_a_word("/f/report.json", "/f/{id0}.json", OTHER)]
    #[case::a_part_of_the_value("/kits/KIT-{no}", "/kits/{id0}", Some("{id0} stands for KIT-{no}"))]
    #[case::an_end_the_export_does_not_keep(
        "/orders/{id}:cancel",
        "/orders/{id0}",
        Some("{id0} stands for {id}:cancel")
    )]
    #[case::an_ending_the_export_would_have("/users/{id}.json", "/users/{id0}", OTHER)]
    #[case::an_ending_the_file_does_not_name(
        "/bills/{id}",
        "/bills/{id0}.pdf",
        Some("{id0}.pdf stands for {id}")
    )]
    #[case::capitals(
        "/api/Users/{id}",
        "/api/users/{id0}",
        Some("the site reads users and Users alike")
    )]
    fn a_path_of_the_file_and_the_path_of_a_call(
        #[case] file: &str,
        #[case] call: &str,
        #[case] expected: Option<&str>,
    ) {
        let conditions = conditions(&segments(file), &segments(call));
        let conditions = conditions.map(|conditions| conditions.join(" and "));
        assert_eq!(conditions.as_deref(), expected);
    }

    /// A file with `GET /pets` and the keys of `more`.
    fn pets(more: Value) -> Value {
        let mut file = file(&[("get", "/pets")]);
        for (key, value) in more.as_object().expect("an object") {
            file[key.as_str()] = value.clone();
        }
        file
    }

    #[rstest]
    #[case::no_server(json!({}), "/pets")]
    #[case::an_empty_list(json!({ "servers": [] }), "/pets")]
    #[case::a_base_path(json!({ "servers": [{ "url": "https://a.test/v1" }] }), "/v1/pets")]
    #[case::a_slash_behind_it(json!({ "servers": [{ "url": "https://a.test/v1/" }] }), "/v1/pets")]
    #[case::another_scheme(json!({ "servers": [{ "url": "http://a.test/v1" }] }), "/v1/pets")]
    #[case::a_relative_one(json!({ "servers": [{ "url": "/v1" }] }), "/v1/pets")]
    #[case::one_without_a_slash(json!({ "servers": [{ "url": "v1" }] }), "/v1/pets")]
    #[case::the_one_on_the_host_of_the_export(
        json!({ "servers": [{ "url": "https://b.test/v9" }, { "url": "https://a.test/v1" }] }),
        "/v1/pets"
    )]
    #[case::variables_with_a_default(
        json!({ "servers": [{
            "url": "https://{name}.test/{version}",
            "variables": { "name": { "default": "a" }, "version": { "default": "v3" } }
        }] }),
        "/v3/pets"
    )]
    #[case::of_the_path(
        json!({
            "servers": [{ "url": "/v1" }],
            "paths": { "/pets": { "servers": [{ "url": "/v2" }], "get": {} } }
        }),
        "/v2/pets"
    )]
    #[case::of_the_operation(
        json!({ "paths": { "/pets": {
            "servers": [{ "url": "/v2" }], "get": { "servers": [{ "url": "/v3" }] }
        } } }),
        "/v3/pets"
    )]
    #[case::swagger_with_a_host(
        json!({ "swagger": "2.0", "host": "a.test", "basePath": "/v1" }),
        "/v1/pets"
    )]
    #[case::swagger_with_a_base_path_alone(json!({ "swagger": "2.0", "basePath": "/v1" }), "/v1/pets")]
    #[case::swagger_with_a_host_alone(json!({ "swagger": "2.0", "host": "a.test" }), "/pets")]
    fn the_server_of_the_file_starts_the_path(#[case] more: Value, #[case] path: &str) {
        let export = export(&[("GET", path), ("GET", "/v9/pets")]);
        let expected = Undocumented {
            calls: vec!["GET /v9/pets  call-1  (last status 200)".to_owned()],
            documented: 1,
            ..Undocumented::default()
        };
        assert_eq!(found(&pets(more), &export), expected);
    }

    #[test]
    fn an_operation_of_another_host_says_nothing_of_a_call_here() {
        let mut file = file(&[("get", "/pets"), ("post", "/upload")]);
        file["servers"] = json!([{ "url": SITE }]);
        file["paths"]["/upload"]["post"]["servers"] = json!([{ "url": "https://b.test" }]);
        let found = found(&file, &export(&[("GET", "/pets"), ("POST", "/upload")]));
        assert_eq!(found.calls, ["POST /upload  call-1  (last status 200)"]);
        assert_eq!((found.only_in_file, found.notes.len()), (0, 0));
    }

    #[rstest]
    #[case::two_other_hosts(
        json!([{ "url": "https://b.test/v1" }, { "url": "https://c.test:8443/v2" }]),
        &["The file is of b.test, c.test:8443 and the export of a.test, so only methods and paths were compared."]
    )]
    #[case::a_variable_without_a_default(
        json!([{ "url": "/v1" }, { "url": "https://{region}.a.test/v1" }]),
        &["Left out are the servers of the file whose address cannot be read or has a variable without a default: https://{region}.a.test/v1"]
    )]
    #[case::no_address_at_all(
        json!([{ "url": "https://{region}.a.test" }, { "description": "production" }]),
        &[
            "No server of the file can be read, so only methods and paths were compared.",
            "Left out are the servers of the file whose address cannot be read or has a variable without a default: https://{region}.a.test, {\"description\":\"production\"}",
        ]
    )]
    fn a_server_that_is_not_the_one_of_the_export_is_told(
        #[case] servers: Value,
        #[case] notes: &[&str],
    ) {
        let file = pets(json!({ "servers": servers }));
        let export = export(&[("GET", "/pets"), ("GET", "/v1/pets")]);
        let found = found(&file, &export);
        assert_eq!((found.documented, found.calls.len()), (1, 1));
        assert_eq!(found.notes, notes);
    }

    #[test]
    fn a_path_can_point_to_another_place_of_the_file_once() {
        let mut file = file(&[]);
        file["paths"] = json!({
            "/a": { "$ref": "#/components/pathItems/A%20b" },
            "/c": { "$ref": "#/paths/~1d" },
            "/d": { "get": {} },
        });
        file["components"] = json!({ "pathItems": { "A b": { "post": {} } } });
        let export = export(&[("POST", "/a"), ("GET", "/c")]);
        let found = found(&file, &export);
        assert_eq!((found.documented, found.only_in_file), (2, 1));
    }

    #[rstest]
    #[case::another_file(
        json!({ "paths": { "/a\u{1b}[2J": { "$ref": "./a.json#/get" } } }),
        "the path /a [2J is in another file. Bundle the OpenAPI file into one JSON file first."
    )]
    #[case::itself(
        json!({ "paths": { "/a": { "$ref": "#/paths/~1a" } } }),
        "the path /a points to #/paths/~1a, where no path is written out. Write it out in the file first."
    )]
    #[case::nothing(
        json!({ "paths": { "/a": { "$ref": "#/nowhere" } } }),
        "the path /a points to #/nowhere, where no path is written out. Write it out in the file first."
    )]
    #[case::no_paths(json!({}), "it has no \"paths\", so there is nothing to compare.")]
    fn a_file_that_cannot_be_compared_says_why(#[case] file: Value, #[case] why: &str) {
        assert_eq!(compare(&file, &export(&[])), Err(why.to_owned()));
    }

    #[test]
    fn the_openapi_file_of_an_export_has_every_call_of_it() {
        let mut other = export(&[
            ("GET", "/items/{id0}.json"),
            ("POST", "/graphql"),
            ("POST", "/graphql"),
            ("PROPFIND", "/dav"),
            ("GET", "/live"),
        ]);
        other.endpoints[4].command.kind = CallKind::WebSocket;
        let unsure = |method: &str| {
            (
                format!("{method} /dav  call-3  (last status 200)"),
                format!("An OpenAPI file has no place for the method {method}."),
            )
        };
        for (export, documented, unsure) in [
            (fixture(), 2, Vec::new()),
            (other, 3, vec![unsure("PROPFIND")]),
        ] {
            let expected = Undocumented {
                documented,
                unsure,
                ..Undocumented::default()
            };
            assert_eq!(found(&openapi(&export), &export), expected);
        }
    }

    #[test]
    fn a_word_the_file_has_beside_a_slot_is_certain_and_leaves_the_slot_to_others() {
        let file = file(&[("get", "/users/{id}"), ("get", "/users/export")]);
        let found = found(&file, &export(&[("GET", "/users/export")]));
        assert_eq!((found.documented, found.only_in_file), (1, 1));
    }

    #[rstest]
    #[case::head_of_a_get("HEAD", "get", true)]
    #[case::get_of_a_head("GET", "head", false)]
    #[case::another_method("DELETE", "get", false)]
    #[case::small_letters("get", "get", true)]
    fn a_call_needs_its_method_in_the_file(
        #[case] called: &str,
        #[case] stated: &str,
        #[case] documented: bool,
    ) {
        let found = found(&file(&[(stated, "/pets")]), &export(&[(called, "/pets")]));
        assert_eq!(found.documented == 1, documented);
        assert_eq!(found.calls.is_empty(), documented);
    }

    #[test]
    fn a_path_with_a_question_mark_is_one_of_the_calls_of_its_address() {
        let file = file(&[("post", "/rpc?action=list")]);
        let found = found(&file, &export(&[("POST", "/rpc")]));
        assert_eq!(
            found.unsure[0].1,
            "It is POST /rpc?action=list of the file only if it is the one with ?action=list."
        );
    }

    #[test]
    fn a_call_that_no_file_or_no_page_may_have_is_not_sure() {
        let mut export = export(&[
            ("GET", "/live"),
            ("GET", "/chat"),
            ("GET", "/api/admin/users"),
            ("GET", "/api/health"),
        ]);
        for endpoint in &mut export.endpoints[..2] {
            endpoint.command.kind = CallKind::WebSocket;
        }
        // Socket.IO asks its address with a plain call too, and a page asked with a query.
        export.endpoints[1].command.also_called = true;
        let query = json!({ "deep": { "kind": "string", "required": false } });
        export.endpoints[3].command.query = serde_json::from_value(query).expect("flags");
        let found = found(&file(&[]), &export);
        assert_eq!(
            found.calls,
            [
                "GET /chat  call-1  (last status 200)",
                "GET /api/health  call-3  (last status 200)"
            ]
        );
        let reasons: Vec<&str> = found.unsure.iter().map(|(_, why)| why.as_str()).collect();
        assert_eq!(
            reasons,
            [
                "An OpenAPI file has no place for a WebSocket.",
                "Rever's own path sweep asks this path, so perhaps no page called it."
            ]
        );
    }

    #[test]
    fn the_text_lists_the_calls_and_says_what_the_numbers_do_not_say() {
        let file = file(&[
            ("get", "/users/{id}"),
            ("get", "/pets"),
            ("delete", "/pets"),
        ]);
        let mut export = export(&[
            ("GET", "/users/{id0}"),
            ("GET", "/users/export"),
            ("POST", "/graphql"),
            ("POST", "/graphql"),
            ("GET", "/old"),
            ("GET", "/feed"),
        ]);
        export.endpoints[3].last_status = 500;
        export.endpoints[4].last_status = 404;
        export.endpoints[5].last_status = 0;
        export.dropped_endpoints = 2;
        let text = found(&file, &export).to_string();
        let expected = "Calls that are not in the file: 3\n  \
             POST /graphql  call-2, call-3  (last status 200, 500)\n  \
             GET /old  call-4  (last status 404)\n  \
             GET /feed  call-5  (no status was seen)\n\n\
             Not sure: 1\n  \
             GET /users/export  call-1  (last status 200)\n    \
             It is GET /users/{id} of the file only if export is a value of {id}.\n\n\
             1 of 5 call(s) of the export are in the file.\n\n\
             The file has 2 more operation(s) that are not in the export. An export has only what pages called, so this says nothing about whether the site still has them.\n\n";
        assert_eq!(text, format!("{expected}{}", dropped_note(2)));
        for word in ["gone", "removed", "missing"] {
            assert!(!text.contains(word), "{text}");
        }
    }

    #[test]
    fn a_file_of_another_api_is_named_as_a_reason() {
        let found = found(&file(&[("get", "/v2/pets")]), &export(&[("GET", "/pets")]));
        assert_eq!(found.calls.len(), 1);
        assert_eq!(
            found.notes,
            [
                "No call of the export fits the file. Check that the file is of this API and that its servers name the right base path."
            ]
        );
    }

    #[rstest]
    #[case::no_path(json!({ "paths": {} }))]
    #[case::notes_of_a_tool(json!({ "paths": { "x-note": {}, "/pets": { "x-owner": "a" } } }))]
    #[case::webhooks(json!({ "paths": {}, "webhooks": { "sold": { "post": {} } } }))]
    #[case::beside_a_server(json!({ "paths": {}, "servers": [{ "url": "https://b.test" }] }))]
    fn a_file_without_an_operation_says_that_and_nothing_of_servers(#[case] file: Value) {
        let found = found(&file, &export(&[("GET", "/pets")]));
        assert_eq!((found.calls.len(), found.only_in_file), (1, 0));
        let why = "The file has no operation, so no call of the export can be in it.";
        assert_eq!(found.notes, [why]);
    }

    #[test]
    fn a_name_in_the_files_cannot_write_to_the_terminal() {
        let mut file = file(&[("get", "/\u{1b}[2J/{\nid}")]);
        file["servers"] = json!([{ "url": "https://b.test" }, { "url": "\u{1b}]0;x{y}" }]);
        let export = export(&[("GET", "/%1B[2J/word"), ("G\u{7}T", "/\u{1b}[2J")]);
        let found = found(&file, &export);
        assert_eq!(found.unsure.len(), 2, "{found:?}");
        let text = found.to_string();
        assert!(
            !text.contains(|c: char| c.is_control() && c != '\n'),
            "{text:?}"
        );
        assert!(
            text.contains("It is GET / [2J/{ id} of the file"),
            "{text:?}"
        );
    }
}
