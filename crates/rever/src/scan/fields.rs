//! The parameters that a call takes and no page sends. A server that hands the query to its
//! search takes every field of the thing, whatever the form shows: `Model.find(req.query)` with
//! Mongoose, the web support of Querydsl in Spring Data (`@QuerydslPredicate`), django-filter
//! with `fields = "__all__"`, and Ransack before version 4, where a reset token came out letter
//! by letter. No session guesses the name, so each list is asked once with the names that the
//! site itself knows, and the sessions are told which of them the server listens to.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use regex::Regex;
use rever_analysis::endpoint_template::fold_items;
use rever_analysis::source_scan::inline_scripts;
use rever_core::traffic::{StoredRequest, site_call};
use rever_scope::fence::beyond_a_yes;
use rever_scope::scope::port_key;
use rever_scope::site_pause::SitePause;
use rever_tools_api::tool::ToolContext;
use rever_tools_http::{RequestSpec, SendOutcome, send_all, stop_on, tell};
use serde_json::Value;

use super::named::{NamedBy, Site};

/// A value that nothing has. A list that filters by it is empty.
const NOTHING: &str = "zq9qz";
/// A name that no site has: it shows what an unknown name does to an answer.
const NOBODY: &str = "zq9qn";
/// Names that switch something on in lists of known servers, and what they are switched on
/// with: `all` of `/containers/json` of Docker, `archived` of `/projects` of GitLab, `debug` of
/// a search of Solr, `deleted` of `/servers` of OpenStack Nova, which is for admins alone, and
/// `include` of JSON:API. Others come from the site itself.
const SWITCHES: [(&str, &str); 5] = [
    ("all", "1"),
    ("archived", "1"),
    ("debug", "1"),
    ("deleted", "1"),
    ("include", "all"),
];
/// Lists that are asked, and names for each of them besides the switches.
const LISTS: usize = 20;
const NAMES: usize = 24;
/// Rows from which on an answer is a list.
const ROWS: usize = 2;
/// How many requests go out at once, and how long each may take.
const AT_ONCE: usize = 8;
const TIMEOUT: Duration = Duration::from_secs(2);
/// How much of one script is read for names.
const SCRIPT_BYTES: usize = 512 * 1024;

fn built_in(pattern: &str) -> Regex {
    Regex::new(pattern).expect("built-in pattern compiles")
}

/// What an answer has that a filter or a switch changes.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Seen {
    status: u16,
    rows: usize,
    /// The names of its fields, or the words of a page.
    pieces: BTreeSet<String>,
    length: usize,
}

/// The largest list in `value`.
fn largest(value: &Value) -> Option<&Vec<Value>> {
    let own = value.as_array();
    let within: Vec<&Value> = match value {
        Value::Object(fields) => fields.values().collect(),
        _ => Vec::new(),
    };
    let within = within.into_iter().filter_map(largest);
    own.into_iter().chain(within).max_by_key(|list| list.len())
}

fn field_names(value: &Value, out: &mut BTreeSet<String>) {
    match value {
        Value::Object(fields) => {
            for (name, value) in fields {
                out.insert(name.clone());
                field_names(value, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|item| field_names(item, out)),
        _ => {}
    }
}

/// The answer `body` without what `name` and `value` leave in it when a page repeats them.
fn seen(status: u16, body: &str, name: &str, value: &str) -> Seen {
    static ROW: LazyLock<Regex> = LazyLock::new(|| built_in(r"(?i)<(?:tr|li|article|option)\b"));
    static TAG: LazyLock<Regex> =
        LazyLock::new(|| built_in(r"(?is)<(?:script|style)\b.*?</(?:script|style)>|<[^>]*>"));
    let body = match name.is_empty() {
        true => body.to_owned(),
        // A short value like `1` stands in many places.
        false => {
            let mut body = body.to_owned();
            for before in ["&amp;", "&", "?", ""] {
                body = body.replace(&format!("{before}{name}={value}"), "");
            }
            if value == NOTHING {
                body.replace(value, "")
            } else {
                body
            }
        }
    };
    let mut pieces = BTreeSet::new();
    let rows = match serde_json::from_str::<Value>(&body) {
        Ok(json) => {
            field_names(&json, &mut pieces);
            largest(&json).map_or(0, Vec::len)
        }
        Err(_) => {
            let text = TAG.replace_all(&body, " ").to_lowercase();
            let words = text.split(|c: char| !c.is_alphanumeric());
            let words = words.filter(|word| !word.is_empty());
            pieces.extend(
                words
                    .filter(|word| !word.contains(|c: char| c.is_ascii_digit()))
                    .map(str::to_owned),
            );
            ROW.find_iter(&body).count()
        }
    };
    Seen {
        status,
        rows,
        pieces,
        length: body.len(),
    }
}

/// Whether an answer is another one than the `plain` two, which show what changes by itself.
fn is_other(plain: &[Seen; 2], answer: &Seen) -> bool {
    let [a, b] = plain;
    let other = |same: bool, now: bool| same && now;
    other(a.status == b.status, answer.status != a.status)
        || other(a.rows == b.rows, answer.rows != a.rows)
        || other(a.pieces == b.pieces, answer.pieces != a.pieces)
        || other(a.length == b.length, answer.length != a.length)
}

/// The names that stand in `script` where a field or a parameter is named, the surest first.
fn names_in(script: &str) -> Vec<String> {
    static PLACES: LazyLock<[Regex; 5]> = LazyLock::new(|| {
        [
            // `field` of ag-Grid, `dataIndex` of the tables of Ant Design and `accessorKey` of
            // TanStack Table name a column.
            r#"\b(?:name|field|param|key|dataIndex|accessorKey)["']?\s*[:=]\s*["'`]([A-Za-z_][\w-]{1,30})["'`]"#,
            r#"(?:\.(?:append|set|get)\(|elements\[|setAttribute\(\s*["'`]name["'`]\s*,)\s*["'`]([A-Za-z_][\w-]{1,30})["'`]"#,
            r"[?&]([A-Za-z_][\w-]{1,30})=",
            // The filters of jQuery QueryBuilder: `{ id: "tutor", label: "Tutor" }`.
            r#"\bid["']?\s*:\s*["'`]([A-Za-z_][\w-]{1,30})["'`]\s*,\s*["']?label\b"#,
            // The words of fields without a library: `new Map([["tutor", "Tutor"]])`, or an
            // object of messages like that of vue-i18n, `{ tutor: "Tutor" }`.
            r#"[\[,{]\s*["'`]?([A-Za-z_][\w-]{1,30})["'`]?\s*[,:]\s*["'`]"#,
        ]
        .map(built_in)
    });
    const NO_NAME: [&str; 22] = [
        "accept",
        "body",
        "button",
        "class",
        "click",
        "content-type",
        "credentials",
        "data",
        "div",
        "get",
        "headers",
        "href",
        "input",
        "json",
        "method",
        "post",
        "return",
        "span",
        "style",
        "submit",
        "text",
        "type",
    ];
    let end = script.floor_char_boundary(SCRIPT_BYTES.min(script.len()));
    let mut names: Vec<String> = Vec::new();
    for place in PLACES.iter() {
        for found in place.captures_iter(&script[..end]) {
            let name = &found[1];
            let known = names.iter().any(|known| known == name);
            if !known && !NO_NAME.contains(&name.to_ascii_lowercase().as_str()) {
                names.push(name.to_owned());
            }
        }
    }
    names
}

/// A call that answers with a list.
struct List {
    row: Arc<StoredRequest>,
    url: url::Url,
    /// What the pages send with it.
    known: BTreeSet<String>,
    /// The fields of its rows.
    fields: Vec<String>,
}

/// The lists among `rows`, one for each address.
fn lists(rows: &[Arc<StoredRequest>], site: &Site, target: &str) -> Vec<List> {
    let here = port_key(target);
    let place = |url: &url::Url| {
        let folded = site.items.fold("GET", url.path());
        fold_items(folded.as_deref().unwrap_or(url.path()))
    };
    let mut known: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for named in &site.named {
        if let NamedBy::Form { fields, .. } = &named.by
            && named.method == "GET"
            && let Ok(url) = url::Url::parse(&named.url)
        {
            let names = fields.iter().filter_map(|field| field.split(' ').next());
            let names = names.map(str::to_owned);
            known.entry(place(&url)).or_default().extend(names);
        }
    }
    let mut found: BTreeMap<String, List> = BTreeMap::new();
    let read = |row: &&Arc<StoredRequest>| {
        row.method == "GET"
            && row.status == Some(200)
            && port_key(&row.url) == here
            && (site_call(row).is_some() || row.resource_type == "Document")
            && beyond_a_yes("GET", &row.url).is_none()
    };
    for row in rows.iter().filter(read) {
        let Ok(mut url) = url::Url::parse(&row.url) else {
            continue;
        };
        url.set_fragment(None);
        let place = place(&url);
        let sent = url.query_pairs().map(|(name, _)| name.into_owned());
        known.entry(place.clone()).or_default().extend(sent);
        if found.contains_key(&place) || row.response_body_base64 == Some(true) {
            continue;
        }
        let body = row.response_body.as_deref().unwrap_or_default();
        if seen(200, body, "", "").rows < ROWS {
            continue;
        }
        let json = serde_json::from_str::<Value>(body).ok();
        let first = json
            .as_ref()
            .and_then(largest)
            .and_then(|list| list.first());
        let fields = first.and_then(Value::as_object).into_iter().flatten();
        let plain = fields.filter(|(_, value)| !value.is_object() && !value.is_array());
        let fields = plain.map(|(name, _)| name.clone()).collect();
        let list = List {
            row: row.clone(),
            url,
            known: BTreeSet::new(),
            fields,
        };
        found.insert(place, list);
    }
    let with_known = found.into_iter().map(|(place, list)| List {
        known: known.remove(&place).unwrap_or_default(),
        ..list
    });
    with_known.collect()
}

/// What `list` is asked with: names of its own rows, of the scripts that name its address, of
/// the other scripts, and of the forms, then the switches.
fn questions(
    list: &List,
    scripts: &[(String, Vec<String>)],
    forms: &[String],
) -> Vec<(String, String)> {
    let last = list.url.path().rsplit('/').find(|part| !part.is_empty());
    let near = |text: &str| last.is_some_and(|last| text.contains(last));
    let (close, far): (Vec<_>, Vec<_>) = scripts.iter().partition(|(text, _)| near(text));
    let of = |scripts: Vec<&(String, Vec<String>)>| -> Vec<String> {
        scripts
            .into_iter()
            .flat_map(|(_, names)| names.clone())
            .collect()
    };
    let mut names: Vec<String> = Vec::new();
    let groups = [
        list.fields.iter().take(10).cloned().collect(),
        of(close),
        forms.to_vec(),
        of(far),
    ];
    for name in groups.into_iter().flatten() {
        if names.len() < NAMES && !names.contains(&name) && !list.known.contains(&name) {
            names.push(name);
        }
    }
    let switches = SWITCHES
        .iter()
        .filter(|(name, _)| !list.known.contains(*name));
    let names = names.into_iter().map(|name| (name, NOTHING.to_owned()));
    names
        .chain(switches.map(|(name, on)| ((*name).to_owned(), (*on).to_owned())))
        .collect()
}

/// Fields that every thing has and nobody sends to gain something.
const OF_ALL: [&str; 8] = [
    "id",
    "created",
    "createdat",
    "created_at",
    "updated",
    "updatedat",
    "updated_at",
    "url",
];
/// How many fields of an answer are told for one write.
const UNSENT: usize = 12;

/// The objects in `value`, each with the names of its plain fields.
fn objects(value: &Value, depth: usize, out: &mut Vec<BTreeSet<String>>) {
    match value {
        Value::Object(fields) => {
            let plain = fields
                .iter()
                .filter(|(_, value)| !value.is_object() && !value.is_array());
            let plain: BTreeSet<String> = plain.map(|(name, _)| name.clone()).collect();
            if !plain.is_empty() && !out.contains(&plain) {
                out.push(plain);
            }
            if depth > 0 {
                fields
                    .values()
                    .for_each(|value| objects(value, depth - 1, out));
            }
        }
        Value::Array(items) => items
            .iter()
            .take(3)
            .for_each(|item| objects(item, depth, out)),
        _ => {}
    }
}

/// What a call that writes sends, and the things in its own answers.
#[derive(Default)]
struct Write {
    sent: BTreeSet<String>,
    own: Vec<BTreeSet<String>>,
}

/// For each call that writes, the fields that the thing it writes has in the answers of the
/// site and that the call does not send: a price, an owner, a role. Who sends one of them asks
/// whether the server takes it, as Laravel does with `$request->all()` and an empty `$guarded`,
/// and Mongoose with `findByIdAndUpdate(id, req.body)`. By the method and the address of the
/// call.
pub(crate) fn unsent(
    rows: &[Arc<StoredRequest>],
    site: &Site,
    target: &str,
) -> Vec<(String, String, Vec<String>)> {
    let here = port_key(target);
    let rows = || rows.iter().filter(|row| port_key(&row.url) == here);
    let mut things: Vec<BTreeSet<String>> = Vec::new();
    for row in rows().filter(|row| row.method == "GET" && row.status == Some(200)) {
        let body = row.response_body.as_deref().unwrap_or_default();
        if let Ok(json) = serde_json::from_str::<Value>(body) {
            objects(&json, 3, &mut things);
        }
    }
    // What each call sends, and what its own answer has.
    let mut writes: BTreeMap<(String, String), Write> = BTreeMap::new();
    for row in rows().filter(|row| ["PATCH", "POST", "PUT"].contains(&row.method.as_str())) {
        let body = row.request_text().unwrap_or_default();
        let sent: BTreeSet<String> = match serde_json::from_str::<Value>(&body) {
            Ok(Value::Object(fields)) => fields.keys().cloned().collect(),
            Ok(_) => continue,
            Err(_) => url::form_urlencoded::parse(body.as_bytes())
                .map(|(name, _)| name.into_owned())
                .collect(),
        };
        let known = writes
            .entry((row.method.clone(), row.url.clone()))
            .or_default();
        known.sent.extend(sent);
        let answer = row.response_body.as_deref().unwrap_or_default();
        if let Ok(json) = serde_json::from_str::<Value>(answer) {
            objects(&json, 1, &mut known.own);
        }
    }
    for named in &site.named {
        if let NamedBy::Form { fields, .. } = &named.by
            && named.method != "GET"
        {
            let names = fields.iter().filter_map(|field| field.split(' ').next());
            let known = writes
                .entry((named.method.clone(), named.url.clone()))
                .or_default();
            known.sent.extend(names.map(str::to_owned));
        }
    }
    let mut found = Vec::new();
    for ((method, url), Write { sent, own }) in writes {
        // The thing that has most of what is sent, and two fields of it at least.
        let shared = |thing: &&BTreeSet<String>| thing.intersection(&sent).count();
        let thing = own.iter().chain(&things).max_by_key(|thing| shared(thing));
        let Some(thing) = thing.filter(|thing| shared(thing) >= 2.min(sent.len().max(1))) else {
            continue;
        };
        let more = thing.difference(&sent);
        let more = more.filter(|name| !OF_ALL.contains(&name.to_ascii_lowercase().as_str()));
        let more: Vec<String> = more.take(UNSENT).cloned().collect();
        if !more.is_empty() {
            found.push((method, url, more));
        }
    }
    found
}

/// The parameters found so far, by the address of the list. A list is asked once.
pub(crate) struct Fields {
    found: Mutex<BTreeMap<String, Vec<String>>>,
    /// Once it is set nothing more goes out: the user stopped the scan.
    stop: Arc<AtomicBool>,
    /// The scan waits for what this reads, so nothing here waits for the pause: no list is asked
    /// while it is on.
    pause: Arc<SitePause>,
}

impl Fields {
    pub(crate) fn new(stop: Arc<AtomicBool>, pause: Arc<SitePause>) -> Self {
        Self {
            found: Mutex::default(),
            stop,
            pause,
        }
    }

    /// Asks the lists of `site` that were not asked yet, as the user of the browser, and writes
    /// down what the server listens to. A site that holds requests back is not asked on.
    pub(crate) fn find(
        &self,
        rows: &[Arc<StoredRequest>],
        site: &mut Site,
        target: &str,
        context: &ToolContext,
    ) {
        let mut found = self.found.lock().unwrap_or_else(PoisonError::into_inner);
        stop_on(self.stop.clone());
        let mut all = lists(rows, site, target);
        all.retain(|list| !found.contains_key(list.url.as_str()));
        all.truncate(LISTS.saturating_sub(found.len()));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        if let (Ok(runtime), false) = (runtime, all.is_empty()) {
            let cookies = runtime.block_on(context.browser.cookies(target));
            let cookies: Vec<String> = cookies
                .unwrap_or_default()
                .iter()
                .map(|cookie| format!("{}={}", cookie.name, cookie.value))
                .collect();
            let cookies = cookies.join("; ");
            let (scripts, forms) = (scripts_of(rows, target), forms_of(site));
            for list in all {
                if self.pause.is_on() {
                    site.lists_wait = true;
                    break;
                }
                let questions = questions(&list, &scripts, &forms);
                let specs = specs(&list, &questions, &cookies);
                let answers = runtime.block_on(send_all(specs, AT_ONCE, TIMEOUT));
                for answer in &answers {
                    tell(&self.pause, answer);
                }
                let stopped = self.stop.load(Ordering::Relaxed);
                if stopped
                    || answers
                        .iter()
                        .any(|answer| matches!(answer.status, 429 | 503))
                {
                    site.lists_wait = self.pause.is_on();
                    break;
                }
                found.insert(list.url.to_string(), listened(&questions, &answers));
            }
        }
        let works = found.iter().filter(|(_, names)| !names.is_empty());
        site.fields = works
            .map(|(url, names)| (url.clone(), names.clone()))
            .collect();
    }
}

/// The scripts of the site, each with the names in it.
fn scripts_of(rows: &[Arc<StoredRequest>], target: &str) -> Vec<(String, Vec<String>)> {
    let here = port_key(target);
    let mut texts: BTreeSet<&str> = BTreeSet::new();
    for row in rows.iter().filter(|row| port_key(&row.url) == here) {
        let body = row.response_body.as_deref().unwrap_or_default();
        match row.resource_type.as_str() {
            "Script" => {
                texts.insert(body);
            }
            "Document" => texts.extend(inline_scripts(body).into_iter().map(|(_, script)| script)),
            _ => {}
        }
    }
    let named = texts
        .into_iter()
        .map(|text| (text.to_owned(), names_in(text)));
    named.filter(|(_, names)| !names.is_empty()).collect()
}

/// The fields of the forms of the site.
fn forms_of(site: &Site) -> Vec<String> {
    let mut names = Vec::new();
    for named in &site.named {
        if let NamedBy::Form { fields, .. } = &named.by {
            names.extend(
                fields
                    .iter()
                    .filter_map(|field| Some(field.split(' ').next()?.to_owned())),
            );
        }
    }
    names
}

/// The plain request twice, once with a name that no site has, and once with each question.
fn specs(list: &List, questions: &[(String, String)], cookies: &str) -> Vec<RequestSpec> {
    let mut headers = list.row.request_headers.clone().unwrap_or_default();
    headers.retain(|name, _| {
        let name = name.to_ascii_lowercase();
        let own = ["accept-encoding", "content-length", "host", "range"];
        !own.contains(&name.as_str())
            && !name.starts_with("if-")
            && (name != "cookie" || cookies.is_empty())
    });
    if !cookies.is_empty() {
        headers.insert("Cookie".to_owned(), cookies.to_owned());
    }
    let with = |pair: Option<(&str, &str)>| {
        let mut url = list.url.clone();
        if let Some((name, value)) = pair {
            url.query_pairs_mut().append_pair(name, value);
        }
        RequestSpec {
            url: url.into(),
            method: "GET".to_owned(),
            headers: headers.clone(),
            ..RequestSpec::default()
        }
    };
    let mut specs = vec![with(None), with(None), with(Some((NOBODY, NOTHING)))];
    specs.extend(
        questions
            .iter()
            .map(|(name, value)| with(Some((name.as_str(), value.as_str())))),
    );
    specs
}

/// The names that changed the answer, a switch with its value.
fn listened(questions: &[(String, String)], answers: &[SendOutcome]) -> Vec<String> {
    let [first, second, nobody, answers @ ..] = answers else {
        return Vec::new();
    };
    let plain = [first, second].map(|answer| seen(answer.status, &answer.body, "", ""));
    let unknown = seen(nobody.status, &nobody.body, NOBODY, NOTHING);
    // A site that answers any name otherwise says nothing about one.
    if first.status != 200 || is_other(&plain, &unknown) {
        return Vec::new();
    }
    let asked = questions.iter().zip(answers);
    let works = asked.filter(|((name, value), answer)| {
        answer.answered() && is_other(&plain, &seen(answer.status, &answer.body, name, value))
    });
    let named = works.map(|((name, value), _)| match value.as_str() {
        NOTHING => name.clone(),
        on => format!("{name}={on}"),
    });
    let named: Vec<String> = named.collect();
    match named.len() * 2 > questions.len() {
        true => Vec::new(),
        false => named,
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use rever_tools_api::tool::NoBrowser;

    use super::*;

    #[test]
    fn a_script_names_the_fields_of_a_form_where_they_stand() {
        let script = r#"
            const more = [["tutor", "Tutor"], ["seat-no", "Seat"]];
            const other = { grade: "Grade" };
            find.queryBuilder({ filters: [{ id: "shift", label: "Shift", type: "string" }] });
            const columns = [{ title: "Pay", dataIndex: "pay" }];
            const add = (n) => { input.name = "room"; form.elements["since"].value = n; };
            params.append('team', t); fetch(`/desk/list?floor=${f}&sort=x`);
        "#;
        let names = names_in(script);
        for name in [
            "room", "team", "since", "floor", "sort", "tutor", "seat-no", "grade", "shift", "pay",
        ] {
            assert!(names.iter().any(|known| known == name), "{name}: {names:?}");
        }
        assert!(names.iter().position(|n| n == "room") < names.iter().position(|n| n == "tutor"));
    }

    /// The list of a site that knows `tutor` and `debug` besides what its page sends.
    fn serve() -> String {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let site = format!("http://{}", server.local_addr().unwrap());
        std::thread::spawn(move || {
            for socket in server.incoming().flatten() {
                let mut socket = socket;
                let mut head = [0; 4096];
                let read = socket.read(&mut head).unwrap_or(0);
                let head = String::from_utf8_lossy(&head[..read]).into_owned();
                let path = head.split(' ').nth(1).unwrap_or_default();
                let rows = match path {
                    path if path.contains("tutor=") => "[]".to_owned(),
                    path if path.contains("debug=1") => {
                        r#"[{"id":1,"note":"a","cost":3},{"id":2,"note":"b","cost":4}]"#.to_owned()
                    }
                    _ => r#"[{"id":1,"note":"a"},{"id":2,"note":"b"}]"#.to_owned(),
                };
                let body = format!(r#"{{"asked":"{path}","rows":{rows}}}"#);
                let _ = write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        site
    }

    #[test]
    fn what_the_server_listens_to_and_no_page_sends_is_found_without_a_model() {
        let site_url = serve();
        let row = |kind: &str, path: &str, body: &str| {
            Arc::new(StoredRequest {
                request_id: path.to_owned(),
                method: "GET".to_owned(),
                url: format!("{site_url}{path}"),
                resource_type: kind.to_owned(),
                status: Some(200),
                response_body: Some(body.to_owned()),
                ..StoredRequest::default()
            })
        };
        let rows = [
            row(
                "XHR",
                "/api/seats?q=a",
                r#"{"rows":[{"id":1,"note":"a"},{"id":2,"note":"b"}]}"#,
            ),
            row("XHR", "/api/me", r#"{"name":"Ann"}"#),
            row(
                "Script",
                "/app.js",
                r#"const more = [["tutor", "Tutor"]]; fetch("/api/seats?q=")"#,
            ),
        ];
        let context = ToolContext::new(Arc::default(), Arc::new(NoBrowser), std::env::temp_dir());
        let mut site = Site::default();
        let no_pause = Arc::new(SitePause::new(&site_url));
        let stopped = Fields::new(Arc::new(AtomicBool::new(true)), no_pause.clone());
        stopped.find(&rows, &mut site, &site_url, &context);
        assert_eq!(site.fields, []);
        let find = move || {
            let fields = Fields::new(Arc::default(), no_pause);
            fields.find(&rows, &mut site, &site_url, &context);
            (site, site_url)
        };
        // The stop holds for the thread that was stopped.
        let (site, site_url) = std::thread::spawn(find).join().unwrap();
        let list = format!("{site_url}/api/seats?q=a");
        let expected = vec!["tutor".to_owned(), "debug=1".to_owned()];
        assert_eq!(site.fields, [(list, expected)]);
    }

    /// The scan waits for this, so it does not wait itself.
    #[test]
    fn a_list_that_is_refused_begins_a_pause_and_no_list_is_asked_in_one() {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let site_url = format!("http://{}", server.local_addr().unwrap());
        let came = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let heard = came.clone();
        std::thread::spawn(move || {
            for mut socket in server.incoming().flatten() {
                heard.fetch_add(1, Ordering::Relaxed);
                let _ = socket.read(&mut [0; 4096]);
                let _ = write!(
                    socket,
                    "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
            }
        });
        let rows = ["/api/seats?q=a", "/api/rooms?q=a"].map(|path| {
            Arc::new(StoredRequest {
                request_id: path.to_owned(),
                method: "GET".to_owned(),
                url: format!("{site_url}{path}"),
                resource_type: "XHR".to_owned(),
                status: Some(200),
                response_body: Some(r#"{"rows":[{"id":1},{"id":2}]}"#.to_owned()),
                ..StoredRequest::default()
            })
        });
        let context = ToolContext::new(Arc::default(), Arc::new(NoBrowser), std::env::temp_dir());
        let pause = Arc::new(SitePause::new(&site_url));
        let since = std::time::Instant::now();
        let own = pause.clone();
        // The stop holds for the thread that was stopped.
        let asked = std::thread::spawn(move || {
            let mut site = Site::default();
            assert_eq!(lists(&rows, &site, &site_url).len(), 2);
            let fields = Fields::new(Arc::default(), own);
            [(); 2].map(|()| {
                site.lists_wait = false;
                fields.find(&rows, &mut site, &site_url, &context);
                assert!(site.lists_wait);
                came.load(Ordering::Relaxed)
            })
        });
        let [first, second] = asked.join().unwrap();
        assert!(first > 0);
        assert_eq!(second, first);
        assert_eq!(pause.pauses().count, 1);
        assert!(since.elapsed() < Duration::from_secs(9), "it waited");
    }

    /// A thing has more fields in the answers than a page sends for it.
    #[test]
    fn a_write_is_told_what_its_thing_has_and_it_does_not_send() {
        let row = |method: &str, path: &str, sent: &str, got: &str| {
            Arc::new(StoredRequest {
                method: method.to_owned(),
                url: format!("http://127.0.0.1:8099{path}"),
                status: Some(200),
                request_post_data: Some(sent.to_owned()).filter(|sent| !sent.is_empty()),
                response_body: Some(got.to_owned()),
                ..StoredRequest::default()
            })
        };
        let order = r#"{"order":{"id":7,"note":"a","seats":2,"price":30,"paid":false,"lines":[]}}"#;
        let rows = [
            row("GET", "/api/orders/7", "", order),
            row("GET", "/api/me", "", r#"{"name":"Ann","role":"guest"}"#),
            row(
                "PATCH",
                "/api/orders/7",
                r#"{"note":"b","seats":3}"#,
                r#"{"ok":true}"#,
            ),
            row("POST", "/me", "name=Bob&mail=b%40a.test", "<p>saved</p>"),
            row("POST", "/api/ping", r#"{"at":1}"#, "{}"),
        ];
        let found = unsent(&rows, &Site::default(), "http://127.0.0.1:8099/");
        let names = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        let at = |path: &str| format!("http://127.0.0.1:8099{path}");
        let order: Vec<String> = names(&["paid", "price"]);
        assert_eq!(found, [("PATCH".to_owned(), at("/api/orders/7"), order)]);
    }

    #[test]
    fn a_site_that_repeats_what_it_was_asked_listens_to_nothing() {
        let page = |more: &str| format!("<ul><li>a<li>b</ul><p>12:0{more}</p>");
        let plain = [seen(200, &page("1"), "", ""), seen(200, &page("2"), "", "")];
        let repeats = page("3") + "<a href='?page=2&x=zq9qz'>next</a>";
        assert!(!is_other(&plain, &seen(200, &page("3"), "x", NOTHING)));
        // Two plain answers differ by their time and not by their rows.
        assert!(is_other(&plain, &seen(200, "<ul></ul>", "x", NOTHING)));
        assert!(seen(200, &repeats, "x", NOTHING).rows == 2);
    }
}
