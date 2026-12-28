//! What a call does when one address takes many: the operation of a GraphQL call, the method
//! of a JSON-RPC one, the word in an `action` of a query, a form or a body, and the field
//! that the calls of a site show to be one ([`Operations`]). A list reads it once for each
//! row ([`Shown`]).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::LazyLock;

use indexmap::IndexSet;
use regex::Regex;
use rever_core::call_kind::call_kind;
use rever_core::traffic::{CallName, StoredRequest};
use serde_json::Value;
use url::form_urlencoded;

use crate::endpoints::endpoint_key;
use crate::value_origin::upload_values;

/// Parameters that say what a call does where one address does many things:
/// `?action=list` and `{"op": "save"}`.
const DOES: [&str; 17] = [
    "_action",
    "act",
    "action",
    "call",
    "cmd",
    "command",
    "do",
    "fn",
    "func",
    "function",
    "intent",
    "op",
    "operation",
    "opname",
    "proc",
    "procedure",
    "task",
];
/// Fields of an address or a form that hold the name of an operation and nothing else.
const NAMES: [&str; 2] = ["fb_api_req_friendly_name", "operationName"];
/// Headers that say which operation of its address a call is: a Server Action of Next.js,
/// and AWS.
const HEADERS: [&str; 2] = ["next-action", "x-amz-target"];
/// The largest body that is read.
const BODY: usize = 256 * 1024;
/// The letters of a name and the names of one call that a row keeps.
const NAME: usize = 80;
const BATCH: usize = 100;
/// Calls and other words from which on a field of a body can name what its calls do.
const CALLS: usize = 4;
const WORDS: usize = 3;
/// Addresses that are watched, and words of one field.
const ADDRESSES: usize = 300;
const VALUES: usize = 200;

/// Whether `value` is a word that can name what a call does, and no item and no text.
fn is_word(value: &str) -> bool {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_-.:/".contains(c);
    (2..=64).contains(&value.len())
        && value.starts_with(|c: char| c.is_ascii_alphabetic())
        && value.chars().all(plain)
        && value.bytes().filter(u8::is_ascii_digit).count() <= 2
}

/// Whether the parameter `name` with `value` says what a call does.
fn does(name: &str, value: &str) -> bool {
    DOES.contains(&name.to_ascii_lowercase().as_str()) && is_word(value)
}

/// The name of a GraphQL document, or its first field when it has none. `None` for another
/// query: a text to search for, or `{app="web"}` of a log.
fn graphql_name(document: &str) -> Option<String> {
    static NAMED: LazyLock<Regex> = LazyLock::new(|| {
        // Only where an operation can start: a person may type these words into a search.
        Regex::new(r"(?:^|[}\r\n])\s*(?:query|mutation|subscription)\s+([A-Za-z_]\w*)\s*[({@]")
            .expect("constant pattern")
    });
    static FIELD: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^\s*(?:(?:query|mutation|subscription)\b[^{]*)?\{\s*(?:\w+\s*:\s*)?([A-Za-z_]\w*)(?:\s*(?:[({}@.,#]|$)|\s+\w)",
        )
        .expect("constant pattern")
    });
    let document = Some(document).filter(|document| document.contains('{'))?;
    let found = NAMED
        .captures(document)
        .or_else(|| FIELD.captures(document))?;
    Some(found[1].to_owned())
}

/// A name, and whether only a usual field (`action`) says it.
type Said = (String, bool);

/// A field of an address or of a form, and its value.
type Pair<'a> = (Cow<'a, str>, Cow<'a, str>);

/// The fields of the form `body`, also of one with files.
fn form_of(body: &str) -> Vec<Pair<'_>> {
    if body.starts_with("--") {
        let parts = upload_values(body);
        return parts
            .map(|(name, value)| (name.into(), value.into()))
            .collect();
    }
    form_urlencoded::parse(body.as_bytes()).collect()
}

/// What the fields of an address or of a form say.
fn said_in(pairs: &[Pair<'_>]) -> Vec<Said> {
    let mut all = Vec::new();
    for (name, value) in pairs {
        if name == "rpcids" {
            // Google's batchexecute lists the calls of a batch.
            let ids = value.split(',').filter(|id| !id.is_empty());
            all.extend(ids.map(|id| (id.to_owned(), false)));
        } else if NAMES.contains(&&**name) && !value.is_empty() {
            all.push((value.to_string(), false));
        } else if does(name, value) {
            all.push((value.to_string(), true));
        }
    }
    all
}

/// The GraphQL document in the `query` of an address or of a form, by its name.
fn document_in(pairs: &[Pair<'_>]) -> Option<Said> {
    let (_, document) = pairs.iter().find(|(name, _)| name == "query")?;
    Some((graphql_name(document)?, false))
}

/// What a JSON body says, or one of a batch.
fn said_by(value: &Value) -> Option<Said> {
    let field = |name: &str| {
        let text = value.get(name).and_then(Value::as_str);
        text.filter(|text| !text.is_empty())
    };
    let named = field("operationName").or_else(|| value.get("jsonrpc").and(field("method")));
    let named = named.map(str::to_owned);
    if let Some(name) = named.or_else(|| field("query").and_then(graphql_name)) {
        return Some((name, false));
    }
    // JSON-RPC 1.0 has no mark that a REST call could not have too.
    let method = value.get("params").and(field("method"));
    let usual = || {
        let mut fields = value.as_object()?.iter();
        fields.find_map(|(name, value)| value.as_str().filter(|value| does(name, value)))
    };
    Some((method.or_else(usual)?.to_owned(), true))
}

/// What the body of a call and then its address say, and whether the body is a batch.
fn said(url: &str, body: Option<&str>) -> (Vec<Said>, bool) {
    let body = body.filter(|body| body.len() <= BODY).unwrap_or_default();
    let json = |text: &str| serde_json::from_str::<Value>(text).ok();
    let mut sent = json(body);
    let mut form = Vec::new();
    if sent.is_none() {
        form = form_of(body);
        // A GraphQL call with files has its JSON in one field of the form.
        let field = form.iter().find(|(name, _)| name == "operations");
        sent = field.and_then(|(_, text)| json(text));
    }
    let batch = matches!(sent, Some(Value::Array(_)));
    let mut all: Vec<Said> = match &sent {
        Some(Value::Array(batch)) => batch.iter().filter_map(said_by).collect(),
        Some(value) => said_by(value).into_iter().collect(),
        None => Vec::new(),
    };
    if all.is_empty() {
        all = said_in(&form);
        // Of the usual fields of a form the first one says it.
        let mut usual = false;
        all.retain(|(_, by_field)| !by_field || !std::mem::replace(&mut usual, true));
        all.extend(document_in(&form).filter(|_| all.is_empty()));
    }
    if let Ok(url) = url::Url::parse(url) {
        let query: Vec<Pair<'_>> = url.query_pairs().collect();
        all.extend(said_in(&query));
        all.extend(document_in(&query).filter(|_| all.is_empty()));
    }
    (all, batch)
}

/// The GraphQL operation (in the query or the body, each of a batch), the JSON-RPC `method`,
/// the calls of Google's batchexecute or the action of a call to `url` with `body`. Empty
/// without one.
pub fn operation(url: &str, body: Option<&str>) -> String {
    let (said, _) = said(url, body);
    let mut names: Vec<String> = said.into_iter().map(|(name, _)| name).collect();
    names.dedup();
    names.join("+")
}

/// What a header of `row` names ([`HEADERS`]).
fn header_of(row: &StoredRequest) -> Option<&String> {
    let mut headers = row.request_headers.iter().flatten();
    let names = |name: &str| HEADERS.iter().any(|own| name.eq_ignore_ascii_case(own));
    headers.find_map(|(name, value)| names(name).then_some(value))
}

/// The body of `row` to read. One that is too large is not decoded first.
fn body_of(row: &StoredRequest) -> Option<Cow<'_, str>> {
    let most = match row.request_post_data_base64 {
        // Four letters stand for three bytes.
        Some(true) => BODY.div_ceil(3) * 4,
        _ => BODY,
    };
    row.request_post_data
        .as_ref()
        .filter(|body| body.len() <= most)?;
    row.request_text()
}

/// [`operation`] of `row`, or the one that a header names.
pub fn operation_of(row: &StoredRequest) -> String {
    match header_of(row) {
        Some(name) => name.clone(),
        None => operation(&row.url, body_of(row).as_deref()),
    }
}

/// `name` as one short line of plain letters: the page wrote it.
fn tidy(name: &str) -> String {
    let plain = |c: char| {
        let plain = c.is_alphanumeric() || c.is_ascii_graphic();
        if plain { c } else { ' ' }
    };
    let line: String = name.chars().take(4 * NAME).map(plain).collect();
    let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
    match line.char_indices().nth(NAME) {
        Some((at, _)) => format!("{}…", &line[..at]),
        None => line,
    }
}

/// What the call `row` says it does. Its body is read once, and the row keeps the names.
/// `None` for a call that names nothing, and for a page or a picture.
pub fn named(row: &StoredRequest) -> Option<&CallName> {
    call_kind(row)?;
    let name = row.name.get_or(|| {
        let (said, batch) = match header_of(row) {
            Some(name) => (vec![(name.clone(), false)], false),
            None => said(&row.url, body_of(row).as_deref()),
        };
        // An `action` beside the name of a protocol is one of its values.
        let by_field = said.iter().all(|(_, by_field)| *by_field);
        let said = said.iter().filter(|(_, usual)| *usual == by_field);
        let names = said.map(|(name, _)| tidy(name));
        let names: IndexSet<String> = names.filter(|name| !name.is_empty()).collect();
        let mut names: Vec<String> = names.into_iter().take(BATCH).collect();
        if by_field && !batch && names.len() > 1 {
            // `?do=list&op=orders` is one thing.
            names = vec![names.join("+")];
        }
        CallName { names, by_field }
    });
    (!name.names.is_empty()).then_some(name)
}

/// Whether the words that a usual field had in the calls to `address` name operations,
/// told by the `calls` with each word. They do at an address that reads as if it takes many
/// (`/admin-ajax.php`), and where at least half of the calls have a word that another call
/// has too. Where the word is new in every call it is a value.
pub fn name_operations(address: &str, calls: impl IntoIterator<Item = usize>) -> bool {
    static TAKES_MANY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)/(?:[^/]*(?:ajax|gql|graphql|rpc)[^/]*|api\.\w+)/?$")
            .expect("constant pattern")
    });
    let (mut all, mut again) = (0, 0);
    for calls in calls {
        all += calls;
        again += if calls > 1 { calls } else { 0 };
    }
    all > 0 && (TAKES_MANY.is_match(address) || again * 2 >= all)
}

/// What calls are called in a list. A protocol says for sure what a call does (GraphQL,
/// JSON-RPC, batchexecute). A usual field can as well hold a value, so there the other calls
/// to the address decide ([`name_operations`]).
#[derive(Clone, Debug, Default)]
pub struct Shown(HashSet<String>);

impl Shown {
    /// By `rows`: all that the store has, also when the list shows only some.
    pub fn read<'a>(rows: impl IntoIterator<Item = &'a StoredRequest>) -> Self {
        let mut shown = Self::default();
        shown.learn(rows);
        shown
    }

    /// Judge by `rows` again. What was a name before stays one: else the names of an address
    /// would go with a new word and come back with the next.
    pub fn learn<'a>(&mut self, rows: impl IntoIterator<Item = &'a StoredRequest>) {
        let mut said: HashMap<String, HashMap<&str, usize>> = HashMap::new();
        for row in rows {
            if let Some(name) = named(row).filter(|name| name.by_field)
                && let Some(address) = endpoint_key(row)
            {
                let words = said.entry(address).or_default();
                for name in &name.names {
                    *words.entry(name).or_default() += 1;
                }
            }
        }
        said.retain(|address, words| name_operations(address, words.values().copied()));
        self.0.extend(said.into_keys());
    }

    /// The operations of `row`, each once: a batch has several, most calls have none.
    pub fn names<'a>(&self, row: &'a StoredRequest) -> &'a [String] {
        let known = |name: &&CallName| {
            !name.by_field || endpoint_key(row).is_some_and(|address| self.0.contains(&address))
        };
        named(row)
            .filter(known)
            .map_or(&[], |name| name.names.as_slice())
    }
}

/// The operations of one call in a list: `Viewer`, or `Viewer +2` for a batch of three.
pub fn label(names: &[String]) -> Option<String> {
    let (first, more) = names.split_first()?;
    Some(match more.len() {
        0 => first.clone(),
        more => format!("{first} +{more}"),
    })
}

/// The words that one field of the bodies to an address had, each with the shape of the
/// answer to it. `None` when two calls with the same word had unlike answers.
type Field = BTreeMap<String, Option<u64>>;

/// What the bodies to one address have in common.
#[derive(Clone, Debug, Default, PartialEq)]
struct Address {
    /// The operations that the calls name by a known word.
    named: BTreeSet<String>,
    calls: usize,
    /// The fields that every body had with a word in it.
    fields: Option<BTreeMap<String, Field>>,
}

/// The operations of the calls of a site. Where no known word names them, the field of a
/// body does that has another word for each thing the address does: each word has an answer
/// of its own shape.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Operations(HashMap<String, Address>);

impl Address {
    /// The field that names what the address does, with its words.
    fn telling(&self) -> Option<(&String, &Field)> {
        self.fields.iter().flatten().find(|(_, words)| {
            let answers: BTreeSet<u64> = words.values().copied().flatten().collect();
            self.calls >= CALLS && words.len() >= WORDS && answers.len() >= WORDS
        })
    }
}

/// The names in an answer, two levels deep. `None` for one that says nothing.
fn shape(answer: Option<&str>) -> Option<u64> {
    fn names(value: &Value, depth: usize, out: &mut BTreeSet<String>, at: &str) {
        match value {
            Value::Object(fields) if depth > 0 => {
                for (name, value) in fields {
                    let at = format!("{at}.{name}");
                    names(value, depth - 1, out, &at);
                    out.insert(at);
                }
            }
            Value::Array(items) => {
                if let Some(first) = items.first() {
                    names(first, depth, out, at);
                }
            }
            _ => {}
        }
    }
    let answer = answer.filter(|answer| answer.len() <= BODY)?;
    let mut all = BTreeSet::new();
    names(&serde_json::from_str(answer).ok()?, 3, &mut all, "");
    let mut hasher = DefaultHasher::new();
    all.hash(&mut hasher);
    (!all.is_empty()).then(|| hasher.finish())
}

/// The fields of `row`'s body with a word in them.
fn words(row: &StoredRequest) -> Option<Vec<(String, String)>> {
    let body = body_of(row);
    let body = body.as_deref();
    let body = body.filter(|body| !body.is_empty() && body.len() <= BODY)?;
    let fields: Vec<(String, String)> = match serde_json::from_str::<Value>(body) {
        Ok(Value::Object(fields)) => {
            let fields = fields.into_iter();
            fields
                .filter_map(|(name, value)| Some((name, value.as_str()?.to_owned())))
                .collect()
        }
        Ok(_) => return None,
        Err(_) => url::form_urlencoded::parse(body.as_bytes())
            .into_owned()
            .collect(),
    };
    Some(
        fields
            .into_iter()
            .filter(|(_, value)| is_word(value))
            .collect(),
    )
}

impl Operations {
    /// Those that `rows` show.
    pub fn read<'a>(rows: impl IntoIterator<Item = &'a StoredRequest>) -> Self {
        let mut all = Self::default();
        rows.into_iter().for_each(|row| all.learn(row));
        all
    }

    /// Take in one call. Only one whose address says nothing itself tells more.
    pub fn learn(&mut self, row: &StoredRequest) {
        let Some(key) = endpoint_key(row) else {
            return;
        };
        if self.0.len() >= ADDRESSES && !self.0.contains_key(&key) {
            return;
        }
        let known = operation_of(row);
        if !known.is_empty() {
            let address = self.0.entry(key).or_default();
            if address.named.len() < VALUES {
                address.named.insert(known);
            }
            return;
        }
        let Some(words) = words(row) else {
            return;
        };
        let answer = shape(row.response_body.as_deref());
        let address = self.0.entry(key).or_default();
        address.calls += 1;
        let known = address.fields.get_or_insert_with(|| {
            let names = words.iter().map(|(name, _)| (name.clone(), Field::new()));
            names.collect()
        });
        known.retain(|name, field| {
            let Some((_, value)) = words.iter().find(|(own, _)| own == name) else {
                return false;
            };
            // An answer that says nothing, like an error, tells no word from another.
            let had = field.entry(value.clone()).or_insert(answer);
            if had.is_some() && answer.is_some() && *had != answer {
                return false;
            }
            *had = had.or(answer);
            field.len() <= VALUES
        });
    }

    /// Each address (`METHOD address`) that takes many operations, with those of its calls.
    pub fn called(&self) -> Vec<(String, BTreeSet<String>)> {
        let all = self.0.keys().map(|key| (key.clone(), self.names(key)));
        let mut all: Vec<_> = all.filter(|(_, names)| !names.is_empty()).collect();
        all.sort();
        all
    }

    /// What the calls to the address `key` (`METHOD address`) did there.
    pub fn names(&self, key: &str) -> BTreeSet<String> {
        let mut names: BTreeSet<String> = BTreeSet::new();
        if let Some(address) = self.0.get(key) {
            // A batch is one call of several operations.
            names.extend(
                address
                    .named
                    .iter()
                    .flat_map(|name| name.split('+').map(str::to_owned)),
            );
            names.extend(
                address
                    .telling()
                    .into_iter()
                    .flat_map(|(_, words)| words.keys().cloned()),
            );
        }
        names
    }

    /// The operation of `row`: [`operation_of`], or the word in the field that names what its
    /// address does. Empty without one.
    pub fn of(&self, row: &StoredRequest) -> String {
        let known = operation_of(row);
        if !known.is_empty() {
            return known;
        }
        let name = || {
            let address = self.0.get(&endpoint_key(row)?)?;
            let (name, _) = address.telling()?;
            let words = words(row)?.into_iter();
            words
                .filter(|(own, _)| own == name)
                .map(|(_, word)| word)
                .next()
        };
        name().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(url: &str, body: Option<&str>, answer: &str) -> StoredRequest {
        StoredRequest {
            method: "POST".to_owned(),
            url: format!("https://www.shop.test{url}"),
            request_post_data: body.map(str::to_owned),
            response_body: Some(answer.to_owned()),
            ..StoredRequest::default()
        }
    }

    #[test]
    fn what_a_parameter_says_a_call_does_is_its_operation() {
        for (url, body, name) in [
            ("/ajax?action=list_orders&id=7", None, "list_orders"),
            ("/ajax", Some("id=7&action=save%2Fdraft"), "save/draft"),
            ("/api", Some(r#"{"op":"close","id":7}"#), "close"),
            ("/api", Some(r#"[{"op":"a1"},{"op":"b1"}]"#), "a1+b1"),
            (
                "/rpc",
                Some(r#"{"id":1,"method":"jobs.list","params":{}}"#),
                "jobs.list",
            ),
            (
                "/q",
                Some(
                    r#"{"query":"fragment A on B { id } query Orders($n: Int) { orders { id } }"}"#,
                ),
                "Orders",
            ),
            (
                "/q",
                Some(r##"{"query":"# the query of { a list\n  query Orders { orders { id } }"}"##),
                "Orders",
            ),
            (
                "/q",
                Some(r#"{"operationName":null,"query":"mutation { addNote(text: 1) { id } }"}"#),
                "addNote",
            ),
            (
                "/q?query=%7B%20viewer%20%7B%20id%20%7D%20%7D",
                None,
                "viewer",
            ),
            // Persisted queries: a hash in the place of the document.
            (
                "/gql",
                Some(
                    r#"[{"operationName":"Game","extensions":{"persistedQuery":{"sha256Hash":"ab"}}},{"operationName":"Chat"},{"operationName":"Game"}]"#,
                ),
                "Game+Chat+Game",
            ),
            (
                "/gql?operationName=Search&extensions=%7B%22persistedQuery%22%3A%7B%7D%7D",
                None,
                "Search",
            ),
            (
                "/api/graphql/",
                Some("av=0&fb_api_req_friendly_name=FeedQuery&doc_id=71&action=x1"),
                "FeedQuery+x1",
            ),
            (
                "/q",
                Some("query=query+Orders+%7B+orders+%7B+id+%7D+%7D"),
                "Orders",
            ),
            (
                "/_/Web/data/batchexecute?rpcids=MkEWBc,jQ1olc&rt=c",
                Some("f.req=%5B%5D"),
                "MkEWBc+jQ1olc",
            ),
            (
                "/rpc",
                Some(
                    r#"[{"jsonrpc":"2.0","method":"eth_call","id":1},{"jsonrpc":"2.0","method":"eth_chainId","id":2}]"#,
                ),
                "eth_call+eth_chainId",
            ),
            // A form with a file, and a GraphQL call with one.
            (
                "/ajax",
                Some(
                    "--x1\r\nContent-Disposition: form-data; name=\"photo\"; filename=\"a.png\"\r\n\r\nPNG\r\n\
                     --x1\r\nContent-Disposition: form-data; name=\"action\"\r\n\r\nsave_photo\r\n--x1--\r\n",
                ),
                "save_photo",
            ),
            (
                "/gql",
                Some(
                    "--x1\r\nContent-Disposition: form-data; name=\"operations\"\r\n\r\n\
                     {\"operationName\":\"SendPhoto\",\"query\":\"\"}\r\n--x1--\r\n",
                ),
                "SendPhoto",
            ),
            (
                "/gql",
                Some(r#"{"query":"{ latest: posts(first: 3) { id } }"}"#),
                "posts",
            ),
            ("/gql", Some(r#"{"query":"{ me friends }"}"#), "me"),
            // An item, a text, a word to search for and a way to pay say nothing, and a log
            // has a query language of its own.
            ("/ajax?action=81723", None, ""),
            ("/logs?query=%7Bapp%3D%22web%22%7D", None, ""),
            ("/logs", Some(r#"{"query":"{app =~ \"web.*\"}"}"#), ""),
            (
                "/find",
                Some(r#"{"query":"subscription box (monthly)"}"#),
                "",
            ),
            (
                "/find",
                Some(r#"{"query":"how to write a mutation createUser(input: {name})"}"#),
                "",
            ),
            ("/api", Some(r#"{"task":"Call the shop again"}"#), ""),
            ("/api", Some(r#"{"query":"red shoes"}"#), ""),
            ("/api", Some(r#"{"method":"card"}"#), ""),
        ] {
            assert_eq!(operation_of(&call(url, body, "{}")), name, "{url} {body:?}");
        }
    }

    fn fetched(method: &str, url: &str, body: Option<&str>) -> StoredRequest {
        StoredRequest {
            method: method.to_owned(),
            resource_type: "Fetch".to_owned(),
            ..call(url, body, "{}")
        }
    }

    #[test]
    fn a_binary_body_that_is_too_large_is_not_decoded() {
        let upload = |letters: usize| StoredRequest {
            request_post_data_base64: Some(true),
            ..fetched("POST", "/ajax", Some(&"A".repeat(letters)))
        };
        let most = BODY.div_ceil(3) * 4;
        assert!(body_of(&upload(most)).is_some());
        assert!(body_of(&upload(most + 4)).is_none());
    }

    fn labels(rows: &[StoredRequest]) -> Vec<String> {
        let shown = Shown::read(rows);
        let label = |row| label(shown.names(row)).unwrap_or_default();
        rows.iter().map(label).collect()
    }

    #[test]
    fn a_list_shows_the_first_name_of_a_call_and_how_many_more() {
        let rpc = r#"{"jsonrpc":"2.0","method":"pay","params":{"action":"later"}}"#;
        let mut server_action = fetched("POST", "/desk", Some("[1]"));
        let mut aws = fetched("POST", "/", Some(r#"{"ClientId":"x"}"#));
        for (row, name, value) in [
            (&mut server_action, "Next-Action", "7f3a9c"),
            (&mut aws, "X-Amz-Target", "Identity.InitiateAuth"),
        ] {
            row.request_headers = Some([(name.to_owned(), value.to_owned())].into());
        }
        let rows = [
            fetched(
                "POST",
                "/gql",
                Some(
                    r#"[{"operationName":"Game"},{"operationName":"Chat"},{"operationName":"Game"}]"#,
                ),
            ),
            fetched("POST", "/x/batchexecute?rpcids=a1,b2,c3", None),
            fetched("POST", "/pay", Some(rpc)),
            // One operation, named in the body and in the address.
            fetched(
                "POST",
                "/gql?operationName=Game&op=quick",
                Some(r#"{"operationName":"Game"}"#),
            ),
            fetched("GET", "/ajax?do=list&op=orders", None),
            server_action,
            aws,
            fetched("GET", "/items?page=2", None),
        ];
        assert_eq!(
            labels(&rows),
            [
                "Game +1",
                "a1 +2",
                "pay",
                "Game",
                "list+orders",
                "7f3a9c",
                "Identity.InitiateAuth",
                ""
            ]
        );
    }

    #[test]
    fn a_usual_field_names_operations_when_its_words_come_again() {
        let sent = |url: &str, words: &[&str]| -> Vec<StoredRequest> {
            let body = |word: &&str| format!(r#"{{"action":"{word}","id":7}}"#);
            let rows = words.iter().map(body);
            rows.map(|body| fetched("POST", url, Some(&body))).collect()
        };
        let new_each_time = ["red-hat", "blue-hat", "old-hat", "big-hat", "wool-hat"];
        assert_eq!(labels(&sent("/v1/looks", &new_each_time)), [""; 5]);
        assert_eq!(labels(&sent("/v1/looks", &new_each_time[..1])), [""]);
        let repeated = ["approve", "approve", "reject"];
        assert_eq!(labels(&sent("/v1/orders/7", &repeated)), repeated);
        // One word by chance twice among many.
        let mut chance = new_each_time.to_vec();
        chance.push("red-hat");
        assert_eq!(labels(&sent("/v1/looks", &chance)), [""; 6]);
        // The address says that it takes many.
        assert_eq!(
            labels(&sent("/wp-admin/admin-ajax.php", &new_each_time)),
            new_each_time
        );
        // `method` counts for sure with the mark of JSON-RPC, and never alone.
        let paid = |body: &str| labels(&[fetched("POST", "/v1/payments", Some(body))]);
        assert_eq!(paid(r#"{"method":"card","params":{}}"#), [""]);
        assert_eq!(paid(r#"{"method":"card"}"#), [""]);
        assert_eq!(
            paid(r#"{"jsonrpc":"2.0","method":"card","params":{}}"#),
            ["card"]
        );
        // A page with an action in its address is no call.
        let page = StoredRequest {
            resource_type: "Document".to_owned(),
            ..fetched("GET", "/w/ajax?action=edit", None)
        };
        assert_eq!(labels(&[page]), [""]);
    }

    #[test]
    fn a_name_of_the_page_is_one_short_line() {
        let long = "x".repeat(300);
        for (name, shown) in [
            (r"Get\nUser  \u202e x9", "Get User x9"),
            (r"\u0007", ""),
            (r"\uc8fc\ubb38 list", "\u{c8fc}\u{bb38} list"),
            (&*long, &*format!("{}…", "x".repeat(NAME))),
        ] {
            let body = format!(r#"{{"operationName":"{name}"}}"#);
            assert_eq!(labels(&[fetched("POST", "/gql", Some(&body))]), [shown]);
        }
        let batch: Vec<Value> = (0..5_000)
            .map(|at| serde_json::json!({ "operationName": format!("Op{at}") }))
            .collect();
        let row = fetched("POST", "/gql", Some(&Value::Array(batch).to_string()));
        assert_eq!(labels(&[row]), [format!("Op0 +{}", BATCH - 1)]);
    }

    #[test]
    fn a_field_with_another_answer_for_each_word_names_the_operation() {
        let rows = [
            call(
                "/v1",
                Some(r#"{"what":"orders","lang":"en"}"#),
                r#"{"orders":[1]}"#,
            ),
            call(
                "/v1",
                Some(r#"{"what":"teams","lang":"en"}"#),
                r#"{"teams":[1]}"#,
            ),
            call(
                "/v1",
                Some(r#"{"what":"orders","lang":"en"}"#),
                r#"{"orders":[2]}"#,
            ),
            call(
                "/v1",
                Some(r#"{"what":"me","lang":"en"}"#),
                r#"{"mail":"x"}"#,
            ),
        ];
        let all = Operations::read(&rows);
        assert_eq!(
            rows.each_ref().map(|row| all.of(row)),
            ["orders", "teams", "orders", "me"]
        );
        let names = ["me", "orders", "teams"].map(str::to_owned);
        let address = "POST https://www.shop.test/v1".to_owned();
        assert_eq!(all.called(), [(address, BTreeSet::from(names))]);
        // Three calls are too few to know it.
        assert_eq!(Operations::read(&rows[..3]).of(&rows[0]), "");
        // The kinds of one thing have one kind of answer.
        let kinds = ["express", "standard", "pickup", "drone"].map(|kind| {
            let body = format!(r#"{{"kind":"{kind}","id":7}}"#);
            call("/orders", Some(&body), r#"{"id":7}"#)
        });
        assert_eq!(Operations::read(&kinds).of(&kinds[0]), "");
        // The same word with unlike answers names nothing.
        let mixed = ["a", "b", "c", "d"].map(|answer| {
            let answer = format!(r#"{{"{answer}":1}}"#);
            call("/mixed", Some(r#"{"what":"orders"}"#), &answer)
        });
        assert_eq!(Operations::read(&mixed).of(&mixed[0]), "");
    }
}
