//! What a call does when one address takes many: the operation of a GraphQL call, the method
//! of a JSON-RPC one, the word in an `action` of a query, a form or a body, and the field
//! that the calls of a site show to be one ([`Operations`]).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::LazyLock;

use regex::Regex;
use rever_core::traffic::StoredRequest;
use serde_json::Value;

use crate::endpoints::endpoint_key;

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
/// The largest body that is read.
const BODY: usize = 256 * 1024;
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

/// The name of a GraphQL document, or its first field when it has none.
fn graphql_name(document: &str) -> Option<String> {
    static NAMED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\b(?:query|mutation|subscription)\s+([A-Za-z_]\w*)\s*[({@]")
            .expect("constant pattern")
    });
    static FIELD: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^\s*(?:(?:query|mutation|subscription)\b[^{]*)?\{\s*(?:\w+\s*:\s*)?([A-Za-z_]\w*)",
        )
        .expect("constant pattern")
    });
    let found = NAMED
        .captures(document)
        .or_else(|| FIELD.captures(document))?;
    Some(found[1].to_owned())
}

/// What a call with the form `body` does.
fn form_operation(body: &str) -> Option<String> {
    let mut fields = url::form_urlencoded::parse(body.as_bytes());
    let said = fields.find(|(name, value)| does(name, value));
    said.map(|(_, value)| value.into_owned())
}

/// The GraphQL operation (in the query or the body, each of a batch), the JSON-RPC `method`
/// or the action of a call to `url` with `body`. Empty without one.
pub fn operation(url: &str, body: Option<&str>) -> String {
    let of = |value: &Value| {
        let field = |name: &str| value.get(name).and_then(Value::as_str);
        let rpc = value.get("jsonrpc").or_else(|| value.get("params"));
        let named = field("operationName").or_else(|| rpc.and(field("method")));
        let named = named.filter(|name| !name.is_empty()).map(str::to_owned);
        named
            .or_else(|| field("query").and_then(graphql_name))
            .or_else(|| {
                let fields = value.as_object()?.iter();
                let mut fields = fields.filter_map(|(name, value)| Some((name, value.as_str()?)));
                let said = fields.find(|(name, value)| does(name, value));
                said.map(|(_, value)| value.to_owned())
            })
    };
    let body = body.filter(|body| body.len() <= BODY);
    let json = body.and_then(|body| serde_json::from_str::<Value>(body).ok());
    let mut names: Vec<String> = match &json {
        Some(Value::Array(batch)) => batch.iter().filter_map(of).collect(),
        Some(value) => of(value).into_iter().collect(),
        None => body.and_then(form_operation).into_iter().collect(),
    };
    if let Ok(url) = url::Url::parse(url) {
        let pairs = || url.query_pairs();
        let said = pairs().filter(|(name, value)| name == "operationName" || does(name, value));
        names.extend(said.map(|(_, value)| value.into_owned()));
        if names.is_empty() {
            let document = pairs().find(|(name, _)| name == "query");
            names.extend(document.and_then(|(_, text)| graphql_name(&text)));
        }
    }
    names.dedup();
    names.join("+")
}

/// [`operation`] of `row`, or the Server Action of Next.js that it names.
pub fn operation_of(row: &StoredRequest) -> String {
    let mut headers = row.request_headers.iter().flatten();
    match headers.find(|(name, _)| name.eq_ignore_ascii_case("next-action")) {
        Some((_, id)) => id.clone(),
        None => operation(&row.url, row.request_text().as_deref()),
    }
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
    let body = row.request_text();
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
                Some(r#"{"operationName":null,"query":"mutation { addNote(text: 1) { id } }"}"#),
                "addNote",
            ),
            (
                "/q?query=%7B%20viewer%20%7B%20id%20%7D%20%7D",
                None,
                "viewer",
            ),
            // An item, a text, a word to search for and a way to pay say nothing.
            ("/ajax?action=81723", None, ""),
            ("/api", Some(r#"{"task":"Call the shop again"}"#), ""),
            ("/api", Some(r#"{"query":"red shoes"}"#), ""),
            ("/api", Some(r#"{"method":"card"}"#), ""),
        ] {
            assert_eq!(operation_of(&call(url, body, "{}")), name, "{url} {body:?}");
        }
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
