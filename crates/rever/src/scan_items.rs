//! Which part of an address is the name of an item, by what the site answers: with
//! `/coins/bitcoin` and `/coins/ether` called, and an answer that lists both as the `slug` of
//! its rows, that part is one. A name alone does not say it: `/admin/users` and
//! `/admin/orders` are two endpoints.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use percent_encoding::percent_decode_str;
use rever_analysis::endpoint_template::{is_id, is_item_code};
use rever_analysis::item_places::{ItemPlaces, is_random};
use rever_analysis::source_scan::Templates;
use rever_cli_spec::cli_spec::{SHAPE_BODY_CAP, answer_shape, looks_like_value};
use rever_core::traffic::StoredRequest;
use rever_scan_report::EndpointRow;
use serde_json::Value;

use crate::scan_summary::{Key, key};

/// Rows a list has at least before the field that tells them apart counts.
const ROWS: usize = 3;
/// Items called with the same answer before the others of their list count too.
const CALLED: usize = 2;
/// Names beside a number that answer like it before they are items: `/reports/daily` and
/// `/reports/weekly` beside `/reports/7` are calls of their own.
const BESIDE_A_NUMBER: usize = 4;
/// Names that a row says it stands for, and how long each is at most.
const SAID: usize = 10;
const NAME_CHARS: usize = 40;
/// How deep and how many values of an answer are read.
const DEPTH: usize = 6;
const VALUES: usize = 50_000;

/// The lists in `value`: for each field that is another text in every row the texts, and
/// the texts of a list that has nothing else.
fn lists_in<'a>(value: &'a Value, depth: usize, left: &mut usize, out: &mut Vec<HashSet<String>>) {
    *left = left.saturating_sub(1);
    if depth == 0 || *left == 0 {
        return;
    }
    match value {
        Value::Array(rows) => {
            let names = |texts: Vec<Option<&str>>| -> Option<HashSet<String>> {
                let fits = |text: &&str| {
                    let plain = |c: char| c.is_alphanumeric() || "-_.~".contains(c);
                    (1..=64).contains(&text.len()) && text.chars().all(plain)
                };
                let all: Option<HashSet<String>> = texts
                    .iter()
                    .map(|text| text.filter(fits).map(str::to_owned))
                    .collect();
                all.filter(|all| all.len() == rows.len() && all.len() >= ROWS)
            };
            out.extend(names(rows.iter().map(Value::as_str).collect()));
            if let Some(Value::Object(first)) = rows.first() {
                for field in first.keys() {
                    let of_field = |row: &'a Value| row.get(field).and_then(Value::as_str);
                    out.extend(names(rows.iter().map(of_field).collect()));
                }
            }
            for row in rows {
                lists_in(row, depth - 1, left, out);
            }
        }
        Value::Object(fields) => {
            for value in fields.values() {
                lists_in(value, depth - 1, left, out);
            }
        }
        _ => {}
    }
}

/// Whether paths go on below `folder` in many unlike ways: the root and the start of an API.
fn is_root(folder: &str) -> bool {
    let last = folder.rsplit('/').next().unwrap_or_default();
    let version = last
        .strip_prefix('v')
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()));
    last.is_empty() || version || matches!(last, "api" | "rest" | "graphql" | "rpc")
}

/// Add to `templates` the addresses among `rows` that have the name of an item in them.
pub(crate) fn learn(rows: &[&StoredRequest], templates: &mut Templates) {
    let mut lists: Vec<HashSet<String>> = Vec::new();
    // The called names of one place, by what they answered: the method, the path before and
    // after the name, and the shape of the answer.
    let mut places: BTreeMap<(String, String, String), BTreeSet<String>> = BTreeMap::new();
    let path_of = |row: &StoredRequest| {
        let url = url::Url::parse(&row.url).ok()?;
        Some(url.path().trim_end_matches('/').to_owned())
    };
    for row in rows {
        let Some(body) = row.response_body.as_deref() else {
            continue;
        };
        if body.len() <= SHAPE_BODY_CAP
            && let Ok(value) = serde_json::from_str::<Value>(body)
        {
            let mut left = VALUES;
            lists_in(&value, DEPTH, &mut left, &mut lists);
        }
        let (Some(path), Some(shape)) = (
            path_of(row),
            answer_shape(&row.method, row.status, Some(body)),
        ) else {
            continue;
        };
        for (at, _) in path.match_indices('/').filter(|(at, _)| *at > 0) {
            let (folder, rest) = (&path[..at], &path[at + 1..]);
            let (name, rest) = rest.split_once('/').unwrap_or((rest, ""));
            if !is_root(folder) && !name.is_empty() {
                let place = (folder.to_owned(), rest.to_owned(), shape.clone());
                places.entry(place).or_default().insert(name.to_owned());
            }
        }
    }
    let mut items: BTreeMap<String, HashSet<String>> = BTreeMap::new();
    for ((folder, ..), called) in places {
        // A site can know its items by a number and by a name, as with FriendlyId of Rails:
        // `/articles/7` and `/articles/my-first-post` answer the same. A few names are no proof, and
        // neither is a plain word: a slug has several, a code has a number or capital letters.
        let kind = folder.rsplit('/').next().unwrap_or_default();
        let is_code = |name: &str| is_id(name) || is_item_code(kind, name);
        let names = called.iter().filter(|name| !is_code(name));
        let names = names.filter(|name| looks_like_value(&decoded(name)));
        let names: HashSet<String> = names.cloned().collect();
        if names.len() >= BESIDE_A_NUMBER && called.iter().any(|name| is_code(name)) {
            items.entry(folder.clone()).or_default().extend(names);
        }
        for list in &lists {
            let listed = called.iter().filter(|name| list.contains(*name)).count();
            if listed >= CALLED {
                let known = items.entry(folder.clone()).or_default();
                known.extend(list.iter().cloned());
            }
        }
    }
    // A name beside the listed ones is a word of the address, like `latest`: it stays as it is
    // spelled, unless the site itself declares its place as one of an item.
    for row in rows {
        let Some(path) = path_of(row) else { continue };
        let word = items.iter().any(|(folder, names)| {
            let rest = path.strip_prefix(folder.as_str());
            let name = rest.and_then(|rest| rest.strip_prefix('/')?.split('/').next());
            let kind = folder.rsplit('/').next().unwrap_or_default();
            name.is_some_and(|name| {
                !names.contains(name) && !is_id(name) && !is_item_code(kind, name)
            })
        });
        if word && templates.fold(&row.method, &path).is_none() {
            templates.add(&row.method, &path);
        }
    }
    for row in rows {
        let Some(path) = path_of(row) else { continue };
        for (folder, names) in &items {
            let rest = path.strip_prefix(folder.as_str());
            let Some(rest) = rest.and_then(|rest| rest.strip_prefix('/')) else {
                continue;
            };
            let (name, rest) = rest.split_once('/').unwrap_or((rest, ""));
            if names.contains(name) {
                let rest = if rest.is_empty() {
                    String::new()
                } else {
                    format!("/{rest}")
                };
                templates.add(&row.method, &format!("{folder}/{{id}}{rest}"));
            }
        }
    }
}

fn decoded(part: &str) -> String {
    percent_decode_str(part).decode_utf8_lossy().into_owned()
}

/// What the rows of a report stand for, by the row: the names that a script of the site writes out
/// itself, as a text, and how many others there are. One of those can be a token or a person.
pub(crate) type Names = HashMap<Key, (String, usize)>;

/// Whether `part` behind `before` is a name that somebody can read. A number is none, and a code is
/// none: it hides no other call.
fn is_name(before: &str, part: &str) -> bool {
    let words = part.split(|c: char| !(c.is_lowercase() || c.is_alphabetic() && !c.is_ascii()));
    let word = words.map(|word| word.chars().count()).max() > Some(2);
    !part.is_empty()
        && !part.starts_with([':', '{'])
        && !is_id(part)
        && !is_random(part)
        && (word || !is_item_code(before, part))
}

/// How much of `path` the template `row` spells, and the names where it has a slot, each with what
/// `written` says of it. Its parts that are `codes` by their place are none. `None` when it is no
/// address of the row.
fn names_in(
    row: &str,
    path: &str,
    codes: &[bool],
    written: &mut impl FnMut(&str, &str) -> bool,
) -> Option<(usize, Vec<(String, bool)>)> {
    let (own, parts): (Vec<&str>, Vec<&str>) =
        (row.split('/').collect(), path.split('/').collect());
    if own.len() != parts.len() {
        return None;
    }
    let (mut spelled, mut names) = (0, Vec::new());
    for (at, ((own, part), code)) in own.iter().zip(&parts).zip(codes).enumerate() {
        let slot = own.strip_prefix('{').and_then(|own| own.split_once('}'));
        let slot = slot.map(|(_, ending)| ending);
        let Some(ending) = slot.or_else(|| own.strip_prefix(":id")) else {
            if own != part {
                return None;
            }
            spelled += 1;
            continue;
        };
        let name = decoded(part.strip_suffix(ending)?);
        let before = at.checked_sub(1).map_or("", |at| parts[at]);
        if !code && is_name(before, &name) {
            let public = written(before, &decoded(part));
            names.push((name, public));
        }
    }
    Some((spelled, names))
}

/// The names behind the `rows` of a report whose address has a slot, by the addresses that were
/// `called` (host, method and path as they were sent). A row that hides the names it stands for
/// could hide a call. Each address counts for the row that spells the most of it. `places` tells
/// the codes that look like a name by themselves. `written` says whether a script of the site has
/// a name behind the part before it: nothing else makes it public.
pub(crate) fn names_behind(
    rows: &[EndpointRow],
    called: &BTreeSet<(String, String, String)>,
    places: &ItemPlaces,
    mut written: impl FnMut(&str, &str) -> bool,
) -> Names {
    let mut of_host: HashMap<(&str, String), Vec<&EndpointRow>> = HashMap::new();
    for row in rows {
        let place = (row.host.as_str(), row.method.to_ascii_uppercase());
        of_host.entry(place).or_default().push(row);
    }
    let mut found: HashMap<Key, BTreeSet<(String, bool)>> = HashMap::new();
    for (host, method, path) in called {
        let place = (host.as_str(), method.to_ascii_uppercase());
        let rows = of_host.get(&place).into_iter().flatten();
        let codes = places.by_others(path);
        let mut names = |row: &str| names_in(row, path, &codes, &mut written);
        let fits = rows.filter_map(|row| Some((row, names(&row.path)?)));
        if let Some((row, (_, names))) = fits.max_by_key(|(_, (spelled, _))| *spelled) {
            let own = found.entry(key(&row.host, &row.method, &row.path));
            own.or_default().extend(names);
        }
    }
    found.retain(|_, names| !names.is_empty());
    let found = found.into_iter();
    found.map(|(row, names)| (row, said(&names))).collect()
}

/// The first [`SAID`] of the `names` that are written out as a text, and how many others there are.
fn said(names: &BTreeSet<(String, bool)>) -> (String, usize) {
    let cut = |name: String| match name.char_indices().nth(NAME_CHARS) {
        Some((at, _)) => format!("{}...", &name[..at]),
        None => name,
    };
    let written = names.iter().filter(|(_, written)| *written);
    let first = written.take(SAID);
    let first = first.map(|(name, _)| cut(crate::scan_report::scrub(name)));
    let first: Vec<String> = first.collect();
    (first.join(", "), names.len() - first.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(method: &str, path: &str, body: &str) -> StoredRequest {
        StoredRequest {
            method: method.to_owned(),
            url: format!("https://a.test{path}"),
            status: Some(200),
            response_body: Some(body.to_owned()),
            ..StoredRequest::default()
        }
    }

    fn folded(rows: &[StoredRequest], method: &str, path: &str) -> Option<String> {
        let mut templates = Templates::default();
        learn(&rows.iter().collect::<Vec<_>>(), &mut templates);
        templates.fold(method, path)
    }

    const COIN: &str = r#"{"slug":"x","price":1.5}"#;

    #[test]
    fn a_name_that_a_list_has_and_two_calls_share_is_an_item() {
        let list = r#"{"data":[{"slug":"bitcoin","kind":"a"},{"slug":"ether","kind":"a"},{"slug":"dash","kind":"b"}]}"#;
        let rows = [
            row("GET", "/api/coins", list),
            row("GET", "/api/coins/bitcoin", COIN),
            row("GET", "/api/coins/ether", COIN),
            row("GET", "/api/coins/dash/parts", r#"[{"at":"x","n":1}]"#),
            row("POST", "/api/coins/dash/watch", "{}"),
            row("GET", "/api/coins/latest", COIN),
        ];
        let rows = &rows[..];
        assert_eq!(
            folded(rows, "GET", "/api/coins/ether").as_deref(),
            Some("/api/coins/:id")
        );
        // It answers the same and is in no list.
        assert_eq!(folded(rows, "GET", "/api/coins/latest"), None);
        assert_eq!(
            folded(rows, "POST", "/api/coins/dash/watch").as_deref(),
            Some("/api/coins/:id/watch")
        );
        assert_eq!(folded(rows, "GET", "/api/coins"), None);
    }

    #[test]
    fn a_few_names_beside_a_number_are_calls_of_their_own() {
        let report = r#"{"total":7,"rows":[{"day":"x","n":2}]}"#;
        let words = ["daily", "weekly", "monthly", "yearly", "hourly"];
        let slugs = ["by-day", "by-week", "by-month"];
        for names in [&words[..2], &words[..], &slugs[..]] {
            let mut rows = vec![row("GET", "/v1/reports/7", report)];
            let own = |name: &&str| row("GET", &format!("/v1/reports/{name}"), report);
            rows.extend(names.iter().map(own));
            for name in names {
                let path = format!("/v1/reports/{name}");
                assert_eq!(folded(&rows, "GET", &path), None, "{name}");
            }
        }
    }

    #[test]
    fn four_slugs_that_answer_like_a_number_are_items() {
        let post = r#"{"title":"x","body":"y","likes":3}"#;
        let slugs = [
            "my-first-post",
            "summer24",
            "%EB%B4%84-%EC%86%8C%EC%8B%9D",
            "why_not",
        ];
        let own = |name: &str, body: &str| row("GET", &format!("/v1/articles/{name}"), body);
        let mut rows: Vec<StoredRequest> = slugs.map(|name| own(name, post)).into();
        rows.push(own("archive", post));
        rows.push(own("read-me-first", r#"{"other":1,"fields":2}"#));
        let of = |rows: &[StoredRequest], name: &str| {
            folded(rows, "GET", &format!("/v1/articles/{name}"))
        };
        // Four slugs alone can be four settings.
        assert_eq!(of(&rows, slugs[0]), None);
        rows.push(own("7", post));
        for name in slugs {
            assert_eq!(
                of(&rows, name).as_deref(),
                Some("/v1/articles/:id"),
                "{name}"
            );
        }
        // A plain word, and one that answers with other fields.
        for name in ["archive", "read-me-first"] {
            assert_eq!(of(&rows, name), None, "{name}");
        }
    }

    #[test]
    fn a_row_with_a_slot_says_which_names_it_stands_for() {
        let row = |method: &str, path: &str| EndpointRow {
            host: "a.test".to_owned(),
            method: method.to_owned(),
            path: path.to_owned(),
            ..EndpointRow::default()
        };
        let rows = [
            row("GET", "/articles/{id0}"),
            row("GET", "/articles/latest"),
            row("GET", "/articles/{id0}/notes/{id1}.json"),
            row("GET", "/orders/{id0}"),
        ];
        let called = [
            ("a.test", "GET", "/articles/my-first-post"),
            ("a.test", "GET", "/articles/%EB%B4%84"),
            ("a.test", "GET", "/articles/latest"),
            ("a.test", "GET", "/articles/7"),
            ("a.test", "GET", "/articles/7/notes/intro.json"),
            ("a.test", "GET", "/articles/2031-review"),
            // No name of a call: a code, one that can be a secret, and other places.
            ("a.test", "GET", "/orders/K26-1234"),
            ("a.test", "GET", "/orders/ab_UUJMSKL3VT"),
            // The last two are codes by the three others only.
            ("a.test", "GET", "/orders/x7KqP2mVt9LwRz4NbYc8Hd"),
            ("a.test", "GET", "/orders/J3nTq8XvB5kWm2ZrPd7GsL"),
            ("a.test", "GET", "/orders/aR6yHc1VbN9tQe4KxU3fMw"),
            ("a.test", "GET", "/orders/bQzLmTrWkVnPxHsDyGfCRj"),
            ("a.test", "GET", "/orders/QZLMtrwkVNPX77hsdyGFrj"),
            ("a.test", "POST", "/articles/other"),
            ("b.test", "GET", "/articles/elsewhere"),
        ];
        let called = called
            .map(|(host, method, path)| (host.to_owned(), method.to_owned(), path.to_owned()));
        let written = |before: &str, name: &str| match before {
            "articles" => ["2031-review", "\u{bd04}"].contains(&name),
            _ => (before, name) == ("notes", "intro.json"),
        };
        let mut places = ItemPlaces::default();
        for (.., path) in &called {
            places.learn(path);
        }
        let names = names_behind(&rows, &BTreeSet::from(called), &places, written);
        let of = |path: &str| names[&key("a.test", "GET", path)].clone();
        let posts = "2031-review, \u{bd04}".to_owned();
        assert_eq!(of("/articles/{id0}"), (posts, 1));
        let intro = "intro".to_owned();
        assert_eq!(of("/articles/{id0}/notes/{id1}.json"), (intro, 0));
        assert_eq!(names.len(), 2);
        let many = (10..23).map(|n| (format!("post-{n}"), n > 10));
        let (first, left) = said(&many.collect());
        assert_eq!((first.split(", ").count(), left), (10, 3));
        assert_eq!(said(&BTreeSet::from([("x".repeat(50), true)])).0.len(), 43);
    }

    #[test]
    fn screens_that_a_menu_lists_are_no_items() {
        let menu = r#"[{"key":"users"},{"key":"orders"},{"key":"teams"}]"#;
        let rows = [
            row("GET", "/api/menu", menu),
            row("GET", "/api/admin/users", r#"[{"id":1,"mail":"x"}]"#),
            row("GET", "/api/admin/orders", r#"[{"id":1,"total":2}]"#),
            // The same answer right below the start of the API.
            row("GET", "/api/users", COIN),
            row("GET", "/api/orders", COIN),
        ];
        assert_eq!(folded(&rows, "GET", "/api/admin/users"), None);
        assert_eq!(folded(&rows, "GET", "/api/users"), None);
    }
}
