//! The operations that the scripts of a site name for an address that takes many, and that
//! no page called. The calls that were made show how the scripts write one: `ask("orders.list")`
//! and `{op: "list"}`. What stands in the same place beside them is another one. A GraphQL
//! document has its name.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;

use super::{Source, SourceEndpoint, refill};

/// Operations of an address at most that only scripts name.
const NAMED: usize = 300;

/// `ask("list")`, `x.ask("list")`, `op: "list"` and `op = "list"`.
static SAID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(\.?)([A-Za-z_$][\w$]*)["']?\s*([:=(])\s*["'`]([A-Za-z][\w./:-]{1,63})["'`]"#)
        .expect("constant pattern")
});
/// `"/ajax?action=list"`.
static ASKED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[?&]([A-Za-z_]\w*)=([A-Za-z][\w./:-]{1,63})").expect("constant pattern")
});
/// `query Orders($id: ID!) {`, also in a string with `\n`, and the same as a tree.
static DOCUMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\b(?:query|mutation|subscription)(?:\s|\\n)+([A-Za-z_]\w*)(?:\s|\\n)*(?:\((?:[^()]|\([^()]*\))*\))?(?:\s|\\n)*(?:@[^{}]*)?\{|["']?operation["']?\s*:\s*["'](?:query|mutation|subscription)["']\s*,\s*["']?name["']?\s*:\s*\{\s*["']?kind["']?\s*:\s*["']Name["']\s*,\s*["']?value["']?\s*:\s*["'](\w+)["']"#,
    )
    .expect("constant pattern")
});

/// Where a word stands in a script.
type Place<'a> = (&'a str, &'a str);
/// A word, its place and where it begins.
type Said<'a> = (Place<'a>, &'a str, usize);

/// The words of `body` that can be an operation, by their place and with where they are.
fn words(body: &str) -> Vec<Said<'_>> {
    let said = SAID.captures_iter(body).filter_map(|found| {
        let name = found.get(2)?.as_str();
        let how = match &found[3] {
            "(" if found[1].is_empty() => "(",
            "(" => ".(",
            _ => "=",
        };
        let word = found.get(4)?;
        Some(((name, how), word.as_str(), word.start()))
    });
    let asked = ASKED.captures_iter(body).filter_map(|found| {
        let word = found.get(2)?;
        Some(((found.get(1)?.as_str(), "="), word.as_str(), word.start()))
    });
    said.chain(asked).collect()
}

/// How a word is written: the marks in it, so that `orders.list` is not taken for `click`.
fn marks(word: &str) -> Vec<char> {
    let mut marks: Vec<char> = word.chars().filter(|c| "._:/-".contains(*c)).collect();
    marks.sort_unstable();
    marks.dedup();
    marks
}

/// The operations that `scripts` (their address and their text) name for the addresses
/// `called` (`METHOD address` and what the pages did there) and that no page called: each
/// with the address and its name behind a space.
pub fn named_operations(
    scripts: &[(&str, &str)],
    called: &[(String, BTreeSet<String>)],
) -> Vec<SourceEndpoint> {
    refill();
    let mut out: Vec<SourceEndpoint> = Vec::new();
    // Each name of a document of each script, with where it is and whether it is a stream.
    let documents: Vec<Vec<(&str, usize, bool)>> = scripts
        .iter()
        .map(|(_, body)| {
            let found = DOCUMENT.captures_iter(body);
            found
                .filter_map(|found| {
                    let name = found.get(1).or_else(|| found.get(2))?;
                    let says = |kind: &str| found[0].contains(&format!("{kind}subscription{kind}"));
                    let stream = found[0].starts_with("subscription") || says("\"") || says("'");
                    Some((name.as_str(), name.start(), stream))
                })
                .collect()
        })
        .collect();
    // Each address once, with its operations by the method they were sent with.
    let mut addresses: BTreeMap<&str, Vec<(&str, &BTreeSet<String>)>> = BTreeMap::new();
    for (address, names) in called {
        if let Some((method, url)) = address.split_once(' ') {
            addresses.entry(url).or_default().push((method, names));
        }
    }
    // A subscription can go another way than a query.
    let streams: BTreeSet<&str> = documents
        .iter()
        .flatten()
        .filter(|(.., stream)| *stream)
        .map(|(name, ..)| *name)
        .collect();
    // What each script says and what is read of it, for all addresses once.
    let mut said: Vec<Option<Vec<Said>>> = vec![None; scripts.len()];
    let mut read: BTreeMap<usize, Source> = BTreeMap::new();
    for (url, by_method) in addresses {
        let names: BTreeSet<&str> = by_method
            .iter()
            .flat_map(|(_, names)| names.iter().map(String::as_str))
            .collect();
        let with_most = |stream: bool| {
            let of_kind = |names: &BTreeSet<String>| {
                let names = names.iter().map(String::as_str);
                names
                    .filter(|name| streams.contains(name) == stream)
                    .count()
            };
            let counted = by_method
                .iter()
                .map(|(method, names)| (of_kind(names), *method));
            counted.filter(|(count, _)| *count > 0).max()
        };
        let method_of = |name: &str| {
            let own = with_most(streams.contains(name));
            let (_, method) = own.or_else(|| with_most(false)).unwrap_or((0, "POST"));
            method
        };
        let known = |name: &str| names.contains(name);
        let mut found: Vec<(usize, &str, usize)> = Vec::new();
        let graphql = documents.iter().flatten().any(|(name, ..)| known(name));
        for (at, (_, body)) in scripts.iter().enumerate() {
            if graphql {
                let documents = documents[at].iter();
                found.extend(documents.map(|(name, start, _)| (at, *name, *start)));
                continue;
            }
            let words = said[at].get_or_insert_with(|| words(body));
            let mut places: BTreeMap<Place, BTreeSet<&str>> = BTreeMap::new();
            for (place, word, _) in words.iter().filter(|(_, word, _)| known(word)) {
                places.entry(*place).or_default().insert(word);
            }
            // One known word can stand anywhere by chance, and so can two plain ones where many
            // others stand: `t("save")` and `t("close")` give the labels of buttons.
            places.retain(|place, known| {
                let plain = |word: &str| marks(word).is_empty();
                let beside = words
                    .iter()
                    .filter(|(at, word, _)| at == place && plain(word));
                let beside: BTreeSet<&str> = beside.map(|(_, word, _)| *word).collect();
                let of_these = known.len() > 2 || 2 * known.len() >= beside.len();
                known.len() > 1 && (of_these || !known.iter().all(|word| plain(word)))
            });
            for &mut (place, word, start) in words {
                let alike =
                    |known: &BTreeSet<&str>| known.iter().any(|known| marks(known) == marks(word));
                if places.get(&place).is_some_and(alike) {
                    found.push((at, word, start));
                }
            }
        }
        let mut met: BTreeSet<&str> = BTreeSet::new();
        for (at, name, start) in found {
            if known(name) || met.len() >= NAMED || met.contains(name) {
                continue;
            }
            let (script, body) = scripts[at];
            let source = read.entry(at).or_insert_with(|| Source::new(script, body));
            if source.commented(start) {
                continue;
            }
            met.insert(name);
            out.push(SourceEndpoint {
                method: method_of(name).to_owned(),
                url: format!("{url} {name}"),
                script: script.to_owned(),
                line: body[..start].matches('\n').count() + 1,
                at: Some(start),
                ..SourceEndpoint::default()
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(address: &str, called: &[&str], scripts: &[&str]) -> Vec<String> {
        let scripts: Vec<(&str, &str)> = scripts.iter().map(|body| ("/a.js", *body)).collect();
        let names = called.iter().map(|name| (*name).to_owned()).collect();
        let rows = named_operations(&scripts, &[(address.to_owned(), names)]);
        rows.into_iter()
            .map(|row| format!("{} {} {}", row.method, row.url, row.line))
            .collect()
    }

    #[test]
    fn a_document_that_no_page_sent_is_an_operation() {
        let scripts = [
            "const a=`query Orders($n: Int, $f: F = {a: 1}) { orders { id } }`,\n\
             b=\"mutation CloseOrder($id: ID!) {\\n close(id: $id) }\";",
            r#"const c={kind:"Document",definitions:[{kind:"OperationDefinition",operation:"query",name:{kind:"Name",value:"Teams"},x:1}]};
               // query Old { old }"#,
        ];
        assert_eq!(
            named("POST https://a.test/q", &["Orders"], &scripts),
            [
                "POST https://a.test/q CloseOrder 2",
                "POST https://a.test/q Teams 1"
            ]
        );
        // Nobody knows where the documents of another site go.
        assert!(named("POST https://a.test/q", &["Else"], &scripts).is_empty());
    }

    #[test]
    fn an_operation_is_listed_once_with_the_method_of_its_kind() {
        let script = "`query Orders { a }` `query Teams { a }` `mutation Close { a }` `query Old { a }`\n\
            `subscription News { a }` `subscription Ticks { a }`";
        let set = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        let called = [
            ("GET https://a.test/q".to_owned(), set(&["News", "Teams"])),
            (
                "POST https://a.test/q".to_owned(),
                set(&["Orders", "Teams"]),
            ),
        ];
        let rows = named_operations(&[("/a.js", script)], &called).into_iter();
        let rows: Vec<String> = rows
            .map(|row| format!("{} {}", row.method, row.url))
            .collect();
        assert_eq!(
            rows,
            [
                "POST https://a.test/q Close",
                "POST https://a.test/q Old",
                "GET https://a.test/q Ticks"
            ]
        );
    }

    #[test]
    fn what_stands_where_a_called_operation_does_is_another_one() {
        let script = r#"ask("orders.list");ask("orders.close",{id:e});ask("teams.list");ask("click");
            t("orders.title");t("orders.list");go({op:"none"})"#;
        assert_eq!(
            named(
                "POST https://a.test/rpc",
                &["orders.list", "teams.list"],
                &[script]
            ),
            ["POST https://a.test/rpc orders.close 1"]
        );
        let script = r#"f("/ajax?action=list");f("/ajax?action=save_all&id="+e);b={action:"save"};c={action:'close'}"#;
        assert_eq!(
            named("GET https://a.test/ajax", &["list", "save"], &[script]),
            ["GET https://a.test/ajax close 1"]
        );
        // The labels of the page are no operations, also when two have the name of one.
        let script = r#"b={action:"save"};c={action:"list"};t("save");t("list");t("title");t("loading");t("more")"#;
        assert!(named("GET https://a.test/ajax", &["list", "save"], &[script]).is_empty());
        // One known word is chance.
        assert!(named("GET https://a.test/ajax", &["save"], &[script]).is_empty());
    }
}
