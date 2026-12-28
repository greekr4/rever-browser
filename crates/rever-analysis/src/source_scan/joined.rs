//! Addresses that a script puts together with a small helper: `url("things", id, "part")` with
//! `url(...parts) { return ["", PREFIX, version, ...parts].join("/") }`. No text in the script
//! is an address. The calls that were made show what the helper puts before its arguments, and
//! every other call of it is then an address too.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;

use super::sisters::call_around;
use super::wrapped::{before, start};
use super::{
    ID, Rows, SeenCall, SourceEndpoint, UNKNOWN_METHOD, named_methods, refill, span, split_top,
};

/// Calls of helpers that are read, and addresses that are found.
const USES: usize = 20_000;
const CALLS: usize = 500;

/// `url("things"`, `this.url("things"`.
static HELPER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?:([A-Za-z_$][\w$]*)\.)?([A-Za-z_$][\w$]*)\(\s*["'`]/?[A-Za-z][\w./-]*["'`]\s*[,)]"#,
    )
    .expect("constant pattern")
});
/// `old = new Api("v1")`.
static MADE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"([A-Za-z_$][\w$]*)\s*[=:]\s*new\s+([A-Za-z_$][\w$.]*)\(")
        .expect("constant pattern")
});
static PART: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^["'`]/?([\w./-]*)["'`]$"#).expect("constant pattern"));

/// `"GET", [` and `], "GET"`: a list of parts beside a method.
static LISTED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"["'`](GET|POST|PUT|PATCH|DELETE)["'`]\s*,\s*\["#).expect("constant pattern")
});
/// `n = {thing: "things", order: "orders"}`.
static WORDS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"([A-Za-z_$][\w$]*)\s*=\s*(?:Object\.freeze\(\s*)?\{").expect("constant pattern")
});
/// What the helper of such lists is called here: no function has that name.
const LISTS: &str = "[]";

/// The words that the tables of `body` have, each by the name of its table and its own:
/// `n.thing`.
fn words_of(body: &str) -> BTreeMap<String, &str> {
    let mut words = BTreeMap::new();
    for found in WORDS.captures_iter(body).take(USES) {
        let (Some(all), Some(name)) = (found.get(0), found.get(1)) else {
            continue;
        };
        for entry in split_top(span(&body[all.end()..]), b',') {
            let Some((key, value)) = entry.split_once(':') else {
                break;
            };
            let key = key.trim().trim_matches(['"', '\'']);
            if let Some(word) = PART.captures(value.trim()).and_then(|part| part.get(1)) {
                words.insert(format!("{}.{key}", name.as_str()), word.as_str());
            }
        }
    }
    words
}

/// One call of a helper.
struct Use<'a> {
    at: usize,
    /// Whose function it is. None for a plain function.
    owner: Option<&'a str>,
    /// `/things/{id}/part`.
    path: String,
}

/// The path that the arguments `args` make. `None` for a call that joins no address.
fn joined(args: &[&str], words: &BTreeMap<String, &str>) -> Option<String> {
    let mut path = String::new();
    for arg in args {
        if arg.starts_with("...") || arg.starts_with(['{', '[']) || arg.is_empty() {
            return None;
        }
        let part = PART.captures(arg).map(|part| part[1].to_owned());
        let part = part.or_else(|| words.get(*arg).map(|word| (*word).to_owned()));
        path.push('/');
        path.push_str(part.as_deref().unwrap_or(ID).trim_matches('/'));
    }
    (path.len() > 1).then_some(path)
}

/// The method that the call around the helper names, by its own name, by one of its arguments
/// or by its options.
fn method_around(body: &str, at: usize) -> Option<String> {
    const VERBS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];
    let (open, name, _) = call_around(body, at)?;
    let args = split_top(span(&body[open + 1..]), b',');
    let quoted = |arg: &&str| {
        let word = arg.trim_matches(['"', '\'', '`']).to_ascii_uppercase();
        (word.len() + 2 == arg.len() && VERBS.contains(&word.as_str())).then_some(word)
    };
    let by_argument = args.iter().find_map(quoted);
    let by_name = || {
        let own = name.rsplit('.').next().unwrap_or(name).to_ascii_uppercase();
        let own = if own == "DEL" {
            "DELETE".to_owned()
        } else {
            own
        };
        VERBS.contains(&own.as_str()).then_some(own)
    };
    let by_options = || {
        let (named, _) = named_methods(args.get(1..)?, "");
        named?.into_iter().next()
    };
    by_argument.or_else(by_name).or_else(by_options)
}

/// The calls of the helpers of `scripts` that no page made. Two addresses that were seen, one
/// of them with two parts of the helper or more, have to say what stands before the parts.
pub fn joined_calls(scripts: &[(&str, &str)], seen: &[SeenCall]) -> Vec<SourceEndpoint> {
    refill();
    let mut out = Rows::new(CALLS);
    for (script, body) in scripts {
        let mut helpers: BTreeMap<&str, Vec<Use>> = BTreeMap::new();
        // The numbers and the texts that each instance of a class was made with.
        let made: BTreeMap<&str, (&str, Vec<&str>)> = MADE
            .captures_iter(body)
            .filter_map(|found| {
                let (all, name, class) = (found.get(0)?, found.get(1)?, found.get(2)?);
                let given = split_top(span(&body[all.end()..]), b',');
                Some((name.as_str(), (class.as_str(), given)))
            })
            .collect();
        let words = words_of(body);
        for found in LISTED.captures_iter(body).take(USES) {
            let Some(all) = found.get(0) else {
                continue;
            };
            let parts = split_top(span(&body[all.end()..]), b',');
            // A list of data has no word in it that an address could begin with.
            let word = |part: &&str| PART.is_match(part) || words.contains_key(*part);
            if let Some(path) = joined(&parts, &words).filter(|_| parts.first().is_some_and(word)) {
                let (at, owner) = (all.start(), None);
                let one = Use { at, owner, path };
                helpers.entry(LISTS).or_default().push(one);
            }
        }
        for found in HELPER.captures_iter(body).take(USES) {
            let (Some(all), Some(name)) = (found.get(0), found.get(2)) else {
                continue;
            };
            let open = name.end();
            let args = split_top(span(&body[open + 1..]), b',');
            // A name right before it would make it the definition of the helper.
            let defined = body[..all.start()].trim_end().ends_with("function");
            if let Some(path) = joined(&args, &words).filter(|_| !defined) {
                let at = all.start();
                let owner = found.get(1).map(|owner| owner.as_str());
                let one = Use { at, owner, path };
                helpers.entry(name.as_str()).or_default().push(one);
            }
        }
        for (name, uses) in &helpers {
            let mut paths = uses.iter().map(|one| one.path.as_str());
            let Some((origin, prefix)) = start(&mut paths, 1, seen) else {
                continue;
            };
            let own_prefix = prefix;
            let there = |path: &str| {
                let there = seen.iter().filter(|one| one.origin == origin);
                there
                    .filter(|one| before(one.path, path) == Some(prefix))
                    .map(|one| one.method)
                    .collect::<BTreeSet<&str>>()
            };
            let known: BTreeSet<&str> = uses
                .iter()
                .map(|one| one.path.as_str())
                .filter(|path| !there(path).is_empty())
                .collect();
            let parts = |path: &&str| path.matches('/').count();
            let sure = known.len() > 1 && known.iter().any(|path| parts(path) > 1)
                || known.iter().any(|path| parts(path) > 2);
            if !sure || prefix.is_empty() {
                continue;
            }
            // Another function of a small script can have the same short name: `u("click")`.
            let short = name.len() < 3 && *name != LISTS;
            let first = |path: &str| path.split('/').nth(1).map(str::to_owned);
            let starts: BTreeSet<Option<String>> = known.iter().map(|path| first(path)).collect();
            let may =
                |one: &Use| one.owner.is_some() || !short || starts.contains(&first(&one.path));
            let known_owners: BTreeSet<Option<&str>> = uses
                .iter()
                .filter(|one| known.contains(one.path.as_str()))
                .map(|one| one.owner)
                .collect();
            // Another instance can put something else before the parts: `/v1` where the known
            // one has `/v3`. What both were made with says it, or nobody knows.
            let prefix_of = |owner: Option<&str>| -> Option<String> {
                if known_owners.contains(&owner) {
                    return Some(prefix.to_owned());
                }
                let (class, given) = made.get(owner?)?;
                known_owners.iter().flatten().find_map(|known| {
                    let (_, had) = made.get(known).filter(|(of, _)| of == class)?;
                    let bare = |text: &str| text.trim_matches(['"', '\'', '`']).to_owned();
                    let mut other = had.iter().zip(given).filter(|(a, b)| a != b);
                    let (had, given) = other.next().filter(|_| had.len() == given.len())?;
                    let (had, given) = (bare(had), bare(given));
                    let parts: Vec<String> = prefix
                        .split('/')
                        .map(|part| match part == had || part == format!("v{had}") {
                            true => part.replace(&had, &given),
                            false => part.to_owned(),
                        })
                        .collect();
                    let path = parts.join("/");
                    (path != prefix && other.next().is_none()).then_some(path)
                })
            };
            // What the function around the helper sent where nothing names a method.
            let around = |at: usize| call_around(body, at).map(|(_, name, at)| (name, at));
            let mut sends: BTreeMap<Option<(&str, usize)>, BTreeSet<&str>> = BTreeMap::new();
            for one in uses {
                if method_around(body, one.at).is_none() {
                    let methods = sends.entry(around(one.at)).or_default();
                    methods.extend(there(&one.path));
                }
            }
            for one in uses.iter().filter(|one| may(one)) {
                let Some(prefix) = prefix_of(one.owner) else {
                    continue;
                };
                let methods = match prefix == own_prefix {
                    true => there(&one.path),
                    false => BTreeSet::new(),
                };
                let by_others = || {
                    let sent = sends.get(&around(one.at))?;
                    let only = sent.first().filter(|_| sent.len() == 1);
                    only.map(|method| (*method).to_owned())
                };
                let named = method_around(body, one.at).or_else(by_others);
                let method = named.unwrap_or_else(|| UNKNOWN_METHOD.to_owned());
                let was_made = methods.contains(method.as_str())
                    || method == UNKNOWN_METHOD && !methods.is_empty();
                let url = format!("{origin}{prefix}{}", one.path);
                if !was_made {
                    out.add(&method, url, (*script, *body), one.at);
                }
            }
        }
    }
    out.rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(script: &str, calls: &[(&str, &str)]) -> Vec<String> {
        let seen: Vec<SeenCall> = calls
            .iter()
            .map(|(method, path)| SeenCall {
                method,
                origin: "https://a.test",
                path,
            })
            .collect();
        let rows = joined_calls(&[("https://a.test/a.js", script)], &seen).into_iter();
        rows.map(|row| format!("{} {}", row.method, row.url))
            .collect()
    }

    #[test]
    fn the_other_calls_of_a_helper_that_joins_an_address_are_known() {
        let script = r#"class C{url(...p){return["",P,"v3",...p].join("/")}
            list(){return this.read(this.url("things"))}one(i){return this.read(this.url("things",i,"parts"))}
            add(i,b){return this.write("POST",this.url("things",i,"parts"),b)}
            drop(i){return this.write("DELETE",this.url("things",i))}
            old(i){return fetch(this.url("things",i,"old"),{method:"PUT"})}
            any(){return this.read(this.url("teams"))}}
            t("things");t("title","small")"#;
        let calls = [("GET", "/x/v3/things"), ("GET", "/x/v3/things/:id/parts")];
        assert_eq!(
            found(script, &calls),
            [
                "POST https://a.test/x/v3/things/{id}/parts",
                "DELETE https://a.test/x/v3/things/{id}",
                "PUT https://a.test/x/v3/things/{id}/old",
                "GET https://a.test/x/v3/teams"
            ]
        );
    }

    #[test]
    fn a_list_beside_a_method_is_an_address_with_the_words_of_a_table() {
        let script = r#"const n={thing:"things",part:"parts",max:9};
            class Api{at(...p){return["",this.where.root,"v"+this.where.edition,...p].join("/")}
            send(m,p,o){return fetch(this.at(...p),{method:m,...o})}
            list(q){return this.send("GET",[n.thing],{query:q})}one(i){return this.send("GET",[n.thing,i])}
            add(i,b){return this.send("POST",[n.thing,i,n.part],{body:b})}
            drop(i,k){return this.send("DELETE",[n.thing,i,"parts",k])}
            all(){return this.send("GET",["teams"])}none(a){return this.send("GET",[a,1])}}"#;
        let calls = [("GET", "/x/v3/things"), ("GET", "/x/v3/things/:id")];
        assert_eq!(
            found(script, &calls),
            [
                "POST https://a.test/x/v3/things/{id}/parts",
                "DELETE https://a.test/x/v3/things/{id}/parts/{id}",
                "GET https://a.test/x/v3/teams"
            ]
        );
    }

    #[test]
    fn another_instance_of_the_helper_has_the_version_it_was_made_with() {
        let script = r#"const now=new Api("x",3),old=new Api("x",1);load(now.url("things",i,"parts"));
            load(now.url("things"));load(old.url("things",i,"notes"));load(who.url("things","all"))"#;
        let calls = [("GET", "/x/v3/things"), ("GET", "/x/v3/things/:id/parts")];
        assert_eq!(
            found(script, &calls),
            ["GET https://a.test/x/v1/things/{id}/notes"]
        );
    }

    #[test]
    fn another_function_with_the_same_short_name_makes_none() {
        let script = r#"function u(...p){return["",P,"v3",...p].join("/")}fetch(u("things",i,"parts"));
            fetch(u("things"));fetch(u("things","all"));(function(u){u("click");u("resize","passive")})(on)"#;
        let calls = [("GET", "/x/v3/things"), ("GET", "/x/v3/things/:id/parts")];
        let rows = found(script, &calls);
        assert!(
            rows.len() == 1 && rows[0].ends_with("/x/v3/things/all"),
            "{rows:?}"
        );
    }

    #[test]
    fn words_that_are_part_of_an_address_by_chance_make_none() {
        let script = r#"t("orders");t("teams");t("title");cls("btn",x)"#;
        let calls = [("GET", "/api/orders"), ("GET", "/api/teams")];
        assert!(found(script, &calls).is_empty());
    }
}
