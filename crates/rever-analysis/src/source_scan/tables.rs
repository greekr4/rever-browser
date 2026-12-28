//! Tables that a script makes its addresses from: a line for each method with its name, the
//! place of its service in a list and what it takes, as generated clients have them:
//! `[["GetOrder",0,[..]],["ListTeams",1,[..]]]` and `{GetOrder:{service:0}}`. The calls that
//! were made show which part of a line stands in the address. The other lines are calls too.
//! Such lines can stand alone, each in its own place or file, as Relay writes the queries it
//! keeps on the server and the web application of X has its calls: `{queryId: "k3J..",
//! operationName: "GetOrder", operationType: "query"}` for `/graphql/${e.queryId}/${e.operationName}`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;

use super::{Rows, SeenCall, SourceEndpoint, UNKNOWN_METHOD, refill, spend, split_top, top};

/// How far back the start of a line and of a table is looked for.
const LINE: usize = 4_000;
const TABLE: usize = 400_000;
/// Lines of a table that are read, lists of names of a script, and calls that are found.
const LINES: usize = 3_000;
const LISTS: usize = 2_000;
const KEYS: usize = 8;
const CALLS: usize = 500;

/// `["shop.Orders","shop.Teams"]`.
static LIST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\[\s*(?:["'`][\w./-]{1,80}["'`]\s*,?\s*)+\]"#).expect("constant pattern")
});
static WORD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"["'`]([\w./-]{1,80})["'`]"#).expect("constant pattern"));

/// Where the bracket that holds the byte `at` of `body` opens: that of an array or an object.
fn holder(body: &str, at: usize, far: usize) -> Option<usize> {
    let from = at.saturating_sub(far);
    let mut depth = 0_usize;
    let back = body.as_bytes()[from..at].iter().rposition(|byte| {
        match byte {
            b')' | b']' | b'}' => depth += 1,
            b'[' | b'{' if depth == 0 => return true,
            b'(' | b'[' | b'{' => depth = depth.saturating_sub(1),
            _ => {}
        }
        false
    });
    let found = back.map(|back| from + back);
    spend(at - found.unwrap_or(from)).then_some(found?)
}

/// The parts of a line by their place: `0`, `1` of an array and the keys of an object. What
/// stands before a line that is the value of a key is the part `:`.
fn parts(line: &str) -> BTreeMap<String, String> {
    let bare = |text: &str| text.trim().trim_matches(['"', '\'', '`']).to_owned();
    let mut out = BTreeMap::new();
    let (key, line) = match line.find(['[', '{']) {
        Some(open) => line.split_at(open),
        None => return out,
    };
    if let Some(key) = key.trim().strip_suffix(':') {
        out.insert(":".to_owned(), bare(key));
    }
    for (at, part) in split_top(&line[1..], b',').into_iter().enumerate() {
        let entry = part.split_once(':').filter(|_| line.starts_with('{'));
        let (name, value) =
            entry.map_or((at.to_string(), part), |(name, value)| (bare(name), value));
        out.insert(name, bare(value));
    }
    out
}

/// One line of a table: where it stands and its parts.
struct Line<'a> {
    script: &'a str,
    body: &'a str,
    start: usize,
    parts: BTreeMap<String, String>,
}

/// The text of the array or the object that opens at `open`, without its last bracket.
fn inside(body: &str, open: usize) -> &str {
    &body[open..open + 1 + top(&body[open + 1..], &[])]
}

/// The lines of the table that opens at `open`.
fn lines<'a>(script: &'a str, body: &'a str, open: usize) -> Vec<Line<'a>> {
    let pieces = split_top(&inside(body, open)[1..], b',').into_iter();
    pieces
        .take(LINES)
        .map(|line| Line {
            script,
            body,
            // Each piece is a part of the script itself.
            start: line.as_ptr() as usize - body.as_ptr() as usize,
            parts: parts(line),
        })
        .collect()
}

/// The objects of all `scripts` that have a text at `key`.
fn objects<'a>(scripts: &[(&'a str, &'a str)], key: &str) -> Vec<Line<'a>> {
    let key = regex::escape(key);
    let Ok(named) = Regex::new(&format!(r#"["']?\b{key}["']?\s*:\s*["'`][\w.-]+["'`]"#)) else {
        return Vec::new();
    };
    let all = scripts.iter().flat_map(|&(script, body)| {
        let places: Vec<usize> = named.find_iter(body).map(|found| found.start()).collect();
        places.into_iter().filter_map(move |start| {
            let open = holder(body, start, LINE).filter(|open| body[*open..].starts_with('{'))?;
            let parts = parts(inside(body, open));
            Some(Line {
                script,
                body,
                start,
                parts,
            })
        })
    });
    all.take(LINES).collect()
}

/// A call that was seen, what stands before the last part of its address, and that part.
type Named<'a> = (&'a SeenCall<'a>, &'a str, &'a str);

/// The calls that the tables of `scripts` name and no page made. Two lines of a table have to
/// be calls that were `seen`, with one way to put their addresses together.
pub fn table_calls(scripts: &[(&str, &str)], seen: &[SeenCall]) -> Vec<SourceEndpoint> {
    refill();
    let mut out = Rows::new(CALLS);
    let named: Vec<Named> = seen
        .iter()
        .filter_map(|one| {
            let (base, name) = one.path.rsplit_once('/')?;
            (name.len() > 2 && !name.starts_with(':')).then_some((one, base, name))
        })
        .collect();
    // The keys at which objects have the name of a call.
    let mut keys: BTreeSet<String> = BTreeSet::new();
    for (script, body) in scripts {
        // The tables that hold the name of a call that was seen.
        let mut opens: BTreeSet<usize> = BTreeSet::new();
        for (_, _, name) in &named {
            for (at, _) in body.match_indices(name).take(20) {
                let around = |c: char| c.is_alphanumeric() || c == '_';
                let whole =
                    !body[..at].ends_with(around) && !body[at + name.len()..].starts_with(around);
                // Its line, or the table itself where the name is a key of it.
                let line = holder(body, at, LINE).filter(|_| whole);
                opens.extend(line);
                opens.extend(line.and_then(|line| holder(body, line, TABLE)));
                if let Some(line) = line.filter(|line| body[*line..].starts_with('{')) {
                    let of_name = parts(inside(body, line)).into_iter();
                    let of_name = of_name.filter(|(_, value)| value == name);
                    keys.extend(of_name.map(|(key, _)| key));
                }
            }
        }
        let lists: Vec<Vec<&str>> = LIST
            .find_iter(body)
            .take(LISTS)
            .map(|list| {
                let words = WORD.captures_iter(list.as_str());
                words
                    .filter_map(|word| word.get(1))
                    .map(|word| word.as_str())
                    .collect()
            })
            .collect();
        for open in opens {
            let lines = lines(script, body, open);
            add_calls(&lines, &named, &lists, true, &mut out);
        }
    }
    for key in keys.iter().take(KEYS) {
        add_calls(&objects(scripts, key), &named, &[], false, &mut out);
    }
    out.rows
}

/// `["orders","open"]` and `["/api/orders","open"]`: two texts beside each other.
static PAIR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"[\[(,]\s*["'`]/?([\w-][\w/-]{0,59})["'`]\s*,\s*["'`]([\w-]{2,60})["'`]"#)
        .expect("constant pattern")
});

/// How `name` is written: `open` is `a`, `GetOrder` is `AaAa`.
fn look(name: &str) -> String {
    let kind = |c: char| match c {
        _ if c.is_ascii_uppercase() => 'A',
        _ if c.is_ascii_lowercase() => 'a',
        _ if c.is_ascii_digit() => '9',
        _ => c,
    };
    let mut look: Vec<char> = name.chars().map(kind).collect();
    look.dedup();
    look.into_iter().collect()
}

/// What two calls that were made say about a pair: what stands before its first text in the
/// address, what stands behind the second one, the first texts and how the second ones look.
#[derive(Default)]
struct Pair<'a> {
    calls: BTreeSet<&'a str>,
    methods: BTreeSet<&'a str>,
    folders: BTreeSet<&'a str>,
    looks: BTreeSet<String>,
}

/// The calls that `scripts` name as a pair and no page made. So the keys of TanStack Query are
/// written where the default query function of an application joins them:
/// `queryFn: ({queryKey}) => get(`/api/${queryKey.join("/")}`)` with
/// `{open: ["orders", "open"], late: ["orders", "late"]}`. Two different ones that were `seen`
/// have to stand there, and another one has a first text of theirs.
pub fn pair_calls(scripts: &[(&str, &str)], seen: &[SeenCall]) -> Vec<SourceEndpoint> {
    refill();
    // The first texts by the second one.
    let mut said: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (_, body) in scripts {
        for pair in PAIR.captures_iter(body).take(LINES * 4) {
            if let (Some(folder), Some(name)) = (pair.get(1), pair.get(2)) {
                said.entry(name.as_str())
                    .or_default()
                    .insert(folder.as_str());
            }
        }
    }
    let mut pairs: BTreeMap<(&str, &str, &str), Pair> = BTreeMap::new();
    for one in seen {
        let Some((folders, last)) = one.path.rsplit_once('/') else {
            continue;
        };
        let (name, ending) = last.split_at(last.find('.').unwrap_or(last.len()));
        for folder in said.get(name).into_iter().flatten().copied() {
            let before = folders.strip_suffix(folder);
            let Some(before) = before.filter(|before| before.ends_with('/')) else {
                continue;
            };
            let pair = pairs.entry((one.origin, before, ending)).or_default();
            pair.calls.insert(one.path);
            pair.methods.insert(one.method);
            pair.folders.insert(folder);
            pair.looks.insert(look(name));
        }
    }
    pairs.retain(|_, pair| pair.calls.len() > 1);
    let mut out = Rows::new(CALLS);
    for ((origin, before, ending), pair) in &pairs {
        let mut methods = pair.methods.iter();
        let method = match (methods.next(), methods.next()) {
            (Some(method), None) => method,
            _ => UNKNOWN_METHOD,
        };
        for (script, body) in scripts {
            for found in PAIR.captures_iter(body).take(LINES * 4) {
                let (folder, name) = (&found[1], &found[2]);
                let like = pair.folders.contains(folder) && pair.looks.contains(&look(name));
                let path = format!("{before}{folder}/{name}{ending}");
                let url = format!("{origin}{path}");
                if like && !seen.iter().any(|one| one.path == path) && !out.has(&url) {
                    let at = found.get(1).map_or(0, |folder| folder.start());
                    out.add(method, url, (*script, *body), at);
                }
            }
        }
    }
    out.rows
}

/// Add to `out` what the `lines` name and none of the calls `named` is. `table`: they stand in
/// one, so that a line with nothing but a name says enough.
fn add_calls<'a>(
    lines: &[Line<'a>],
    named: &[Named],
    lists: &[Vec<&str>],
    table: bool,
    out: &mut Rows<'a>,
) {
    // The part with the name, and the calls it explains by the number of the line.
    let mut by_part: BTreeMap<&str, Vec<(usize, &SeenCall, &str)>> = BTreeMap::new();
    for (at, line) in lines.iter().enumerate() {
        for (part, value) in &line.parts {
            let calls = named.iter().filter(|(_, _, name)| name == value);
            let calls = calls.map(|(one, base, _)| (at, *one, *base));
            by_part.entry(part).or_default().extend(calls);
        }
    }
    let hits = |(_, calls): &(&&str, &Vec<(usize, &SeenCall, &str)>)| {
        let of_lines: BTreeSet<usize> = calls.iter().map(|(at, ..)| *at).collect();
        of_lines.len()
    };
    let Some((name_part, calls)) = by_part.iter().max_by_key(hits) else {
        return;
    };
    if hits(&(name_part, calls)) < 2 {
        return;
    }
    let Some((service, base_of)) = way(lines, name_part, calls, lists) else {
        return;
    };
    if !table && service.is_none() {
        return;
    }
    // A menu and the words of a language have lines by plain names too.
    let is_method =
        |name: &str| name.contains(|c: char| c.is_ascii_uppercase() || matches!(c, '.' | '_'));
    let named_so = |(at, ..): &(usize, &SeenCall, &str)| {
        let name = lines[*at].parts.get(*name_part);
        name.is_some_and(|name| is_method(name))
    };
    let origin = calls[0].1.origin;
    if !calls.iter().all(named_so) || calls.iter().any(|(_, one, _)| one.origin != origin) {
        return;
    }
    for (at, line) in lines.iter().enumerate() {
        let (Some(name), Some(base)) = (line.parts.get(*name_part), base_of(at)) else {
            continue;
        };
        let word = |c: char| c.is_ascii_alphanumeric() || "_-.".contains(c);
        let path = format!("{base}/{name}");
        let known = named.iter().any(|(one, ..)| one.path == path);
        let url = format!("{origin}{path}");
        if known || !is_method(name) || !name.chars().all(word) || out.has(&url) {
            continue;
        }
        let method = method_of(lines, at, calls, [Some(*name_part), service]);
        out.add(&method, url, (line.script, line.body), line.start);
    }
}

/// The method of the line `at` by the `calls` that were made: that of those that say the same in
/// the part that tells their kinds apart. Unknown when none of them does. `parts`: those that
/// make the address.
fn method_of(
    lines: &[Line],
    at: usize,
    calls: &[(usize, &SeenCall, &str)],
    parts: [Option<&str>; 2],
) -> String {
    let methods: BTreeSet<&str> = calls.iter().map(|(_, one, _)| one.method).collect();
    let word = |value: &&String| {
        let letter = value.starts_with(|c: char| c.is_ascii_alphabetic());
        letter
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    };
    let names: BTreeSet<&String> = calls
        .iter()
        .flat_map(|(at, ..)| lines[*at].parts.keys())
        .filter(|name| !parts.contains(&Some(name.as_str())))
        .collect();
    let mut fitting = methods.clone();
    for name in names {
        let mut by_value: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for (at, one, _) in calls {
            if let Some(value) = lines[*at].parts.get(name).filter(word) {
                by_value.entry(value).or_default().insert(one.method);
            }
        }
        // A part with another text in each line is no kind.
        let kinds = !by_value.is_empty()
            && by_value.len() < calls.len()
            && by_value.values().all(|of| of.len() == 1);
        if !kinds {
            continue;
        }
        let own = lines[at].parts.get(name);
        let Some(of_kind) = own.and_then(|value| by_value.get(value.as_str())) else {
            return UNKNOWN_METHOD.to_owned();
        };
        if methods.len() > 1 && by_value.len() > 1 {
            fitting = of_kind.clone();
        }
    }
    let only = fitting.first().filter(|_| fitting.len() == 1);
    only.copied().unwrap_or(UNKNOWN_METHOD).to_owned()
}

/// What stands before the name of a line in the address.
type Base<'a> = Box<dyn Fn(usize) -> Option<String> + 'a>;

/// How the lines say what stands before the name in an address, by the `calls` that were made:
/// it is the same for all, or one part of a line says it, by itself or as the place in one of
/// the `lists`. That part comes with it.
fn way<'a>(
    lines: &'a [Line<'a>],
    name_part: &'a str,
    calls: &'a [(usize, &SeenCall, &str)],
    lists: &'a [Vec<&str>],
) -> Option<(Option<&'a str>, Base<'a>)> {
    let places: BTreeSet<&String> = calls
        .iter()
        .flat_map(|(at, ..)| lines[*at].parts.keys())
        .collect();
    for part in places {
        let value = move |at: usize| lines[at].parts.get(part);
        // What a line's own text gives for the service.
        let texts: Vec<Option<&Vec<&str>>> = std::iter::once(None)
            .chain(lists.iter().map(Some))
            .collect();
        for list in texts {
            let service = move |at: usize| -> Option<&str> {
                let value = value(at)?;
                match list {
                    Some(list) => list.get(value.parse::<usize>().ok()?).copied(),
                    None => Some(value.as_str()),
                }
            };
            // Each address ends in the service of its line, behind the same start.
            let starts: Option<BTreeSet<&str>> = calls
                .iter()
                .map(|(at, _, base)| {
                    let service = service(*at).filter(|service| service.len() > 1)?;
                    base.strip_suffix(service)
                })
                .collect();
            if let Some(starts) = starts.filter(|starts| starts.len() == 1) {
                let start = *starts.first()?;
                if start.ends_with(['/', '.']) {
                    let base = move |at| Some(format!("{start}{}", service(at)?));
                    return Some((Some(part.as_str()), Box::new(base)));
                }
            }
        }
    }
    let bases: BTreeSet<&str> = calls.iter().map(|(.., base)| *base).collect();
    let only = *bases.first().filter(|_| bases.len() == 1)?;
    // Nothing explains the address, so a line has to say in all its other parts what one of
    // those says that were called: a number that none of them has can be another service.
    let short = |value: &&String| value.len() < 40 && !value.contains(['[', '{', '(']);
    let mut said: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (at, ..) in calls {
        for (part, value) in lines[*at].parts.iter().filter(|(_, value)| short(value)) {
            said.entry(part).or_default().insert(value);
        }
    }
    let base = move |at: usize| {
        let differs = |(part, value): (&String, &String)| {
            let known = said.get(part.as_str());
            *part != name_part
                && short(&value)
                && known.is_none_or(|known| !known.contains(&**value))
        };
        (!lines[at].parts.iter().any(differs)).then(|| only.to_owned())
    };
    Some((None, Box::new(base)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(script: &str, calls: &[&str]) -> Vec<String> {
        let seen: Vec<SeenCall> = calls
            .iter()
            .map(|path| SeenCall {
                method: "POST",
                origin: "https://a.test",
                path,
            })
            .collect();
        let rows = table_calls(&[("https://a.test/w.js", script)], &seen).into_iter();
        rows.map(|row| format!("{} {}", row.method, row.url))
            .collect()
    }

    #[test]
    fn the_lines_of_a_table_with_the_place_of_their_service_are_calls() {
        let script = r#"const S=["Orders","Teams","Files"],T=[["GetOrder",0,["id"]],["ListOrders",0,[]],
            ["ListTeams",1,["page"]],["DropTeam",1,["id"]],["GetFile",2,["id"]]];
            const go=(m,b)=>post("/shop.v1."+S[m[1]]+"/"+m[0],b)"#;
        assert_eq!(
            found(
                script,
                &["/shop.v1.Orders/ListOrders", "/shop.v1.Teams/ListTeams"]
            ),
            [
                "POST https://a.test/shop.v1.Orders/GetOrder",
                "POST https://a.test/shop.v1.Teams/DropTeam",
                "POST https://a.test/shop.v1.Files/GetFile"
            ]
        );
    }

    #[test]
    fn a_table_by_name_and_one_that_says_its_service_are_read_too() {
        let script = r#"M={GetOrder:{kind:1},"ListOrders":{kind:2},Close:{kind:1},kinds:{}};"#;
        assert_eq!(
            found(script, &["/rpc/GetOrder", "/rpc/ListOrders"]),
            ["POST https://a.test/rpc/Close"]
        );
        let script =
            r#"M=[{n:"GetOrder",s:"Orders"},{n:"GetTeam",s:"Teams"},{n:"Close",s:"Teams"}]"#;
        assert_eq!(
            found(script, &["/x/Orders/GetOrder", "/x/Teams/GetTeam"]),
            ["POST https://a.test/x/Teams/Close"]
        );
    }

    #[test]
    fn a_line_of_another_service_is_left_out_when_no_list_names_it() {
        let script = r#"T=[["GetOrder",0,["id"]],["ListOrders",0,[]],["CloseOrder",0,["id"]],["DropTeam",1,["id"]]]"#;
        assert_eq!(
            found(script, &["/x.Orders/GetOrder", "/x.Orders/ListOrders"]),
            ["POST https://a.test/x.Orders/CloseOrder"]
        );
    }

    #[test]
    fn the_keys_of_queries_are_the_parts_of_an_address() {
        let call = |path| SeenCall {
            method: "GET",
            origin: "https://a.test",
            path,
        };
        let found = |scripts: &[(&str, &str)], paths: &[&'static str]| -> Vec<String> {
            let seen: Vec<SeenCall> = paths.iter().map(|path| call(path)).collect();
            let rows = pair_calls(scripts, &seen).into_iter();
            rows.map(|row| format!("{} {}", row.method, row.url))
                .collect()
        };
        let main = r#"const c=new QueryClient({defaultOptions:{queries:{queryFn:({queryKey:k})=>get(`/api/${k.join("/")}`)}}});
            const keys={all:["orders","all"],open:["orders","open"]};on(["click","save"])"#;
        let page = r#"useQuery({queryKey:["orders","late"]});useQuery({queryKey:["title","teams"]});
            // useQuery({queryKey:["orders","old"]})"#;
        let scripts = [("https://a.test/a.js", main), ("https://a.test/b.js", page)];
        let paths = ["/api/orders/all", "/api/orders/open"];
        assert_eq!(
            found(&scripts, &paths),
            ["GET https://a.test/api/orders/late"]
        );
        assert!(found(&scripts, &paths[..1]).is_empty());
        // The first text can have the beginning of the address in it.
        let script = r#"useQuery({queryKey:["/api/orders","all"]});useQuery({queryKey:["/api/orders","open"]});
            useQuery({queryKey:["/api/orders","late"]});useQuery({queryKey:["/api/orders",id]})"#;
        assert_eq!(
            found(&[("https://a.test/a.js", script)], &paths),
            ["GET https://a.test/api/orders/late"]
        );
    }

    #[test]
    fn one_line_that_was_called_is_chance() {
        let script = r#"M=[["GetOrder",0],["GetTeam",0]];L=["orders","teams","title"]"#;
        assert!(found(script, &["/x/GetOrder"]).is_empty());
        assert!(found(script, &["/api/orders", "/api/teams"]).is_empty());
        let menu = r#"M={orders:{at:1},teams:{at:2},Help:{at:3}}"#;
        assert!(found(menu, &["/api/orders", "/api/teams"]).is_empty());
    }

    #[test]
    fn every_object_of_the_form_of_the_called_ones_is_a_call() {
        let main = r#"1:e=>{e.exports={queryId:"k1Aa",operationName:"Orders",operationType:"query",metadata:{features:["a"]}}},
            2:e=>{e.exports={queryId:"k2Bb",operationName:"CloseOrder",operationType:"mutation",metadata:{features:[]}}},
            3:e=>{e.exports={queryId:"k3Cc",operationName:"Teams",operationType:"query",metadata:{features:["a","b"]}}},
            4:e=>{go=e=>send(`/x/${e.queryId}/${e.operationName}`)}"#;
        let piece = r#"5:e=>{e.exports={queryId:"k4Dd",operationName:"DropTeam",operationType:"mutation",metadata:{features:["c"]}}},
            6:e=>{e.exports={queryId:"k5Ee",operationName:"Ticks",operationType:"subscription",metadata:{features:[]}}},
            7:e=>{e.exports={operationName:"Menu",operationType:"query"}};
            // {queryId:"k6Ff",operationName:"Old",operationType:"query"}"#;
        let scripts = [
            ("https://a.test/a.js", main),
            ("https://a.test/b.js", piece),
        ];
        let call = |method: &'static str, path: &'static str| SeenCall {
            method,
            origin: "https://a.test",
            path,
        };
        let seen = [
            call("GET", "/x/k1Aa/Orders"),
            call("POST", "/x/k2Bb/CloseOrder"),
            call("GET", "/x/k3Cc/Teams"),
        ];
        let rows = table_calls(&scripts, &seen).into_iter();
        let rows: Vec<String> = rows
            .map(|row| format!("{} {}", row.method, row.url))
            .collect();
        assert_eq!(
            rows,
            [
                "POST https://a.test/x/k4Dd/DropTeam",
                "? https://a.test/x/k5Ee/Ticks"
            ]
        );
        // One that was called is chance.
        assert!(table_calls(&scripts, &seen[..1]).is_empty());
    }
}
