//! What a call that the pages made says about the others beside it in a script. A generated
//! client has its address in one place and the names of its methods in another, as the proxies
//! of ASP.NET AJAX for a web service: `this._invoke(this._get_path(), false, "GetOrders", {})`,
//! and Connect: `{name: "GetOrders", kind: 1}`. With one of them called, the others in the same
//! object are calls of the same address. A function that gets an address and no method sends all
//! of them with the same one, as a private method does that Babel or TypeScript wrote anew:
//! `helper(this, send).call(this, "/orders")`.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;

use crate::item_places::ItemPlaces;

use super::pages::opening;
use super::wrapped::before;
use super::{ID, Rows, SeenCall, SourceEndpoint, refill, span, spend, split_top, top};

/// How far back the call around an argument is looked for.
const BACK: usize = 400;
/// Objects around a name that are searched for others, from the inside.
const DEEP: usize = 4;
/// Names of a script that are read, and calls that are found.
const NAMES: usize = 20_000;
const CALLS: usize = 300;

/// What an object says of an element of a page. The names there are no calls.
const ELEMENT: [&str; 6] = ["class", "className", "for", "href", "role", "style"];
/// And these say it too, where no generated client has them.
const NAMING: [&str; 3] = ["id", "name", "type"];

/// The name of a method in quotes.
static NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"["'`]([A-Za-z][\w.]{2,63})["'`]"#).expect("constant pattern"));
static PATH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"["'`](/[A-Za-z][^"'`\s?#]*)"#).expect("constant pattern"));
static COMPUTED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$\{[^{}]*\}").expect("constant pattern"));

/// Where a text stands: the function that gets it and as which argument, or the key of an
/// object (`None`).
type Place<'a> = (&'a str, Option<usize>);

/// The name that ends right before the byte `end` of `body`.
fn name_before(body: &str, end: usize) -> Option<&str> {
    let name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '.');
    let text = body[..end].trim_end();
    let start = text.trim_end_matches(name).len();
    (start < text.len()).then(|| &text[start..])
}

/// The call around the byte `at` of `body`: where its bracket opens, its name and as which
/// argument the byte stands there.
pub(super) fn call_around(body: &str, at: usize) -> Option<(usize, &str, usize)> {
    let bytes = body.as_bytes();
    let (mut depth, mut argument) = (0_usize, 0);
    for i in (at.saturating_sub(BACK)..at).rev() {
        match bytes[i] {
            b')' | b']' | b'}' => depth += 1,
            b'(' if depth == 0 => {
                spend(at - i);
                return Some((i, name_before(body, i)?, argument));
            }
            b'(' | b'[' | b'{' if depth > 0 => depth -= 1,
            b'[' | b'{' | b';' if depth == 0 => return None,
            b',' if depth == 0 => argument += 1,
            _ => {}
        }
    }
    None
}

/// The [`Place`] of the text whose quote opens at the byte `at` of `body`.
fn place(body: &str, at: usize) -> Option<Place<'_>> {
    let head = body[..at].trim_end();
    if let Some(key) = head.strip_suffix(':') {
        let key = key.trim_end().trim_end_matches(['"', '\'']);
        return Some((name_before(body, key.len())?, None));
    }
    let (_, name, argument) = call_around(body, at)?;
    Some((name, Some(argument)))
}

/// What stands as text beside the text that opens at the byte `at` of `body`: in the other
/// arguments of its call, or in the other entries of its object, by their place there. A number
/// tells one entry of an object from another too.
fn beside(body: &str, at: usize) -> Vec<(String, String)> {
    let in_call = !body[..at].trim_end().ends_with(':');
    let open = match in_call {
        true => call_around(body, at).map(|(open, ..)| open),
        false => opening(body, at),
    };
    let Some(open) = open else {
        return Vec::new();
    };
    let rest = &body[open + 1..];
    let own = at - open - 1;
    let start = |part: &str| part.as_ptr() as usize - rest.as_ptr() as usize;
    let parts = split_top(span(rest), b',').into_iter().enumerate();
    let mut out = Vec::new();
    for (place, part) in parts {
        if (start(part)..start(part) + part.len().max(1)).contains(&own) {
            continue;
        }
        let entry = part.split_once(':').filter(|_| !in_call);
        let (key, value) = entry.map_or((place.to_string(), part), |(key, value)| {
            (key.trim().to_owned(), value.trim())
        });
        let text = value.starts_with(['"', '\'', '`']);
        let number = !in_call && value.bytes().all(|b| b.is_ascii_digit()) && !value.is_empty();
        if text || number {
            out.push((key, value.to_owned()));
        }
    }
    out
}

/// The end of the object that opens at the byte `open` of `body`.
fn closing(body: &str, open: usize) -> usize {
    open + 1 + top(&body[open + 1..], &[])
}

/// The method of the call to `url` that the script `body` writes without one: that of the
/// other paths that the same function gets, when the pages sent all of these with one method.
pub fn method_of(body: &str, url: &str, seen: &[SeenCall]) -> Option<String> {
    refill();
    let written: Vec<(String, Place)> = PATH
        .captures_iter(body)
        .filter_map(|found| {
            let path = COMPUTED.replace_all(&found[1], ID).into_owned();
            Some((path, place(body, found.get(0)?.start())?))
        })
        .collect();
    let of_url = written.iter().filter(|(path, _)| path == url);
    let places: BTreeSet<Place> = of_url.map(|(_, place)| *place).collect();
    let mut methods: BTreeSet<&str> = BTreeSet::new();
    for (path, _) in written.iter().filter(|(_, place)| places.contains(place)) {
        let sent = seen.iter().filter(|one| before(one.path, path).is_some());
        methods.extend(sent.map(|one| one.method));
    }
    let only = methods.first().filter(|_| methods.len() == 1);
    only.map(|method| (*method).to_owned())
}

/// The calls of a generated client that no page made: with `/x/Orders.svc/GetOrders` in the
/// traffic and `"GetOrders"` in a script, the names that stand in the same place in the same
/// object. An address without a dot or a capital in it is that of a plain API, whose words
/// stand everywhere: there another part of it has to stand beside the name, and two known
/// names together. `open(id, "refund")` says nothing of `open(id, "show")`.
pub fn sister_calls(scripts: &[(&str, &str)], seen: &[SeenCall]) -> Vec<SourceEndpoint> {
    refill();
    let mut out = Rows::new(CALLS);
    // The address and the name of each call. The code of an item in it is no name of a service, and
    // the calls for two items are one.
    let mut places = ItemPlaces::default();
    seen.iter().for_each(|one| {
        places.learn(one.path);
    });
    let paths: Vec<String> = seen
        .iter()
        .map(|one| places.fold(one.path).unwrap_or_else(|| one.path.to_owned()))
        .collect();
    let mut met: BTreeSet<(&str, &str, &str)> = BTreeSet::new();
    let named: Vec<(&SeenCall, &str, &str)> = seen
        .iter()
        .zip(&paths)
        .filter(|(one, path)| met.insert((one.origin, one.method, path.as_str())))
        .filter_map(|(one, path)| {
            let (base, name) = path.rsplit_once('/')?;
            (!base.is_empty()).then_some((one, base, name))
        })
        .collect();
    for (script, body) in scripts {
        let names = NAME.captures_iter(body).filter_map(|found| found.get(1));
        let names: Vec<(&str, usize)> = names
            .take(NAMES)
            .map(|name| (name.as_str(), name.start()))
            .collect();
        for (one, base, name) in &named {
            let called: BTreeSet<&str> = named
                .iter()
                .filter(|(other, at, _)| at == base && other.origin == one.origin)
                .map(|(_, _, name)| *name)
                .collect();
            let last = base.rsplit('/').next().unwrap_or_default();
            let of_client = last.contains(|c: char| c == '.' || c.is_ascii_uppercase());
            for (_, start) in names.iter().filter(|(own, _)| own == name) {
                let Some(own) = place(body, start - 1) else {
                    continue;
                };
                let key = own.0.rsplit('.').next().unwrap_or(own.0);
                let of_element = ELEMENT.contains(&key) || !of_client && NAMING.contains(&key);
                if own.1.is_none() && of_element {
                    continue;
                }
                // The other parts of an address have to be the same: `url("orders", id, "pay")`
                // says nothing of `url("teams", id, "close")`.
                let parts = beside(body, start - 1);
                let of_address = parts.iter().any(|(_, text)| {
                    let text = text.trim_matches(['"', '\'', '`', '/']);
                    !text.is_empty() && base.split('/').any(|part| part == text)
                });
                if !of_client && !of_address {
                    continue;
                }
                let mut open = opening(body, *start);
                for _ in 0..DEEP {
                    let Some(from) = open else { break };
                    let end = closing(body, from);
                    let inside = names.iter().filter(|(_, at)| (from..end).contains(at));
                    let beside: Vec<&(&str, usize)> = inside
                        .filter(|(_, at)| place(body, at - 1) == Some(own))
                        .filter(|(_, at)| beside(body, at - 1) == parts)
                        .collect();
                    let known = beside.iter().filter(|(name, _)| called.contains(name));
                    let known: BTreeSet<&str> = known.map(|(name, _)| *name).collect();
                    open = opening(body, from);
                    if beside.iter().all(|(other, _)| other == name)
                        || !of_client && known.len() < 2
                    {
                        continue;
                    }
                    for (other, at) in beside {
                        let url = format!("{}{base}/{other}", one.origin);
                        if !called.contains(other) {
                            out.add(one.method, url, (*script, *body), *at);
                        }
                    }
                    break;
                }
            }
        }
    }
    out.rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen<'a>(calls: &[(&'a str, &'a str)]) -> Vec<SeenCall<'a>> {
        let calls = calls.iter();
        calls
            .map(|(method, path)| SeenCall {
                method,
                origin: "https://a.test",
                path,
            })
            .collect()
    }

    fn found(script: &str, calls: &[(&str, &str)]) -> Vec<String> {
        let rows = sister_calls(&[("https://a.test/a.js", script)], &seen(calls)).into_iter();
        rows.map(|row| format!("{} {}", row.method, row.url))
            .collect()
    }

    #[test]
    fn the_other_methods_of_a_generated_client_are_calls_of_its_address() {
        let client = r#"P=function(){};P.prototype={_path:function(){return this._p||"/x/Orders.svc"},
            Get:function(a,s){return this._invoke(this._path(),"GetOrders",false,{a:a},s)},
            Put:function(a,s){return this._invoke(this._path(),"Close",false,{a:a},s)}};
            Q.prototype={Get:function(a){return this._invoke(this._path(),"GetTeams",false,{a:a})}}"#;
        let calls = [("POST", "/x/Orders.svc/GetOrders")];
        assert_eq!(
            found(client, &calls),
            ["POST https://a.test/x/Orders.svc/Close"]
        );
        let client = r#"const S={typeName:"shop.v1.Orders",methods:{get:{name:"Get",I:a,kind:"Unary"},
            list:{name:"List",I:b,kind:"Unary"}}};const T={typeName:"shop.v1.Teams",methods:{add:{name:"Add",I:c}}}"#;
        assert_eq!(
            found(client, &[("POST", "/shop.v1.Orders/Get")]),
            ["POST https://a.test/shop.v1.Orders/List"]
        );
    }

    #[test]
    fn the_code_of_an_item_is_no_service_and_a_class_of_an_element_no_call() {
        let script = r#"f=e=>s("div",{class:"slots"},s("p",{class:"main"}),s("p",{class:"pair"}));
            g=e=>s("a",{name:"slots",type:"wide"},s("b",{name:"thin",type:"wide"}));
            q=e=>get("things",e,"slots");w=e=>get("things",e,"notes")"#;
        for calls in [
            &[("GET", "/v1/things/ab_38R6J6LXFK/slots")][..],
            &[
                ("GET", "/v1/things/ab_38R6J6LXFK/slots"),
                ("GET", "/v1/things/ab_UUJMSKL3VT/slots"),
            ],
        ] {
            let rows = found(script, calls);
            let wrong = ["main", "pair", "thin", "wide"];
            let is_wrong = |row: &&String| wrong.iter().any(|word| row.ends_with(word));
            assert_eq!(rows.iter().find(is_wrong), None, "{rows:?}");
        }
    }

    #[test]
    fn parts_of_two_addresses_are_never_put_together() {
        let script = r#"class C{a(i){return this.get(this.url("Shows",i,"seats"))}b(i){return this.get(this.url("Shows",i,"prices"))}
            c(i){return this.get(this.url("Orders",i,"refund"))}d(i){return this.get(this.url("Shows",i,"plan"))}}"#;
        let calls = [
            ("GET", "/X/Shows/:id/seats"),
            ("GET", "/X/Shows/:id/prices"),
        ];
        assert_eq!(
            found(script, &calls),
            ["GET https://a.test/X/Shows/:id/plan"]
        );
        let table =
            r#"T={a:{name:"GetOrder",of:0},b:{name:"ListOrders",of:0},c:{name:"DropTeam",of:1}}"#;
        let calls = [("POST", "/x.Orders/GetOrder")];
        assert_eq!(
            found(table, &calls),
            ["POST https://a.test/x.Orders/ListOrders"]
        );
    }

    #[test]
    fn words_beside_a_plain_path_are_no_calls() {
        let script = r#"const a={x(){t("orders")},y(){t("title")},z(){t("teams")}}"#;
        assert!(found(script, &[("GET", "/api/orders")]).is_empty());
        let two = [("GET", "/api/orders"), ("GET", "/api/teams")];
        assert!(found(script, &two).is_empty());
        let state =
            r#"const a={x(i){open(i,"refund")},y(i){open(i,"show")},z(i){open(i,"cancel")}}"#;
        let two = [
            ("POST", "/api/orders/:id/refund"),
            ("POST", "/api/orders/:id/cancel"),
        ];
        assert!(found(state, &two).is_empty());
        assert!(found(r#"const a="GetOrders""#, &[("GET", "/x/O.svc/GetOrders")]).is_empty());
    }

    #[test]
    fn a_path_without_a_method_has_that_of_the_others_of_its_function() {
        let script = "a(this,s).call(this,`/orders/${e}/parts`);h.call(this,'/orders');h.call(this,\"/teams\");
            h.call(this,`/orders/${e}/notes`);g('/orders/new')";
        let calls = seen(&[
            ("GET", "/v2/orders"),
            ("GET", "/v2/teams"),
            ("POST", "/v2/orders/new"),
        ]);
        let method = |url: &str| method_of(script, url, &calls);
        assert_eq!(method("/orders/{id}/notes").as_deref(), Some("GET"));
        assert_eq!(method("/orders/{id}/parts"), None);
        let calls = seen(&[("GET", "/v2/orders"), ("POST", "/v2/teams")]);
        assert_eq!(method_of(script, "/orders/{id}/notes", &calls), None);
    }
}
