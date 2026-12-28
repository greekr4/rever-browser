//! The calls that the markup of a page names: a form, and attributes that say what an element
//! sends where the server writes the pages (`hx-post`, `data-turbo-method`, `up-href`). They
//! stand there in plain text also in a `<template>`, in a `<noscript>` and in a part that no
//! page ever shows. Read without a model.

use std::collections::{BTreeMap, BTreeSet};

use super::{ID, SourceEndpoint};
use crate::endpoint_template::{fold_placeholders, is_counted, is_id, is_item_code};

/// The largest page that is read, and the most calls of a site.
const LARGEST: usize = 4 * 1024 * 1024;
const CALLS: usize = 1_000;

/// An opening tag: its name and its attributes in small letters, and where it ends.
struct Tag {
    name: String,
    attributes: Vec<(String, String)>,
    end: usize,
}

impl Tag {
    /// Read the tag that opens at `at`. `None` for a closing one, and for text.
    fn at(html: &str, at: usize) -> Option<Self> {
        let bytes = html.as_bytes();
        if !bytes.get(at + 1)?.is_ascii_alphabetic() {
            return None;
        }
        let word = |from: usize, ends: &dyn Fn(u8) -> bool| {
            // Behind the end where a quote stays open.
            let rest = bytes.get(from..).unwrap_or_default();
            let length = rest.iter().position(|b| ends(*b));
            length.map_or(bytes.len(), |length| from + length)
        };
        let space = |b: u8| b.is_ascii_whitespace();
        let mut i = word(at + 1, &|b| space(b) || matches!(b, b'>' | b'/'));
        let name = html.get(at + 1..i)?.to_ascii_lowercase();
        let mut attributes = Vec::new();
        loop {
            i = word(i, &|b| !space(b) && b != b'/');
            match bytes.get(i)? {
                b'>' => {
                    let end = i + 1;
                    return Some(Self {
                        name,
                        attributes,
                        end,
                    });
                }
                b'=' => {
                    i += 1;
                    continue;
                }
                _ => {}
            }
            let from = i;
            i = word(i, &|b| space(b) || matches!(b, b'=' | b'>' | b'/'));
            let attribute = html.get(from..i)?.to_ascii_lowercase();
            let equals = word(i, &|b| !space(b));
            let mut value = "";
            if bytes.get(equals) == Some(&b'=') {
                let from = word(equals + 1, &|b| !space(b));
                (value, i) = match *bytes.get(from)? {
                    quote @ (b'"' | b'\'') => {
                        let end = word(from + 1, &|b| b == quote);
                        (html.get(from + 1..end)?, end + 1)
                    }
                    _ => {
                        let end = word(from, &|b| space(b) || b == b'>');
                        (html.get(from..end)?, end)
                    }
                };
            }
            let value = value.replace("&amp;", "&").trim().to_owned();
            attributes.push((attribute, value));
        }
    }

    fn get(&self, name: &str) -> Option<&str> {
        let mut found = self.attributes.iter().filter(|(own, _)| own == name);
        found.next().map(|(_, value)| value.as_str())
    }
}

/// A form that is open: its method and its address.
struct Form {
    method: String,
    action: String,
}

/// The calls that the tags of `html` name, as `(method, address)`. A form or a link that only
/// opens a page is none, and neither is a form that does not say where it goes: a script mostly
/// takes it over. Data that the head of a page links to is one.
fn named(html: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut form: Option<Form> = None;
    let send = |form: Option<Form>, out: &mut Vec<(String, String)>| {
        let goes = |form: &Form| form.method != "GET" && !form.action.is_empty();
        if let Some(Form { method, action }) = form.filter(goes) {
            out.push((method, action));
        }
    };
    let mut at = 0;
    while let Some(next) = html[at..].find('<') {
        at += next;
        let rest = &html[at..];
        if let Some(comment) = rest.strip_prefix("<!--") {
            at += comment.find("-->").map_or(rest.len(), |end| end + 7);
            continue;
        }
        let closes = rest
            .get(..6)
            .is_some_and(|tag| tag.eq_ignore_ascii_case("</form"));
        if closes {
            send(form.take(), &mut out);
        }
        let Some(tag) = Tag::at(html, at) else {
            at += 1;
            continue;
        };
        at = tag.end;
        let method = |name: &str| tag.get(name).map(str::to_uppercase);
        for (attribute, address) in &tag.attributes {
            let attribute = attribute.strip_prefix("data-").unwrap_or(attribute);
            if let Some(verb @ ("get" | "post" | "put" | "patch" | "delete")) =
                attribute.strip_prefix("hx-")
            {
                out.push((verb.to_uppercase(), address.clone()));
            }
        }
        if let Some(address) = tag.get("up-href").or_else(|| tag.get("href")) {
            // A link that sends: Rails and Turbo, Unpoly.
            let by = ["data-turbo-method", "data-method", "up-method"];
            let by = by.iter().find_map(|name| method(name));
            if let Some(verb) = by.filter(|verb| verb != "GET") {
                out.push((verb, address.to_owned()));
            }
        }
        match tag.name.as_str() {
            // WordPress names the data of a page so: `<link rel="alternate" title="JSON"
            // type="application/json" href="/wp-json/wp/v2/pages/2">`.
            "link" => {
                let data = tag.get("type").is_some_and(|kind| kind.contains("json"));
                if let Some(address) = tag.get("href").filter(|_| data) {
                    out.push(("GET".to_owned(), address.to_owned()));
                }
            }
            "form" => {
                send(form.take(), &mut out);
                form = Some(Form {
                    method: method("method").unwrap_or_else(|| "GET".to_owned()),
                    action: tag.get("action").unwrap_or_default().to_owned(),
                });
            }
            // A form can send no other method than POST by itself.
            "input" if tag.get("name") == Some("_method") => {
                if let (Some(form), Some(verb)) = (form.as_mut(), method("value")) {
                    form.method = verb;
                }
            }
            "button" | "input" => {
                if let Some(address) = tag.get("formaction") {
                    let own = form.as_ref().map(|form| form.method.clone());
                    let verb = method("formmethod").or(own);
                    out.extend(
                        verb.filter(|verb| verb != "GET")
                            .map(|verb| (verb, address.to_owned())),
                    );
                }
            }
            name @ ("script" | "style") => {
                let rest = &html[at..];
                let closes = |start: &usize| {
                    let end = rest.as_bytes().get(start + 2..start + 2 + name.len());
                    end.is_some_and(|end| end.eq_ignore_ascii_case(name.as_bytes()))
                };
                let mut ends = rest.match_indices("</").map(|(start, _)| start);
                at += ends.find(closes).unwrap_or(rest.len());
            }
            _ => {}
        }
    }
    send(form, &mut out);
    out
}

/// The calls that the markup of `pages` (their address and their text, a whole document or a
/// piece of one) names. The line of a row is 0. What is another value on two pages or in two
/// rows of a list is the name of an item, and reads [`ID`].
pub fn markup_calls(pages: &[(&str, &str)]) -> Vec<SourceEndpoint> {
    const VERBS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];
    // Each call once, with the page that names it first.
    let mut calls: Vec<(String, String, Vec<String>, &str)> = Vec::new();
    let mut met: BTreeSet<(String, String)> = BTreeSet::new();
    for (page, html) in pages.iter().filter(|(_, html)| html.len() <= LARGEST) {
        let Ok(base) = url::Url::parse(page) else {
            continue;
        };
        for (method, address) in named(html) {
            let address = fold_placeholders(&address);
            let Ok(url) = base.join(&address) else {
                continue;
            };
            let plain = address.replace(ID, "");
            let spelled = !plain.contains(['{', '<', '$']) && !address.starts_with(ID);
            let spelled = spelled && matches!(url.scheme(), "http" | "https");
            // The parser writes the braces of an id in another way.
            let path = url.path().replace("%7Bid%7D", ID);
            let known = !met.insert((method.clone(), path.clone()));
            if !spelled || known || !VERBS.contains(&&*method) || calls.len() >= CALLS {
                continue;
            }
            let origin = url.origin().ascii_serialization();
            let parts = path.split('/').map(str::to_owned).collect();
            calls.push((method, origin, parts, page));
        }
    }
    // The values that stand in one place of an address, by all of the rest of it.
    let mut places: BTreeMap<(String, usize, String), BTreeSet<String>> = BTreeMap::new();
    let place = |method: &str, origin: &str, parts: &[String], at: usize| {
        let mut rest = parts.to_vec();
        rest[at] = "*".to_owned();
        (format!("{method} {origin}"), at, rest.join("/"))
    };
    let valued = |part: &str| part.contains(|c: char| c.is_ascii_digit()) && !is_counted(part);
    for (method, origin, parts, _) in &calls {
        for at in (2..parts.len()).filter(|at| valued(&parts[*at])) {
            let values = places.entry(place(method, origin, parts, at)).or_default();
            values.insert(parts[at].clone());
        }
    }
    let mut rows: Vec<SourceEndpoint> = Vec::new();
    for (method, origin, parts, page) in &calls {
        let folded = parts.iter().enumerate().map(|(at, part)| {
            let many = || {
                let key = place(method, origin, parts, at);
                places.get(&key).is_some_and(|values| values.len() > 1)
            };
            let before = at.checked_sub(1).map_or("", |at| parts[at].as_str());
            let item = !part.is_empty()
                && (is_id(part) || is_item_code(before, part) || at > 1 && valued(part) && many());
            if item { ID } else { part.as_str() }
        });
        let path = folded.collect::<Vec<_>>().join("/");
        let url = format!("{origin}{path}");
        if !rows
            .iter()
            .any(|row| (&row.method, &row.url) == (method, &url))
        {
            rows.push(SourceEndpoint {
                method: method.clone(),
                url,
                script: (*page).to_owned(),
                ..SourceEndpoint::default()
            });
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: &str = "https://shop.test/orders?page=2";

    fn calls(html: &str) -> Vec<String> {
        let rows = markup_calls(&[(PAGE, html)]).into_iter();
        rows.map(|row| format!("{} {}", row.method, row.url))
            .collect()
    }

    #[test]
    fn attributes_say_what_an_element_sends_wherever_it_stands() {
        let html = r#"<!doctype html><title>x</title>
            <button hx-post="/orders/check?a=1&amp;b=2" hx-target='#x'>Go</button>
            <template><a data-hx-delete=/orders/draft>x</a></template>
            <noscript><form method="post" action="/orders/plain"><input name=q></form></noscript>
            <div hidden><i hx-get="/orders/menu" hx-trigger="never"></i></div>
            <a href="/session" data-turbo-method="delete">Out</a>
            <a up-href="/orders/close" up-method="put" href="/x">Close</a>
            <!-- <b hx-get="/orders/old"></b> -->
            <script>const t = '<b hx-get="/orders/text"></b>'</script>
            <a href="/orders/new">New</a><form action="/search"><input name=q></form>"#;
        assert_eq!(
            calls(html),
            [
                "POST https://shop.test/orders/check",
                "DELETE https://shop.test/orders/draft",
                "POST https://shop.test/orders/plain",
                "GET https://shop.test/orders/menu",
                "DELETE https://shop.test/session",
                "PUT https://shop.test/orders/close"
            ]
        );
    }

    #[test]
    fn a_form_can_say_its_method_in_a_field_and_a_button_its_own_address() {
        let html = r#"<form method="POST" action="../teams/lead"><input type=hidden name="_method" value="patch">
            <button formaction="/teams/draft">Later</button></form>
            <form method=post><button>Here</button></form>"#;
        // The last one does not say where it goes.
        assert_eq!(
            calls(html),
            [
                "PATCH https://shop.test/teams/draft",
                "PATCH https://shop.test/teams/lead"
            ]
        );
    }

    #[test]
    fn data_that_the_head_of_a_page_links_to_is_a_call() {
        let html = r#"<head><link rel="alternate" title="JSON" type="application/json" href="/wp-json/wp/v2/pages/7" />
            <link rel=stylesheet href="/a.css"><link rel="alternate" type="application/rss+xml" href="/feed"></head>"#;
        assert_eq!(
            calls(html),
            ["GET https://shop.test/wp-json/wp/v2/pages/{id}"]
        );
    }

    #[test]
    fn the_rows_of_a_list_are_one_call() {
        let html = r#"<li hx-get="/orders/K26-1234/parts"></li><li hx-get="/orders/K26-88/parts"></li>
            <li hx-post="/desk/a1/open"></li><li hx-post="/desk/b2/open"></li>
            <li hx-put="/orders/77"></li><li hx-get="/desk/v2/list"></li>
            <SCRIPT>x="<li hx-get='/no'>"</Script><style></b></STYLE>
            <li hx-get="/desk/v1/list"></li><li hx-get="/join/step1/open"></li><li hx-get="/join/step2/open"></li>"#;
        assert_eq!(
            calls(html),
            [
                "GET https://shop.test/orders/{id}/parts",
                "POST https://shop.test/desk/{id}/open",
                "PUT https://shop.test/orders/{id}",
                "GET https://shop.test/desk/v2/list",
                "GET https://shop.test/desk/v1/list",
                "GET https://shop.test/join/step1/open",
                "GET https://shop.test/join/step2/open"
            ]
        );
    }

    #[test]
    fn a_placeholder_of_a_template_is_an_item() {
        for part in [
            "{{no}}",
            "{no}",
            "${no}",
            "<%= o.no %>",
            "[[no]]",
            "%s",
            "__NO__",
            "%7B%7Bno%7D%7D",
        ] {
            let html = format!(r#"<template><i hx-post="/orders/{part}/close"></i></template>"#);
            assert_eq!(
                calls(&html),
                ["POST https://shop.test/orders/{id}/close"],
                "{part}"
            );
        }
        assert!(calls(r#"<i hx-get="{{url}}"></i><i hx-get="/a/${b"></i>"#).is_empty());
    }

    #[test]
    fn broken_markup_ends() {
        for html in [
            "<",
            "<a",
            "<a href=",
            "<a href='x",
            "<form method=post",
            "a < b <",
            "<é>",
        ] {
            let _ = calls(html);
        }
        assert_eq!(calls("a<b hx-get=/x>c"), ["GET https://shop.test/x"]);
    }
}
