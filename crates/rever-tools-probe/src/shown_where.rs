//! `shown_where`: where a value that somebody sent comes out.
//!
//! A refusal does not show that nothing was written. Spring rolls a `@Transactional` method
//! back for unchecked exceptions only, so one that saves and then throws a checked exception
//! answers 409 and keeps the new value. Django commits each query by itself unless
//! `ATOMIC_REQUESTS` is on. The item can go on to read as before: `@CacheEvict` leaves the old
//! answer in its cache when the method throws, and only a page that reads the table shows the
//! new value.
//!
//! The same question is asked of a stored text (which page writes it out, and as markup or as
//! text) and of the write of another user. This asks every GET address of the site that was
//! seen so far once more, side by side, and says which answers have the value. An address about
//! an item is asked for the item of the write: Magento has an order at
//! `/sales/order/view/order_id/7` and once more at `/sales/order/print/order_id/7`.

use std::collections::BTreeSet;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use rever_analysis::endpoint_template::fold_items;
use rever_core::traffic::{StoredRequest, joined_headers};
use rever_scope::fence::beyond_a_yes;
use rever_scope::scope::port_key;
use rever_tools_api::sent::{SEEN_IN_PAGE, SentLog};
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef};
use rever_tools_api::utils::{ToolResult, err, ok};
use rever_tools_http::{RequestSpec, SendOutcome, send_all};
use serde_json::{Value, json};
use url::Url;

use crate::args::{strings, text, validate};
use crate::idor::{header, partition_cookie_header, with_credentials};
use crate::{pretty, schema};

/// Addresses that are asked at most, how many at once, and how long each one has.
const ADDRESSES: usize = 60;
const AT_ONCE: usize = 8;
const TIMEOUT: Duration = Duration::from_secs(2);
/// Letters on each side of a value in the result, and answers that are listed.
const AROUND: usize = 60;
const LISTED: usize = 20;
/// The shortest value that no page has by chance.
const LEAST: usize = 3;

/// `value` as a page writes it when it is text and no markup.
fn escaped(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Where `value` stands in `body`: whether as it was sent, and what is around it.
fn found_in(body: &str, value: &str) -> Option<(bool, String)> {
    let json = serde_json::to_string(value).unwrap_or_default();
    let forms = [
        value.to_owned(),
        json.trim_matches('"').to_owned(),
        escaped(value),
        escaped(value).replace('\'', "&#39;"),
        escaped(value).replace('\'', "&#x27;"),
    ];
    let (form, at) = forms
        .iter()
        .find_map(|form| Some((form, body.find(form.as_str())?)))?;
    let start = body[..at]
        .char_indices()
        .rev()
        .nth(AROUND)
        .map_or(0, |(at, _)| at);
    let rest = &body[at + form.len()..];
    let end = rest
        .char_indices()
        .nth(AROUND)
        .map_or(rest.len(), |(at, _)| at);
    let around = &body[start..at + form.len() + end];
    let around = around.split_whitespace().collect::<Vec<_>>().join(" ");
    Some((form == value, around))
}

/// Which part of `path` is the item it is about: the last one, `7` of `/desk/2/orders/7/print`.
fn place_of_item(path: &str) -> Option<usize> {
    let folded = fold_items(path);
    let parts: Vec<&str> = folded.split('/').collect();
    parts.iter().rposition(|part| part.starts_with(":id"))
}

/// `url` for `item` in the place of the item it is about. `None` when it is about none.
fn of_item(url: &Url, item: &str) -> Option<Url> {
    let path = url.path().to_owned();
    let at = place_of_item(&path);
    let mut other = url.clone();
    if let Some(at) = at {
        let mut parts: Vec<&str> = path.split('/').collect();
        *parts.get_mut(at)? = item;
        other.set_path(&parts.join("/"));
        return Some(other);
    }
    let is_id = |value: &str| fold_items(&format!("/x/{value}")).ends_with("/:id");
    let pairs: Vec<(String, String)> = url.query_pairs().into_owned().collect();
    let about = pairs.iter().position(|(name, value)| {
        is_id(value) && !["limit", "offset", "page", "size"].contains(&name.as_str())
    })?;
    let pairs = pairs.iter().enumerate().map(|(at, (name, value))| {
        (
            name.as_str(),
            if at == about { item } else { value.as_str() },
        )
    });
    other.query_pairs_mut().clear().extend_pairs(pairs);
    Some(other)
}

/// The addresses to ask, each with the request that was seen for it: one of each kind, those
/// about `item` first.
fn addresses(
    rows: &[Arc<StoredRequest>],
    values: &[String],
    item: Option<&str>,
) -> Vec<(Url, Arc<StoredRequest>)> {
    let endless = |row: &StoredRequest| {
        let kind = row.mime_type.as_deref().unwrap_or_default();
        kind.starts_with("text/event-stream")
            || ["image/", "font/", "audio/", "video/"]
                .iter()
                .any(|start| kind.starts_with(start))
            || kind.contains("css")
            || kind.contains("javascript")
    };
    let has_value = |url: &Url| {
        let query: Vec<(String, String)> = url.query_pairs().into_owned().collect();
        query.iter().any(|(_, sent)| values.contains(sent))
    };
    let (mut of_items, mut others) = (Vec::new(), Vec::new());
    let mut kinds = BTreeSet::new();
    for row in rows {
        let read = row.method.eq_ignore_ascii_case("GET") && matches!(row.status, Some(200..300));
        let Ok(mut url) = Url::parse(&row.url) else {
            continue;
        };
        url.set_fragment(None);
        if !read || endless(row) || has_value(&url) {
            continue;
        }
        let mut names: Vec<String> = url
            .query_pairs()
            .map(|(name, _)| name.into_owned())
            .collect();
        names.sort();
        // A list has another answer for each of its views.
        let screen = url
            .query_pairs()
            .filter(|(_, value)| value.chars().any(char::is_alphabetic) && value.len() <= 20);
        let screen: Vec<String> = screen.map(|(_, value)| value.into_owned()).collect();
        if !kinds.insert((fold_items(url.path()), names, screen)) {
            continue;
        }
        match item.and_then(|item| of_item(&url, item)) {
            Some(url) => of_items.push((url, row.clone())),
            None => others.push((url, row.clone())),
        }
    }
    of_items.extend(others);
    let mut seen = BTreeSet::new();
    // An older site deletes and signs out by a link.
    of_items.retain(|(url, _)| {
        beyond_a_yes("GET", url.as_str()).is_none() && seen.insert(url.to_string())
    });
    of_items.truncate(ADDRESSES);
    of_items
}

/// The request that sent one of `values`: the newest that writes.
fn sender<'a>(rows: &'a [Arc<StoredRequest>], values: &[String]) -> Option<&'a Arc<StoredRequest>> {
    rows.iter().find(|row| {
        let body = row.request_text().unwrap_or_default();
        !row.method.eq_ignore_ascii_case("GET")
            && values.iter().any(|value| {
                let json = serde_json::to_string(value).unwrap_or_default();
                let form: String = url::form_urlencoded::byte_serialize(value.as_bytes()).collect();
                body.contains(value.as_str())
                    || body.contains(json.trim_matches('"'))
                    || body.contains(&form)
            })
    })
}

pub struct ShownWhere;

impl Tool for ShownWhere {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "shown_where",
            "Say where values that you sent come out: asks every GET address of the site that was seen so far once more, side by side and with the login of the browser, and lists the answers that have one of them, each with a requestId you can cite. An address about one item is asked for the item you wrote to (`item`, else the one in the address of the request that sent the value): /orders/3/print becomes /orders/7/print. Call it once after a write that the site refused, before you call it held: a 409 or a 403 does not show that nothing was written. Also shows where a stored text is written out, and whether as it was sent or escaped.",
            schema(
                json!({
                    "values": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Marked values of your own, at least 3 letters each: another one for each write"
                    },
                    "item": { "type": "string", "description": "The id of the item you wrote to" }
                }),
                &["values"],
            ),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            if let Err(refusal) = validate(&self.def(), &args) {
                return refusal;
            }
            let values: Vec<String> = strings(&args, "values")
                .unwrap_or_default()
                .into_iter()
                .filter(|value| value.chars().count() >= LEAST)
                .take(10)
                .collect();
            if values.is_empty() {
                return err("name values of at least 3 letters that no page has by chance");
            }
            let log = ctx.state::<SentLog>();
            let mut rows: Vec<Arc<StoredRequest>> = {
                let traffic = ctx.traffic.lock().unwrap_or_else(PoisonError::into_inner);
                traffic.live_snapshot()
            };
            let sent = log.rows().into_iter();
            rows.extend(sent.filter(|row| row.resource_type != SEEN_IN_PAGE));
            rows.sort_by_key(|row| std::cmp::Reverse(row.started_at));
            let sent = sender(&rows, &values).cloned();
            let base = match &sent {
                Some(row) => Some(row.url.clone()),
                None => ctx.page_url().await,
            };
            let Some(base) = base else {
                return err("no request has sent one of these values, and no page is open");
            };
            let site = port_key(&base);
            rows.retain(|row| port_key(&row.url) == site);
            let item = text(&args, "item").map(str::to_owned).or_else(|| {
                let url = Url::parse(&sent.as_ref()?.url).ok()?;
                let at = place_of_item(url.path())?;
                url.path().split('/').nth(at).map(str::to_owned)
            });
            let cookies = partition_cookie_header(ctx, &base).await;
            let asked = addresses(&rows, &values, item.as_deref());
            let specs: Vec<RequestSpec> = asked
                .iter()
                .map(|(url, row)| {
                    let headers = row.request_headers.clone().unwrap_or_default();
                    let cookie = cookies.clone().or_else(|| header(&headers, "cookie"));
                    let authorization = header(&headers, "authorization");
                    let headers =
                        with_credentials(&headers, cookie.as_deref(), authorization.as_deref());
                    // The whole answer, and not that nothing is new.
                    let headers = headers.into_iter().filter(|(name, _)| {
                        let name = name.to_ascii_lowercase();
                        !name.starts_with("if-")
                            && !["accept-encoding", "range"].contains(&name.as_str())
                    });
                    RequestSpec {
                        url: url.to_string(),
                        method: "GET".to_owned(),
                        headers: headers.collect(),
                        ..RequestSpec::default()
                    }
                })
                .collect();
            let answers = send_all(specs.clone(), AT_ONCE, TIMEOUT).await;
            let silent = answers.iter().filter(|answer| !answer.answered()).count();
            let mut found = Vec::new();
            for (spec, answer) in specs.iter().zip(&answers) {
                let hits: Vec<(&String, (bool, String))> = values
                    .iter()
                    .filter_map(|value| Some((value, found_in(&answer.body, value)?)))
                    .collect();
                if hits.is_empty() {
                    continue;
                }
                let id = log.keep(as_row(spec, answer));
                for (value, (as_sent, around)) in hits {
                    found.push(json!({
                        "value": value,
                        "requestId": id,
                        "address": spec.url,
                        "status": answer.status,
                        "as": if as_sent { "as it was sent" } else { "escaped" },
                        "around": around,
                    }));
                }
            }
            let nowhere: Vec<&String> = values
                .iter()
                .filter(|value| {
                    found
                        .iter()
                        .all(|hit| hit["value"].as_str() != Some(value.as_str()))
                })
                .collect();
            let more = found.len().saturating_sub(LISTED);
            found.truncate(LISTED);
            ok(pretty(&json!({
                "found": found,
                "more": more,
                "nowhere": nowhere,
                "asked": specs.len(),
                "notAnswered": silent,
                "item": item,
            })))
        })
    }
}

/// A request and its answer as the log of what was sent has them.
fn as_row(spec: &RequestSpec, answer: &SendOutcome) -> StoredRequest {
    StoredRequest {
        url: spec.url.clone(),
        method: spec.method.clone(),
        request_headers: Some(spec.headers.clone()),
        status: Some(answer.status),
        response_headers: Some(joined_headers(answer.headers.iter().cloned())),
        response_body: Some(answer.body.clone()),
        ..StoredRequest::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_is_found_as_markup_as_text_and_in_json() {
        let body = |text: &str| format!("<p>before {text} after</p>");
        let of = |body: &str, value: &str| found_in(body, value).map(|(as_sent, _)| as_sent);
        assert_eq!(of(&body("<b>k7</b>"), "<b>k7</b>"), Some(true));
        assert_eq!(of(&body("&lt;b&gt;k7&lt;/b&gt;"), "<b>k7</b>"), Some(false));
        assert_eq!(of(r#"{"note":"say \"k7\""}"#, "say \"k7\""), Some(false));
        assert_eq!(of(&body("k8"), "k7"), None);
        let (_, around) = found_in(&body("k7"), "k7").unwrap();
        assert_eq!(around, "<p>before k7 after</p>");
    }

    #[test]
    fn an_address_about_another_item_is_asked_for_this_one() {
        let of = |url: &str| {
            let url = Url::parse(&format!("http://a.test{url}")).unwrap();
            of_item(&url, "42").map(|url| url.as_str()["http://a.test".len()..].to_owned())
        };
        assert_eq!(of("/orders/7/print").as_deref(), Some("/orders/42/print"));
        assert_eq!(
            of("/sheet?order=7&as=a4").as_deref(),
            Some("/sheet?order=42&as=a4")
        );
        assert_eq!(of("/orders?page=2"), None);
        assert_eq!(of("/orders"), None);
    }
}
