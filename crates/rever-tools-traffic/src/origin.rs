//! `value_origin`: where a value that a request sent comes from. The answer names the place
//! and never the value.

use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rever_analysis::token_decode::decode_base64_url;
use rever_analysis::value_origin::{
    Asked, BODY_SEARCHED, Held, Looked, Origin, Part, Place, Spot, cut, decoded, fields,
    find_field, is_usual_header, too_common, value_at,
};
use rever_core::secret_scan::mask_url_secrets;
use rever_core::traffic::{MAX_ENTRIES, SCAN_ENTRIES, StoredRequest};
use rever_tools_api::handoff::HELD_REQUEST_REFUSAL;
use rever_tools_api::tool::{ToolContext, ToolDef};
use rever_tools_api::utils::ToolResult;
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use crate::args::{Args, schema};
use crate::traffic::masked;
use crate::{held, ok_pretty, store};

/// Other places that are named, the rest is counted.
const OTHERS: usize = 3;
/// Fields that an error names.
const NAMED: usize = 40;

/// One search at a time, for each reads 16 MB and can copy as much.
static TURN: Semaphore = Semaphore::const_new(1);

/// The caller of a search. The thread of the search sees when it is gone.
struct Caller(Arc<AtomicBool>);

impl Drop for Caller {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

tool!(
    ValueOrigin,
    ToolDef::new(
        "value_origin",
        "Where a value that a request sent comes from: the earlier request whose answer, Set-Cookie, redirect address, page or script had it before it was first sent, the place there (JSON pointer, cookie, header, or line and column), in how many calls of the endpoint the pair holds, and the other places that had the same value. The value itself is never shown. Says so when the value is too common to trace, when the page seems to make it, and when nothing that is still held has it.",
        schema(
            json!({
                "requestId": { "type": "string", "description": "The request that sent the value" },
                "field": {
                    "type": "string",
                    "description": "Name of the field in the address, the query, a header, a cookie or the body (accountId). When the name is there twice, where it stands: query:id, header:x-csrf-token, cookie:sid, form:token, /user/id (JSON pointer into the body), path:3 (third segment of the path), id0 (first id in the path)"
                }
            }),
            &["requestId", "field"],
        ),
    ),
    |ctx, args| value_origin(ctx, &args).await
);

async fn value_origin(ctx: &ToolContext, args: &Args<'_>) -> Result<ToolResult, String> {
    let id = args.required_str("requestId")?.to_owned();
    let field = args.required_str("field")?.to_owned();
    if id.starts_with("har:") {
        return Err(format!(
            "{id} is of an imported HAR file. value_origin searches the live capture only."
        ));
    }
    let turn = TURN.acquire().await.map_err(|error| error.to_string())?;
    // Only pointers are taken under the lock, so the search holds up no tab's capture.
    let rows = store(ctx).live_snapshot();
    let older_gone = [MAX_ENTRIES, SCAN_ENTRIES].contains(&rows.len());
    let Some(request) = rows.iter().find(|row| row.request_id == id).cloned() else {
        return Err(format!("unknown requestId: {id}"));
    };
    if held::hidden(&request) {
        return Err(HELD_REQUEST_REFUSAL.to_owned());
    }
    let earlier = |row: &&Arc<StoredRequest>| row.started_at <= request.started_at;
    let hidden = rows.iter().filter(earlier).filter(|row| held::hidden(row));
    let hidden = hidden.count();
    let rows: Vec<_> = rows.into_iter().filter(|row| !held::hidden(row)).collect();
    let caller = Caller(Arc::default());
    let search = Search {
        rows,
        request,
        older_gone,
        hidden,
        outside: rever_tools_api::caller::is_external(),
        gone: caller.0.clone(),
    };
    let answer = tokio::task::spawn_blocking(move || {
        let _turn = turn;
        search.answer(&field)
    });
    ok_pretty(&answer.await.map_err(|error| error.to_string())??)
}

struct Search {
    /// Newest first, without the ones hidden from the caller.
    rows: Vec<Arc<StoredRequest>>,
    request: Arc<StoredRequest>,
    older_gone: bool,
    /// Earlier requests that are hidden from the caller.
    hidden: usize,
    /// The caller is an agent outside the app.
    outside: bool,
    /// Whether nobody waits for the answer any more.
    gone: Arc<AtomicBool>,
}

impl Search {
    fn answer(&self, field: &str) -> Result<Value, String> {
        let request = &*self.request;
        let (spot, value) = match find_field(request, field) {
            Ok(found) => found,
            Err(spots) => return Err(self.not_one_field(field, &spots)?),
        };
        let mut answer = json!({
            "requestId": request.request_id,
            "field": spot.to_string(),
            "from": null,
        });
        // An agent can make a request with a value of its own. What it could guess is searched
        // for only in what `get_request` shows it, so that the answer confirms no guess. When
        // it does not see the value it asks for either, the answer says nothing of that value.
        let guess = self.outside && can_be_guessed(&value);
        let seen = !self.outside || is_shown(request, &spot, &value);
        if seen && too_common(&value) {
            answer["note"] = json!(
                "The value is so short or so common that an answer can have it by chance, so it was not searched for."
            );
            return Ok(answer);
        }
        let sent = |row: &StoredRequest| {
            let sent = value_at(row, &spot)?;
            let open = if guess {
                is_shown(row, &spot, &sent)
            } else {
                !self.outside || !can_be_guessed(&sent)
            };
            open.then_some(sent)
        };
        let rows: Vec<&StoredRequest> = self.rows.iter().map(Arc::as_ref).collect();
        let asked = Asked::new(&rows, request, &spot, value.clone(), sent);
        let Some(looked) = asked.look(&rows) else {
            answer["note"] = json!("The value is too long to search for.");
            return Ok(answer);
        };
        let copies: Vec<StoredRequest>;
        let found = if guess && !seen {
            Vec::new()
        } else if guess {
            copies = self.copies(&looked)?;
            copies.iter().collect()
        } else {
            looked.rows
        };
        let origin = asked.trace(&found);
        let place = |held: &Held| self.place(held, &value);

        let mut notes = self.notes(&origin, &value, guess, looked.earlier);
        if let Some(source) = &origin.source {
            answer["from"] = place(&source.held);
            let mut seen = format!(
                "in {} of the {} calls of this endpoint that were compared",
                source.calls, origin.calls
            );
            if source.values > 1 {
                seen += &format!(", with {} different values", source.values);
            } else if source.calls > 1 {
                seen += ", all with the same value";
            }
            answer["seen"] = json!(seen);
        }
        answer["otherPlaces"] = json!(origin.others.len());
        if !origin.others.is_empty() {
            let others = origin.others.iter().take(OTHERS).map(place);
            answer["others"] = others.collect();
        }
        if let Some(first) = origin.sent_first {
            answer["firstSentBy"] = json!({
                "requestId": first.request_id,
                "request": self.address(first, &value),
            });
        }
        answer["searched"] = json!(looked.earlier);
        if looked.not_whole > 0 {
            answer["notSearchedToTheEnd"] = json!(looked.not_whole);
        }
        if self.hidden > 0 {
            notes.push(format!(
                "{} earlier requests were captured while the user had the tab. They are hidden from you and were not searched.",
                self.hidden
            ));
        }
        if !notes.is_empty() {
            answer["note"] = json!(notes.join(" "));
        }
        Ok(answer)
    }

    /// The rows that were `looked` at as `get_request` shows them, with as much of their
    /// bodies as is searched. The ones past the limits are left out and count as not searched
    /// already, whether they have the value or not: the answer must confirm no guess.
    fn copies(&self, looked: &Looked) -> Result<Vec<StoredRequest>, String> {
        let mut copies = Vec::new();
        for row in &looked.rows[..looked.inside] {
            if self.gone.load(Ordering::Relaxed) {
                return Err("nobody waits for the answer any more".to_owned());
            }
            let mut copy = shown(row)?;
            // Nothing is searched for in binary data.
            if copy.response_body_base64 == Some(true) {
                copy.response_body = None;
            }
            for body in [&mut copy.request_post_data, &mut copy.response_body] {
                if let Some(long) = body.as_mut().filter(|body| body.len() > BODY_SEARCHED) {
                    *long = cut(long, BODY_SEARCHED).to_owned();
                }
            }
            copies.push(copy);
        }
        Ok(copies)
    }

    /// What the numbers do not say. A `guess` was searched for in what the caller sees.
    fn notes(&self, origin: &Origin, value: &str, guess: bool, searched: usize) -> Vec<String> {
        if let Some(source) = &origin.source {
            let word = value.chars().all(char::is_alphabetic) && source.values == 1;
            let word = word.then_some("The value is a plain word, so one match can be chance.");
            let masked = guess.then_some(
                "This value was searched for only in what get_request shows you. An earlier place that is masked there can be the real source.",
            );
            let notes = word.into_iter().chain(masked);
            return notes.map(str::to_owned).collect();
        }
        let gone = if self.older_gone {
            ", and older ones are gone"
        } else {
            ""
        };
        let not_seen = if origin.others.is_empty() {
            "Not seen in what is still held."
        } else {
            "No answer that is still held had it before a request sent it. The other places had it later, so they can repeat it."
        };
        let mut notes = vec![format!(
            "{not_seen} {searched} earlier requests were searched{gone}."
        )];
        if origin.made_by_page {
            notes.push(format!(
                "It is new in each of the {} calls of this endpoint that were compared, so the page seems to make it, or a person types it.",
                origin.calls
            ));
        } else if origin.calls > 1 && origin.values == 1 {
            notes.push(format!(
                "It is the same in all {} calls of this endpoint that were compared.",
                origin.calls
            ));
        }
        notes.push(
            "Not searched: the storage of the page, WebSocket frames and a redirect that a fetch followed."
                .to_owned(),
        );
        if self.outside {
            notes.push(
                "A value that is short, common or easy to guess is searched for only in what get_request shows you."
                    .to_owned(),
            );
        }
        notes
    }

    fn place(&self, held: &Held, value: &str) -> Value {
        let mut place = json!({
            "requestId": held.row.request_id,
            "request": self.address(held.row, value),
        });
        match &held.place {
            Place::Json(pointer) => place["jsonPointer"] = json!(pointer),
            Place::Key(pointer) => place["keyOfObject"] = json!(pointer),
            Place::Header(name) => place["header"] = json!(name),
            Place::SetCookie(name) => place["setCookie"] = json!(name),
            Place::Line { line, column } => {
                place["line"] = json!(line);
                place["column"] = json!(column);
            }
        }
        if held.inside {
            place["partOfLongerText"] = json!(true);
        }
        place
    }

    /// The method and the address of `row` without its query, and without `value` in its path.
    fn address(&self, row: &StoredRequest, value: &str) -> String {
        let url = if self.outside {
            mask_url_secrets(&row.url)
        } else {
            Cow::Borrowed(row.url.as_str())
        };
        let url = url.split(['?', '#']).next().unwrap_or_default();
        let parts = url.split('/').enumerate().map(|(at, part)| {
            // The first three are the scheme and the host.
            let has_it = at > 2 && decoded(part).contains(value);
            if has_it { "****" } else { part }
        });
        format!("{} {}", row.method, parts.collect::<Vec<_>>().join("/"))
    }

    /// The error for a `field` that means none of the fields of the request, or several.
    fn not_one_field(&self, field: &str, spots: &[Spot]) -> Result<String, String> {
        let several = !spots.is_empty();
        let names: Vec<String> = if several {
            let mut names: Vec<String> = spots.iter().map(Spot::to_string).collect();
            names.dedup();
            names
        } else {
            let shown = if self.outside {
                Cow::Owned(shown(&self.request)?)
            } else {
                Cow::Borrowed(&*self.request)
            };
            let spots = fields(&shown).into_iter().map(|(spot, _)| spot);
            let telling = |spot: &Spot| spot.part != Part::Header || !is_usual_header(&spot.name);
            spots.filter(telling).map(|spot| spot.to_string()).collect()
        };
        let mut list = names[..names.len().min(NAMED)].join(", ");
        if names.len() > NAMED {
            list += &format!(" and {} more", names.len() - NAMED);
        }
        Ok(if several {
            format!("\"{field}\" is in this request more than once. Ask for one of: {list}")
        } else if names.is_empty() {
            format!("no field \"{field}\" in this request. It sent none.")
        } else {
            format!("no field \"{field}\" in this request. It has: {list}")
        })
    }
}

/// Whether somebody could guess `value`: not when it is a long mix of letters and digits that
/// no words and no readable text are in. That a value is the hash of something short nobody
/// can tell.
fn can_be_guessed(value: &str) -> bool {
    let kind = |c: char| (c.is_ascii_digit(), c.is_ascii_uppercase());
    let kinds: Vec<_> = value
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(kind)
        .collect();
    let digits = kinds.iter().filter(|(digit, _)| *digit).count();
    let mixed = digits > 0 && digits < kinds.len();
    let changes = kinds.windows(2).filter(|two| two[0] != two[1]).count();
    let hex = value.chars().all(|c| c.is_ascii_hexdigit() || c == '-');
    let token = value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "-_.~+/=".contains(c));
    // A JWT ends in its signature. Without that it is JSON, and `Basic` is a name and a password.
    let last = decode_base64_url(value.rsplit('.').next().unwrap_or_default());
    let readable = last.chars().all(|c| !c.is_control() && c != '\u{fffd}');
    let random = token && mixed && !readable && (hex || changes * 5 >= kinds.len() * 2);
    kinds.len() < 16 || !random
}

/// Whether `get_request` shows a caller outside the app the `value` that `row` has at `spot`.
fn is_shown(row: &StoredRequest, spot: &Spot, value: &str) -> bool {
    let shown = shown(&without_answer(row)).ok();
    shown.and_then(|row| value_at(&row, spot)).as_deref() == Some(value)
}

/// What `row` sent, so that only that is read and masked.
fn without_answer(row: &StoredRequest) -> StoredRequest {
    StoredRequest {
        url: row.url.clone(),
        request_headers: row.request_headers.clone(),
        request_post_data: row.request_post_data.clone(),
        request_post_data_base64: row.request_post_data_base64,
        ..StoredRequest::default()
    }
}

/// `row` with what `get_request` hides from a caller outside the app hidden.
fn shown(row: &StoredRequest) -> Result<StoredRequest, String> {
    let mut value = masked(row)?;
    let mut take = |key: &str| value.get_mut(key).map(Value::take);
    let text = |value: Option<Value>| match value {
        Some(Value::String(text)) => Some(text),
        _ => None,
    };
    let headers = |value: Option<Value>| serde_json::from_value(value?).ok();
    let sent = text(take("requestPostData"));
    Ok(StoredRequest {
        url: text(take("url")).unwrap_or_default(),
        request_headers: headers(take("requestHeaders")),
        response_headers: headers(take("responseHeaders")),
        // Binary data that is masked is no base64 any more.
        request_post_data_base64: row
            .request_post_data_base64
            .filter(|_| sent == row.request_post_data),
        request_post_data: sent,
        response_body: text(take("responseBody")),
        ..row.clone()
    })
}

#[cfg(test)]
mod tests {
    use rever_analysis::value_origin::TOTAL_SEARCHED;
    use rever_core::traffic::RequestPatch;
    use rever_tools_api::caller::as_external;

    use super::*;
    use crate::test_support::{call, call_json, put, request};
    use crate::traffic::GetRequest;

    const TOKEN: &str = "q7Rk2mXv93LpTz81WdYc";

    /// A call that was answered with `body` 5 ms after it started.
    fn answered(ctx: &ToolContext, id: &str, at: u64, path: &str, body: &str) {
        put(ctx, patch(id, at, path, body), at);
    }

    fn patch(id: &str, at: u64, path: &str, body: &str) -> RequestPatch {
        RequestPatch {
            completed_at: Some(at + 5),
            status: Some(200),
            mime_type: Some("application/json".into()),
            response_body: Some(body.into()),
            tab_id: Some(1),
            ..request(id, &format!("https://shop.test{path}"), "GET", "Fetch")
        }
    }

    fn with_header(name: &str, value: &str) -> Option<rever_core::traffic::Headers> {
        Some([(name.to_owned(), value.to_owned())].into_iter().collect())
    }

    async fn ask(ctx: &ToolContext, id: &str, field: &str) -> Value {
        call_json(
            &ValueOrigin,
            ctx,
            json!({ "requestId": id, "field": field }),
        )
        .await
    }

    async fn ask_outside(ctx: &ToolContext, id: &str, field: &str) -> Value {
        as_external(ask(ctx, id, field)).await
    }

    #[tokio::test]
    async fn says_where_the_value_was_first_and_how_often_the_pair_holds() {
        let ctx = ToolContext::for_tests();
        let list = r#"{"items":[{"id":"sku-7001"},{"id":"sku-7002"}]}"#;
        answered(&ctx, "1", 10, "/api/items?page=1", list);
        answered(
            &ctx,
            "2",
            20,
            "/api/items/sku-7002",
            r#"{"sku":"sku-7002"}"#,
        );
        answered(&ctx, "3", 30, "/api/stock?sku=sku-7001", "{}");
        answered(&ctx, "4", 40, "/api/stock?sku=sku-7002", "{}");
        assert_eq!(
            ask(&ctx, "4", "sku").await,
            json!({
                "requestId": "4",
                "field": "query:sku",
                "from": {
                    "requestId": "1",
                    "request": "GET https://shop.test/api/items",
                    "jsonPointer": "/items/1/id"
                },
                "seen": "in 2 of the 2 calls of this endpoint that were compared, with 2 different values",
                "otherPlaces": 1,
                "others": [{
                    "requestId": "2",
                    "request": "GET https://shop.test/api/items/****",
                    "jsonPointer": "/sku"
                }],
                "firstSentBy": {
                    "requestId": "2",
                    "request": "GET https://shop.test/api/items/****"
                },
                "searched": 3
            })
        );
    }

    #[tokio::test]
    async fn an_outside_agent_gets_the_place_of_a_credential_and_not_its_value() {
        let ctx = ToolContext::for_tests();
        let page = format!("<html>\n<meta name=\"csrf-token\" content=\"{TOKEN}\">");
        let mut html = patch("page", 10, "/cart", &page);
        html.mime_type = Some("text/html".into());
        html.resource_type = Some("Document".into());
        html.response_headers = with_header("set-cookie", &format!("sid=S{TOKEN}; Path=/"));
        put(&ctx, html, 10);
        let mut add = patch("add", 20, "/api/cart", "{}");
        let mut headers = with_header("x-csrf-token", TOKEN).unwrap();
        headers.insert("cookie".into(), format!("sid=S{TOKEN}"));
        add.request_headers = Some(headers);
        put(&ctx, add, 20);

        let from = json!({ "requestId": "page", "request": "GET https://shop.test/cart" });
        let mut line = from.clone();
        line["line"] = json!(2);
        line["column"] = json!(34);
        let token = ask_outside(&ctx, "add", "x-csrf-token").await;
        assert_eq!(token["from"], line);
        let mut cookie = from;
        cookie["setCookie"] = json!("sid");
        let sid = ask_outside(&ctx, "add", "sid").await;
        assert_eq!(sid["from"], cookie);
        assert!(!format!("{token}{sid}").contains(&TOKEN[..8]));
    }

    #[tokio::test]
    async fn an_outside_agent_cannot_test_a_guess() {
        // What the agent can not see, and the calls it makes with a guess of its own.
        let answer = |guess: &'static str| async move {
            let ctx = ToolContext::for_tests();
            let secret = r#"{"password":"hunter-2x"}"#;
            let mut login = patch("login", 10, "/api/start", secret);
            login.response_headers = with_header("set-cookie", "pin=hunter-2x; Path=/");
            put(&ctx, login, 10);
            let shown = as_external(call(&GetRequest, &ctx, json!({ "requestId": "login" })));
            assert!(!shown.await.unwrap().contains("hunter-2x"));
            answered(&ctx, "own", 15, "/api/login?token=hunter-2x", "{}");
            answered(&ctx, "a", 20, &format!("/api/login?token={guess}"), "{}");
            answered(&ctx, "b", 30, &format!("/else?q={guess}"), "{}");
            let inside = ask(&ctx, "b", "q").await;
            let right = guess == "hunter-2x";
            assert_eq!(inside["from"]["requestId"] == json!("login"), right);
            let first = ask_outside(&ctx, "a", "token").await;
            (first, ask_outside(&ctx, "b", "q").await)
        };
        let right = answer("hunter-2x").await;
        assert_eq!(right, answer("hunter-3x").await);
        assert_eq!(right.1["from"], Value::Null);
        assert!(right.1["note"].as_str().unwrap().contains("get_request"));
    }

    #[tokio::test]
    async fn a_name_that_is_there_twice_does_not_say_whether_both_values_are_the_same() {
        // A replay takes the captured body along and can have an address of the agent's.
        for guess in ["hunter-2x", "hunter-3x"] {
            let ctx = ToolContext::for_tests();
            let path = format!("/robots.txt?password={guess}");
            let mut replay = patch("1", 10, &path, "{}");
            replay.request_post_data = Some(r#"{"password":"hunter-2x"}"#.into());
            put(&ctx, replay, 10);
            let args = json!({ "requestId": "1", "field": "password" });
            let answer = as_external(call(&ValueOrigin, &ctx, args)).await;
            let several = r#""password" is in this request more than once. Ask for one of: query:password, /password"#;
            assert_eq!(answer, Err(several.to_owned()));
        }
    }

    #[tokio::test]
    async fn an_outside_agent_does_not_learn_what_kind_of_value_is_masked() {
        let mut answers = Vec::new();
        for password in ["123", "admin", "Summer2026-Seoul", TOKEN] {
            let ctx = ToolContext::for_tests();
            // The agent sees the role, so it must not learn that the password is the same.
            answered(&ctx, "me", 10, "/api/me", r#"{"role":"admin"}"#);
            let mut login = patch("login", 20, "/api/login", "{}");
            login.request_post_data = Some(json!({ "password": password }).to_string());
            put(&ctx, login, 20);
            answers.push(ask_outside(&ctx, "login", "password").await);
        }
        assert_eq!(answers[0]["from"], Value::Null);
        assert_eq!(answers[0]["searched"], 1);
        assert!(
            answers.iter().all(|answer| *answer == answers[0]),
            "{answers:?}"
        );
    }

    #[tokio::test]
    async fn a_header_that_is_shown_in_part_is_no_value_of_its_own() {
        let ctx = ToolContext::for_tests();
        for (id, at) in [("a", 10), ("b", 20), ("c", 30)] {
            let mut row = patch(id, at, "/api/save", "{}");
            row.request_headers = with_header("x-csrf-token", "ab12cd34ef56");
            put(&ctx, row, at);
        }
        let note = ask_outside(&ctx, "b", "x-csrf-token").await["note"].to_string();
        assert!(!note.contains("new in each"), "{note}");
        let note = ask(&ctx, "b", "x-csrf-token").await["note"].to_string();
        assert!(note.contains("the same in all 3 calls"), "{note}");
    }

    #[tokio::test]
    async fn one_match_of_a_plain_word_is_called_weak() {
        let ctx = ToolContext::for_tests();
        answered(&ctx, "1", 10, "/api/settings", r#"{"export":"enabled"}"#);
        answered(&ctx, "2", 20, "/api/list?state=enabled", "{}");
        let answer = ask(&ctx, "2", "state").await;
        assert_eq!(answer["from"]["jsonPointer"], "/export");
        assert!(answer["note"].as_str().unwrap().contains("plain word"));
    }

    #[tokio::test]
    async fn an_outside_agent_gets_the_source_of_a_short_id_it_can_see() {
        let ctx = ToolContext::for_tests();
        answered(&ctx, "me", 10, "/api/me", r#"{"account":{"id":48213}}"#);
        answered(&ctx, "orders", 20, "/api/orders?accountId=48213", "{}");
        let answer = ask_outside(&ctx, "orders", "accountId").await;
        assert_eq!(answer["from"]["jsonPointer"], "/account/id");
    }

    #[tokio::test]
    async fn an_outside_agent_hears_that_a_masked_place_can_be_the_real_source() {
        let ctx = ToolContext::for_tests();
        let mut login = patch("login", 10, "/login", "{}");
        login.response_headers = with_header("set-cookie", "uid=48213; Path=/");
        put(&ctx, login, 10);
        // It sent the id in its cookie, which an agent outside does not see, and repeats it.
        let mut me = patch(
            "me",
            20,
            "/api/me",
            &format!(r#"{{"id":48213,"key":"{TOKEN}"}}"#),
        );
        me.request_headers = with_header("cookie", "uid=48213");
        put(&ctx, me, 20);
        answered(&ctx, "orders", 30, "/api/orders?accountId=48213", "{}");
        answered(&ctx, "next", 40, &format!("/api/next?page={TOKEN}"), "{}");
        let inside = ask(&ctx, "orders", "accountId").await;
        assert_eq!(inside["from"]["setCookie"], "uid");
        assert_eq!(inside["note"], Value::Null);
        let outside = ask_outside(&ctx, "orders", "accountId").await;
        assert_eq!(outside["from"]["jsonPointer"], "/id");
        let note = outside["note"].as_str().unwrap();
        assert!(
            note.contains("only in what get_request shows you"),
            "{note}"
        );
        // Nobody guesses this one, so it was searched for everywhere.
        let next = ask_outside(&ctx, "next", "page").await;
        assert_eq!(next["from"]["requestId"], "me");
        assert_eq!(next["note"], Value::Null);
    }

    /// The search of an agent outside among all requests, asked about `orders`.
    fn outside_search(ctx: &ToolContext) -> Search {
        let rows = store(ctx).live_snapshot();
        let request = rows.iter().find(|row| row.request_id == "orders");
        Search {
            request: request.unwrap().clone(),
            rows,
            older_gone: false,
            hidden: 0,
            outside: true,
            gone: Arc::default(),
        }
    }

    #[test]
    fn the_copies_for_an_outside_agent_stay_inside_of_the_limits() {
        let ctx = ToolContext::for_tests();
        let long = format!(
            r#"{{"id":48213,"pad":"{}"}}"#,
            "x ".repeat(BODY_SEARCHED / 2)
        );
        for at in 0..12 {
            answered(&ctx, &format!("r{at}"), at * 10, "/api/48213/x", &long);
        }
        let mut picture = patch("picture", 1, "/api/48213/y", &"QUJD".repeat(1000));
        picture.response_body_base64 = Some(true);
        put(&ctx, picture, 1);
        answered(&ctx, "orders", 200, "/api/orders?accountId=48213", "{}");
        let search = outside_search(&ctx);
        let rows: Vec<&StoredRequest> = search.rows.iter().map(Arc::as_ref).collect();
        let (spot, value) = find_field(&search.request, "accountId").unwrap();
        let asked = Asked::new(&rows, &search.request, &spot, value, |_| None);
        let looked = asked.look(&rows).unwrap();
        assert_eq!((looked.rows.len(), looked.inside), (14, 9));
        let copies = search.copies(&looked).unwrap();
        let bodies = copies.iter().filter_map(|row| row.response_body.as_ref());
        assert_eq!((copies.len(), bodies.clone().count()), (9, 8));
        assert!(bodies.map(String::len).sum::<usize>() <= TOTAL_SEARCHED);
    }

    #[test]
    fn a_search_ends_when_its_caller_is_gone() {
        let ctx = ToolContext::for_tests();
        answered(&ctx, "me", 10, "/api/me", r#"{"id":48213}"#);
        answered(&ctx, "orders", 20, "/api/orders?accountId=48213", "{}");
        let search = outside_search(&ctx);
        assert!(search.answer("accountId").is_ok());
        drop(Caller(search.gone.clone()));
        let ended = search.answer("accountId").unwrap_err();
        assert!(ended.contains("nobody waits"), "{ended}");
    }

    #[tokio::test]
    async fn a_search_waits_for_the_one_before_it() {
        let ctx = ToolContext::for_tests();
        answered(&ctx, "me", 10, "/api/me", r#"{"id":48213}"#);
        answered(&ctx, "orders", 20, "/api/orders?accountId=48213", "{}");
        let turn = TURN.acquire().await.unwrap();
        let mut second = std::pin::pin!(ask(&ctx, "orders", "accountId"));
        let short = std::time::Duration::from_millis(50);
        let early = tokio::time::timeout(short, second.as_mut()).await;
        assert!(early.is_err());
        drop(turn);
        assert_eq!(second.await["from"]["requestId"], "me");
    }

    #[test]
    fn only_a_long_mix_of_letters_and_digits_is_no_guess() {
        for value in [
            "hunter-2x",
            "4111111111111111",
            "jane.doe.1988@example.com",
            "12 Long Street, Springfield",
            "correct-horse-battery-staple",
            "Summer2026-Seoul",
            "/api/v1/user/1234/x",
            // admin:hunter2, and the first two parts of a JWT.
            "YWRtaW46aHVudGVyMg==",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI0ODIxMyJ9",
        ] {
            assert!(can_be_guessed(value), "{value}");
        }
        for value in [
            TOKEN,
            "9f3a07c1d2e84b5f9f3a07c1d2e84b5f",
            "0b9c1a52-7d3e-4f60-8a1b-2c3d4e5f6a7b",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI0ODIxMyJ9.q7Rk2mXv93LpTz81WdYcq7Rk2mXv93LpTz81WdYcR4s",
        ] {
            assert!(!can_be_guessed(value), "{value}");
        }
    }

    #[tokio::test]
    async fn requests_from_the_time_the_user_had_the_tab_stay_hidden() {
        let ctx = ToolContext::for_tests();
        let mut code = patch(
            "code",
            10,
            "/api/code",
            &format!(r#"{{"token":"{TOKEN}"}}"#),
        );
        code.user_held = Some(true);
        put(&ctx, code, 10);
        answered(&ctx, "use", 20, &format!("/api/use?token={TOKEN}"), "{}");
        let outside = ask_outside(&ctx, "use", "token").await;
        assert_eq!(
            (&outside["from"], &outside["searched"]),
            (&Value::Null, &json!(0))
        );
        assert!(
            outside["note"]
                .as_str()
                .unwrap()
                .contains("1 earlier requests were captured")
        );
        assert_eq!(ask(&ctx, "use", "token").await["from"]["requestId"], "code");
        let args = json!({ "requestId": "code", "field": "token" });
        let refused = as_external(call(&ValueOrigin, &ctx, args)).await;
        assert_eq!(refused, Err(HELD_REQUEST_REFUSAL.to_owned()));
    }

    #[tokio::test]
    async fn nothing_found_says_how_much_was_searched() {
        let ctx = ToolContext::for_tests();
        for (id, at, sig) in [
            ("a", 10, "f3a9c1d2"),
            ("c", 15, "9d10cc42"),
            ("b", 20, "07be55aa"),
        ] {
            answered(&ctx, id, at, &format!("/api/feed?sig={sig}&v=1"), "{}");
        }
        let answer = ask(&ctx, "b", "sig").await;
        assert_eq!(answer["from"], Value::Null);
        assert_eq!(
            answer["note"],
            "Not seen in what is still held. 2 earlier requests were searched. It is new in each of the 3 calls of this endpoint that were compared, so the page seems to make it, or a person types it. Not searched: the storage of the page, WebSocket frames and a redirect that a fetch followed."
        );
        let common = ask(&ctx, "b", "v").await;
        assert!(common["note"].as_str().unwrap().contains("so common"));
        assert_eq!(common["searched"], Value::Null);

        for at in 0..MAX_ENTRIES as u64 {
            answered(&ctx, &format!("n{at}"), 100 + at, "/api/n", "{}");
        }
        answered(&ctx, "last", 900, "/api/last?key=k9f2c7", "{}");
        let note = ask(&ctx, "last", "key").await["note"].to_string();
        assert!(
            note.contains("499 earlier requests were searched, and older ones are gone."),
            "{note}"
        );
    }

    #[tokio::test]
    async fn an_unclear_field_is_answered_with_the_fields_there_are() {
        let ctx = ToolContext::for_tests();
        let mut one = patch("1", 10, "/api/7001?id=a-81&sort=new", "{}");
        one.request_headers = with_header("User-Agent", "x");
        one.request_post_data = Some(r#"{"user":{"id":"u-92"}}"#.into());
        put(&ctx, one, 10);
        let error = async |id: &str, field: &str| {
            let args = json!({ "requestId": id, "field": field });
            call(&ValueOrigin, &ctx, args).await.unwrap_err()
        };
        assert_eq!(
            error("1", "id").await,
            r#""id" is in this request more than once. Ask for one of: query:id, /user/id"#
        );
        assert_eq!(
            error("1", "accountId").await,
            r#"no field "accountId" in this request. It has: path:1, path:2, query:id, query:sort, /user/id"#
        );
        assert_eq!(error("9", "id").await, "unknown requestId: 9");
        assert!(error("har:1:0", "id").await.contains("live capture only"));
    }
}
