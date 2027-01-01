//! The checks against small sites of their own. Each is asked about an answer of the shape
//! that fooled it, which must stay quiet, and about the real weakness next to it, which
//! must fire.

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use regex::Regex;
use rever_core::traffic::{RequestPatch, TrafficStore};
use rever_tools_api::tool::{BoxFuture, Browser, NoBrowser, ToolContext, ToolRegistry};
use rever_tools_api::utils::Content;
use serde_json::{Value, json};

use super::listening::Listening;

/// One request as the site got it.
#[derive(Clone, Debug)]
struct Asked {
    method: String,
    path: String,
    /// The header lines.
    head: String,
    cookie: String,
    body: String,
}

impl Asked {
    /// The values of the header `name`.
    fn all(&self, name: &str) -> Vec<&str> {
        let lines = self.head.lines().filter_map(|line| line.split_once(": "));
        lines
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
            .collect()
    }
}

fn read_request(socket: &mut TcpStream) -> Option<Asked> {
    let mut raw = Vec::new();
    let mut piece = [0u8; 4096];
    loop {
        let text = String::from_utf8_lossy(&raw).into_owned();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let length = head
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if body.len() >= length {
                let mut words = head.split(' ');
                let cookie = head
                    .lines()
                    .filter_map(|line| line.split_once(": "))
                    .find(|(name, _)| name.eq_ignore_ascii_case("cookie"));
                return Some(Asked {
                    method: words.next()?.to_owned(),
                    path: words.next()?.to_owned(),
                    head: head.to_owned(),
                    cookie: cookie.map_or(String::new(), |(_, value)| value.to_owned()),
                    body: body.to_owned(),
                });
            }
        }
        match socket.read(&mut piece) {
            Ok(0) | Err(_) => return None,
            Ok(read) => raw.extend_from_slice(&piece[..read]),
        }
    }
}

/// A site on a loopback port, what it was asked, and the app that captured some of it.
struct Site {
    port: u16,
    _open: Listening,
    seen: Arc<Mutex<Vec<Asked>>>,
    ctx: ToolContext,
}

impl Site {
    /// Every call is answered in a thread of its own, as the calls of a burst need it. An
    /// answer may start with header lines of its own and an empty one. With status 0 the site
    /// sends the text as it is and hangs up.
    fn new(answer: impl Fn(&Asked) -> (u16, String) + Send + Sync + 'static) -> Self {
        let seen: Arc<Mutex<Vec<Asked>>> = Arc::default();
        let (log, answer) = (seen.clone(), Arc::new(answer));
        let open = Listening::new(move |mut socket| {
            let (log, answer) = (log.clone(), answer.clone());
            std::thread::spawn(move || {
                let Some(asked) = read_request(&mut socket) else {
                    return;
                };
                log.lock().unwrap().push(asked.clone());
                let (status, text) = answer(&asked);
                if status == 0 {
                    let _ = socket.write_all(text.as_bytes());
                    return;
                }
                let (head, body) = text.split_once("\r\n\r\n").unwrap_or(("X: y", &text));
                let _ = write!(
                    socket,
                    "HTTP/1.1 {status} X\r\n{head}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            });
        });
        let ctx = ToolContext::new(
            Arc::new(Mutex::new(TrafficStore::default())),
            Arc::new(NoBrowser),
            std::env::temp_dir(),
        );
        Self {
            port: open.port,
            _open: open,
            seen,
            ctx,
        }
    }

    /// The app captured this call and its answer, after the ones captured before.
    fn captured(&self, id: &str, call: &str, body: Option<&str>, answer: &str) -> &Self {
        let (method, path) = call.split_once(' ').unwrap();
        let mut traffic = self.ctx.traffic.lock().unwrap();
        let at = traffic.len() as u64 + 1;
        let json = [("Content-Type".to_owned(), "application/json".to_owned())];
        let patch = RequestPatch {
            request_id: id.to_owned(),
            url: Some(format!("http://127.0.0.1:{}{path}", self.port)),
            method: Some(method.to_owned()),
            request_headers: body.map(|_| json.into_iter().collect()),
            request_post_data: body.map(str::to_owned),
            response_body: Some(answer.to_owned()),
            status: Some(200),
            started_at: Some(at),
            ..RequestPatch::default()
        };
        traffic.upsert(patch, at);
        drop(traffic);
        self
    }

    /// The result of `tool`, called with `args`.
    async fn check(&self, tool: &str, args: Value) -> Value {
        let mut registry = ToolRegistry::default();
        super::register(&mut registry);
        let result = registry.find(tool).unwrap().call(&self.ctx, args).await;
        assert!(!result.is_error, "{tool}: {:?}", result.content);
        let [Content::Text { text }] = result.content.as_slice() else {
            panic!("{tool}: {:?}", result.content);
        };
        serde_json::from_str(text).unwrap_or_else(|_| panic!("{tool}: {text}"))
    }

    fn sent(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

/// The value of `field` in a JSON request.
fn field(asked: &Asked, field: &str) -> Value {
    serde_json::from_str::<Value>(&asked.body).unwrap()[field].take()
}

// ── injection: an answer has to follow the condition ─────────────────────────

/// What a database makes of the value when it is put into a query as it is: `None` when it
/// has no condition, else whether the condition holds.
fn condition_of(value: &str) -> Option<bool> {
    static CONDITION: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"' OR (\d+)\*(\d+)=(\d+)-- -").unwrap());
    let found = CONDITION.captures(value)?;
    let number = |at: usize| found[at].parse::<u64>().unwrap();
    Some(number(1) * number(2) == number(3))
}

/// A site that stores what it is sent and answers with the new entry.
fn creating_site() -> Site {
    let next = AtomicUsize::new(41);
    let site = Site::new(move |asked| {
        let id = next.fetch_add(1, Ordering::SeqCst);
        let note = field(asked, "note");
        let entry = json!({ "id": id, "note": note, "at": format!("2026-12-24T08:00:{id}Z") });
        (201, entry.to_string())
    });
    site.captured("r", "POST /notes", Some(r#"{"note":"a"}"#), r#"{"id":40}"#);
    site
}

#[tokio::test]
async fn a_call_that_creates_something_is_no_injection() {
    for (tool, hit) in [("sqli_probe", "sqli"), ("nosqli_probe", "nosqli")] {
        let site = creating_site();
        let args = json!({ "requestId": "r", "param": "note" });
        let result = site.check(tool, args).await;
        assert_eq!(result[hit], false, "{tool}: {result}");
        // One more than when nothing had differed: the false condition again.
        assert_eq!(site.sent(), 4, "{tool}");
    }
}

/// A page that is asked for with GET reads no body.
#[tokio::test]
async fn a_parameter_that_a_call_does_not_have_goes_where_its_method_takes_one() {
    for tool in ["sqli_probe", "cmd_probe"] {
        for (call, in_query) in [
            ("GET /hives", true),
            ("GET /hives?page=1", true),
            ("DELETE /hives", true),
            ("POST /hives", false),
        ] {
            let site = Site::new(|_| (200, "hives".to_owned()));
            site.captured("r", call, None, "hives");
            let args = json!({ "requestId": "r", "param": "q" });
            site.check(tool, args).await;
            let seen = site.seen.lock().unwrap();
            assert!(!seen.is_empty(), "{tool} {call}");
            for asked in seen.iter() {
                let query = asked.path.split_once('?').map_or("", |(_, query)| query);
                let at = [query, &asked.body].map(|pairs| pairs.contains("q="));
                assert_eq!(at, [in_query, !in_query], "{tool} {call}: {asked:?}");
            }
        }
    }
}

#[tokio::test]
async fn an_answer_that_does_not_differ_takes_no_request_more_than_before() {
    for (tool, hit) in [("sqli_probe", "sqli"), ("nosqli_probe", "nosqli")] {
        let site = Site::new(|asked| (200, json!({ "searched": field(asked, "q") }).to_string()));
        site.captured("r", "POST /search", Some(r#"{"q":"a"}"#), "{}");
        let result = site
            .check(tool, json!({ "requestId": "r", "param": "q" }))
            .await;
        assert_eq!(result[hit], false, "{tool}: {result}");
        assert_eq!(site.sent(), 3, "{tool}");
    }
}

#[tokio::test]
async fn a_query_that_takes_the_condition_is_a_sql_injection() {
    let calls = AtomicUsize::new(0);
    let site = Site::new(move |asked| {
        let call = calls.fetch_add(1, Ordering::SeqCst);
        let rows = match condition_of(field(asked, "q").as_str().unwrap()) {
            Some(true) => vec!["mug", "tee"],
            _ => Vec::new(),
        };
        (
            200,
            json!({ "took": call, "trace": format!("t{call}"), "rows": rows }).to_string(),
        )
    });
    site.captured("r", "POST /search", Some(r#"{"q":"a"}"#), "{}");
    let args = json!({ "requestId": "r", "param": "q" });
    let result = site.check("sqli_probe", args).await;
    assert_eq!(result["sqli"], true, "{result}");
    assert_eq!(result["contexts"], json!(["boolean"]));
    assert_eq!(result["difference"], ".rows[]");
    assert_eq!(site.sent(), 7);
}

#[tokio::test]
async fn a_filter_that_takes_the_operator_is_a_nosql_injection_and_one_that_names_it_is_not() {
    let calls = AtomicUsize::new(0);
    let site = Site::new(move |asked| {
        let call = calls.fetch_add(1, Ordering::SeqCst);
        if field(asked, "user").get("$ne").is_some() {
            (
                200,
                json!({ "session": format!("s{call}"), "role": "admin" }).to_string(),
            )
        } else {
            (401, json!({ "error": "wrong password" }).to_string())
        }
    });
    let body = r#"{"user":"a","password":"b"}"#;
    site.captured("r", "POST /login", Some(body), "{}");
    let args = json!({ "requestId": "r", "param": "user" });
    let result = site.check("nosqli_probe", args.clone()).await;
    assert_eq!(result["nosqli"], true, "{result}");
    assert_eq!(result["contexts"], json!(["operator"]));
    assert_eq!(site.sent(), 7);

    // The answer names the operator it did not take.
    let strict = Site::new(|asked| {
        let user = field(asked, "user");
        (
            400,
            json!({ "error": format!("user must be a string, got {user}") }).to_string(),
        )
    });
    strict.captured("r", "POST /login", Some(body), "{}");
    let result = strict.check("nosqli_probe", args).await;
    assert_eq!(result["nosqli"], false, "{result}");
    assert_eq!(strict.sent(), 3);
}

/// The payload goes where the parameter is. A page that got none of it is no page that
/// evaluates nothing, and neither is one that has no such parameter.
#[tokio::test]
async fn a_template_in_a_parameter_of_the_address_is_found() {
    use rever_tools_api::tool::Tool as _;

    static PRODUCT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\{\{(\d+)\*(\d+)\}\}").unwrap());
    let site = Site::new(|asked| {
        let address = url::Url::parse(&format!("http://a.test{}", asked.path)).unwrap();
        let name = address.query_pairs().find(|(key, _)| key == "name");
        let name = name.map_or_else(String::new, |(_, value)| value.into_owned());
        let page = PRODUCT.replace_all(&name, |found: &regex::Captures| {
            let number = |at: usize| found[at].parse::<u64>().unwrap();
            (number(1) * number(2)).to_string()
        });
        (200, format!("<p>Hello {page}</p>"))
    });
    site.captured("r", "GET /hello?name=kim&page=2", None, "<p>Hello kim</p>");
    let args = json!({ "requestId": "r", "param": "name" });
    let result = site.check("ssti_probe", args).await;
    assert_eq!(result["engines"], json!(["jinja2/twig"]), "{result}");
    let all_sent = std::mem::take(&mut *site.seen.lock().unwrap());
    for asked in &all_sent {
        assert!(!asked.path.contains("name=kim"), "{}", asked.path);
        assert!(asked.path.ends_with("&page=2") && asked.body.is_empty());
    }

    let args = json!({ "requestId": "r", "param": "other" });
    let refused = crate::ssti::SstiProbe.call(&site.ctx, args).await;
    assert!(refused.is_error && site.sent() == 0, "{refused:?}");
}

// ── injection: an error has to be one of a database, and come with the quote ─

/// A search that answers `error(text, call)`, or how many it found when there is none.
fn searching_site(error: impl Fn(&str, usize) -> Option<String> + Send + Sync + 'static) -> Site {
    let calls = AtomicUsize::new(0);
    let site = Site::new(move |asked| {
        let call = calls.fetch_add(1, Ordering::SeqCst);
        match error(field(asked, "q").as_str().unwrap(), call) {
            Some(error) => (400, json!({ "error": error }).to_string()),
            None => (200, json!({ "found": 0 }).to_string()),
        }
    });
    site.captured("r", "POST /search", Some(r#"{"q":"a"}"#), "{}");
    site
}

#[tokio::test]
async fn a_search_box_with_a_parser_of_its_own_is_no_injection() {
    let args = json!({ "requestId": "r", "param": "q" });
    let parser = |text: &str, _: usize| {
        let at = text.find('\'')?;
        Some(format!(
            "Syntax error: unclosed quotation at position {at}, unterminated string"
        ))
    };
    // The error comes with every text, so the quote is not what it is about.
    let typed = |text: &str, _: usize| {
        Some(format!(
            "PostgresError: invalid input syntax for type integer: \"{text}\""
        ))
    };
    // The database was busy for one call.
    let busy = |_: &str, call: usize| {
        (call == 0).then(|| "sqlite3.OperationalError: database is locked".to_owned())
    };
    for (site, sent) in [
        (searching_site(parser), 3),
        (searching_site(typed), 4),
        (searching_site(busy), 5),
    ] {
        let result = site.check("sqli_probe", args.clone()).await;
        assert_eq!(result["sqli"], false, "{result}");
        assert_eq!(site.sent(), sent, "{result}");
        let result = site.check("nosqli_probe", args.clone()).await;
        assert_eq!(result["nosqli"], false, "{result}");
    }
}

#[tokio::test]
async fn an_error_of_a_database_that_comes_only_with_the_quote_is_an_injection() {
    let args = json!({ "requestId": "r", "param": "q" });
    // The error quotes the text, which is another one each time.
    let site = searching_site(|text, _| {
        let error = format!("near \"{}\": syntax error", text.trim_end_matches('\''));
        text.contains('\'').then_some(error)
    });
    let result = site.check("sqli_probe", args.clone()).await;
    assert_eq!(result["contexts"], json!(["error"]), "{result}");

    let site = searching_site(|text, _| {
        let error = format!("unterminated quoted string at or near \"'{text}'\"");
        text.contains('\'').then_some(error)
    });
    let result = site.check("sqli_probe", args.clone()).await;
    assert_eq!(result["sqli"], true, "{result}");
    assert_eq!(result["contexts"], json!(["error"]));
    assert_eq!(site.sent(), 3);

    // The value stands in the query as a number, and the page only names the driver. Another
    // site says it with a status that a busy server has too.
    for failed in [200, 503] {
        let site = Site::new(move |asked| {
            static QUERY: LazyLock<Regex> =
                LazyLock::new(|| Regex::new(r"^\d+(?: AND (\d+)\*(\d+)=(\d+))?$").unwrap());
            let id = field(asked, "id");
            let Some(query) = QUERY.captures(id.as_str().unwrap()) else {
                return (failed, "<b>Warning</b>: mysqli_result expected".to_owned());
            };
            let number = |at: usize| {
                query
                    .get(at)
                    .map_or(0, |n| n.as_str().parse::<u64>().unwrap())
            };
            let holds = number(1) * number(2) == number(3);
            (
                200,
                if holds {
                    "<h1>Mug</h1>"
                } else {
                    "<h1>Not found</h1>"
                }
                .to_owned(),
            )
        });
        site.captured("n", "POST /product", Some(r#"{"id":"5"}"#), "<h1>Mug</h1>");
        let number = json!({ "requestId": "n", "param": "id" });
        let result = site.check("sqli_probe", number).await;
        assert_eq!(result["sqli"], true, "{result}");
        assert_eq!(result["contexts"], json!(["boolean"]));
        assert_eq!(site.sent(), 8);
    }

    let site = searching_site(|text, _| {
        let error = "MongoServerError: SyntaxError: unterminated string literal";
        text.contains('\'').then(|| error.to_owned())
    });
    let result = site.check("nosqli_probe", args).await;
    assert_eq!(result["nosqli"], true, "{result}");
    assert_eq!(result["contexts"], json!(["error"]));
    assert_eq!(site.sent(), 3);
}

/// What a query `WHERE id = '<value>'` finds: the mug for its number, or for a condition
/// that holds.
fn quoted_lookup(id: &str) -> &'static str {
    if id == "5" || condition_of(id) == Some(true) {
        "<h1>Mug</h1>"
    } else {
        "<h1>Not found</h1>"
    }
}

#[tokio::test]
async fn a_page_that_names_its_database_anyway_does_not_hide_a_blind_injection() {
    let page = |id: &str| format!("{}<footer>Runs on MySQL</footer>", quoted_lookup(id));
    let site = Site::new(move |asked| (200, page(field(asked, "id").as_str().unwrap())));
    site.captured("r", "POST /product", Some(r#"{"id":"5"}"#), &page("5"));
    let args = json!({ "requestId": "r", "param": "id" });
    let result = site.check("sqli_probe", args).await;
    assert_eq!(result["sqli"], true, "{result}");
    assert_eq!(result["contexts"], json!(["boolean"]));
    // The footer is no error, so nothing is asked about the record 5 itself.
    let seen = site.seen.lock().unwrap();
    assert!(!seen.iter().any(|asked| asked.body.contains("5 AND")));
    assert_eq!(seen.len(), 7);
}

#[tokio::test]
async fn a_database_that_only_some_pages_name_does_not_hide_a_blind_injection() {
    let args = json!({ "requestId": "r", "param": "id" });
    let footer = |id: &str| format!("{}<footer>Runs on MySQL</footer>", quoted_lookup(id));
    let not_found = |id: &str| match quoted_lookup(id) {
        "<h1>Not found</h1>" => "<h1>Not found</h1><p>MySQL has no such row</p>".to_owned(),
        found => found.to_owned(),
    };
    // The answer of the captured call was not kept, or it is no page of that kind.
    type Page = fn(&str) -> String;
    let pages: [(Page, &str); 2] = [(footer, ""), (not_found, "<h1>Mug</h1>")];
    for (page, kept) in pages {
        let site = Site::new(move |asked| (200, page(field(asked, "id").as_str().unwrap())));
        site.captured("r", "POST /product", Some(r#"{"id":"5"}"#), kept);
        let result = site.check("sqli_probe", args.clone()).await;
        assert_eq!(result["sqli"], true, "{result}");
        assert_eq!(result["contexts"], json!(["boolean"]));
        assert_eq!(site.sent(), 9);
    }

    // A number that is checked before the query: both ways show nothing. The clock takes
    // the request that the second way would need.
    for (clock, sent) in [(false, 6), (true, 5)] {
        let calls = AtomicUsize::new(0);
        let site = Site::new(move |asked| {
            let call = calls.fetch_add(1, Ordering::SeqCst);
            let id = field(asked, "id");
            let error = match id.as_str().unwrap().parse::<u64>() {
                Ok(_) => "",
                Err(_) => "PostgresError: invalid input syntax for type integer",
            };
            let at = if clock { call } else { 0 };
            (200, json!({ "error": error, "at": at }).to_string())
        });
        site.captured("r", "POST /product", Some(r#"{"id":"5"}"#), "{}");
        let result = site.check("sqli_probe", args.clone()).await;
        assert_eq!(result["sqli"], false, "{result}");
        assert_eq!(site.sent(), sent, "{result}");
    }
}

// ── access: a denial has to be one ───────────────────────────────────────────

/// A site that takes a call and answers `body(call, who)`: with a 200 whoever asks.
fn account_site(body: impl Fn(usize, &str) -> String + Send + Sync + 'static) -> Site {
    let calls = AtomicUsize::new(0);
    let site = Site::new(move |asked| {
        let call = calls.fetch_add(1, Ordering::SeqCst);
        (200, body(call, &asked.cookie))
    });
    site.captured("r", "POST /orders", Some(r#"{"item":"mug"}"#), "{}");
    site
}

#[tokio::test]
async fn a_call_that_changes_something_is_not_asked_again_to_be_sure() {
    let args = json!({ "requestId": "r", "ownerCookie": "session=ann" });
    let ann = r#"{"owner":"ann","email":"ann@example.test","orders":["mug"]}"#;
    // Without a session the order is ann's, and a wrong one gets another page: that may be
    // a page that changed by itself, so a person has to look.
    let site = account_site(move |_, cookie| match cookie {
        "session=reverbogus0" => r#"{"error":"please sign in again to continue"}"#.to_owned(),
        _ => ann.to_owned(),
    });
    let result = site.check("noauth_probe", args.clone()).await;
    assert_eq!(result["brokenAuth"], false, "{result}");
    assert_eq!(result["vulnerable"], false);
    assert_eq!(result["findings"][0]["status"], "candidate");
    assert_eq!(site.sent(), 3);
    // A wrong session gets ann's order and only the call without one does not: no page
    // changes and changes back by itself.
    let site = account_site(move |_, cookie| match cookie {
        "" => r#"{"error":"please sign in again to continue"}"#.to_owned(),
        _ => ann.to_owned(),
    });
    let result = site.check("noauth_probe", args.clone()).await;
    assert_eq!(result["brokenAuth"], true, "{result}");
    assert_eq!(site.sent(), 3);
    // Every call makes an order of its own.
    let site = account_site(|call, _| {
        json!({ "id": 40 + call, "item": "mug", "state": "new" }).to_string()
    });
    let result = site.check("noauth_probe", args).await;
    assert_eq!(result["brokenAuth"], false, "{result}");
    assert_eq!(result["findings"], Value::Null);
    assert_eq!(site.sent(), 3);
}

// ── race: the action has to take effect more than once ───────────────────────

/// How a site handles a call to its action.
#[derive(Clone, Copy, PartialEq)]
enum Guard {
    /// It looks whether the coupon is used, and marks it used a moment later.
    CheckThenAct,
    /// The same, and whoever opens the wallet may use the coupon again.
    OpenedAgain,
    /// It looks and marks in one step.
    Locked,
    /// Each call succeeds and the coupon still counts once.
    Repeatable,
}

/// A site with a coupon that adds ten to a balance, which `/wallet` shows. Every call that
/// it takes is answered with the same words.
fn coupon_site(guard: Guard) -> Site {
    let state = Arc::new(Mutex::new((false, 100)));
    let site = Site::new(move |asked| {
        if asked.method == "GET" {
            let mut state = state.lock().unwrap();
            state.0 &= guard != Guard::OpenedAgain;
            return (
                200,
                json!({ "owner": "ann", "balance": state.1 }).to_string(),
            );
        }
        let taken = (200, json!({ "message": "coupon applied" }).to_string());
        let mut held = state.lock().unwrap();
        if held.0 && guard != Guard::Repeatable {
            return (409, json!({ "error": "coupon already used" }).to_string());
        }
        if matches!(guard, Guard::CheckThenAct | Guard::OpenedAgain) {
            drop(held);
            std::thread::sleep(std::time::Duration::from_millis(500));
            held = state.lock().unwrap();
        } else if held.0 {
            return taken;
        }
        *held = (true, held.1 + 10);
        taken
    });
    let wallet = r#"{"owner":"ann","balance":100}"#;
    site.captured("w", "GET /wallet", None, wallet).captured(
        "r",
        "POST /coupon/redeem",
        Some(r#"{"code":"SAVE"}"#),
        r#"{"message":"coupon applied"}"#,
    );
    site
}

#[tokio::test]
async fn a_coupon_that_counts_more_than_once_is_a_race_although_every_answer_is_the_same() {
    let site = coupon_site(Guard::CheckThenAct);
    let result = site.check("race_probe", json!({ "requestId": "r" })).await;
    assert_eq!(result["vulnerable"], true, "{result}");
    assert_eq!(result["read"], json!(["GET /wallet"]));
    let seen = site.seen.lock().unwrap();
    let posts = seen.iter().filter(|asked| asked.method == "POST").count();
    assert_eq!((posts, seen.len() - posts), (15, 2));
}

#[tokio::test]
async fn a_page_that_changes_something_when_it_is_read_does_not_hide_a_race() {
    let site = coupon_site(Guard::OpenedAgain);
    let result = site.check("race_probe", json!({ "requestId": "r" })).await;
    assert_eq!(result["aloneAfterwards"], 409, "{result}");
    assert_eq!(result["vulnerable"], true, "{result}");
}

#[tokio::test]
async fn a_coupon_that_counts_once_is_no_race() {
    let args = json!({ "requestId": "r" });
    // Every call succeeds: at most something for a person to look at.
    let site = coupon_site(Guard::Repeatable);
    let result = site.check("race_probe", args.clone()).await;
    assert_eq!(result["vulnerable"], false, "{result}");
    assert_eq!(result["successes"], 14);
    assert_eq!(result["findings"][0]["status"], "candidate");
    // One call succeeds and the others are refused.
    let site = coupon_site(Guard::Locked);
    let result = site.check("race_probe", args).await;
    assert_eq!(result["vulnerable"], false, "{result}");
    assert_eq!(result["successes"], 1);
    assert_eq!(result["findings"], Value::Null);
}

#[tokio::test]
async fn a_race_reads_pages_and_no_address_that_acts() {
    let site = Site::new(|_| (200, json!({ "balance": 5 }).to_string()));
    let wallet = r#"{"balance":5}"#;
    let twin = "GET /wallet/transfer?to=ann&amount=1";
    for (id, call) in [
        ("a", "GET /wallet"),
        ("b", "GET /wallet/today"),
        ("c", "GET /wallet"),
        ("d", twin),
        ("e", "GET /token/refresh"),
        ("f", "GET /notices/read"),
    ] {
        site.captured(id, call, None, wallet);
    }
    let body = r#"{"to":"ann","amount":1}"#;
    site.captured("r", "POST /wallet/transfer", Some(body), wallet);
    site.captured("g", "GET /account/checkout", None, wallet);
    let result = site.check("race_probe", json!({ "requestId": "r" })).await;
    // The page that the site asked for twice first.
    assert_eq!(result["read"], json!(["GET /wallet"]), "{result}");
}

#[tokio::test]
async fn a_call_that_only_shows_its_form_again_is_not_sent() {
    let page = |token: &str| {
        format!(
            r#"<h1>Invite</h1><form><input name="t" value="{token}"><button>Send</button></form>"#
        )
    };
    let shown = page("c");
    let site = Site::new(move |_| (200, shown.clone()));
    site.captured("p", "GET /invite", None, &page("a"))
        .captured("r", "POST /invite", Some("{}"), &page("b"));
    let result = site.check("race_probe", json!({ "requestId": "r" })).await;
    assert_eq!(result["vulnerable"], false, "{result}");
    assert_eq!(result["fired"], false);
    assert_eq!(site.sent(), 0);
    // That it was not tested has to be seen.
    assert_eq!(result["findings"][0]["status"], "candidate");
    assert!(
        result["note"]
            .as_str()
            .unwrap()
            .contains("Nothing was sent")
    );
}

// ── files and fetches: a page that changes by itself proves nothing ──────────

/// How a guest book answers the nth note under a name, and whether it shows.
type Takes = fn(usize, &str) -> (u16, &'static str, bool);

/// A guest book that keeps each note in a file of the name it is given and shows the
/// notes of its folder.
fn guest_book(takes: Takes) -> Site {
    let (written, shown) = (AtomicUsize::new(0), Mutex::new(String::new()));
    let site = Site::new(move |asked| {
        let url = url::Url::parse(&format!("http://book.test{}", asked.path)).unwrap();
        let field = |name: &str| {
            url.query_pairs()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.into_owned())
        };
        let (Some(name), Some(note)) = (field("name"), field("note")) else {
            return (200, shown.lock().unwrap().clone());
        };
        let (status, words, shows) = takes(written.fetch_add(1, Ordering::SeqCst) + 1, &name);
        if shows {
            *shown.lock().unwrap() += &format!("<li>{note}</li>");
        }
        (status, format!("<p>{words}</p><i>{name}</i>"))
    });
    site.captured("note", "GET /book?name=kim&note=hello", None, "thanks");
    site
}

#[tokio::test]
async fn a_note_that_is_missing_once_is_no_file_outside_of_the_folder() {
    const OK: &str = "thanks";
    let args = json!({ "requestId": "note", "param": "name" });
    let folder = guest_book(|_, name| (200, OK, !name.starts_with("../")));
    let out = folder.check("path_write_probe", args.clone()).await;
    assert_eq!(out["arbitraryWrite"], true, "{out}");

    let quiet: [Takes; 6] = [
        // Drops a name with a slash, or with two dots, and says nothing.
        |_, name| (200, OK, !name.contains('/')),
        |_, name| (200, OK, !name.contains("..")),
        // Refuses the traversal, by the status or in words.
        |_, name| match name.starts_with("../") {
            true => (400, OK, false),
            false => (200, OK, true),
        },
        |_, name| match name.starts_with("../") {
            true => (200, "invalid name", false),
            false => (200, OK, true),
        },
        // Takes one note, or every other one.
        |nth, _| (200, OK, nth == 1),
        |nth, _| (200, OK, nth % 2 == 1),
    ];
    for (at, takes) in quiet.into_iter().enumerate() {
        let out = guest_book(takes)
            .check("path_write_probe", args.clone())
            .await;
        assert_eq!(out["arbitraryWrite"], false, "{at}: {out}");
        assert_eq!(out["plainSeen"], true, "{at}: {out}");
    }
}

/// A link preview. `answers` gets the number of the call and the address to fetch.
fn preview_site(answers: fn(usize, &str) -> u16) -> Site {
    let calls = AtomicUsize::new(0);
    let site = Site::new(move |asked| {
        let nth = calls.fetch_add(1, Ordering::SeqCst) + 1;
        let address = field(asked, "url");
        let status = answers(nth, address.as_str().unwrap_or_default());
        (status, "{\"title\":\"\"}".to_owned())
    });
    let body = r#"{"url":"https://news.test/1"}"#;
    site.captured(
        "preview",
        "POST /preview",
        Some(body),
        "{\"title\":\"News\"}",
    );
    site
}

#[tokio::test]
async fn an_outside_address_that_failed_once_does_not_make_the_inside_one_a_fetch() {
    let args = json!({ "requestId": "preview" });
    let fetching = preview_site(|_, address| match address.contains("127.0.0.1") {
        true => 200,
        false => 502,
    });
    let out = fetching.check("ssrf_probe", args.clone()).await;
    assert_eq!(out["vulnerable"], true, "{out}");
    assert_eq!(fetching.sent(), 4);
    // The 502 of the outside address is a part of the proof.
    let count = "2 of 4 requests had no answer (HTTP 429 or 502 to 504).";
    let (field, said) = out.as_object().unwrap().iter().next_back().unwrap();
    assert_eq!((field.as_str(), said), ("unanswered", &json!(count)));

    let quiet: [fn(usize, &str) -> u16; 3] = [
        // Too busy when it is asked for the outside address again.
        |nth, _| match nth {
            1 => 502,
            2 | 3 => 200,
            _ => 429,
        },
        // Down for the first call, or for every other one.
        |nth, _| if nth == 1 { 503 } else { 200 },
        |nth, _| if nth % 2 == 1 { 503 } else { 200 },
    ];
    for answers in quiet {
        let out = preview_site(answers)
            .check("ssrf_probe", args.clone())
            .await;
        assert_eq!(out["vulnerable"], false, "{out}");
    }
}

// ── grants: an ended session turns every origin away ─────────────────────────

const PARTNER: &str = "https://partner.test";

/// The requests that a site has no time for.
type Busy = fn(&Asked) -> bool;

/// A page with a reset link and a socket that let an origin in. A `strict` site lets in its
/// partner alone and links to its own host, the other one takes the origin and the host it
/// is sent. Without a session (`alive`) nobody gets anything.
fn granting_site(alive: bool, strict: bool, busy: Busy) -> Site {
    let link = |host: &str| format!("<a href=\"http://{host}/reset?token=a1b2c3\">reset</a>");
    let port = Arc::new(AtomicUsize::new(0));
    let own_port = port.clone();
    let site = Site::new(move |asked| {
        let upgrade = !asked.all("upgrade").is_empty();
        if !alive {
            return (
                if upgrade { 403 } else { 200 },
                "<h1>Sign in</h1>".to_owned(),
            );
        }
        let hosts = asked.all("host");
        let [host] = hosts[..] else {
            return (400, String::new());
        };
        let page = match strict {
            true => link(&format!("127.0.0.1:{}", own_port.load(Ordering::SeqCst))),
            false => link(host),
        };
        if busy(asked) {
            return (429, page);
        }
        let origin = asked.all("origin").concat();
        if strict && origin != PARTNER {
            return (if upgrade { 403 } else { 200 }, page);
        }
        let grant = format!("Access-Control-Allow-Origin: {origin}\r\n\r\n{page}");
        (if upgrade { 101 } else { 200 }, grant)
    });
    port.store(site.port.into(), Ordering::SeqCst);
    let own = format!("127.0.0.1:{}", site.port);
    for (id, scheme, status) in [("page", "http", 200), ("socket", "ws", 101)] {
        site.captured(id, "GET /page", None, &link(&own));
        let headers = |all: &[(&str, &str)]| {
            let all = all.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned()));
            Some(all.collect())
        };
        let patch = RequestPatch {
            request_id: id.to_owned(),
            url: Some(format!("{scheme}://{own}/page")),
            status: Some(status),
            request_headers: headers(&[("Origin", PARTNER), ("Cookie", "sid=1")]),
            response_headers: headers(&[("Access-Control-Allow-Origin", PARTNER)]),
            ..RequestPatch::default()
        };
        site.ctx.traffic.lock().unwrap().upsert(patch, 9);
    }
    site
}

#[tokio::test]
async fn an_ended_session_is_no_refusal_of_an_origin_or_a_host() {
    for (alive, strict, expected) in [
        (true, false, Some("validated")),
        (true, true, None),
        (false, true, Some("candidate")),
    ] {
        for (tool, id) in [
            ("cors_probe", "page"),
            ("websocket_probe", "socket"),
            ("host_header_probe", "page"),
        ] {
            let site = granting_site(alive, strict, |_| false);
            let out = site.check(tool, json!({ "requestId": id })).await;
            let rows = out["findings"].as_array().unwrap();
            // The page of the partner is https, so the plain socket is noted too.
            let rows = rows.iter().filter(|row| row["tag"] != "ws_cleartext");
            let found: Vec<&str> = rows.filter_map(|row| row["status"].as_str()).collect();
            assert_eq!(found, expected.as_slice(), "{tool} {alive} {strict}: {out}");
        }
    }
}

/// The captured origin gets its grant after the pause. That the others got none before it says
/// nothing.
#[tokio::test]
async fn a_busy_site_refuses_no_origin_and_no_host() {
    fn origin(asked: &Asked) -> String {
        asked.all("origin").concat()
    }
    let busy: [(&str, &str, Busy); 4] = [
        ("cors_probe", "page", |asked| origin(asked) != PARTNER),
        ("cors_probe", "page", |asked| origin(asked) == "null"),
        ("websocket_probe", "socket", |asked| origin(asked) == "null"),
        ("host_header_probe", "page", |_| true),
    ];
    for (tool, id, busy) in busy {
        let site = granting_site(true, true, busy);
        let out = site.check(tool, json!({ "requestId": id })).await;
        let rows = out["findings"].as_array().unwrap();
        let rows = rows.iter().filter(|row| row["tag"] != "ws_cleartext");
        let found: Vec<&str> = rows.filter_map(|row| row["status"].as_str()).collect();
        assert_eq!(found, ["candidate"], "{tool}: {out}");
    }
}

/// `origin: /garden\.test$/` of the `cors` package lets every name in that ends so, and a page
/// of the site says the name. A site that compares the whole origin lets nobody in.
#[tokio::test]
async fn an_origin_that_looks_like_the_own_name_is_tried_too() {
    type Rule = fn(&str) -> bool;
    let rules: [(Rule, bool); 4] = [
        (|origin| origin.ends_with("garden.test"), true),
        (|origin| origin.starts_with("https://garden.test"), true),
        (|origin| origin == "null", true),
        (|origin| origin == "https://garden.test", false),
    ];
    for (lets_in, weak) in rules {
        let site = Site::new(move |asked| {
            let origin = asked.all("origin").concat();
            let upgrade = !asked.all("upgrade").is_empty();
            match lets_in(&origin) {
                true => {
                    let grant = format!(
                        "Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true\r\n\r\n{{}}"
                    );
                    (if upgrade { 101 } else { 200 }, grant)
                }
                false => (if upgrade { 403 } else { 200 }, "{}".to_owned()),
            }
        });
        site.captured("home", "GET /", None, "<footer>help@garden.test</footer>");
        let own = format!("127.0.0.1:{}", site.port);
        for (id, scheme, status) in [("page", "http", 200), ("socket", "ws", 101)] {
            let cookie = [("Cookie".to_owned(), "sid=1".to_owned())];
            let patch = RequestPatch {
                request_id: id.to_owned(),
                url: Some(format!("{scheme}://{own}/me")),
                method: Some("GET".to_owned()),
                status: Some(status),
                request_headers: Some(cookie.into_iter().collect()),
                ..RequestPatch::default()
            };
            site.ctx.traffic.lock().unwrap().upsert(patch, 9);
        }
        for (tool, id) in [("cors_probe", "page"), ("websocket_probe", "socket")] {
            let out = site.check(tool, json!({ "requestId": id })).await;
            assert_eq!(out["vulnerable"], weak, "{tool}: {out}");
        }
    }
}

// ── a redirect out of the site ───────────────────────────────────────────────

/// A site that sends every call away to `to` with `status`, and the calls the checks take.
fn leaving_site(status: u16, to: String) -> Site {
    let site = Site::new(move |asked| {
        let origin = asked
            .all("origin")
            .first()
            .copied()
            .unwrap_or("*")
            .to_owned();
        // A search repeats what was asked, as many redirects do in the link they show.
        let echo = if asked.path.starts_with("/search") {
            asked.body.as_str()
        } else {
            ""
        };
        let grant = format!(
            "Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Credentials: true"
        );
        (
            status,
            format!("Location: {to}\r\n{grant}\r\nCache-Control: public, max-age=60\r\n\r\n{echo}"),
        )
    });
    with_calls(site)
}

/// `site` once the app captured the calls that the checks take.
fn with_calls(site: Site) -> Site {
    let form = "application/x-www-form-urlencoded";
    let upload = "--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\nx\r\n--B--\r\n";
    let page = format!("GET {PAGE}");
    for (id, call, kind, body) in [
        (
            "json",
            "POST /search",
            "application/json",
            Some(r#"{"q":"a"}"#),
        ),
        ("form", "POST /account", form, Some("name=a&content=b")),
        (
            "upload",
            "POST /upload",
            "multipart/form-data; boundary=B",
            Some(upload),
        ),
        ("xml", "POST /xml", "application/xml", Some("<a>b</a>")),
        (
            "graphql",
            "POST /graphql",
            "application/json",
            Some(r#"{"query":"{ me { id } }"}"#),
        ),
        ("page", page.as_str(), "text/html", None),
    ] {
        site.captured(id, call, body, "ok");
        let headers = |all: &[(&str, &str)]| {
            let all = all.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned()));
            Some(all.collect())
        };
        let patch = RequestPatch {
            request_id: id.to_owned(),
            request_headers: headers(&[
                ("Content-Type", kind),
                ("Origin", PARTNER),
                ("Cookie", "sid=1"),
            ]),
            response_headers: headers(&[("Access-Control-Allow-Origin", PARTNER)]),
            ..RequestPatch::default()
        };
        site.ctx.traffic.lock().unwrap().upsert(patch, 9);
    }
    site
}

#[tokio::test]
async fn no_check_goes_to_the_host_a_redirect_names_or_calls_it_a_hit() {
    let mut wrong = Vec::new();
    for status in [302, 307] {
        for (tool, id, param) in [
            ("sqli_probe", "json", Some("q")),
            ("nosqli_probe", "json", Some("q")),
            ("ssti_probe", "json", Some("q")),
            ("cmd_probe", "json", Some("q")),
            ("payload_probe", "json", Some("q")),
            ("crlf_test", "json", Some("q")),
            ("lfi_probe", "json", Some("q")),
            ("path_write_probe", "form", Some("name")),
            ("race_probe", "form", None),
            ("csrf_probe", "form", None),
            ("file_upload_probe", "upload", None),
            ("xxe_probe", "xml", None),
            ("graphql_probe", "graphql", None),
            ("cors_probe", "page", None),
            ("cache_poison_probe", "page", None),
            ("open_redirect_probe", "page", Some("next")),
            ("ssrf_probe", "page", Some("url")),
            ("host_header_probe", "page", None),
            ("noauth_probe", "page", None),
        ] {
            let elsewhere = Site::new(|asked| (200, format!("{} {}", asked.path, asked.body)));
            let away = format!("http://127.0.0.1:{}/away", elsewhere.port);
            let site = leaving_site(status, away);
            let mut args = json!({ "requestId": id });
            if let Some(param) = param {
                args["param"] = json!(param);
            }
            let out = site.check(tool, args).await;
            assert!(site.sent() > 0, "{tool} {status}: {out}");
            if tool == "race_probe" {
                // Nothing shows what the calls did, so a person looks.
                assert_eq!(out["findings"][0]["status"], "candidate", "{out}");
                assert_eq!(out["findings"][0]["severity"], "low", "{out}");
                assert!(seen_by_a_scan(&out).contains("/away"), "{out}");
            }
            // What the scan takes for a hit, and the row that this check has for one.
            let hit = out.as_object().is_some_and(|all| {
                let said = all.iter().filter(|(_, value)| **value == json!(true));
                said.map(|(key, _)| key.as_str())
                    .any(|key| !["ok", "sent", "fired"].contains(&key))
            });
            let shown = out["reflections"]
                .as_array()
                .is_some_and(|rows| rows.iter().any(|row| row["reflectedRaw"] == true));
            if elsewhere.sent() > 0 || hit || shown {
                wrong.push((tool, status, elsewhere.sent(), hit || shown));
            }
        }
    }
    assert!(wrong.is_empty(), "check, status, sent away, hit: {wrong:?}");
}

#[tokio::test]
async fn a_redirect_out_of_the_site_still_shows_what_the_site_did() {
    let elsewhere = Site::new(|_| (200, "ok".to_owned()));
    let away = format!("http://127.0.0.1:{}", elsewhere.port);

    // A login that ends on the page of another host.
    let to = away.clone();
    let login = Site::new(move |asked| {
        let page = match condition_of(field(asked, "q").as_str().unwrap()) {
            Some(true) => "home",
            _ => "login",
        };
        (302, format!("Location: {to}/{page}?from=app\r\n\r\n"))
    });
    // The value is written into the address as it is.
    let to = away.clone();
    let header = Site::new(move |asked| {
        let next = field(asked, "q").as_str().unwrap().to_owned();
        (302, format!("Location: {to}/{next}\r\n\r\n"))
    });
    // The address takes the host a header names, and a cache keeps the first answer.
    let kept = Mutex::new(std::collections::HashMap::<String, String>::new());
    let cache = Site::new(move |asked| {
        let host = asked
            .all("x-forwarded-host")
            .first()
            .copied()
            .unwrap_or("app.example")
            .to_owned();
        let mut kept = kept.lock().unwrap();
        let answer = kept.entry(asked.path.clone()).or_insert_with(|| {
            format!("Location: http://{host}/home\r\nCache-Control: public, max-age=60\r\n\r\n")
        });
        (302, answer.clone())
    });
    for (tool, site, call, hit) in [
        ("sqli_probe", &login, "POST /login", "sqli"),
        ("crlf_test", &header, "POST /go", "vulnerable"),
        ("cache_poison_probe", &cache, "GET /start", "vulnerable"),
    ] {
        let body = call.starts_with("POST").then_some(r#"{"q":"a"}"#);
        site.captured("r", call, body, "{}");
        let mut args = json!({ "requestId": "r" });
        if body.is_some() {
            args["param"] = json!("q");
        }
        let out = site.check(tool, args).await;
        assert_eq!(out[hit], true, "{tool}: {out}");
        assert_eq!(elsewhere.sent(), 0, "{tool}");
    }
}

/// The text of a split header with a script, and the row of the check that sent only that.
async fn split_script(answer: impl Fn(&str) -> (u16, String) + Send + Sync + 'static) -> Value {
    sent_alone("\r\n\r\n<script>alert(1)</script>", answer).await
}

/// A site answers with a list that the other checks write into at the same time. A script in it
/// that no control has can be theirs, and one that the control does not get can be this one's own
/// text in a list that is short or an answer that did not come. None of it says that the headers
/// ended there.
#[tokio::test]
async fn a_script_in_a_list_that_others_write_into_is_no_split_header() {
    const THEIRS: &str = "<script>alert(1)</script>";
    let broken = |note: &str| note.contains('\n');
    let safe = |note: &str| note.replace('<', "&lt;");
    for (case, answer) in [
        // The text of another check, gone when the control comes.
        (
            "theirs",
            Box::new(move |note: &str| -> (u16, String) {
                let other = if broken(note) { THEIRS } else { "tea" };
                (200, json!([other, safe(note)]).to_string())
            }) as Box<dyn Fn(&str) -> (u16, String) + Send + Sync>,
        ),
        // Its own text, and the entries of others pushed that of the control out.
        (
            "pushed out",
            Box::new(move |note: &str| -> (u16, String) {
                let last = if broken(note) { note } else { "tea" };
                (200, json!(["milk", last]).to_string())
            }),
        ),
        // The site says each text back, and is busy when the control comes.
        (
            "busy",
            Box::new(move |note: &str| match broken(note) {
                true => (200, note.trim().to_owned()),
                false => (503, "busy".to_owned()),
            }),
        ),
        // The site says the last text back, and another check wrote one before the control.
        (
            "last",
            Box::new(move |note: &str| -> (u16, String) {
                let last = if broken(note) { note.trim() } else { "tea" };
                (200, last.to_owned())
            }),
        ),
    ] {
        let out = split_script(answer).await;
        assert_eq!(out["vulnerable"], false, "{case}: {out}");
        // Its own script begins the body, and nothing says that the text goes to a header.
        let open = out["findings"][0]["status"] == "candidate";
        assert_eq!(open, ["busy", "last"].contains(&case), "{case}: {out}");
    }
}

/// The value is written into a header as it is, so what stands behind its empty line is the
/// start of the body.
#[tokio::test]
async fn a_script_that_begins_the_body_behind_a_header_is_a_split_header() {
    let out = split_script(|note| {
        let rest = "X-Rest: y\r\n\r\n<p>Saved</p>";
        (200, format!("X-Note: {note}\r\n{rest}"))
    })
    .await;
    assert_eq!(out["vulnerable"], true, "{out}");
    assert_eq!(out["results"][0]["bodyHasScript"], true, "{out}");
}

/// The result of the check with `payload` alone at a site that answers the text with `answer`.
async fn sent_alone(
    payload: &str,
    answer: impl Fn(&str) -> (u16, String) + Send + Sync + 'static,
) -> Value {
    let site = Site::new(move |asked| answer(field(asked, "note").as_str().unwrap()));
    site.captured("r", "POST /notes", Some(r#"{"note":"a"}"#), "[]");
    let args = json!({ "requestId": "r", "param": "note", "payloads": [payload] });
    let out = site.check("crlf_test", args).await;
    assert_eq!(out["vulnerable"], out["results"][0]["injected"], "{out}");
    out
}

/// What a server makes of the text before it writes it into a header: percent codes and the two
/// letters that end in the bytes of a line break are one.
fn written(note: &str) -> String {
    let text = percent_encoding::percent_decode_str(note).decode_utf8_lossy();
    text.replace("\u{560a}\u{560d}", "\r\n")
}

const HEADERS: [&str; 5] = [
    "\r\nX-Injected: 1",
    "%0d%0aX-Injected:%201",
    "%0d%0aSet-Cookie:%20injected=1",
    "%E5%98%8A%E5%98%8DX-Injected: 1",
    "%0d%0aSet-Cookie:%20pwn=1",
];

/// A server or a proxy sets a header of that name by itself, another request left it, or the
/// server writes a cookie of its own that repeats the text. None of it is the header of this
/// request.
#[tokio::test]
async fn a_header_that_the_site_writes_itself_is_no_split_header() {
    for payload in HEADERS {
        for (case, head) in [
            ("its own", "X-Injected: 1\r\nSet-Cookie: injected=1; Path=/"),
            (
                "of another request",
                "X-Injected: 712345678\r\nSet-Cookie: pwn=712345678",
            ),
        ] {
            let out = sent_alone(payload, move |_| (200, format!("{head}\r\n\r\nok"))).await;
            assert_eq!(out["vulnerable"], false, "{case} {payload:?}: {out}");
            assert_eq!(out["findings"], Value::Null, "{case} {payload:?}: {out}");
        }
        // The line breaks are gone, and the rest stands in a cookie and in a header of the site.
        let out = sent_alone(payload, |note| {
            let note = written(note).replace(['\r', '\n'], "");
            let head = format!("Set-Cookie: last={note}; Path=/\r\nX-Injected: for {note}");
            (200, format!("{head}\r\n\r\nok"))
        })
        .await;
        assert_eq!(out["vulnerable"], false, "{payload:?}: {out}");
        assert_eq!(out["findings"], Value::Null, "{payload:?}: {out}");
    }
}

#[tokio::test]
async fn a_header_of_exactly_this_request_is_a_split_header() {
    // The last ones are of a caller: two headers, and everything in percent codes.
    let own = [
        "\r\nX-One: 1\r\nSet-Cookie: a=1; Path=/",
        "%0D%0ASet-Cookie%3A%20b%3D1",
        "%250d%250aX-Injected:%201",
    ];
    for payload in HEADERS.into_iter().chain(own) {
        let out = sent_alone(payload, |note| {
            let note = written(&written(note));
            (200, format!("X-Note: /go/{note}?from=app\r\n\r\nok"))
        })
        .await;
        assert_eq!(out["vulnerable"], true, "{payload:?}: {out}");
        assert!(out.get("findings").is_none(), "{payload:?}: {out}");
    }
}

/// A payload of a caller that has no place for a number: the header came, and nobody can say that
/// it is the one of this request.
#[tokio::test]
async fn a_header_without_a_number_is_a_candidate_and_says_so() {
    for payload in ["\r\nX-Injected: yes", "%0d%0aSet-Cookie:%20sid=evil"] {
        let out = sent_alone(payload, |note| {
            (200, format!("X-Note: {}\r\n\r\nok", written(note)))
        })
        .await;
        assert_eq!(out["vulnerable"], false, "{out}");
        assert_eq!(out["findings"][0]["status"], "candidate", "{out}");
        assert!(seen_by_a_scan(&out).contains("cannot be proven"), "{out}");
        let out = sent_alone(payload, |_| {
            let head = "X-Injected: no\r\nSet-Cookie: id=sid=evil";
            (200, format!("{head}\r\n\r\nok"))
        })
        .await;
        assert_eq!(out["findings"], Value::Null, "{out}");
    }
}

/// The part of a result that a scan writes into its finding.
fn seen_by_a_scan(out: &Value) -> String {
    let text = serde_json::to_string_pretty(out).unwrap();
    text.chars().take(400).collect()
}

/// The answer names the file on the site, or on another host in its body or in the
/// redirect that it is.
#[tokio::test]
async fn an_uploaded_file_is_read_back_from_the_site_and_from_no_other_host() {
    for (own, status) in [(true, 200), (false, 200), (false, 302)] {
        let elsewhere = Site::new(|_| (200, "ok".to_owned()));
        let other = format!("http://127.0.0.1:{}", elsewhere.port);
        let stored = Mutex::new(String::new());
        let site = Site::new(move |asked| {
            let mut stored = stored.lock().unwrap();
            if asked.method == "GET" {
                return (200, format!("X: y\r\n\r\n{stored}"));
            }
            stored.clone_from(&asked.body);
            let name = asked.body.split_once("filename=\"").unwrap().1;
            let name = name.split('"').next().unwrap();
            let host = if own { "" } else { other.as_str() };
            let address = format!("{host}/files/{name}");
            if status == 302 {
                return (302, format!("Location: {address}\r\n\r\n"));
            }
            (200, json!({ "url": address }).to_string())
        });
        let upload = "--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\nx\r\n--B--\r\n";
        site.captured("r", "POST /upload", Some(upload), "{}");
        let kind = (
            "Content-Type".to_owned(),
            "multipart/form-data; boundary=B".to_owned(),
        );
        let patch = RequestPatch {
            request_id: "r".to_owned(),
            request_headers: Some([kind].into_iter().collect()),
            ..RequestPatch::default()
        };
        site.ctx.traffic.lock().unwrap().upsert(patch, 9);
        let out = site
            .check("file_upload_probe", json!({ "requestId": "r" }))
            .await;
        assert_eq!(out["vulnerable"], own, "{out}");
        assert_eq!(elsewhere.sent(), 0, "{out}");
        if !own {
            assert_eq!(out["findings"][0]["status"], "candidate", "{out}");
            assert_eq!(out["findings"][0]["severity"], "low", "{out}");
            let address = format!("http://127.0.0.1:{}/files/", elsewhere.port);
            assert!(seen_by_a_scan(&out).contains(&address), "{out}");
        }
    }
}

// ── csrf: a stranger does not have the token ─────────────────────────────────

/// What a site does with a form it refuses.
type Refuses = fn(&Asked) -> Option<(u16, String)>;

/// A form of a site that calls its token `k`, and what the site does with a wrong one.
fn form_site(refuses: Refuses) -> Site {
    let site = Site::new(move |asked| match asked.path.as_str() {
        "/done" => (200, "<h1>Thank you</h1>".to_owned()),
        "/form" => (200, "<h1>Pay</h1><p>Fill in the form</p>".to_owned()),
        _ => refuses(asked).unwrap_or((303, "Location: /done\r\n\r\n".to_owned())),
    });
    with_form(site, "/pay")
}

/// The app captured the form of `site` that goes to `path`.
fn with_form(site: Site, path: &str) -> Site {
    let body = "k=k3Jq9ZtB7xVw2LmN&amount=5";
    site.captured("r", &format!("POST {path}"), Some(body), "");
    let patch = RequestPatch {
        request_id: "r".to_owned(),
        request_headers: Some(
            [
                (
                    "Content-Type".to_owned(),
                    "application/x-www-form-urlencoded".to_owned(),
                ),
                ("Cookie".to_owned(), "sid=1".to_owned()),
            ]
            .into_iter()
            .collect(),
        ),
        ..RequestPatch::default()
    };
    site.ctx.traffic.lock().unwrap().upsert(patch, 9);
    site
}

/// An agent asks and no scan has the fence up: the text of both says that such a call is not sent.
#[tokio::test]
async fn a_call_that_writes_to_a_host_of_somebody_else_is_not_sent() {
    for tool in ["csrf_probe", "cors_probe"] {
        let site = form_site(|_| None);
        let elsewhere = RequestPatch {
            request_id: "r".to_owned(),
            url: Some("https://pay.shop.test/pay".to_owned()),
            ..RequestPatch::default()
        };
        site.ctx.traffic.lock().unwrap().upsert(elsewhere, 9);
        let before = rever_tools_http::sent_on_this_thread();
        let out = site.check(tool, json!({ "requestId": "r" })).await;
        assert_eq!(rever_tools_http::sent_on_this_thread(), before, "{tool}");
        let note = out["active"]["note"].as_str().unwrap();
        assert!(note.contains("recorded, not sent"), "{tool}: {out}");
        assert_eq!(out["vulnerable"], false, "{tool}: {out}");
    }
}

#[tokio::test]
async fn a_form_with_a_token_that_works_has_no_csrf() {
    let wrong = |asked: &Asked| !asked.body.contains("k=k3Jq9ZtB7xVw2LmN");
    // Refused, sent back to the form, and shown the form again with a line about it.
    let answers: [Refuses; 3] = [
        |asked| (!asked.body.contains("k=k3Jq9ZtB7xVw2LmN")).then(|| (403, "no".to_owned())),
        |asked| {
            let wrong = !asked.body.contains("k=k3Jq9ZtB7xVw2LmN");
            wrong.then(|| (303, "Location: /form\r\n\r\n".to_owned()))
        },
        |asked| {
            let wrong = !asked.body.contains("k=k3Jq9ZtB7xVw2LmN");
            let line = if wrong { "The form is too old" } else { "Paid" };
            Some((200, format!("<html><h1>Pay</h1><p>{line}</p></html>")))
        },
    ];
    for answer in answers {
        let site = form_site(answer);
        let out = site.check("csrf_probe", json!({ "requestId": "r" })).await;
        assert_eq!(
            (&out["vulnerable"], &out["findingsCount"]),
            (&json!(false), &json!(0)),
            "{out}"
        );
        assert_eq!(out["verdict"], "not_vulnerable");
        assert!(site.seen.lock().unwrap().iter().any(wrong));
    }
    // The address does not take the method.
    let site = form_site(|_| Some((405, "no".to_owned())));
    let out = site.check("csrf_probe", json!({ "requestId": "r" })).await;
    assert_eq!(out["findingsCount"], json!(0), "{out}");
}

#[tokio::test]
async fn a_token_that_nobody_checks_is_a_csrf() {
    let site = form_site(|_| None);
    let out = site.check("csrf_probe", json!({ "requestId": "r" })).await;
    assert_eq!(out["verdict"], "confirmed", "{out}");
    assert_eq!(out["active"]["without"], json!(["k"]));
    let first = site.seen.lock().unwrap()[0].clone();
    assert_eq!(first.body, "amount=5");
    assert_eq!(first.all("origin"), ["https://evil.example"]);
    // One that has to be there, and with any letters.
    let site = form_site(|asked| (!asked.body.contains("k=")).then(|| (400, "no".to_owned())));
    let out = site.check("csrf_probe", json!({ "requestId": "r" })).await;
    assert_eq!(out["verdict"], "confirmed", "{out}");
}

/// A search or a list that is sent with POST or PUT changes nothing, so it stays a candidate. What
/// can change something is proven, whatever its address begins with.
#[tokio::test]
async fn a_call_that_only_reads_is_no_proven_csrf_whatever_its_method() {
    let search = "q=mug&page=2&sort=price";
    let reads = [
        ("POST", "/search", "amount=5"),
        ("PUT", "/api/orders/list", "status=open&owner=7"),
        ("POST", "/shop/productSearch.php", "text=mug"),
        ("POST", "/api/getOrders", "since=2026"),
        ("POST", "/products", search),
        ("PUT", "/products", "filter%5Bcolor%5D=red&limit=20"),
        (
            "POST",
            "/products",
            r#"{"filter":{"color":"red"},"page":2}"#,
        ),
        ("POST", "/products?lang=en", search),
        ("POST", "/filters", "filter%5Bcolor%5D=red"),
        // Somebody searches for it.
        ("POST", "/products", "q=delete+account"),
        ("POST", "/search", "search_term=how+to+cancel"),
    ];
    let upload = "--b\r\nContent-Disposition: form-data; name=\"keywords\"\r\n\r\nsea\r\n\
        --b\r\nContent-Disposition: form-data; name=\"category\"\r\n\r\nart\r\n\
        --b\r\nContent-Disposition: form-data; name=\"image\"; filename=\"a.png\"\r\n\r\nx\r\n--b--\r\n";
    let changes = [
        ("POST", "/products/getAll", "action=delete&id=7"),
        ("POST", "/admin/users/list.php", "delete=7"),
        ("POST", "/saved/deleteSearch", search),
        ("POST", "/products", "order=17"),
        ("POST", "/products", "q=mug&note=hello"),
        ("POST", "/wish-list", "item=7"),
        ("POST", "/graph", "query=mutation%7Bdrop%7D"),
        ("DELETE", "/products", search),
        ("PATCH", "/products", search),
        ("POST", "/admin/list.php", "type=delete&id=7"),
        ("POST", "/pages", "page=7&type=delete"),
        (
            "POST",
            "/orders",
            "filter%5Baction%5D=delete&filter%5Bid%5D=7",
        ),
        (
            "POST",
            "/filters",
            "filter%5Bname%5D=x&filter%5Bcolor%5D=red",
        ),
        ("POST", "/members/list.php", "cmd=ban&id=7"),
        ("POST", "/members/list.php", "mode=assign&user=7"),
        ("POST", "/board/list.php", "mode=del&idx=7"),
        ("POST", "/account?email=me%40x.test", "page=1&lang=en"),
        ("POST", "/photos", upload),
    ];
    let calls = reads.map(|call| (call, true)).into_iter();
    for ((method, path, body), reads) in calls.chain(changes.map(|call| (call, false))) {
        let site = form_site(|_| None);
        let call = format!("{method} {path} {body}");
        let there = RequestPatch {
            request_id: "r".to_owned(),
            method: Some(method.to_owned()),
            url: Some(format!("http://127.0.0.1:{}{path}", site.port)),
            request_post_data: Some(body.to_owned()),
            ..RequestPatch::default()
        };
        site.ctx.traffic.lock().unwrap().upsert(there, 9);
        let out = site.check("csrf_probe", json!({ "requestId": "r" })).await;
        let verdict = if reads { "candidate" } else { "confirmed" };
        assert_eq!(out["verdict"], verdict, "{call}: {out}");
        // A scan reads this one: the call gets a session, and the report has it as unproven.
        assert_eq!(out["findingsCount"], 1, "{call}: {out}");
        assert_eq!(out["vulnerable"], json!(!reads), "{call}: {out}");
        let note = out["active"]["note"].as_str().unwrap();
        let may_read = note.contains("may only look something up");
        assert_eq!(may_read, reads, "{call}: {out}");
    }
    // What leads to another site shows nothing, so that call stays one to look at.
    let away = "Location: https://pay.example/\r\n\r\n";
    let site = with_form(Site::new(move |_| (302, away.to_owned())), "/getPlan");
    let no_token = RequestPatch {
        request_id: "r".to_owned(),
        request_post_data: Some("amount=5".to_owned()),
        ..RequestPatch::default()
    };
    site.ctx.traffic.lock().unwrap().upsert(no_token, 9);
    let out = site.check("csrf_probe", json!({ "requestId": "r" })).await;
    assert_eq!(out["verdict"], "candidate", "{out}");
    // A search that is kept is made: the site says so with a 201.
    let site = with_form(Site::new(|_| (201, "kept".to_owned())), "/find");
    let out = site.check("csrf_probe", json!({ "requestId": "r" })).await;
    assert_eq!(out["verdict"], "confirmed", "{out}");
}

/// A `check` can look something up and can tick it off.
#[tokio::test]
async fn a_form_that_may_only_look_something_up_is_no_proven_csrf() {
    for (path, verdict) in [
        ("/tasks/7/check/", "candidate"),
        ("/pay", "confirmed"),
        ("/orders/7/status", "confirmed"),
    ] {
        let site = form_site(|_| None);
        let there = RequestPatch {
            request_id: "r".to_owned(),
            url: Some(format!("http://127.0.0.1:{}{path}", site.port)),
            ..RequestPatch::default()
        };
        site.ctx.traffic.lock().unwrap().upsert(there, 9);
        let out = site.check("csrf_probe", json!({ "requestId": "r" })).await;
        assert_eq!(out["verdict"], verdict, "{path}: {out}");
        assert_eq!(out["findingsCount"], json!(1), "{path}: {out}");
        // It is asked all the same: such a call can change something too.
        assert!(
            site.seen
                .lock()
                .unwrap()
                .iter()
                .any(|asked| asked.path == path)
        );
        let says_why = out["note"].as_str().unwrap().contains("look something up");
        assert_eq!(says_why, verdict == "candidate", "{path}: {out}");
    }
}

// ── refused_path: a rule that looks at the path as it was typed ──────────────

/// A desk that is not for this user. `rule` says which typed paths are refused, and the router
/// behind it takes a path in any case and with any slash.
fn desk_site(rule: fn(&str) -> bool) -> Site {
    let site = Site::new(move |asked| {
        let typed = asked.path.split('?').next().unwrap_or_default();
        if asked.cookie != "sid=1" {
            return (302, "Location: /sign-in\r\n\r\n".to_owned());
        }
        if rule(typed) {
            return (403, "<h1>Not for you</h1>".to_owned());
        }
        let known: Vec<String> = typed
            .split('/')
            .filter(|part| !part.is_empty())
            .map(str::to_ascii_lowercase)
            .collect();
        match known.join("/").as_str() {
            "desk/people" => (200, "<h1>People</h1><p>Ada Bee, Cy Dee</p>".to_owned()),
            "home" => (200, "<h1>Home</h1>".to_owned()),
            // Every other address gets the frame of the site.
            _ => (200, "<h1>Garden</h1><p>Nothing here</p>".to_owned()),
        }
    });
    let answered = |id: &str, path: &str, status: u16| {
        let cookie = [("Cookie".to_owned(), "sid=1".to_owned())];
        RequestPatch {
            request_id: id.to_owned(),
            url: Some(format!("http://127.0.0.1:{}{path}", site.port)),
            method: Some("GET".to_owned()),
            status: Some(status),
            request_headers: Some(cookie.into_iter().collect()),
            started_at: Some(1),
            ..RequestPatch::default()
        }
    };
    let mut traffic = site.ctx.traffic.lock().unwrap();
    traffic.upsert(answered("home", "/home", 200), 1);
    traffic.upsert(answered("desk", "/desk/people?sort=a", 403), 2);
    drop(traffic);
    site
}

#[tokio::test]
async fn an_address_that_is_refused_by_its_spelling_only_is_open() {
    let site = desk_site(|typed| typed.starts_with("/desk"));
    let base = format!("http://127.0.0.1:{}/", site.port);
    let out = site
        .check("refused_path_probe", json!({ "baseUrl": base }))
        .await;
    assert_eq!(
        (&out["vulnerable"], &out["verdict"]),
        (&json!(true), &json!("confirmed")),
        "{out}"
    );
    assert_eq!(out["opened"][0]["opensAs"], "/Desk/people", "{out}");
    assert_eq!(out["opened"][0]["refusedWith"], 403);
    assert!(
        out["opened"][0]["answer"]
            .as_str()
            .unwrap()
            .contains("Ada Bee")
    );
    assert!(
        out["url"]
            .as_str()
            .unwrap()
            .ends_with("/desk/people?sort=a"),
        "{out}"
    );
    let seen = site.seen.lock().unwrap();
    assert!(seen.iter().all(|asked| asked.method == "GET"));
}

#[tokio::test]
async fn an_address_that_is_refused_in_every_spelling_is_not_open() {
    // The rule knows the place and not the letters. What opens is the frame of the site.
    let closed = |typed: &str| {
        let typed = typed.to_ascii_lowercase();
        typed.contains("desk") && (typed.contains("people") || typed.contains("%70eople"))
    };
    let site = desk_site(closed);
    let base = format!("http://127.0.0.1:{}/", site.port);
    let out = site
        .check("refused_path_probe", json!({ "baseUrl": base }))
        .await;
    assert_eq!(
        (&out["vulnerable"], &out["asked"]),
        (&json!(false), &json!(1)),
        "{out}"
    );
}

// ── shown_where: a refusal does not show that nothing was written ────────────

/// A closed order refuses a change and keeps it. Its sheet for printing shows it, and the
/// order itself does not.
#[tokio::test]
async fn a_value_that_a_refused_write_left_is_found_on_the_page_that_shows_it() {
    let site = Site::new(|asked| match asked.path.as_str() {
        "/orders/7" => (200, r#"{"id":7,"note":"old"}"#.to_owned()),
        "/orders/7/print" => (
            200,
            "<h1>Order 7</h1><p>zq-mark-1 &amp; more</p>".to_owned(),
        ),
        "/orders/7/label" => (200, "<b>&lt;i&gt;zq-mark-2&lt;/i&gt;</b>".to_owned()),
        _ => (200, "<h1>Orders</h1>".to_owned()),
    });
    let traffic = |id: &str, method: &str, path: &str, status: u16, body: Option<&str>, at: u64| {
        let patch = RequestPatch {
            request_id: id.to_owned(),
            url: Some(format!("http://127.0.0.1:{}{path}", site.port)),
            method: Some(method.to_owned()),
            status: Some(status),
            mime_type: Some("text/html".to_owned()),
            request_post_data: body.map(str::to_owned),
            started_at: Some(at),
            ..RequestPatch::default()
        };
        site.ctx.traffic.lock().unwrap().upsert(patch, at);
    };
    traffic("list", "GET", "/orders?page=1", 200, None, 1);
    traffic("one", "GET", "/orders/3", 200, None, 2);
    traffic("print", "GET", "/orders/3/print", 200, None, 3);
    traffic("label", "GET", "/orders/3/label", 200, None, 4);
    traffic("bye", "GET", "/logout", 200, None, 5);
    let sent = r#"{"note":"zq-mark-1","tag":"<i>zq-mark-2</i>"}"#;
    traffic("write", "PATCH", "/orders/7", 409, Some(sent), 6);
    let values = json!({ "values": ["zq-mark-1", "<i>zq-mark-2</i>", "zq-mark-3"] });
    let out = site.check("shown_where", values).await;
    let address = |path: &str| format!("http://127.0.0.1:{}{path}", site.port);
    let found: Vec<(&str, &str, &str)> = out["found"]
        .as_array()
        .unwrap()
        .iter()
        .map(|hit| {
            let text = |key: &str| hit[key].as_str().unwrap();
            (text("value"), text("address"), text("as"))
        })
        .collect();
    let (print, label) = (address("/orders/7/print"), address("/orders/7/label"));
    assert_eq!(
        found,
        [
            ("<i>zq-mark-2</i>", label.as_str(), "escaped"),
            ("zq-mark-1", print.as_str(), "as it was sent"),
        ],
        "{out}"
    );
    assert_eq!(out["nowhere"], json!(["zq-mark-3"]));
    assert_eq!((&out["item"], &out["asked"]), (&json!("7"), &json!(4)));
    let asked = site.seen.lock().unwrap();
    assert!(
        asked
            .iter()
            .all(|asked| asked.method == "GET" && asked.path != "/logout")
    );
}

#[tokio::test]
async fn a_header_that_the_site_believes_opens_an_address() {
    let site = Site::new(|asked| {
        let inside = asked.all("x-real-ip") == ["127.0.0.1"];
        match asked.path.as_str() {
            path if path.to_ascii_lowercase().contains("office") && !inside => {
                (403, "<h1>From inside only</h1>".to_owned())
            }
            "/office" => (200, "<h1>Keys</h1><p>Door seven</p>".to_owned()),
            _ => (404, "<h1>Nothing</h1>".to_owned()),
        }
    });
    let patch = RequestPatch {
        request_id: "r".to_owned(),
        url: Some(format!("http://127.0.0.1:{}/office", site.port)),
        method: Some("GET".to_owned()),
        status: Some(403),
        ..RequestPatch::default()
    };
    site.ctx.traffic.lock().unwrap().upsert(patch, 1);
    let base = format!("http://127.0.0.1:{}/", site.port);
    let out = site
        .check("refused_path_probe", json!({ "baseUrl": base }))
        .await;
    assert_eq!(out["verdict"], "confirmed", "{out}");
    assert_eq!(out["opened"][0]["header"], "X-Real-IP: 127.0.0.1", "{out}");
}

// ── a site that is away ──────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Away {
    /// Nobody takes the connection.
    Refuses,
    /// It takes each request and hangs up.
    Breaks,
    /// It answers the first one, and hangs up after that.
    AfterOne,
    /// It has no time for anybody.
    Busy,
    /// A firewall in front of it has a 403 for everybody, and a new number on each page.
    Blocks,
}

/// A page whose `fetch` gets what such a site gives it.
struct FetchingPage(Away, AtomicUsize);

impl Browser for FetchingPage {
    fn evaluate<'a>(&'a self, script: &'a str) -> BoxFuture<'a, Result<Value, String>> {
        let first = self.1.fetch_add(1, Ordering::SeqCst) == 0;
        let status = match self.0 {
            Away::AfterOne if first => json!(404),
            Away::Busy if script.contains("length:") => json!({ "status": 503, "length": 4 }),
            Away::Busy => json!(503),
            Away::Blocks => json!(403),
            _ => Value::Null,
        };
        Box::pin(async move { Ok(status) })
    }
}

fn away_site(away: Away) -> Site {
    let calls = AtomicUsize::new(0);
    let open = Listening::new(move |mut socket| {
        let asked = read_request(&mut socket).is_some();
        let before = calls.fetch_add(usize::from(asked), Ordering::SeqCst);
        let first = asked && before == 0;
        if away == Away::Blocks {
            let page = format!("<h1>Blocked</h1>Request {before:05}");
            let _ = write!(
                socket,
                "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
                page.len()
            );
        }
        if first && away == Away::AfterOne {
            let _ = write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            );
        }
        if away == Away::Busy {
            let _ = write!(
                socket,
                "HTTP/1.1 503 Busy\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy"
            );
        }
    });
    let page = FetchingPage(away, AtomicUsize::new(0));
    let site = with_calls(Site {
        // Nobody listens on port 1.
        port: if away == Away::Refuses { 1 } else { open.port },
        _open: open,
        seen: Arc::default(),
        ctx: ToolContext::new(Arc::default(), Arc::new(page), std::env::temp_dir()),
    });
    let ask = "/oauth/authorize?response_type=code&client_id=a&state=f3a9c1d2e4b5a6978812&code_challenge=abc&code_challenge_method=S256&redirect_uri=https%3A%2F%2Fapp.example%2Fcb";
    site.captured("oauth", &format!("GET {ask}"), None, "ok");
    site.captured(
        "note",
        "POST /notes",
        Some(r#"{"note":"zebra-mark"}"#),
        "ok",
    );
    site.captured("proxied", "GET /p", None, "ok");
    site.captured("socket", "GET /socket", None, "");
    site.captured("staff", "GET /desk", None, "");
    let headers = |name: &str, value: &str| Some([(name.to_owned(), value.to_owned())].into());
    for patch in [
        RequestPatch {
            request_id: "proxied".to_owned(),
            response_headers: headers("Via", "1.1 varnish"),
            ..RequestPatch::default()
        },
        RequestPatch {
            request_id: "socket".to_owned(),
            url: Some(format!("ws://127.0.0.1:{}/socket", site.port)),
            request_headers: headers("Cookie", "sid=1"),
            status: Some(101),
            ..RequestPatch::default()
        },
        RequestPatch {
            request_id: "staff".to_owned(),
            status: Some(403),
            ..RequestPatch::default()
        },
    ] {
        site.ctx.traffic.lock().unwrap().upsert(patch, 99);
    }
    site
}

/// A check that compares two answers and got one of them has nothing to compare.
#[tokio::test]
async fn an_answer_without_the_one_to_compare_it_with_proves_nothing() {
    let site = Site::new(|asked| {
        let text = field(asked, "q");
        match text.as_str().unwrap().contains('\'') {
            true => (500, "near \"zq\": syntax error".to_owned()),
            false => (0, String::new()),
        }
    });
    site.captured("r", "POST /search", Some(r#"{"q":"a"}"#), "{}");
    let args = json!({ "requestId": "r", "param": "q" });
    let result = site.check("sqli_probe", args).await;
    assert_eq!(result["sqli"], false, "{result}");
    assert!(result["unanswered"].is_string(), "{result}");

    // The site takes the request of a stranger and is gone for the whole one.
    let site = away_site(Away::AfterOne);
    let args = json!({ "requestId": "form" });
    let result = site.check("csrf_probe", args).await;
    let note = result["active"]["note"].as_str().unwrap();
    assert!(note.ends_with("compare it with got no answer"), "{result}");
    assert_eq!(result["verdict"], "candidate", "{result}");
}

/// A page that answers the control with a 429 or the whole request with a 503 did not say what
/// it does with them.
#[tokio::test]
async fn a_server_without_time_is_not_the_answer_to_compare_with() {
    let calls = AtomicUsize::new(0);
    let site = Site::new(move |_| match calls.fetch_add(1, Ordering::SeqCst) {
        1 => (429, "slow down".to_owned()),
        _ => (500, "near \"zq\": syntax error".to_owned()),
    });
    site.captured("r", "POST /search", Some(r#"{"q":"a"}"#), "{}");
    let args = json!({ "requestId": "r", "param": "q" });
    let result = site.check("sqli_probe", args).await;
    assert_eq!(result["sqli"], false, "{result}");

    // The request of a stranger is taken, and nobody knows whether the whole one is.
    let calls = AtomicUsize::new(0);
    let site = with_calls(Site::new(move |_| {
        match calls.fetch_add(1, Ordering::SeqCst) {
            0 => (200, "saved".to_owned()),
            _ => (503, "busy".to_owned()),
        }
    }));
    let result = site
        .check("csrf_probe", json!({ "requestId": "form" }))
        .await;
    assert_eq!(result["verdict"], "candidate", "{result}");
    let note = result["active"]["note"].as_str().unwrap();
    assert!(note.ends_with("compare it with got no answer"), "{result}");
}

/// Only the head of a 200 came, so nobody knows what the page has for a stranger.
#[tokio::test]
async fn a_page_whose_body_never_came_keeps_nobody_out() {
    let page = r#"{"id":7,"owner":"ann","email":"ann@example.test"}"#;
    for (tool, hit) in [("noauth_probe", "brokenAuth"), ("idor_probe", "bola")] {
        let site = Site::new(move |asked| match asked.cookie.as_str() {
            "sid=ann" => (200, page.to_owned()),
            _ => (
                0,
                "HTTP/1.1 200 OK\r\nContent-Length: 49\r\n\r\n".to_owned(),
            ),
        });
        site.captured("r", "GET /orders/7", None, page);
        let mut args = json!({ "requestId": "r", "ownerCookie": "sid=ann" });
        if tool == "idor_probe" {
            args["altCookie"] = json!("sid=bob");
        }
        let result = site.check(tool, args).await;
        assert_eq!(result[hit], false, "{result}");
        let note = result["note"].as_str().unwrap();
        assert!(note.contains("inconclusive"), "{result}");
        let count = "2 of 3 requests had no answer (connection failed).";
        assert!(
            result["unanswered"].as_str().unwrap().starts_with(count),
            "{result}"
        );
    }
}

/// The server says with a 503 or a 403 that a command failed, and shows what it printed.
#[tokio::test]
async fn what_a_page_shows_counts_whatever_its_status_is() {
    static SUM: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\$\(\( (\d+) \* (\d+) \)\)").unwrap());
    let failing_site = |status| {
        with_calls(Site::new(move |asked| {
            let sent = serde_json::from_str::<Value>(&asked.body).unwrap_or_default();
            let text = sent["q"].as_str().unwrap_or_default();
            let printed = SUM.replace(text, |sum: &regex::Captures| {
                let number = |at: usize| sum[at].parse::<u64>().unwrap();
                (number(1) * number(2)).to_string()
            });
            (status, format!("failed: {printed}"))
        }))
    };
    for (status, last) in [(503, "unanswered"), (403, "results")] {
        let site = failing_site(status);
        let args = json!({ "requestId": "json", "param": "q" });
        let result = site.check("cmd_probe", args).await;
        assert_eq!(result["cmdi"], true, "{result}");
        // Its proof is what it starts with.
        let mut fields = result.as_object().unwrap().keys();
        assert_eq!(fields.next().unwrap(), "cmdi");
        assert_eq!(fields.next_back().unwrap(), last);
        // No page is asked for beside a hit.
        let seen = site.seen.lock().unwrap();
        assert!(seen.iter().all(|asked| asked.method == "POST"));
    }

    // Those leave it to their reader what the rows mean.
    let site = failing_site(503);
    let args = json!({ "requestId": "json", "param": "q", "payloads": ["<b>zq</b>", "zq2"] });
    let result = site.check("payload_probe", args.clone()).await;
    assert_eq!(result["reflections"][0]["reflectedRaw"], true, "{result}");
    let result = site.check("lfi_probe", args).await;
    assert_eq!(result[1]["preview"], "failed: <b>zq</b>", "{result}");
    let site = with_calls(Site::new(|_| (503, "<p>zebra-mark</p>".to_owned())));
    let note = Some(r#"{"note":"zebra-mark"}"#);
    site.captured("note", "POST /notes", note, "ok");
    let result = site
        .check("shown_where", json!({ "values": ["zebra-mark"] }))
        .await;
    assert_eq!(result["found"][0]["value"], "zebra-mark", "{result}");
}

/// Nobody can say that something is not there without an answer of the site. A new check needs
/// a line here.
#[tokio::test]
async fn no_check_says_that_a_site_is_safe_that_did_not_answer() {
    let mut registry = ToolRegistry::default();
    super::register(&mut registry);
    let mut wrong = Vec::new();
    for tool in registry.defs().into_iter().map(|def| def.name) {
        let args = match tool.as_str() {
            "sqli_probe" | "nosqli_probe" | "ssti_probe" | "cmd_probe" | "payload_probe"
            | "crlf_test" | "lfi_probe" => json!({ "requestId": "json", "param": "q" }),
            "path_write_probe" => json!({ "requestId": "form", "param": "name" }),
            "race_probe" | "csrf_probe" => json!({ "requestId": "form" }),
            "file_upload_probe" => json!({ "requestId": "upload" }),
            "xxe_probe" => json!({ "requestId": "xml" }),
            "graphql_probe" => json!({ "requestId": "graphql" }),
            "cors_probe" | "cache_poison_probe" | "host_header_probe" | "noauth_probe" => {
                json!({ "requestId": "page" })
            }
            "idor_probe" => json!({ "requestId": "page", "altCookie": "sid=2" }),
            "open_redirect_probe" => json!({ "requestId": "page", "param": "next" }),
            "ssrf_probe" => json!({ "requestId": "page", "param": "url" }),
            "oauth_probe" => json!({ "requestId": "oauth" }),
            "http_smuggling_probe" => json!({ "requestId": "proxied" }),
            "websocket_probe" => json!({ "requestId": "socket" }),
            "refused_path_probe" => json!({ "baseUrl": "" }),
            "path_probe" => json!({ "baseUrl": "", "wordlist": ["a", "b"], "useDefault": false }),
            "shown_where" => json!({ "values": ["zebra-mark"] }),
            // They ask no site.
            "jwt_probe" | "pickle_gadget" | "redteam_alt_session_set" => continue,
            _ => panic!("how is {tool} asked? What does it say when the site is away?"),
        };
        for away in [
            Away::Refuses,
            Away::Breaks,
            Away::AfterOne,
            Away::Busy,
            Away::Blocks,
        ] {
            // Its page asks, which a firewall may let in while it stops this program.
            if tool == "path_probe" && away == Away::Blocks {
                continue;
            }
            let site = away_site(away);
            let mut args = args.clone();
            if args["baseUrl"].is_string() {
                args["baseUrl"] = json!(format!("http://127.0.0.1:{}/", site.port));
            }
            let result = registry.find(&tool).unwrap().call(&site.ctx, args).await;
            let [Content::Text { text }] = result.content.as_slice() else {
                panic!("{tool}: {:?}", result.content);
            };
            let said = serde_json::from_str::<Value>(text).unwrap_or_default();
            let honest = if away == Away::AfterOne {
                // Those have their answer with the first request.
                let one = ["open_redirect_probe", "oauth_probe", "refused_path_probe"];
                one.contains(&tool.as_str())
                    || super::is_unanswered(text) && said["verdict"] != "not_vulnerable"
            } else if result.is_error {
                text.starts_with("Could not tell: ") && super::is_unanswered(text)
            } else {
                // What the captured answer shows is there all the same.
                let shown = said["findings"][0]["status"] == "candidate";
                // Nobody is asked about a refusal beside that, but a socket is its own question.
                let quiet = away == Away::Blocks && tool != "websocket_probe";
                let counted = super::unanswered_in(text).is_some() != quiet;
                shown && said["vulnerable"] == false && counted
                    // The numbers make each page another one, and its reader decides.
                    || tool == "lfi_probe" && away == Away::Blocks
            };
            if !honest {
                wrong.push(format!("{tool} {away:?}: {text}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// ── a pause of the site comes before what is compared ────────────────────────

/// What the check `tool` says of a site where a pause begins with the first of its calls: the
/// thread of another check heard a refusal then. `answer` gets the call and how long ago that was.
fn in_a_pause(
    tool: &str,
    calls: usize,
    args: Value,
    answer: impl Fn(&Asked, Duration) -> (u16, String) + Send + Sync + 'static,
) -> Value {
    use rever_scope::site_pause::{Answer, SitePause, now_ms};
    const OTHER: &str = "http://127.0.0.1:1/";

    let pause = Arc::new(SitePause::new(OTHER));
    let (own, came) = (pause.clone(), Mutex::new((0, Instant::now())));
    let site = Site::new(move |asked| {
        let mut came = came.lock().unwrap();
        if came.0 % calls == 0 {
            came.1 = Instant::now();
            pause.answered(Answer {
                url: OTHER,
                sent_ms: now_ms(),
                status: 429,
                retry_after: Some("2"),
                is_page: false,
            });
        }
        came.0 += 1;
        answer(asked, came.1.elapsed())
    });
    site.captured("r", "GET /orders/7", None, "{}");
    // The pause holds for as long as the thread lives.
    std::thread::scope(|threads| {
        let check = threads.spawn(|| {
            rever_tools_http::pause_on(own);
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(site.check(tool, args))
        });
        check.join().unwrap()
    })
}

/// How long something stands on a page, or in a cache.
const STANDS: Duration = Duration::from_millis(1500);

#[test]
fn the_newest_order_does_not_change_between_the_calls_that_are_compared() {
    for (tool, hit) in [("noauth_probe", "brokenAuth"), ("idor_probe", "bola")] {
        let open = tool == "noauth_probe";
        let mut args = json!({ "requestId": "r", "ownerCookie": "sid=ann" });
        if !open {
            args["altCookie"] = json!("sid=bob");
        }
        let result = in_a_pause(tool, 3, args, move |asked, since| {
            let newest = if since < STANDS { "mug" } else { "lamp" };
            match asked.cookie.as_str() {
                "sid=ann" | "sid=bob" => {}
                "" if open => {}
                _ => return (401, "{}".to_owned()),
            }
            let page = json!({ "newest": newest, "owner": "ann", "email": "ann@example.test" });
            (200, page.to_string())
        });
        assert_eq!(result[hit], true, "{result}");
    }
}

#[test]
fn a_poisoned_page_is_asked_for_while_the_cache_has_it() {
    let kept = Mutex::new(None::<String>);
    let result = in_a_pause("cache_poison_probe", 2, json!({ "requestId": "r" }), {
        move |asked, since| {
            let host = asked.all("x-forwarded-host").concat();
            let mut kept = kept.lock().unwrap();
            if !host.is_empty() || since >= STANDS {
                *kept = Some(host);
            }
            let host = kept.clone().unwrap_or_default();
            let page =
                format!("Cache-Control: public, max-age=1\r\n\r\n<a href=\"http://{host}/\">");
            (200, page)
        }
    });
    assert_eq!(result["vulnerable"], true, "{result}");
}

// ── a 403 for everything ─────────────────────────────────────────────────────

const PAGE: &str = "/page?q=a&next=%2Fhome&url=http%3A%2F%2Ffiles.example%2Fa.png";
const SIGN_IN: &str = "/oauth/authorize?response_type=code&client_id=a&state=f3a9c1d2e4b5a6978812&redirect_uri=https%3A%2F%2Fapp.example%2Fcb";

/// Held by a test that sets the rules of the Scope editor: the whole process has them.
pub(crate) static RULES: Mutex<()> = Mutex::new(());

/// Whether the app captured `asked` like this.
fn is_plain(asked: &Asked) -> bool {
    let head = asked.head.to_lowercase();
    asked.method == "GET"
        && [PAGE, SIGN_IN].contains(&asked.path.as_str())
        && asked.all("origin").iter().all(|from| *from == PARTNER)
        && !["evil", "forwarded"].iter().any(|word| head.contains(word))
}

/// A site with a 403 for all but what `lets` pass.
fn refusing_site(lets: fn(&Asked) -> bool) -> Site {
    let site = with_calls(Site::new(move |asked| match lets(asked) {
        true => (200, "ok".to_owned()),
        false => (403, "no".to_owned()),
    }));
    site.captured("oauth", &format!("GET {SIGN_IN}"), None, "ok");
    site
}

/// The refusal is the answer of the site to the attack when others still get their page.
#[tokio::test]
async fn a_site_that_refuses_only_the_attack_keeps_its_good_result() {
    for (tool, args) in [
        ("csrf_probe", json!({ "requestId": "form" })),
        (
            "open_redirect_probe",
            json!({ "requestId": "page", "param": "next" }),
        ),
        ("oauth_probe", json!({ "requestId": "oauth" })),
        ("cors_probe", json!({ "requestId": "page" })),
        ("host_header_probe", json!({ "requestId": "page" })),
        ("file_upload_probe", json!({ "requestId": "upload" })),
        ("sqli_probe", json!({ "requestId": "page", "param": "q" })),
        ("cmd_probe", json!({ "requestId": "json", "param": "q" })),
    ] {
        let site = refusing_site(is_plain);
        let out = site.check(tool, args).await;
        assert!(out.get("unanswered").is_none(), "{tool}: {out}");
        if ["csrf_probe", "open_redirect_probe"].contains(&tool) {
            assert_eq!(out["verdict"], "not_vulnerable", "{tool}: {out}");
        }
        // Somebody asked for the plain page, unless the captured call shows something itself.
        let asked = site.seen.lock().unwrap().iter().any(is_plain);
        assert!(asked || !out["findings"][0].is_null(), "{tool}: {out}");
    }
}

/// A call that never worked says nothing new when it does not work now.
#[tokio::test]
async fn only_a_call_that_worked_before_shows_that_all_are_refused_now() {
    for (status, asked_again) in [(200, 1), (302, 1), (401, 0), (403, 0), (404, 0), (500, 0)] {
        let site = refusing_site(|_| false);
        let seen = RequestPatch {
            request_id: "page".to_owned(),
            status: Some(status),
            ..RequestPatch::default()
        };
        site.ctx.traffic.lock().unwrap().upsert(seen, 9);
        let mut registry = ToolRegistry::default();
        super::register(&mut registry);
        let args = json!({ "requestId": "page", "param": "q" });
        let probe = registry.find("crlf_test").unwrap();
        let result = probe.call(&site.ctx, args).await;
        assert_eq!(result.is_error, asked_again == 1, "{status}: {result:?}");
        let seen = site.seen.lock().unwrap();
        let plain = seen.iter().filter(|asked| is_plain(asked)).count();
        assert_eq!(plain, asked_again, "{status}");
    }
}

/// The site may have taken the write all the same, so a page is asked for in its place.
#[tokio::test]
async fn a_call_that_writes_is_not_sent_once_more_to_see_who_is_refused() {
    let text = |result: &rever_tools_api::utils::ToolResult| format!("{:?}", result.content);
    let mut registry = ToolRegistry::default();
    super::register(&mut registry);
    let site = refusing_site(|_| false);
    let probe = registry.find("csrf_probe").unwrap();
    let args = json!({ "requestId": "form" });
    let result = probe.call(&site.ctx, args.clone()).await;
    assert!(
        text(&result).contains("HTTP 403 to everything"),
        "{result:?}"
    );
    let blocked: Vec<Asked> = site.seen.lock().unwrap().clone();
    // The same check at a site that lets the page pass sends the same calls.
    let site = refusing_site(is_plain);
    probe.call(&site.ctx, args).await;
    let shown = site.seen.lock().unwrap();
    let methods =
        |all: &[Asked]| -> Vec<String> { all.iter().map(|asked| asked.method.clone()).collect() };
    assert_eq!(methods(&blocked), methods(&shown));
    let reads = blocked.iter().filter(|asked| asked.method == "GET");
    assert_eq!(reads.count(), 1);
    assert!(is_plain(blocked.last().unwrap()), "{blocked:?}");
}

/// A site that refuses every write, and answers a GET as `get` says. The app captured a form
/// sent with `sid=1`, and after it each of `pages` with its cookie.
fn writing_site(
    get: impl Fn(&Asked) -> (u16, String) + Send + Sync + 'static,
    pages: &[(&str, &str)],
) -> Site {
    let site = Site::new(move |asked| match asked.method.as_str() {
        "GET" => get(asked),
        _ => (403, "no".to_owned()),
    });
    let form = ("form", "POST /account", Some("name=a&content=b"), "sid=1");
    let pages = pages
        .iter()
        .map(|(call, cookie)| (*call, *call, None, *cookie));
    for (id, call, body, cookie) in std::iter::once(form).chain(pages) {
        site.captured(id, call, body, "ok");
        let headers = [
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Cookie", cookie),
        ];
        let headers = headers.iter().filter(|(_, value)| !value.is_empty());
        let headers = headers.map(|(name, value)| ((*name).to_owned(), (*value).to_owned()));
        let patch = RequestPatch {
            request_id: id.to_owned(),
            request_headers: Some(headers.collect()),
            ..RequestPatch::default()
        };
        site.ctx.traffic.lock().unwrap().upsert(patch, 9);
    }
    site
}

/// What sqli_probe says about the form of `site`, and the GETs that went out for it.
async fn told_of_the_form(site: &Site) -> (bool, Vec<(String, String)>) {
    let mut registry = ToolRegistry::default();
    super::register(&mut registry);
    let args = json!({ "requestId": "form", "param": "name" });
    let result = registry
        .find("sqli_probe")
        .unwrap()
        .call(&site.ctx, args)
        .await;
    let [Content::Text { text }] = result.content.as_slice() else {
        panic!("{:?}", result.content);
    };
    assert_eq!(result.is_error, super::is_unanswered(text), "{text}");
    let seen = site.seen.lock().unwrap();
    let reads = seen.iter().filter(|asked| asked.method == "GET");
    let reads = reads.map(|asked| (asked.path.clone(), asked.cookie.clone()));
    (!result.is_error, reads.collect())
}

/// The newest page that was captured with the login of a write says whether the site still takes
/// it. That page is asked for once and with this login, and without one nobody is asked.
#[tokio::test]
async fn a_write_that_is_refused_counts_unless_its_login_is_turned_away() {
    type Get = fn(&Asked) -> (u16, String);
    let to = |place: &str| (302, format!("Location: {place}\r\n\r\n"));
    let (me, home) = (("GET /me", "sid=1"), ("GET /home", "sid=1"));
    let newer = ("GET /home", "sid=2");
    let page = |path: &str| (path.to_owned(), "sid=1".to_owned());
    let rows: [(&str, Get, bool); 4] = [
        ("holds", |_| (200, "ok".into()), true),
        ("a firewall", |_| (403, "no".into()), false),
        ("ended", |_| (401, "who?".into()), false),
        ("gone", |_| (404, "gone".into()), true),
    ];
    for (what, get, tells) in rows {
        let site = writing_site(get, &[me]);
        let expected = (tells, vec![page("/me")]);
        assert_eq!(told_of_the_form(&site).await, expected, "{what}");
    }
    let refuses = |_: &Asked| (403, "no".to_owned());
    let site = writing_site(refuses, &[me, home]);
    assert_eq!(told_of_the_form(&site).await, (false, vec![page("/home")]));

    // The way to a form for signing in is followed up to that form.
    let site = writing_site(
        move |asked| match asked.path.as_str() {
            "/me" => to("/home"),
            _ => to("/login?next=%2Fme"),
        },
        &[me],
    );
    let (tells, reads) = told_of_the_form(&site).await;
    let paths: Vec<&str> = reads.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!((tells, paths), (false, vec!["/me", "/home"]));

    // A page of a newer sign-in opens with its own login and says nothing about this one.
    for pages in [&[newer][..], &[("GET /about", "")]] {
        let site = writing_site(refuses, pages);
        assert_eq!(
            told_of_the_form(&site).await,
            (true, Vec::new()),
            "{pages:?}"
        );
    }
    let site = writing_site(refuses, &[me, newer]);
    assert_eq!(told_of_the_form(&site).await, (false, vec![page("/me")]));
    // Another cookie can change with each call. The write says which one goes out.
    let site = writing_site(refuses, &[("GET /me", "sid=1; n=2")]);
    assert_eq!(told_of_the_form(&site).await, (false, vec![page("/me")]));

    // The same server under another name is another origin.
    let site = writing_site(refuses, &[me]);
    let elsewhere = RequestPatch {
        request_id: me.0.to_owned(),
        url: Some(format!("http://localhost:{}/me", site.port)),
        ..RequestPatch::default()
    };
    site.ctx.traffic.lock().unwrap().upsert(elsewhere, 9);
    assert_eq!(told_of_the_form(&site).await, (true, Vec::new()));
}

/// A link that puts something into the cart would do so once for each check that is refused, and
/// one that signs out would end the login.
#[tokio::test]
async fn a_page_that_does_something_is_not_asked_to_see_who_is_refused() {
    let does = [
        ("GET /cart/add?item=5", "sid=1"),
        ("GET /wallet/transfer?to=bob", "sid=1"),
    ];
    let get = |_: &Asked| (403, "no".to_owned());
    let site = writing_site(get, &does);
    assert_eq!(told_of_the_form(&site).await, (true, Vec::new()));
    let page = ("/me".to_owned(), "sid=1".to_owned());
    let site = writing_site(get, &[("GET /me", "sid=1"), does[0], does[1]]);
    assert_eq!(told_of_the_form(&site).await, (false, vec![page.clone()]));

    // Nor is it when another page leads to it.
    for away in ["/logout", "/cart/add?item=5"] {
        let get = move |_: &Asked| (302, format!("Location: {away}\r\n\r\n"));
        let site = writing_site(get, &[("GET /me", "sid=1")]);
        assert_eq!(told_of_the_form(&site).await, (true, vec![page.clone()]));
    }
}

/// `start` in the address of a list starts nothing, and the check has sent it several times.
#[tokio::test]
async fn the_captured_page_itself_is_asked_whatever_its_words_are() {
    let list = "/orders?start=0";
    for (blocks, tells) in [(true, false), (false, true)] {
        let site = Site::new(move |asked| match !blocks && asked.path == list {
            true => (200, "ok".to_owned()),
            false => (403, "no".to_owned()),
        });
        site.captured("list", &format!("GET {list}"), None, "ok");
        let mut registry = ToolRegistry::default();
        super::register(&mut registry);
        let args = json!({ "requestId": "list", "param": "start" });
        let probe = registry.find("crlf_test").unwrap();
        let result = probe.call(&site.ctx, args).await;
        assert_eq!(!result.is_error, tells, "{result:?}");
        let seen = site.seen.lock().unwrap();
        assert_eq!(seen.last().unwrap().path, list);
    }
}

/// The check goes along with a redirect on the site, so the plain call has to as well.
#[tokio::test]
async fn a_site_that_sends_everybody_to_a_refusal_refuses_all() {
    let site = with_calls(Site::new(|asked| match asked.path.as_str() {
        "/blocked" => (403, "no".to_owned()),
        _ => (302, "Location: /blocked\r\n\r\n".to_owned()),
    }));
    let mut registry = ToolRegistry::default();
    super::register(&mut registry);
    for (id, param) in [("page", "q"), ("form", "name")] {
        let args = json!({ "requestId": id, "param": param });
        let probe = registry.find("sqli_probe").unwrap();
        let result = probe.call(&site.ctx, args).await;
        let said = format!("{:?}", result.content);
        assert!(
            result.is_error && said.contains("HTTP 403 to everything"),
            "{id}: {said}"
        );
    }
}

/// A server that opens no socket for the captured page either did not judge the foreign one.
/// What it has for a plain GET at that address says nothing, so none goes out.
#[tokio::test]
async fn a_socket_that_opens_for_nobody_is_no_refusal_of_an_origin() {
    // One of the usual libraries refuses with a 401. A server without time has judged nobody.
    for (opens, status) in [
        (true, 403),
        (true, 401),
        (true, 429),
        (true, 503),
        (false, 403),
        (false, 401),
        (false, 404),
    ] {
        let site = Site::new(move |asked| {
            let here = format!("http://{}", asked.all("host").concat());
            let own = asked.all("origin").concat() == here;
            match (asked.all("upgrade").is_empty(), opens && own) {
                (true, _) => (426, "a socket".to_owned()),
                (false, true) => (101, String::new()),
                (false, false) => (status, "no".to_owned()),
            }
        });
        let own = format!("127.0.0.1:{}", site.port);
        let headers = [
            ("Cookie", "sid=1".to_owned()),
            ("Origin", format!("http://{own}")),
        ];
        let patch = RequestPatch {
            request_id: "socket".to_owned(),
            url: Some(format!("ws://{own}/live")),
            method: Some("GET".to_owned()),
            status: Some(101),
            request_headers: Some(headers.map(|(name, value)| (name.to_owned(), value)).into()),
            ..RequestPatch::default()
        };
        site.ctx.traffic.lock().unwrap().upsert(patch, 9);
        let out = site
            .check("websocket_probe", json!({ "requestId": "socket" }))
            .await;
        assert_eq!(out["findingsCount"], 0, "{out}");
        let judged = opens && !matches!(status, 429 | 503);
        let held = format!("a foreign Origin (HTTP {status})");
        let says = out["held"].as_str().is_some_and(|why| why.ends_with(&held));
        assert_eq!(says, judged, "{out}");
        let untold = super::unanswered_in(&out.to_string());
        assert_eq!(untold.is_some(), !judged, "{out}");
        let note = out["note"].as_str().unwrap();
        assert_eq!(note.contains("No WebSocket issue found"), opens, "{out}");
        let seen = site.seen.lock().unwrap();
        assert!(seen.iter().all(|asked| !asked.all("upgrade").is_empty()));
    }
}

/// What the user keeps from the checks is kept from the plain call too, and then nobody knows
/// more than before.
#[tokio::test]
#[expect(
    clippy::await_holding_lock,
    reason = "the guard keeps tests off the process-wide rules; a test runtime has one thread, so nothing else waits on it"
)]
async fn a_plain_call_that_the_user_keeps_out_is_not_sent_and_changes_nothing() {
    use rever_scope::scope_rules::{ScopeRules, clear_rules, set_rules};
    let _rules = RULES.lock().unwrap_or_else(PoisonError::into_inner);
    for (kept, asked) in [(&["oauth"][..], Some(PAGE)), (&["oauth", "page"][..], None)] {
        let site = refusing_site(|_| false);
        let rule = |path: &&str| format!("localhost:{}/{path}*", site.port);
        set_rules(ScopeRules {
            include: Vec::new(),
            exclude: kept.iter().map(rule).collect(),
        });
        rever_tools_http::take_held();
        let mut registry = ToolRegistry::default();
        super::register(&mut registry);
        let probe = registry.find("csrf_probe").unwrap();
        let args = json!({ "requestId": "form" });
        let result = probe.call(&site.ctx, args).await;
        clear_rules();
        assert_eq!(result.is_error, asked.is_some(), "{kept:?}: {result:?}");
        assert_eq!(rever_tools_http::take_held(), None);
        let seen = site.seen.lock().unwrap();
        let read = seen.iter().find(|asked| asked.method == "GET");
        assert_eq!(read.map(|asked| asked.path.as_str()), asked, "{kept:?}");
    }
}

/// Its pages worked before, but the one of another item was never asked for.
#[tokio::test]
async fn a_page_of_another_item_that_is_refused_is_no_site_that_refuses_all() {
    for (item, tells) in [(None, false), (Some("8"), true)] {
        let site = refusing_site(|_| false);
        site.captured("note", "POST /notes", Some(r#"{"note":"zebra-mark"}"#), "");
        let mut args = json!({ "values": ["zebra-mark"] });
        if let Some(item) = item {
            args["item"] = json!(item);
        }
        let mut registry = ToolRegistry::default();
        super::register(&mut registry);
        let tool = registry.find("shown_where").unwrap();
        let before = site.sent();
        let result = tool.call(&site.ctx, args).await;
        assert_eq!(!result.is_error, tells, "{item:?}: {result:?}");
        // Its own requests are the proof, so there is none beside them.
        assert_eq!(site.sent() - before, 2, "{item:?}");
    }
}
