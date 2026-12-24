//! The checks against small sites of their own. Each is asked about an answer of the shape
//! that fooled it, which must stay quiet, and about the real weakness next to it, which
//! must fire.

use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use regex::Regex;
use rever_core::traffic::{RequestPatch, TrafficStore};
use rever_tools_api::tool::{NoBrowser, ToolContext, ToolRegistry};
use rever_tools_api::utils::Content;
use serde_json::{Value, json};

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
    seen: Arc<Mutex<Vec<Asked>>>,
    ctx: ToolContext,
}

impl Site {
    /// Every call is answered in a thread of its own, as the calls of a burst need it. An
    /// answer may start with header lines of its own and an empty one.
    fn new(answer: impl Fn(&Asked) -> (u16, String) + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen: Arc<Mutex<Vec<Asked>>> = Arc::default();
        let (log, answer) = (seen.clone(), Arc::new(answer));
        std::thread::spawn(move || {
            for socket in listener.incoming() {
                let Ok(mut socket) = socket else { return };
                let (log, answer) = (log.clone(), answer.clone());
                std::thread::spawn(move || {
                    let Some(asked) = read_request(&mut socket) else {
                        return;
                    };
                    log.lock().unwrap().push(asked.clone());
                    let (status, text) = answer(&asked);
                    let (head, body) = text.split_once("\r\n\r\n").unwrap_or(("X: y", &text));
                    let _ = write!(
                        socket,
                        "HTTP/1.1 {status} X\r\n{head}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                });
            }
        });
        let ctx = ToolContext::new(
            Arc::new(Mutex::new(TrafficStore::default())),
            Arc::new(NoBrowser),
            std::env::temp_dir(),
        );
        Self { port, seen, ctx }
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

    // The value stands in the query as a number, and the page only names the driver.
    let site = Site::new(|asked| {
        static QUERY: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^\d+(?: AND (\d+)\*(\d+)=(\d+))?$").unwrap());
        let id = field(asked, "id");
        let Some(query) = QUERY.captures(id.as_str().unwrap()) else {
            return (200, "<b>Warning</b>: mysqli_result expected".to_owned());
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

    let quiet: [fn(usize, &str) -> u16; 2] = [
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

/// A page with a reset link and a socket that let an origin in. A `strict` site lets in its
/// partner alone and links to its own host, the other one takes the origin and the host it
/// is sent. Without a session (`alive`) nobody gets anything.
fn granting_site(alive: bool, strict: bool) -> Site {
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
            let site = granting_site(alive, strict);
            let out = site.check(tool, json!({ "requestId": id })).await;
            let rows = out["findings"].as_array().unwrap();
            // The capture alone shows that the cookie went over ws://.
            let rows = rows.iter().filter(|row| row["tag"] != "ws_cleartext");
            let found: Vec<&str> = rows.filter_map(|row| row["status"].as_str()).collect();
            assert_eq!(found, expected.as_slice(), "{tool} {alive} {strict}: {out}");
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
    let form = "application/x-www-form-urlencoded";
    let upload = "--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\nx\r\n--B--\r\n";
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
        (
            "page",
            "GET /page?q=a&next=%2Fhome&url=http%3A%2F%2Ffiles.example%2Fa.png",
            "text/html",
            None,
        ),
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
