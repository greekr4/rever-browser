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
    cookie: String,
    body: String,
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
    /// Every call is answered in a thread of its own, as the calls of a burst need it.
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
                    let (status, body) = answer(&asked);
                    let _ = write!(
                        socket,
                        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
