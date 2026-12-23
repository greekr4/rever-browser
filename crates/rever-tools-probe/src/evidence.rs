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
                return Some(Asked {
                    method: words.next()?.to_owned(),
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
