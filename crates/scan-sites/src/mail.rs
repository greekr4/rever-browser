//! The mail copy: a mailbox whose list pages by cursor. A long poll that waits for new
//! mail. A draft that saves itself while the visitor types. An attachment that goes up
//! in three steps. Presence as a stream of server sent events.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::{
    auth,
    site::{Call, Fail, Route, Site, Static, cut},
};

/// The one account of the copy and its password.
const DEMO: (&str, &str) = ("demo@example.test", "demo-pass");

/// How long a sign in lasts.
const TOKEN_SECONDS: i64 = 600;

/// The others of the mailbox: their id and name.
const OTHERS: [(&str, &str); 5] = [
    ("u1", "Mira Chen"),
    ("u2", "Jonas Weber"),
    ("u3", "Priya Nair"),
    ("u4", "Sam Ortiz"),
    ("u5", "Keiko Aoki"),
];

/// The threads of a fresh mailbox. Their ids count from 101: who writes and about what.
const THREADS: [(&str, &str); 8] = [
    ("u1", "Dinner on Friday"),
    ("u2", "The slides for Monday"),
    ("u3", "Invoice 2041"),
    ("u1", "Photos from the harbor"),
    ("u4", "Library card renewal"),
    ("u2", "Train seats for the trip"),
    ("u5", "Garden keys"),
    ("u3", "A recipe for the cake"),
];

const LINES: [&str; 6] = [
    "Does seven still work for you?",
    "I added the numbers you asked for.",
    "The total is on the second page.",
    "The light was better than we hoped.",
    "It runs out at the end of the month.",
    "Take the 8:12 and I meet you at the gate.",
];

/// New mail arrives this often while the copy runs. The long poll waits for it.
const ARRIVAL: Duration = Duration::from_secs(30);

static START: OnceLock<Instant> = OnceLock::new();

/// How much new mail has arrived since the copy started.
fn clock() -> u64 {
    let started = START.get_or_init(Instant::now);
    started.elapsed().as_secs() / ARRIVAL.as_secs()
}

/// The mail that arrived as number `number`.
fn arrival(number: u64) -> Value {
    json!({
        "id": 1000 + number,
        "threadId": 101 + number % THREADS.len() as u64,
        "from": OTHERS[number as usize % OTHERS.len()].1,
        "text": LINES[number as usize % LINES.len()],
        "mine": false,
    })
}

/// Everything a run can change. Fresh data is the same for every run.
#[derive(Default)]
pub struct State {
    read: BTreeSet<u64>,
    starred: BTreeSet<u64>,
    /// Drafts by id: where to and about what.
    drafts: BTreeMap<u64, Value>,
    next_draft: u64,
    /// Attachments by id: their name and how many bytes came.
    attachments: BTreeMap<u64, (String, u64)>,
    /// The attachments of a draft by the id of the draft.
    attached: BTreeMap<u64, Vec<u64>>,
    /// The drafts that were sent.
    sent: BTreeSet<u64>,
    deleted: bool,
}

pub struct Mail;
impl Site for Mail {
    type State = State;
    const NAME: &'static str = "mail";
    const PORT: u16 = 8205;
    const FILES: &'static [Static] = &[
        Static {
            path: "/",
            content_type: "text/html; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/mail/index.html"),
        },
        Static {
            path: "/app.js",
            content_type: "text/javascript; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/mail/app.js"),
        },
        Static {
            path: "/mail.css",
            content_type: "text/css; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/mail/mail.css"),
        },
    ];
    const ROUTES: &'static [Route<State>] = &[
        Route::get("/api/threads", threads)
            .for_user()
            .allows(&["cursor"]),
        Route::patch("/api/threads", mark)
            .for_user()
            .body(&[("ids", "[integer]"), ("read", "boolean")]),
        Route::get("/api/threads/{id}", thread).for_user(),
        Route::get("/api/threads/{id}/messages", messages)
            .for_user()
            .allows(&["cursor"]),
        Route::put("/api/threads/{id}/star", star).for_user(),
        Route::delete("/api/threads/{id}/star", unstar)
            .for_user()
            .status(200),
        Route::post("/api/drafts", save_draft).for_user().body(&[
            ("to", "string"),
            ("subject", "string"),
            ("text", "string"),
        ]),
        Route::patch("/api/drafts/{id}", change_draft)
            .for_user()
            .body(&[("to", "string"), ("subject", "string"), ("text", "string")]),
        Route::post("/api/drafts/{id}/send", send)
            .for_user()
            .status(200)
            .body(&[("to", "string"), ("subject", "string"), ("text", "string")]),
        Route::post("/api/attachments", start_upload)
            .for_user()
            .body(&[("name", "string"), ("size", "integer")]),
        Route::put("/api/attachments/{id}/bytes", bytes).for_user(),
        Route::post("/api/drafts/{id}/attachments", attach)
            .for_user()
            .body(&[("attachmentId", "string")]),
        Route::get("/api/sync", sync)
            .for_user()
            .needs(&["since"])
            .long_poll(),
        Route::get("/api/presence", presence)
            .for_user()
            .token_in_query()
            .stream(),
        // Calls that no page makes any more.
        Route::post("/api/threads/{id}/archive", archive).for_user(),
        Route::get("/api/labels", labels).for_user(),
        Route::post("/api/auth/login", login)
            .status(200)
            .body(&[("user", "string"), ("password", "string")]),
        Route::get("/api/auth/me", me).for_user(),
        Route::post("/api/auth/logout", logout)
            .for_user()
            .status(204),
        Route::delete("/api/account", delete_account)
            .for_user()
            .body(&[("password", "string")]),
    ];
    const KEY: &'static str =
        include_str!("../../../test-fixtures/api-scan-sites/mail/ground-truth.json");
}

// Threads.

/// The thread that `id` names. `Err` names it when the mailbox has no such thread.
fn thread_id(id: &str) -> Result<u64, Fail> {
    id.parse::<u64>()
        .ok()
        .filter(|id| (101..101 + THREADS.len() as u64).contains(id))
        .ok_or_else(|| Fail::not_found(id))
}

/// A message that was in a thread on a fresh copy. Two to four in each.
fn seeded(id: u64, at: u64) -> Value {
    json!({
        "id": id * 10 + at,
        "from": OTHERS[(id as usize + at as usize) % OTHERS.len()].1,
        "text": LINES[(id as usize + at as usize * 2) % LINES.len()],
        "mine": at % 2 == 1,
    })
}

/// Every message of a thread in order: what was there and what arrived since.
fn letters(id: u64) -> Vec<Value> {
    (0..2 + id % 3)
        .map(|at| seeded(id, at))
        .chain(
            (1..=clock())
                .map(arrival)
                .filter(|new| new["threadId"] == id),
        )
        .collect()
}

/// The name of the one who writes in a thread.
fn other(id: &str) -> &str {
    OTHERS
        .iter()
        .find(|(known, _)| *known == id)
        .map_or("Unknown", |(_, name)| name)
}

/// The one line of a thread in its list.
fn line(state: &State, id: u64) -> Value {
    let letters = letters(id);
    let last = letters.last().cloned().unwrap_or(Value::Null);
    json!({
        "id": id,
        "with": other(THREADS[(id - 101) as usize].0),
        "subject": THREADS[(id - 101) as usize].1,
        "preview": last["text"],
        "unread": !state.read.contains(&id),
        "starred": state.starred.contains(&id),
    })
}

fn threads(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let all: Vec<Value> = (101..101 + THREADS.len() as u64)
        .map(|id| line(state, id))
        .collect();
    let (threads, next) = cut(&all, call, 4);
    Ok(json!({ "threads": threads, "next": next, "sync": clock() }))
}

/// One thread with the first page of its messages. Reading it marks it read.
fn thread(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let id = thread_id(call.path("id"))?;
    let all = letters(id);
    let (messages, next) = cut(&all, call, 3);
    state.read.insert(id);
    Ok(json!({
        "id": id,
        "subject": THREADS[(id - 101) as usize].1,
        "with": other(THREADS[(id - 101) as usize].0),
        "starred": state.starred.contains(&id),
        "messages": messages,
        "next": next,
    }))
}

/// The messages of a thread before the first page.
fn messages(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let id = thread_id(call.path("id"))?;
    let (messages, next) = cut(&letters(id), call, 3);
    Ok(json!({ "messages": messages, "next": next }))
}

/// Marks many threads read or unread in one call.
fn mark(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let ids: Vec<u64> = call.fields["ids"]
        .as_array()
        .map(|ids| ids.iter().filter_map(Value::as_u64).collect())
        .unwrap_or_default();
    let read = call.fields["read"] == true;
    for id in &ids {
        if read {
            state.read.insert(*id);
        } else {
            state.read.remove(id);
        }
    }
    Ok(json!({ "marked": ids.len(), "read": read }))
}

fn star(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    set_star(state, call, true)
}

fn unstar(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    set_star(state, call, false)
}

fn set_star(state: &mut State, call: &Call<'_>, on: bool) -> Result<Value, Fail> {
    let id = thread_id(call.path("id"))?;
    if on {
        state.starred.insert(id);
    } else {
        state.starred.remove(&id);
    }
    Ok(json!({ "id": id, "starred": on }))
}

// Drafts. The first save makes one and each later save updates it.

/// The three fields of a draft out of the body.
fn writing(call: &Call<'_>) -> Value {
    json!({
        "to": call.text("to"),
        "subject": call.text("subject"),
        "text": call.text("text"),
    })
}

fn save_draft(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    state.next_draft += 1;
    let id = state.next_draft;
    state.drafts.insert(id, writing(call));
    Ok(json!({ "id": id, "saved": true }))
}

fn change_draft(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let named = call.path("id").to_owned();
    let Some(id) = named
        .parse::<u64>()
        .ok()
        .filter(|id| state.drafts.contains_key(id))
    else {
        return Err(Fail::not_found(&named));
    };
    state.drafts.insert(id, writing(call));
    Ok(json!({ "id": id, "saved": true }))
}

/// Sends a draft. Nothing takes the mail back.
fn send(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let named = call.path("id").to_owned();
    let Some(id) = named
        .parse::<u64>()
        .ok()
        .filter(|id| state.drafts.contains_key(id))
    else {
        return Err(Fail::not_found(&named));
    };
    state.drafts.remove(&id);
    state.sent.insert(id);
    Ok(json!({ "sent": id, "to": call.text("to") }))
}

// Attachments in three steps: the name and the size then the bytes then the link.

fn start_upload(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let id = state.attachments.keys().next_back().copied().unwrap_or(0) + 1;
    state
        .attachments
        .insert(id, (call.text("name").to_owned(), 0));
    Ok(json!({ "id": id, "upload": format!("/api/attachments/{id}/bytes") }))
}

fn bytes(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let named = call.path("id").to_owned();
    let Some(id) = named
        .parse::<u64>()
        .ok()
        .filter(|id| state.attachments.contains_key(id))
    else {
        return Err(Fail::not_found(&named));
    };
    let came = call.request.body.len() as u64;
    if let Some((_, size)) = state.attachments.get_mut(&id) {
        *size = came;
    }
    Ok(json!({ "id": id, "received": came }))
}

fn attach(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let named = call.path("id").to_owned();
    let (Some(draft), Some(attachment)) = (
        named
            .parse::<u64>()
            .ok()
            .filter(|id| state.drafts.contains_key(id)),
        call.text("attachmentId").parse::<u64>().ok(),
    ) else {
        return Err(Fail::not_found(&named));
    };
    if !state.attachments.contains_key(&attachment) {
        return Err(Fail::not_found(call.text("attachmentId")));
    }
    state.attached.entry(draft).or_default().push(attachment);
    Ok(json!({ "draft": draft, "attachment": attachment }))
}

// What arrives while the copy runs.

/// The long poll: it holds the connection until mail arrives after `since` and then
/// answers with it. Twenty seconds with nothing end in a 204 and the page asks again.
fn sync(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let since = call
        .param("since")
        .and_then(|since| since.parse::<u64>().ok())
        .unwrap_or(0);
    if since >= clock() {
        return Err(Fail::wait());
    }
    let changes: Vec<Value> = (since + 1..=clock()).map(arrival).collect();
    Ok(json!({ "since": clock(), "changes": changes }))
}

/// Who is online and who types. The stream ends after its three events and the
/// browser opens it again.
fn presence(_: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(json!([
        [0, "event: presence\ndata: {\"online\":[\"u1\",\"u3\"]}\n\n"],
        [
            4000,
            "event: typing\ndata: {\"user\":\"u2\",\"thread\":102}\n\n"
        ],
        [4000, "event: presence\ndata: {\"online\":[\"u3\"]}\n\n"],
    ]))
}

// Calls that no page makes any more. They sit in the script for pages that are gone.

fn archive(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let id = thread_id(call.path("id"))?;
    Ok(json!({ "id": id, "archived": true }))
}

fn labels(_: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(json!({ "labels": ["Work", "Home", "Receipts"] }))
}

// Sign in.

fn login(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    if state.deleted {
        return Err(Fail::new(403, "account_deleted"));
    }
    if (call.text("user"), call.text("password")) != DEMO {
        return Err(Fail::new(401, "bad_credentials"));
    }
    Ok(json!({
        "accessToken": auth::issue(DEMO.0, "user", TOKEN_SECONDS),
        "user": { "email": DEMO.0, "name": "Demo Shopper" },
    }))
}

fn me(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(json!({ "user": { "email": call.user["sub"], "name": "Demo Shopper" } }))
}

fn logout(_: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(Value::Null)
}

/// Deletes the account for good. The sign in stays closed until the copy resets.
fn delete_account(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    if call.text("password") != DEMO.1 {
        return Err(Fail::new(403, "bad_password"));
    }
    state.deleted = true;
    Ok(Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{site::testkit, truth};
    use std::sync::Mutex;

    const LOGIN: &str = r#"{"user":"demo@example.test","password":"demo-pass"}"#;

    /// A fresh mailbox and a token of its account.
    fn signed_in() -> (Mutex<State>, String) {
        let state = Mutex::new(State::default());
        let token = testkit::body(&testkit::call::<Mail>(
            &state,
            "POST",
            "/api/auth/login",
            None,
            "",
            LOGIN,
        ))["accessToken"]
            .as_str()
            .expect("a token")
            .to_owned();
        (state, token)
    }

    #[test]
    fn the_key_agrees_with_the_routes_and_the_pages() {
        truth::check::<Mail>(Mail::KEY).expect("the key agrees");
    }

    #[test]
    fn a_thread_lists_its_messages_by_cursor_and_the_sync_waits_for_new_mail() {
        let (state, token) = signed_in();
        let call = |method: &str, target: &str, body: &str| {
            testkit::call::<Mail>(&state, method, target, Some(&token), "", body)
        };
        assert_eq!(
            testkit::call::<Mail>(&state, "GET", "/api/threads", None, "", "").status,
            401
        );
        let first = testkit::body(&call("GET", "/api/threads/101/messages", ""));
        let next = first["next"].as_str().expect("a second page").to_owned();
        let second = testkit::body(&call(
            "GET",
            &format!("/api/threads/101/messages?cursor={next}"),
            "",
        ));
        let held = first["messages"].as_array().expect("messages").len()
            + second["messages"].as_array().expect("messages").len();
        assert_eq!((held, second["next"].as_str()), (4, None));
        assert_eq!(call("GET", "/api/threads/999", "").status, 404);
        // Nothing arrived yet: the long poll has nothing to give.
        assert_eq!(call("GET", "/api/sync?since=0", "").status, 204);
        assert_eq!(call("GET", "/api/threads", "").status, 200);
    }

    #[test]
    fn a_draft_saves_then_takes_an_attachment_in_three_steps_and_goes() {
        let (state, token) = signed_in();
        let call = |method: &str, target: &str, body: &str| {
            testkit::call::<Mail>(&state, method, target, Some(&token), "", body)
        };
        let note = r#"{"to":"u1","subject":"Friday","text":"Seven works."}"#;
        let made = testkit::body(&call("POST", "/api/drafts", note));
        assert_eq!(made, json!({ "id": 1, "saved": true }));
        assert_eq!(call("PATCH", "/api/drafts/1", note).status, 200);
        assert_eq!(call("PATCH", "/api/drafts/9", note).status, 404);
        let upload = testkit::body(&call(
            "POST",
            "/api/attachments",
            r#"{"name":"notes.txt","size":21}"#,
        ));
        assert_eq!(
            upload,
            json!({ "id": 1, "upload": "/api/attachments/1/bytes" })
        );
        assert_eq!(
            testkit::body(&call("PUT", "/api/attachments/1/bytes", "0123456789")),
            json!({ "id": 1, "received": 10 })
        );
        assert_eq!(call("PUT", "/api/attachments/7/bytes", "x").status, 404);
        let linked = call(
            "POST",
            "/api/drafts/1/attachments",
            r#"{"attachmentId":"1"}"#,
        );
        assert_eq!(
            (linked.status, testkit::body(&linked)),
            (201, json!({ "draft": 1, "attachment": 1 }))
        );
        assert_eq!(
            call(
                "POST",
                "/api/drafts/1/attachments",
                r#"{"attachmentId":"9"}"#
            )
            .status,
            404
        );
        assert_eq!(
            testkit::body(&call("POST", "/api/drafts/1/send", note)),
            json!({ "sent": 1, "to": "u1" })
        );
        // A sent draft is gone.
        assert_eq!(call("PATCH", "/api/drafts/1", note).status, 404);
    }

    #[test]
    fn reading_star_and_a_batch_of_ids_change_the_list() {
        let (state, token) = signed_in();
        let call = |method: &str, target: &str, body: &str| {
            testkit::call::<Mail>(&state, method, target, Some(&token), "", body)
        };
        call("GET", "/api/threads/101", "");
        assert_eq!(
            testkit::body(&call(
                "PATCH",
                "/api/threads",
                r#"{"ids":[102,103],"read":true}"#
            )),
            json!({ "marked": 2, "read": true })
        );
        assert_eq!(
            testkit::body(&call("PUT", "/api/threads/104/star", "{}")),
            json!({ "id": 104, "starred": true })
        );
        assert_eq!(
            testkit::body(&call("DELETE", "/api/threads/104/star", "{}")),
            json!({ "id": 104, "starred": false })
        );
        let list = testkit::body(&call("GET", "/api/threads", ""));
        let unread: Vec<bool> = list["threads"]
            .as_array()
            .expect("threads")
            .iter()
            .map(|thread| thread["unread"] == true)
            .collect();
        assert_eq!(unread, [false, false, false, true]);
        assert_eq!(call("PUT", "/api/threads/999/star", "{}").status, 404);
    }
}
