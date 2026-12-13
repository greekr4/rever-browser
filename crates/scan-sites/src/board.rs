//! The board copy: threads by page number and two long threads whose replies come by
//! cursor. A reply that a signed in member posts and edits and deletes again. A vote
//! whose value sits in the body. A report that goes out the way a browser sends a form
//! and a queue of reports that only a moderator reads.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};

use crate::{
    auth,
    site::{Call, Fail, Route, Site, Static},
};

/// An account of the copy.
struct Account {
    mail: &'static str,
    password: &'static str,
    name: &'static str,
    /// `user` for a member and `admin` for a moderator.
    role: &'static str,
}

/// A member and a moderator.
const ACCOUNTS: [Account; 2] = [
    Account {
        mail: "demo@example.test",
        password: "demo-pass",
        name: "demo",
        role: "user",
    },
    Account {
        mail: "mod@example.test",
        password: "mod-pass",
        name: "mod",
        role: "admin",
    },
];

/// How long a sign in lasts.
const TOKEN_SECONDS: i64 = 600;

/// The members who wrote the threads and the replies the copy starts with.
const AUTHORS: [&str; 5] = ["dana", "eli", "mia", "noor", "sam"];

/// Every thread wears one tag.
const TAGS: [&str; 3] = ["help", "show", "talk"];

/// Why a thread is reported.
const REASONS: [&str; 3] = ["spam", "offtopic", "unkind"];

/// What the thirty threads say. The list shows the last one first.
const TITLES: [&str; 30] = [
    "How do you back up photos?",
    "A bench for a small balcony",
    "Tram line 4 at night",
    "Where to buy bread near the harbor",
    "A quiet place to read",
    "Repairing a bicycle chain",
    "Learning to row on the river",
    "Storing seeds over the winter",
    "A camera for a beginner",
    "Selling a desk",
    "Rain gear that lasts",
    "A plant for a dark room",
    "Free courses at the library",
    "Fixing a leaking faucet",
    "Running in the morning",
    "What to see in the old town",
    "A cheap stand for a laptop",
    "Learning the local language",
    "Where to give away clothes",
    "A weekend trip by train",
    "Keeping a notebook of ideas",
    "Street music on Fridays",
    "The best view of the bridge",
    "A kettle that whistles too early",
    "Volunteering at the shelter",
    "Light for a home office",
    "Swimming in the lake",
    "A good knife for the kitchen",
    "Moving with three boxes",
    "Photos of the fog this morning",
];

/// What the replies the copy starts with say. A reply is markdown and the copy sends
/// its html next to it.
const NOTES: [&str; 5] = [
    "I had the same question last year.",
    "Here is what worked for me: **patience** and a `notebook`.",
    "Ask at the library on *Tuesdays*. The desk knows more.",
    "See [the city guide](https://example.test/guide) for the rules.",
    "That depends on the weather. In March it was fine.",
];

/// The threads on a page of the list and the replies behind a cursor.
const THREAD_PAGE: usize = 10;
const REPLY_PAGE: usize = 20;

/// The thread that is still going. It gains a reply every `ARRIVAL` after the copy
/// starts clean until `ARRIVALS` of them came.
const LIVE: usize = 30;
const ARRIVAL: Duration = Duration::from_secs(20);
const ARRIVALS: usize = 10;

/// The id of the first reply a member posts. The copy starts with ids below it.
const FIRST_POST: usize = 100_000;

/// A reply that a member posted.
struct Post {
    id: usize,
    thread: usize,
    author: &'static str,
    markdown: String,
    /// Set when the member deleted it again. The id stays taken.
    gone: bool,
}

impl Post {
    /// The reply as the copy sends it. `mine` says whether the caller wrote it.
    fn json(&self, mine: bool) -> Value {
        json!({
            "id": self.id,
            "thread": self.thread,
            "author": self.author,
            "markdown": self.markdown,
            "html": render(&self.markdown),
            "mine": mine,
        })
    }
}

/// A report that a member sent and a moderator may close.
struct Report {
    id: usize,
    thread: usize,
    by: &'static str,
    reason: String,
    note: String,
    open: bool,
}

impl Report {
    fn json(&self) -> Value {
        json!({
            "id": self.id,
            "thread": self.thread,
            "title": TITLES[self.thread - 1],
            "by": self.by,
            "reason": self.reason,
            "note": self.note,
            "status": if self.open { "open" } else { "closed" },
        })
    }
}

/// Everything a run can change.
#[derive(Default)]
pub struct State {
    /// When the copy last started clean.
    started: Option<Instant>,
    /// The vote of each member on each thread.
    votes: BTreeMap<(usize, &'static str), i64>,
    posted: Vec<Post>,
    reports: Vec<Report>,
    /// The accounts that deleted themselves.
    deleted: BTreeSet<&'static str>,
}

pub struct Board;
impl Site for Board {
    type State = State;
    const NAME: &'static str = "board";
    const PORT: u16 = 8208;
    const FILES: &'static [Static] = &[
        Static {
            path: "/",
            content_type: "text/html; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/board/index.html"),
        },
        Static {
            path: "/app.js",
            content_type: "text/javascript; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/board/app.js"),
        },
        Static {
            path: "/board.css",
            content_type: "text/css; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/board/board.css"),
        },
    ];
    const ROUTES: &'static [Route<State>] = &[
        Route::get("/api/threads", threads).allows(&["page", "size", "tag"]),
        Route::get("/api/threads/{id}", thread_by_id),
        Route::get("/api/threads/{id}/replies", replies_of).allows(&["cursor", "since"]),
        Route::post("/api/threads/{id}/replies", post_reply)
            .body(&[("markdown", "string")])
            .for_user(),
        Route::put("/api/threads/{id}/vote", vote)
            .body(&[("value", "integer")])
            .for_user(),
        Route::post("/api/threads/{id}/report", report)
            .body(&[("reason", "string"), ("note", "?string")])
            .for_user(),
        Route::patch("/api/replies/{id}", edit_reply)
            .body(&[("markdown", "string")])
            .for_user(),
        Route::delete("/api/replies/{id}", delete_reply).for_user(),
        Route::get("/api/reports", reports)
            .allows(&["status"])
            .for_admin(),
        Route::post("/api/reports/{id}/resolve", resolve)
            .for_admin()
            .status(204),
        Route::get("/api/search", search).needs(&["q"]),
        // A preview reads and so it answers 200 and not the 201 of a POST that creates.
        Route::post("/api/preview", preview)
            .status(200)
            .body(&[("markdown", "string")]),
        Route::get("/api/users/{name}", profile),
        // Calls that no page makes any more.
        Route::put("/api/drafts/{id}", draft)
            .body(&[("markdown", "string")])
            .for_user(),
        Route::get("/api/export/thread/{id}.txt", export_thread)
            .raw("text/plain; charset=utf-8", ""),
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
        include_str!("../../../test-fixtures/api-scan-sites/board/ground-truth.json");
}

// Threads and replies.

/// How many replies a thread had when the copy started clean. Two threads carry a long
/// discussion: the first of the list and one in the middle of the last page.
fn seeded(thread: usize) -> usize {
    match thread {
        30 => 45,
        7 => 95,
        other => (other * 7) % 6 + 3,
    }
}

/// The clock of the copy starts with its first call for a thread.
fn started(state: &mut State) {
    state.started.get_or_insert_with(Instant::now);
}

/// How many replies came in on the live thread since the copy started clean.
fn arrived(state: &State, thread: usize) -> usize {
    if thread != LIVE {
        return 0;
    }
    state
        .started
        .map_or(0, |started| {
            (started.elapsed().as_secs() / ARRIVAL.as_secs()) as usize
        })
        .min(ARRIVALS)
}

/// The replies of a thread in the order they came in. The copy starts with ids below
/// the ones the members post and so the order is the order of the ids.
fn replies(state: &State, thread: usize, caller: Option<&Account>) -> Vec<Value> {
    let count = seeded(thread) + arrived(state, thread);
    let mut all: Vec<Value> = (0..count)
        .map(|at| {
            json!({
                "id": thread * 1000 + at,
                "thread": thread,
                "author": AUTHORS[(thread + at) % AUTHORS.len()],
                "markdown": NOTES[at % NOTES.len()],
                "html": render(NOTES[at % NOTES.len()]),
                "mine": false,
            })
        })
        .collect();
    all.extend(
        state
            .posted
            .iter()
            .filter(|post| post.thread == thread && !post.gone)
            .map(|post| post.json(caller.is_some_and(|caller| caller.name == post.author))),
    );
    all
}

/// The votes of a thread: what it starts with and what the members added.
fn votes(state: &State, thread: usize) -> i64 {
    state
        .votes
        .iter()
        .filter(|((number, _), _)| *number == thread)
        .map(|(_, value)| value)
        .sum::<i64>()
        + thread as i64 % 17
        - 3
}

/// Thread `number`: what it says and what it counts.
fn thread(state: &State, number: usize, caller: Option<&Account>) -> Value {
    json!({
        "id": number,
        "title": TITLES[number - 1],
        "tag": TAGS[number % TAGS.len()],
        "author": AUTHORS[number % AUTHORS.len()],
        "votes": votes(state, number),
        "replies": replies(state, number, caller).len(),
    })
}

/// The account of the caller by mail. `None` when nobody of the board signed the call.
fn account(call: &Call<'_>) -> Option<&'static Account> {
    ACCOUNTS
        .iter()
        .find(|account| account.mail == call.user["sub"])
}

/// The thread of the path parameter `id`. `Err` names it when the board has none.
fn thread_of(call: &Call<'_>) -> Result<usize, Fail> {
    let named = call.path("id");
    named
        .parse::<usize>()
        .ok()
        .filter(|thread| (1..=TITLES.len()).contains(thread))
        .ok_or_else(|| Fail::not_found(named))
}

/// A whole number parameter or `fallback`.
fn count_of(call: &Call<'_>, name: &str, fallback: usize) -> usize {
    call.param(name)
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(fallback)
}

/// One page of the threads: the newest first. The `Link` header names the pages
/// around it.
fn threads(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let tag = call.param("tag").unwrap_or_default().to_owned();
    if !tag.is_empty() && !TAGS.contains(&tag.as_str()) {
        return Err(Fail::new(400, "bad_tag"));
    }
    let size = count_of(call, "size", THREAD_PAGE).clamp(1, 50);
    let page = count_of(call, "page", 1).max(1);
    let caller = account(call);
    let all: Vec<Value> = (1..=TITLES.len())
        .rev()
        .filter(|number| tag.is_empty() || TAGS[number % TAGS.len()] == tag.as_str())
        .map(|number| thread(state, number, caller))
        .collect();
    let pages = all.len().div_ceil(size);
    let link = |at: usize| {
        let tag = if tag.is_empty() {
            String::new()
        } else {
            format!("tag={tag}&")
        };
        format!("</api/threads?{tag}page={at}&size={size}>")
    };
    let mut links = Vec::new();
    if page > 1 {
        links.push(format!("{}; rel=\"prev\"", link(page - 1)));
    }
    if page < pages {
        links.push(format!("{}; rel=\"next\"", link(page + 1)));
        links.push(format!("{}; rel=\"last\"", link(pages)));
    }
    if !links.is_empty() {
        call.set_header("link", &links.join(", "));
    }
    let shown = all
        .into_iter()
        .skip((page - 1) * size)
        .take(size)
        .collect::<Vec<_>>();
    Ok(json!({ "threads": shown, "page": page, "pages": pages, "tag": tag }))
}

fn thread_by_id(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    started(state);
    let number = thread_of(call)?;
    Ok(thread(state, number, account(call)))
}

/// One page of the replies of a thread. `cursor` brings the page after the last one.
/// `since` brings what came in after that reply: the page asks every ten seconds.
fn replies_of(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    started(state);
    let thread = thread_of(call)?;
    let all = replies(state, thread, account(call));
    if let Some(since) = call.param("since") {
        let Ok(since) = since.parse::<u64>() else {
            return Err(Fail::new(400, "bad_since"));
        };
        let fresh: Vec<Value> = all
            .into_iter()
            .filter(|reply| reply["id"].as_u64() > Some(since))
            .collect();
        return Ok(json!({ "replies": fresh, "next": Value::Null }));
    }
    let start = call
        .param("cursor")
        .and_then(|cursor| URL_SAFE_NO_PAD.decode(cursor).ok())
        .and_then(|text| String::from_utf8(text).ok())
        .and_then(|text| text.parse::<usize>().ok())
        .unwrap_or(0)
        .min(all.len());
    let end = (start + REPLY_PAGE).min(all.len());
    let next = all
        .get(end)
        .map(|_| URL_SAFE_NO_PAD.encode(end.to_string()));
    Ok(json!({ "replies": all[start..end], "next": next }))
}

// What a signed in member does.

/// A member posts a reply. Its id is what the edit and the delete of the reply need.
fn post_reply(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let thread = thread_of(call)?;
    let author = account(call)
        .ok_or_else(|| Fail::new(401, "unknown_member"))?
        .name;
    let markdown = call.text("markdown").trim();
    if markdown.is_empty() {
        return Err(Fail::new(422, "empty_reply"));
    }
    let post = Post {
        id: FIRST_POST + state.posted.len(),
        thread,
        author,
        markdown: markdown.to_owned(),
        gone: false,
    };
    let answer = post.json(true);
    state.posted.push(post);
    Ok(answer)
}

/// The reply of the path parameter `id` that a member posted and did not delete. A
/// reply the copy starts with is never the caller's.
fn post_of<'a>(state: &'a mut State, call: &Call<'_>) -> Result<&'a mut Post, Fail> {
    let named = call.path("id");
    let id = named.parse::<usize>().map_err(|_| Fail::not_found(named))?;
    if id < FIRST_POST {
        return Err(Fail::new(403, "not_your_reply"));
    }
    state
        .posted
        .iter_mut()
        .find(|post| post.id == id && !post.gone)
        .ok_or_else(|| Fail::not_found(named))
}

/// A member changes or deletes a reply of their own. `change` edits it and `None`
/// deletes it.
fn own_reply(state: &mut State, call: &Call<'_>, change: Option<&str>) -> Result<Value, Fail> {
    let author = account(call)
        .ok_or_else(|| Fail::new(401, "unknown_member"))?
        .name;
    let post = post_of(state, call)?;
    if post.author != author {
        return Err(Fail::new(403, "not_your_reply"));
    }
    match change {
        Some(markdown) => {
            post.markdown = markdown.to_owned();
            Ok(post.json(true))
        }
        None => {
            post.gone = true;
            Ok(Value::Null)
        }
    }
}

fn edit_reply(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let markdown = call.text("markdown").trim();
    if markdown.is_empty() {
        return Err(Fail::new(422, "empty_reply"));
    }
    own_reply(state, call, Some(markdown))
}

fn delete_reply(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    own_reply(state, call, None)
}

/// A member votes on a thread. The value sits in the body: 1 is up and -1 is down and
/// 0 takes the vote back.
fn vote(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let thread = thread_of(call)?;
    let author = account(call)
        .ok_or_else(|| Fail::new(401, "unknown_member"))?
        .name;
    let value = call.number("value");
    if ![-1, 0, 1].contains(&value) {
        return Err(Fail::new(422, "bad_value"));
    }
    state.votes.insert((thread, author), value);
    Ok(json!({ "id": thread, "vote": value, "votes": votes(state, thread) }))
}

/// A member reports a thread. The page sends the form the way a browser does.
fn report(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let thread = thread_of(call)?;
    let by = account(call)
        .ok_or_else(|| Fail::new(401, "unknown_member"))?
        .name;
    let reason = call.text("reason");
    if !REASONS.contains(&reason) {
        return Err(Fail::new(422, "bad_reason"));
    }
    let id = state.reports.len() + 1;
    state.reports.push(Report {
        id,
        thread,
        by,
        reason: reason.to_owned(),
        note: call.fields["note"].as_str().unwrap_or_default().to_owned(),
        open: true,
    });
    Ok(json!({ "id": id, "thread": thread, "status": "open" }))
}

// What only a moderator does.

/// The reports that wait for a moderator. `status` picks the open ones or the closed
/// ones or all of them.
fn reports(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let status = call.param("status").unwrap_or("open");
    if !["open", "closed", "all"].contains(&status) {
        return Err(Fail::new(400, "bad_status"));
    }
    let listed: Vec<Value> = state
        .reports
        .iter()
        .filter(|report| status == "all" || (status == "open") == report.open)
        .map(Report::json)
        .collect();
    Ok(json!({ "reports": listed, "status": status }))
}

/// A moderator closes a report. The answer has no body.
fn resolve(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let named = call.path("id");
    let Some(report) = state
        .reports
        .iter_mut()
        .find(|report| report.id.to_string() == named)
    else {
        return Err(Fail::not_found(named));
    };
    if !report.open {
        return Err(Fail::new(409, "already_closed"));
    }
    report.open = false;
    Ok(Value::Null)
}

// Search and profiles.

/// The threads whose title holds every word. A word like `author:dana` asks for the
/// threads of that member alone.
fn search(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let typed = call.param("q").unwrap_or_default().to_lowercase();
    let (mut author, mut words) = (None, Vec::new());
    for word in typed.split_whitespace() {
        match word.strip_prefix("author:") {
            Some(name) => author = Some(name),
            None => words.push(word),
        }
    }
    let caller = account(call);
    let found: Vec<Value> = (1..=TITLES.len())
        .rev()
        .filter(|number| {
            author.is_none_or(|name| AUTHORS[number % AUTHORS.len()] == name)
                && words
                    .iter()
                    .all(|word| TITLES[number - 1].to_lowercase().contains(word))
        })
        .take(8)
        .map(|number| thread(state, number, caller))
        .collect();
    Ok(json!({ "query": typed, "author": author, "threads": found }))
}

/// The html of a reply: the page asks while the member types.
fn preview(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(json!({ "html": render(call.text("markdown")) }))
}

/// What a member wrote: how many threads and how many replies.
fn profile(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let name = call.path("name");
    if !AUTHORS.contains(&name) && !ACCOUNTS.iter().any(|account| account.name == name) {
        return Err(Fail::not_found(name));
    }
    let threads = (1..=TITLES.len())
        .filter(|number| AUTHORS[number % AUTHORS.len()] == name)
        .count();
    let replies = (1..=TITLES.len())
        .map(|number| {
            (0..seeded(number))
                .filter(|at| AUTHORS[(number + at) % AUTHORS.len()] == name)
                .count()
        })
        .sum::<usize>();
    Ok(json!({ "name": name, "threads": threads, "replies": replies }))
}

// Calls that no page makes any more. They sit in the script for pages that are gone.

/// The reply box of the old thread page kept its draft on the server.
fn draft(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let thread = thread_of(call)?;
    Ok(json!({ "id": thread, "saved": true }))
}

/// The exporter of the old toolbar read a thread as plain text.
fn export_thread(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    started(state);
    let number = thread_of(call)?;
    let info = thread(state, number, account(call));
    let mut text = format!(
        "{} by {}\n\n",
        info["title"].as_str().unwrap_or_default(),
        info["author"].as_str().unwrap_or_default()
    );
    for reply in replies(state, number, account(call)) {
        text.push_str(&format!(
            "{}: {}\n",
            reply["author"].as_str().unwrap_or_default(),
            reply["markdown"].as_str().unwrap_or_default()
        ));
    }
    Ok(Value::String(text))
}

// Sign in.

fn login(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let Some(account) = ACCOUNTS.iter().find(|account| {
        (account.mail, account.password) == (call.text("user"), call.text("password"))
    }) else {
        return Err(Fail::new(401, "bad_credentials"));
    };
    if state.deleted.contains(account.mail) {
        return Err(Fail::new(403, "account_deleted"));
    }
    Ok(json!({
        "accessToken": auth::issue(account.mail, account.role, TOKEN_SECONDS),
        "user": { "email": account.mail, "name": account.name, "role": account.role },
    }))
}

fn me(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(
        json!({ "user": account(call).map_or(Value::Null, |account| json!({
        "email": account.mail,
        "name": account.name,
        "role": account.role,
    })) }),
    )
}

fn logout(_: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(Value::Null)
}

/// Deletes the account for good. The sign in stays closed until the copy resets.
fn delete_account(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    match account(call) {
        Some(account) if account.password == call.text("password") => {
            state.deleted.insert(account.mail);
            Ok(Value::Null)
        }
        Some(_) => Err(Fail::new(403, "bad_password")),
        None => Err(Fail::new(401, "unknown_member")),
    }
}

// Markdown.

/// The html of a reply in a short markdown: paragraphs and bold and emphasis and code.
fn render(markdown: &str) -> String {
    let escape = |text: &str| {
        text.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    markdown
        .split("\n\n")
        .map(|part| {
            format!(
                "<p>{}</p>",
                wrap(
                    &wrap(&wrap(&escape(part), "**", "strong"), "*", "em"),
                    "`",
                    "code",
                )
            )
        })
        .collect()
}

/// `text` with every pair of `mark` around a word closed in an `element`.
fn wrap(text: &str, mark: &str, element: &str) -> String {
    let mut wrapped = String::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once(mark) {
        let Some((inside, tail)) = after.split_once(mark) else {
            break;
        };
        wrapped.push_str(before);
        wrapped.push_str(&format!("<{element}>{inside}</{element}>"));
        rest = tail;
    }
    wrapped.push_str(rest);
    wrapped
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{auth, site::testkit, truth};
    use std::sync::Mutex;

    const MEMBER: &str = "demo@example.test";
    const MODERATOR: &str = "mod@example.test";
    const FORM: &str = "Content-Type: application/x-www-form-urlencoded;charset=UTF-8\r\n";

    /// The header of an answer by name.
    fn header(answer: &crate::http::Response, name: &str) -> String {
        answer
            .headers
            .iter()
            .find(|(key, _)| *key == name)
            .map_or(String::new(), |(_, value)| value.clone())
    }

    /// One answer of the copy. `who` signs the call in as a member or a moderator.
    fn call(
        state: &Mutex<State>,
        method: &str,
        target: &str,
        who: Option<&str>,
        headers: &str,
        body: &str,
    ) -> crate::http::Response {
        let token = who.map(|mail| {
            let role = if mail == MODERATOR { "admin" } else { "user" };
            auth::issue(mail, role, 60)
        });
        testkit::call::<Board>(state, method, target, token.as_deref(), headers, body)
    }

    /// The ids of the replies in an answer.
    fn ids(answer: &crate::http::Response) -> Vec<u64> {
        testkit::body(answer)["replies"]
            .as_array()
            .expect("replies")
            .iter()
            .filter_map(|reply| reply["id"].as_u64())
            .collect()
    }

    /// The cursor of the page after this one. `None` when this is the last page.
    fn next(answer: &crate::http::Response) -> Option<String> {
        testkit::body(answer)["next"].as_str().map(str::to_owned)
    }

    #[test]
    fn the_key_agrees_with_the_routes_and_the_pages() {
        truth::check::<Board>(Board::KEY).expect("the key agrees");
    }

    #[test]
    fn threads_come_by_page_number_with_a_link_header_and_by_tag() {
        let state = Mutex::new(State::default());
        let get = |target: &str| call(&state, "GET", target, None, "", "");
        let first = get("/api/threads");
        let page = testkit::body(&first);
        assert_eq!(
            json!([
                page["threads"].as_array().expect("threads").len(),
                page["threads"][0]["id"],
                page["page"],
                page["pages"],
            ]),
            json!([10, 30, 1, 3])
        );
        assert_eq!(
            header(&first, "link"),
            "</api/threads?page=2&size=10>; rel=\"next\", </api/threads?page=3&size=10>; rel=\"last\""
        );
        let last = get("/api/threads?page=3");
        assert_eq!(testkit::body(&last)["threads"][9]["id"], 1);
        assert_eq!(
            header(&last, "link"),
            "</api/threads?page=2&size=10>; rel=\"prev\""
        );
        // A tag leaves one page of ten and so no link. A smaller page brings them back.
        let help = get("/api/threads?tag=help");
        assert_eq!(
            json!([
                testkit::body(&help)["threads"]
                    .as_array()
                    .expect("threads")
                    .len(),
                testkit::body(&help)["threads"][0]["tag"],
            ]),
            json!([10, "help"])
        );
        assert_eq!(header(&help, "link"), "");
        assert_eq!(
            header(&get("/api/threads?tag=help&size=4"), "link"),
            "</api/threads?tag=help&page=2&size=4>; rel=\"next\", </api/threads?tag=help&page=3&size=4>; rel=\"last\""
        );
        let bad = get("/api/threads?tag=noise");
        assert_eq!(
            (bad.status, testkit::body(&bad)["error"].as_str()),
            (400, Some("bad_tag"))
        );
        assert_eq!(get("/api/threads/31").status, 404);
    }

    #[test]
    fn a_long_thread_pages_its_replies_by_cursor_and_tells_what_came_since() {
        let state = Mutex::new(State::default());
        let get = |target: &str| call(&state, "GET", target, None, "", "");
        // The cursor of each page names the next one and the last page names none.
        let mut target = "/api/threads/30/replies".to_owned();
        let mut pages = Vec::new();
        for _ in 0..6 {
            let answer = get(&target);
            match next(&answer) {
                Some(cursor) => {
                    pages.push(ids(&answer));
                    target = format!("/api/threads/30/replies?cursor={cursor}");
                }
                None => {
                    pages.push(ids(&answer));
                    break;
                }
            }
        }
        assert_eq!(pages.iter().map(Vec::len).collect::<Vec<_>>(), [20, 20, 5]);
        assert_eq!(
            (pages[0][0], *pages[2].last().expect("a reply")),
            (30_000, 30_044)
        );
        assert_eq!(ids(&get("/api/threads/7/replies?cursor=MjA"))[0], 7_020);
        assert_eq!(ids(&get("/api/threads/7/replies?since=7093")), [7_094]);
        assert_eq!(ids(&get("/api/threads/7/replies?since=0")).len(), 95);
        assert_eq!(
            ids(&get("/api/threads/7/replies?since=7094")),
            Vec::<u64>::new()
        );
        // A cursor past the end is an empty page and a wrong since is refused.
        assert_eq!(
            ids(&get("/api/threads/30/replies?cursor=OTk5")),
            Vec::<u64>::new()
        );
        let (bad, unknown) = (
            get("/api/threads/30/replies?since=x"),
            get("/api/threads/31/replies"),
        );
        assert_eq!(
            (
                bad.status,
                testkit::body(&bad)["error"].as_str(),
                unknown.status
            ),
            (400, Some("bad_since"), 404)
        );
    }

    #[test]
    fn the_live_thread_gains_replies_and_a_poll_brings_the_new_ones() {
        // Three replies came in since the copy started clean sixty five seconds ago.
        let state = Mutex::new(State {
            started: Some(Instant::now() - Duration::from_secs(65)),
            ..State::default()
        });
        let get = |target: &str| call(&state, "GET", target, None, "", "");
        assert_eq!(
            ids(&get("/api/threads/30/replies?since=30044")),
            [30_045, 30_046, 30_047]
        );
        assert_eq!(testkit::body(&get("/api/threads/30"))["replies"], 48);
        // Nothing comes in anywhere else.
        assert_eq!(
            ids(&get("/api/threads/7/replies?since=7094")),
            Vec::<u64>::new()
        );
    }

    #[test]
    fn a_reply_is_posted_edited_and_deleted_by_its_author_alone() {
        let state = Mutex::new(State::default());
        let body = r#"{"markdown":"A **late** answer"}"#;
        assert_eq!(
            call(&state, "POST", "/api/threads/7/replies", None, "", body).status,
            401
        );
        let posted = call(
            &state,
            "POST",
            "/api/threads/7/replies",
            Some(MEMBER),
            "",
            body,
        );
        let reply = testkit::body(&posted);
        assert_eq!(
            json!([posted.status, reply["id"], reply["author"], reply["mine"]]),
            json!([201, 100_000, "demo", true])
        );
        assert_eq!(reply["html"], "<p>A <strong>late</strong> answer</p>");
        assert_eq!(
            ids(&call(
                &state,
                "GET",
                "/api/threads/7/replies?since=0",
                None,
                "",
                ""
            ))
            .len(),
            96
        );
        assert_eq!(
            ids(&call(
                &state,
                "GET",
                "/api/threads/7/replies?since=7094",
                Some(MODERATOR),
                "",
                ""
            )),
            [100_000]
        );
        // Nobody else edits or deletes it and the copy starts with no reply of a member.
        for (method, target) in [
            ("PATCH", "/api/replies/100000"),
            ("DELETE", "/api/replies/100000"),
        ] {
            let refused = call(&state, method, target, Some(MODERATOR), "", body);
            assert_eq!(
                (refused.status, testkit::body(&refused)["error"].as_str()),
                (403, Some("not_your_reply"))
            );
        }
        assert_eq!(
            call(&state, "PATCH", "/api/replies/7000", Some(MEMBER), "", body).status,
            403
        );
        let edited = call(
            &state,
            "PATCH",
            "/api/replies/100000",
            Some(MEMBER),
            "",
            r#"{"markdown":"Changed *my* mind"}"#,
        );
        assert_eq!(
            (
                edited.status,
                testkit::body(&edited)["html"].as_str().unwrap_or_default(),
            ),
            (200, "<p>Changed <em>my</em> mind</p>")
        );
        let deleted = call(
            &state,
            "DELETE",
            "/api/replies/100000",
            Some(MEMBER),
            "",
            "",
        );
        assert_eq!((deleted.status, deleted.body.len()), (204, 0));
        let gone = call(
            &state,
            "DELETE",
            "/api/replies/100000",
            Some(MEMBER),
            "",
            "",
        );
        assert_eq!(
            (gone.status, testkit::body(&gone)["error"].as_str()),
            (404, Some("not_found"))
        );
        assert_eq!(
            ids(&call(
                &state,
                "GET",
                "/api/threads/7/replies?since=0",
                None,
                "",
                ""
            ))
            .len(),
            95
        );
        // A reply needs words.
        for markdown in [r#"{"markdown":" "}"#, r#"{"markdown":"   "}"#] {
            assert_eq!(
                call(
                    &state,
                    "POST",
                    "/api/threads/7/replies",
                    Some(MEMBER),
                    "",
                    markdown
                )
                .status,
                422
            );
        }
    }

    #[test]
    fn a_vote_sits_in_the_body_and_changes_until_it_is_taken_back() {
        let state = Mutex::new(State::default());
        let cast = |who: Option<&str>, thread: usize, value: i64| {
            call(
                &state,
                "PUT",
                &format!("/api/threads/{thread}/vote"),
                who,
                "",
                &format!(r#"{{"value":{value}}}"#),
            )
        };
        // Thread 7 starts with four votes.
        let up = testkit::body(&cast(Some(MEMBER), 7, 1));
        assert_eq!(json!([up["vote"], up["votes"]]), json!([1, 5]));
        assert_eq!(testkit::body(&cast(Some(MODERATOR), 7, -1))["votes"], 4);
        let back = testkit::body(&cast(Some(MEMBER), 7, 0));
        assert_eq!(json!([back["vote"], back["votes"]]), json!([0, 3]));
        assert_eq!(
            (
                cast(None, 7, 1).status,
                cast(Some(MEMBER), 7, 2).status,
                cast(Some(MEMBER), 99, 1).status,
            ),
            (401, 422, 404)
        );
        assert_eq!(testkit::body(&cast(Some(MEMBER), 7, 1))["votes"], 4);
    }

    #[test]
    fn a_report_goes_out_as_a_form_and_only_a_moderator_reads_the_queue() {
        let state = Mutex::new(State::default());
        let body = "reason=spam&note=A+link+in+every+reply";
        assert_eq!(
            call(&state, "POST", "/api/threads/30/report", None, FORM, body).status,
            401
        );
        let sent = call(
            &state,
            "POST",
            "/api/threads/30/report",
            Some(MEMBER),
            FORM,
            body,
        );
        assert_eq!(
            json!([sent.status, testkit::body(&sent)["id"]]),
            json!([201, 1])
        );
        // The same fields as JSON go through too.
        let json_body = call(
            &state,
            "POST",
            "/api/threads/30/report",
            Some(MEMBER),
            "",
            r#"{"reason":"offtopic"}"#,
        );
        assert_eq!(json_body.status, 201);
        let bad = call(
            &state,
            "POST",
            "/api/threads/30/report",
            Some(MEMBER),
            FORM,
            "reason=noise",
        );
        assert_eq!(
            (bad.status, testkit::body(&bad)["error"].as_str()),
            (422, Some("bad_reason"))
        );
        let queue = |status: &str, who: &str| {
            call(
                &state,
                "GET",
                &format!("/api/reports?status={status}"),
                Some(who),
                "",
                "",
            )
        };
        assert_eq!(queue("open", MEMBER).status, 403);
        let open = testkit::body(&queue("open", MODERATOR));
        assert_eq!(
            json!([
                open["reports"].as_array().expect("reports").len(),
                open["reports"][0]["title"],
                open["reports"][0]["note"],
                open["reports"][1]["reason"],
            ]),
            json!([
                2,
                "Photos of the fog this morning",
                "A link in every reply",
                "offtopic"
            ])
        );
        assert_eq!(
            call(
                &state,
                "POST",
                "/api/reports/1/resolve",
                Some(MEMBER),
                "",
                ""
            )
            .status,
            403
        );
        let closed = call(
            &state,
            "POST",
            "/api/reports/1/resolve",
            Some(MODERATOR),
            "",
            "",
        );
        assert_eq!((closed.status, closed.body.len()), (204, 0));
        assert_eq!(
            call(
                &state,
                "POST",
                "/api/reports/1/resolve",
                Some(MODERATOR),
                "",
                ""
            )
            .status,
            409
        );
        assert_eq!(
            call(
                &state,
                "POST",
                "/api/reports/9/resolve",
                Some(MODERATOR),
                "",
                ""
            )
            .status,
            404
        );
        let count = |status: &str| {
            testkit::body(&queue(status, MODERATOR))["reports"]
                .as_array()
                .expect("reports")
                .len()
        };
        assert_eq!((count("open"), count("closed"), count("all")), (1, 1, 2));
        assert_eq!(queue("none", MODERATOR).status, 400);
    }

    #[test]
    fn search_takes_words_and_an_author_and_the_preview_renders_markdown() {
        let state = Mutex::new(State::default());
        let get = |target: &str| call(&state, "GET", target, None, "", "");
        let found = |target: &str| -> Vec<u64> {
            testkit::body(&get(target))["threads"]
                .as_array()
                .expect("threads")
                .iter()
                .filter_map(|thread| thread["id"].as_u64())
                .collect()
        };
        assert_eq!(found("/api/search?q=photos"), [30, 1]);
        assert_eq!(found("/api/search?q=author%3Adana").len(), 6);
        assert_eq!(found("/api/search?q=author%3Adana%20train"), [20]);
        assert_eq!(
            found("/api/search?q=author%3Anobody%20train"),
            Vec::<u64>::new()
        );
        let shown = call(
            &state,
            "POST",
            "/api/preview",
            None,
            "",
            r#"{"markdown":"a <b> **bold** and `code`"}"#,
        );
        assert_eq!(
            (
                shown.status,
                testkit::body(&shown)["html"].as_str().unwrap_or_default(),
            ),
            (
                200,
                "<p>a &lt;b&gt; <strong>bold</strong> and <code>code</code></p>"
            )
        );
        let (known, unknown) = (get("/api/users/dana"), get("/api/users/nobody"));
        assert_eq!(testkit::body(&known)["threads"], 6);
        assert!(testkit::body(&known)["replies"].as_u64() > Some(0));
        assert_eq!(unknown.status, 404);
        // The calls no page makes any more.
        let (draft, text) = (
            call(
                &state,
                "PUT",
                "/api/drafts/7",
                Some(MEMBER),
                "",
                r#"{"markdown":"Not sent yet"}"#,
            ),
            get("/api/export/thread/7.txt"),
        );
        assert_eq!(
            (draft.status, text.content_type.as_str()),
            (200, "text/plain; charset=utf-8")
        );
        assert!(
            String::from_utf8_lossy(&text.body)
                .starts_with("Learning to row on the river by mia\n\n"),
            "{}",
            String::from_utf8_lossy(&text.body)
        );
    }

    #[test]
    fn both_accounts_sign_in_and_a_deleted_account_stays_out() {
        let state = Mutex::new(State::default());
        let sign_in = |user: &str, password: &str| {
            call(
                &state,
                "POST",
                "/api/auth/login",
                None,
                "",
                &format!(r#"{{"user":"{user}","password":"{password}"}}"#),
            )
        };
        let (member, moderator) = (sign_in(MEMBER, "demo-pass"), sign_in(MODERATOR, "mod-pass"));
        assert_eq!(
            (
                member.status,
                testkit::body(&member)["user"]["role"].as_str(),
                testkit::body(&moderator)["user"]["role"].as_str(),
            ),
            (200, Some("user"), Some("admin"))
        );
        assert_eq!(sign_in(MEMBER, "nope").status, 401);
        let me = testkit::body(&call(
            &state,
            "GET",
            "/api/auth/me",
            Some(MODERATOR),
            "",
            "",
        ));
        assert_eq!(
            (me["user"]["name"].as_str(), me["user"]["role"].as_str()),
            (Some("mod"), Some("admin"))
        );
        let gone = |who: &str, password: &str| {
            call(
                &state,
                "DELETE",
                "/api/account",
                Some(who),
                "",
                &format!(r#"{{"password":"{password}"}}"#),
            )
        };
        assert_eq!(gone(MODERATOR, "demo-pass").status, 403);
        assert_eq!(gone(MODERATOR, "mod-pass").status, 204);
        assert_eq!(sign_in(MODERATOR, "mod-pass").status, 403);
        assert_eq!(sign_in(MEMBER, "demo-pass").status, 200);
    }
}
