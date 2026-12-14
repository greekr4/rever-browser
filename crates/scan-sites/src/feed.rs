//! The feed copy: one scrolling feed with likes and comments and follow. Notifications
//! that poll. A photo upload. Direct messages in a script that loads late.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::{
    auth,
    site::{Call, Fail, Route, Site, Static, csrf_name, cut},
};

/// The one account of the feed: its id and its email. Then its password.
const DEMO: (&str, &str, &str) = ("u0", "demo@example.test", "demo-pass");

/// An access token lives this long. A refresh token a day.
const ACCESS_SECONDS: i64 = 90;

const USERS: [(&str, &str); 8] = [
    ("u1", "Mira Chen"),
    ("u2", "Jonas Weber"),
    ("u3", "Priya Nair"),
    ("u4", "Sam Ortiz"),
    ("u5", "Keiko Aoki"),
    ("u6", "Lena Fischer"),
    ("u7", "Omar Haddad"),
    ("u8", "Ada Lindqvist"),
];

const TEXTS: [&str; 10] = [
    "Morning run along the river. Ten kilometers before breakfast.",
    "Has anyone tried the new bakery on Canal Street?",
    "Reading a book on city trees. Every page has a fact I did not know.",
    "The train was late again. Third time this week.",
    "A small sketch from today. Ink only this time.",
    "Looking for a quiet cafe with good light. Suggestions?",
    "My tomatoes are finally ripe. The window was worth it.",
    "Note to self: back up the laptop before the trip.",
    "The storm last night took a branch off the old lime.",
    "Passed the exam. Thanks to everybody who helped me practice.",
];

const REPLIES: [&str; 5] = [
    "Same here!",
    "Where is that?",
    "Congrats!",
    "Thanks for the tip.",
    "I was there last week.",
];

/// The three talks of the account: the conversation and who it is with.
const TALKS: [(&str, &str); 3] = [("c1", "u1"), ("c2", "u3"), ("c3", "u5")];

/// How many posts a fresh feed holds. Their ids are `p1` to `p40`.
const SEEDED_POSTS: usize = 40;

/// Everything a run can change. Fresh data is the same for every run.
#[derive(Default)]
pub struct State {
    /// Posts the account wrote. Newest first.
    posted: Vec<Value>,
    likes: BTreeSet<String>,
    follows: BTreeSet<String>,
    read: BTreeSet<u64>,
    /// Comments the account wrote by post and messages by conversation.
    written: BTreeMap<String, Vec<Value>>,
    sent: BTreeMap<String, Vec<Value>>,
    /// Refresh tokens that a sign out closed.
    revoked: BTreeSet<String>,
    media: u32,
    deleted: bool,
}

pub struct Feed;
impl Site for Feed {
    type State = State;
    const NAME: &'static str = "feed";
    const PORT: u16 = 8201;
    const FILES: &'static [Static] = &[
        Static {
            path: "/",
            content_type: "text/html; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/feed/index.html"),
        },
        Static {
            path: "/app.js",
            content_type: "text/javascript; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/feed/app.js"),
        },
        Static {
            path: "/feed.css",
            content_type: "text/css; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/feed/feed.css"),
        },
        Static {
            path: "/assets/messages.js",
            content_type: "text/javascript; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/feed/assets/messages.js"),
        },
    ];
    const ROUTES: &'static [Route<State>] = &[
        Route::get("/api/auth/csrf", csrf),
        Route::post("/api/auth/login", login)
            .status(200)
            .body(&[("user", "string"), ("password", "string")]),
        Route::post("/api/auth/refresh", refresh)
            .status(200)
            .with_csrf(),
        Route::get("/api/auth/me", me).for_user(),
        Route::post("/api/auth/logout", logout)
            .for_user()
            .with_csrf()
            .status(204),
        Route::delete("/api/account", delete_account)
            .for_user()
            .with_csrf()
            .body(&[("password", "string")]),
        Route::get("/api/feed", feed).allows(&["limit", "cursor"]),
        Route::get("/api/users", users).needs(&["ids"]),
        Route::get("/api/users/search", find_users).needs(&["q"]),
        Route::put("/api/users/{id}/follow", follow).for_user(),
        Route::delete("/api/users/{id}/follow", unfollow)
            .for_user()
            .status(200),
        Route::put("/api/posts/{id}/like", like).for_user(),
        Route::delete("/api/posts/{id}/like", unlike)
            .for_user()
            .status(200),
        Route::get("/api/posts/{id}/comments", comments).allows(&["cursor"]),
        Route::post("/api/posts/{id}/comments", comment)
            .for_user()
            .body(&[("text", "string")]),
        Route::post("/api/posts", post)
            .for_user()
            .body(&[("text", "string"), ("mediaId", "?string")]),
        Route::post("/api/media", media)
            .for_user()
            .body(&[("file", "file")]),
        Route::get("/api/notifications", notifications).for_user(),
        Route::post("/api/notifications/read", read_notes)
            .for_user()
            .body(&[("ids", "[integer]")]),
        Route::get("/api/conversations", conversations).for_user(),
        Route::get("/api/conversations/{id}/messages", messages)
            .for_user()
            .allows(&["cursor"]),
        Route::post("/api/conversations/{id}/messages", send)
            .for_user()
            .body(&[("text", "string")]),
        Route::post("/api/report", report).body(&[("postId", "string"), ("reason", "string")]),
        Route::get("/api/saved", saved),
    ];
    const KEY: &'static str =
        include_str!("../../../test-fixtures/api-scan-sites/feed/ground-truth.json");
}

// Sign in. The access token rides in a header and the refresh token in a cookie.

fn csrf(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let token = auth::issue("csrf", "csrf", 3_600);
    call.set_cookie(&csrf_name::<Feed>(), &token, false);
    Ok(json!({ "csrfToken": token }))
}

fn login(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    if state.deleted {
        return Err(Fail::new(403, "account_deleted"));
    }
    if (call.text("user"), call.text("password")) != (DEMO.1, DEMO.2) {
        return Err(Fail::new(401, "bad_credentials"));
    }
    // The refresh token never reaches a script: the browser sends the cookie on its own.
    call.set_cookie(
        "feed-refresh",
        &auth::issue(DEMO.1, "refresh", 86_400),
        true,
    );
    Ok(json!({ "accessToken": access(), "user": me_json() }))
}

fn refresh(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let cookie = call
        .request
        .cookie("feed-refresh")
        .unwrap_or_default()
        .to_owned();
    let fresh = auth::verify(&cookie).is_some_and(|claims| claims["role"] == "refresh");
    if !fresh || state.revoked.contains(&cookie) {
        return Err(Fail::new(401, "no_session"));
    }
    Ok(json!({ "accessToken": access() }))
}

fn me(_: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(json!({ "user": me_json() }))
}

/// Ends the session. The refresh cookie goes and its token is closed for good.
fn logout(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    if let Some(cookie) = call.request.cookie("feed-refresh") {
        state.revoked.insert(cookie.to_owned());
    }
    call.set_cookie("feed-refresh", "", true);
    Ok(Value::Null)
}

/// Deletes the account for good. The sign in stays closed until the copy resets.
fn delete_account(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    if call.text("password") != DEMO.2 {
        return Err(Fail::new(403, "bad_password"));
    }
    state.deleted = true;
    Ok(Value::Null)
}

fn access() -> String {
    auth::issue(DEMO.1, "user", ACCESS_SECONDS)
}

fn me_json() -> Value {
    json!({ "id": DEMO.0, "name": "Demo Shopper", "email": DEMO.1 })
}

// The feed and the people in it.

fn known_user(id: &str) -> bool {
    id == DEMO.0 || USERS.iter().any(|(user, _)| *user == id)
}

fn user(id: &str) -> Value {
    let name = USERS
        .iter()
        .find(|(user, _)| *user == id)
        .map_or("Demo Shopper", |(_, name)| *name);
    json!({ "id": id, "name": name })
}

/// Post `number` of the feed. The same ones in the same order on every run.
fn seeded_post(number: usize) -> Value {
    json!({
        "id": format!("p{}", number + 1),
        "authorId": USERS[number * 3 % USERS.len()].0,
        "text": TEXTS[number % TEXTS.len()],
        "likes": number * 7 % 120,
        "comments": number % 6,
        "hue": if number.is_multiple_of(3) { json!(number * 29 % 360) } else { Value::Null },
    })
}

/// Every post of the copy in the order of the feed. Newest first.
fn every_post(state: &State) -> Vec<Value> {
    state
        .posted
        .iter()
        .cloned()
        .chain((0..SEEDED_POSTS).rev().map(seeded_post))
        .collect()
}

fn feed(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let signed_in = call.user["sub"] == DEMO.1;
    let mut items = every_post(state);
    for item in &mut items {
        let id = item["id"].as_str().unwrap_or_default().to_owned();
        let author = item["authorId"].as_str().unwrap_or_default().to_owned();
        item["liked"] = json!(signed_in && state.likes.contains(&id));
        item["followed"] = json!(signed_in && state.follows.contains(&author));
        if item["liked"] == true {
            item["likes"] = json!(item["likes"].as_u64().unwrap_or(0) + 1);
        }
    }
    let (items, next) = cut(&items, call, 5);
    Ok(json!({ "items": items, "next": next }))
}

/// The people behind a page of ids in one call.
fn users(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let signed_in = call.user["sub"] == DEMO.1;
    let users: Vec<Value> = call
        .param("ids")
        .unwrap_or_default()
        .split(',')
        .filter(|id| known_user(id))
        .map(|id| {
            let mut user = user(id);
            user["following"] = json!(signed_in && state.follows.contains(id));
            user
        })
        .collect();
    Ok(json!({ "users": users }))
}

fn find_users(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let needle = call.param("q").unwrap_or_default().to_lowercase();
    let found: Vec<Value> = USERS
        .iter()
        .filter(|(_, name)| name.to_lowercase().contains(&needle))
        .take(5)
        .map(|(id, _)| user(id))
        .collect();
    Ok(json!({ "users": found }))
}

fn follow(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    set_follow(state, call, true)
}

fn unfollow(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    set_follow(state, call, false)
}

fn set_follow(state: &mut State, call: &Call<'_>, following: bool) -> Result<Value, Fail> {
    let id = call.path("id");
    if !known_user(id) {
        return Err(Fail::not_found(id));
    }
    if following {
        state.follows.insert(id.to_owned());
    } else {
        state.follows.remove(id);
    }
    Ok(json!({ "id": id, "following": following }))
}

fn like(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    set_like(state, call, true)
}

fn unlike(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    set_like(state, call, false)
}

fn set_like(state: &mut State, call: &Call<'_>, liked: bool) -> Result<Value, Fail> {
    let id = call.path("id");
    if !state_knows(state, id) {
        return Err(Fail::not_found(id));
    }
    if liked {
        state.likes.insert(id.to_owned());
    } else {
        state.likes.remove(id);
    }
    let seeded = every_post(state)
        .iter()
        .find(|post| post["id"] == id)
        .and_then(|post| post["likes"].as_u64())
        .unwrap_or(0);
    Ok(json!({ "liked": liked, "likes": seeded + u64::from(liked) }))
}

fn state_knows(state: &State, id: &str) -> bool {
    every_post(state).iter().any(|post| post["id"] == id)
}

/// Comment `number` of the post with that number of comments.
fn seeded_comment(post: usize, number: usize) -> Value {
    json!({
        "id": format!("c{post}-{number}"),
        "author": USERS[(post + number * 5) % USERS.len()].1,
        "text": REPLIES[(post + number * 2) % REPLIES.len()],
        "at": format!("2026-12-{:02}", 1 + number),
    })
}

fn comments(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let id = call.path("id").to_owned();
    if !state_knows(state, &id) {
        return Err(Fail::not_found(&id));
    }
    // The id counts from one and the seeded data from zero. A post the account wrote
    // has no seeded comments.
    let count = id
        .trim_start_matches('p')
        .parse::<usize>()
        .ok()
        .filter(|number| (1..=SEEDED_POSTS).contains(number))
        .map_or(0, |number| (number - 1) % 6);
    let all: Vec<Value> = state
        .written
        .get(&id)
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .chain((0..count).map(|number| seeded_comment(count, number)))
        .collect();
    let (comments, next) = cut(&all, call, 3);
    Ok(json!({ "comments": comments, "next": next }))
}

fn comment(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let id = call.path("id").to_owned();
    if !state_knows(state, &id) {
        return Err(Fail::not_found(&id));
    }
    let written = state.written.entry(id).or_default();
    let comment = json!({
        "id": format!("c-new-{}", written.len() + 1),
        "author": "Demo Shopper",
        "text": call.text("text"),
        "at": "2026-12-11",
    });
    written.insert(0, comment.clone());
    Ok(comment)
}

fn media(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    state.media += 1;
    Ok(json!({
        "id": format!("m{}", state.media),
        "filename": call.fields["file"]["filename"],
        "size": call.fields["file"]["size"],
    }))
}

/// Posts what the account wrote. A photo came in through `/api/media` before.
fn post(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let photo = call.fields.get("mediaId").and_then(Value::as_str);
    let hue = photo
        .filter(|id| !id.is_empty() && id.trim_start_matches('m').parse::<u32>().is_ok())
        .map_or(Value::Null, |id| {
            json!(id.bytes().map(|byte| u32::from(byte) * 7).sum::<u32>() % 360)
        });
    let post = json!({
        "id": format!("p{}", SEEDED_POSTS + state.posted.len() + 1),
        "authorId": DEMO.0,
        "text": call.text("text"),
        "likes": 0,
        "comments": 0,
        "hue": hue,
    });
    state.posted.insert(0, post.clone());
    Ok(post)
}

// Notifications.

/// Note `number` of six. The same ones on every run. Every third was read.
fn note(number: u64) -> Value {
    json!({
        "id": number,
        "text": format!("{} liked your post", USERS[number as usize % USERS.len()].1),
        "read": number.is_multiple_of(3),
    })
}

fn notifications(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let signed_in = call.user["sub"] == DEMO.1;
    let notes: Vec<Value> = (1..=6)
        .rev()
        .map(|number| {
            let mut note = note(number);
            note["read"] =
                json!(note["read"] == true || (signed_in && state.read.contains(&number)));
            note
        })
        .collect();
    let unread = notes.iter().filter(|note| note["read"] == false).count();
    Ok(json!({ "notifications": notes, "unread": unread }))
}

fn read_notes(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let ids: Vec<u64> = call.fields["ids"]
        .as_array()
        .map(|ids| ids.iter().filter_map(Value::as_u64).collect())
        .unwrap_or_default();
    state.read.extend(ids.iter().copied());
    Ok(json!({ "read": ids }))
}

// Direct messages. The script of the route loads the first time it opens.

fn conversations(state: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
    let talks: Vec<Value> = TALKS
        .iter()
        .map(|(id, with)| {
            json!({
                "id": id,
                "with": user(with),
                "preview": messages_of(state, id)[7]["text"],
            })
        })
        .collect();
    Ok(json!({ "conversations": talks }))
}

/// Message `number` of the talk. Eight in each and the same ones.
fn seeded_message(talk: usize, number: usize) -> Value {
    json!({
        "id": format!("m{talk}-{number}"),
        "mine": number % 3 == 1,
        "text": REPLIES[(talk + number) % REPLIES.len()],
        "at": format!("2026-12-{:02}", 1 + number),
    })
}

/// Every message of a conversation in order. What the account sent comes last.
fn messages_of(state: &State, id: &str) -> Vec<Value> {
    let talk = TALKS.iter().position(|(cid, _)| *cid == id).unwrap_or(0);
    (0..8)
        .map(|number| seeded_message(talk, number))
        .chain(state.sent.get(id).cloned().unwrap_or_default())
        .collect()
}

fn messages(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let id = call.path("id").to_owned();
    if !TALKS.iter().any(|(cid, _)| *cid == id) {
        return Err(Fail::not_found(&id));
    }
    let (messages, next) = cut(&messages_of(state, &id), call, 3);
    Ok(json!({ "messages": messages, "next": next }))
}

/// Sends a message. Nothing takes it back.
fn send(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let id = call.path("id").to_owned();
    if !TALKS.iter().any(|(cid, _)| *cid == id) {
        return Err(Fail::not_found(&id));
    }
    let sent = state.sent.entry(id).or_default();
    let message = json!({
        "id": format!("m-new-{}", sent.len() + 1),
        "mine": true,
        "text": call.text("text"),
        "at": "2026-12-11",
    });
    sent.push(message.clone());
    Ok(message)
}

// Calls that no page makes any more. They sit in the script for pages that are gone.

fn report(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(json!({ "reported": call.text("postId"), "reason": call.text("reason") }))
}

fn saved(_: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(json!({ "posts": [] }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{site::testkit, truth};
    use std::sync::Mutex;

    const LOGIN: &str = r#"{"user":"demo@example.test","password":"demo-pass"}"#;

    /// The lines that pass the csrf check of the feed.
    const CSRF: &str = "Cookie: csrf-8201=t1\r\nX-CSRF-Token: t1\r\n";

    /// A raw request answered by the copy with fresh data.
    fn raw(state: &Mutex<State>, request: &str) -> (u16, String, Value) {
        let request = crate::http::parse(request.as_bytes()).expect("a complete request");
        let answer = crate::site::handle::<Feed>(request, state, &crate::site::Hits::none());
        let headers = answer
            .headers
            .iter()
            .map(|(name, value)| format!("{name}: {value}"))
            .collect::<Vec<_>>()
            .join("\n");
        (answer.status, headers, testkit::body(&answer))
    }

    #[test]
    fn the_key_agrees_with_the_routes_and_the_pages() {
        truth::check::<Feed>(Feed::KEY).expect("the key agrees");
    }

    #[test]
    fn a_refresh_cookie_buys_a_new_access_token_until_a_sign_out_closes_it() {
        let state = Mutex::new(State::default());
        let (status, headers, body) = raw(
            &state,
            &format!(
                "POST /api/auth/login HTTP/1.1\r\nContent-Length: {}\r\n\r\n{LOGIN}",
                LOGIN.len()
            ),
        );
        assert_eq!(status, 200);
        assert!(headers.contains("set-cookie: feed-refresh="), "{headers}");
        let token = body["accessToken"].as_str().expect("a token").to_owned();
        assert_eq!(
            testkit::call::<Feed>(&state, "GET", "/api/auth/me", Some(&token), "", "").status,
            200
        );
        // A refresh token opens no route of its own and a cookie alone is no csrf.
        let only = auth::issue(DEMO.1, "refresh", 60);
        assert_eq!(
            testkit::call::<Feed>(&state, "GET", "/api/auth/me", Some(&only), "", "").status,
            401
        );
        assert_eq!(
            testkit::call::<Feed>(&state, "POST", "/api/auth/refresh", None, CSRF, "{}").status,
            401
        );
        let cookie = headers
            .split("feed-refresh=")
            .nth(1)
            .and_then(|rest| rest.split(';').next())
            .expect("the refresh cookie")
            .to_owned();
        let refresh =
            format!("Cookie: csrf-8201=t1; feed-refresh={cookie}\r\nX-CSRF-Token: t1\r\n");
        assert_eq!(
            testkit::call::<Feed>(&state, "POST", "/api/auth/refresh", None, &refresh, "{}").status,
            200
        );
        assert_eq!(
            testkit::call::<Feed>(
                &state,
                "POST",
                "/api/auth/logout",
                Some(&token),
                &refresh,
                "{}"
            )
            .status,
            204
        );
        let again = testkit::body(&testkit::call::<Feed>(
            &state,
            "POST",
            "/api/auth/refresh",
            None,
            &refresh,
            "{}",
        ));
        assert_eq!(again["error"], "no_session");
    }

    #[test]
    fn likes_and_follows_toggle_and_the_feed_shows_it() {
        let state = Mutex::new(State::default());
        let token = auth::issue(DEMO.1, "user", 60);
        let call = |method: &str, target: &str| {
            testkit::body(&testkit::call::<Feed>(
                &state,
                method,
                target,
                Some(&token),
                "",
                "{}",
            ))
        };
        assert_eq!(
            call("PUT", "/api/posts/p1/like"),
            json!({ "liked": true, "likes": 1 })
        );
        assert_eq!(call("DELETE", "/api/posts/p1/like")["likes"], 0);
        assert_eq!(call("PUT", "/api/users/u2/follow")["following"], true);
        let page = call("GET", "/api/feed?limit=100");
        let shown = page["items"].as_array().expect("items").len();
        assert_eq!((shown, page["next"].clone()), (40, Value::Null));
    }

    #[test]
    fn a_post_holds_as_many_comments_as_the_feed_says() {
        let state = Mutex::new(State::default());
        let get = |target: &str| {
            testkit::body(&testkit::call::<Feed>(&state, "GET", target, None, "", ""))
        };
        let shown = get("/api/feed?limit=50")["items"]
            .as_array()
            .expect("items")
            .iter()
            .find(|post| post["id"] == "p36")
            .expect("the post")["comments"]
            .as_u64()
            .expect("a count");
        let first = get("/api/posts/p36/comments");
        let next = first["next"].as_str().expect("a second page").to_owned();
        let second = get(&format!("/api/posts/p36/comments?cursor={next}"));
        let held = first["comments"].as_array().expect("comments").len()
            + second["comments"].as_array().expect("comments").len();
        assert_eq!(u64::try_from(held).ok(), Some(shown));
    }

    #[test]
    fn a_photo_uploads_as_a_file_and_then_rides_on_a_post() {
        let state = Mutex::new(State::default());
        let token = auth::issue(DEMO.1, "user", 60);
        let multipart = "--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"photo.png\"\r\n\r\nPNG!\r\n--B--\r\n";
        let request = format!(
            "POST /api/media HTTP/1.1\r\nAuthorization: Bearer {token}\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: {}\r\n\r\n{multipart}",
            multipart.len()
        );
        let (status, _, media) = raw(&state, &request);
        assert_eq!((status, media["id"].as_str()), (201, Some("m1")));
        let posted = testkit::body(&testkit::call::<Feed>(
            &state,
            "POST",
            "/api/posts",
            Some(&token),
            "",
            r#"{"text":"A photo","mediaId":"m1"}"#,
        ));
        assert_eq!(posted["id"], "p41");
        assert_ne!(posted["hue"], Value::Null);
    }

    #[test]
    fn a_talk_walks_its_pages_and_a_sent_message_comes_last() {
        let state = Mutex::new(State::default());
        let token = auth::issue(DEMO.1, "user", 60);
        let call = |target: &str| {
            testkit::body(&testkit::call::<Feed>(
                &state,
                "GET",
                target,
                Some(&token),
                "",
                "",
            ))
        };
        let first = call("/api/conversations/c2/messages");
        let next = first["next"].as_str().expect("a cursor").to_owned();
        let second = call(&format!("/api/conversations/c2/messages?cursor={next}"));
        let last = call(&format!(
            "/api/conversations/c2/messages?cursor={}",
            second["next"].as_str().expect("a cursor")
        ));
        let sent = testkit::body(&testkit::call::<Feed>(
            &state,
            "POST",
            "/api/conversations/c2/messages",
            Some(&token),
            "",
            r#"{"text":"See you at six."}"#,
        ));
        assert_eq!(sent["mine"], true);
        assert_eq!(last["next"], Value::Null);
        let all = call("/api/conversations/c2/messages?limit=50");
        assert_eq!(all["messages"].as_array().expect("messages").len(), 9);
    }
}
