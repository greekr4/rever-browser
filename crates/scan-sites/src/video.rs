//! The video copy: a catalog that scrolls by cursor and a watch page whose player follows
//! an HLS manifest chain to signed segment links. A progress heartbeat. Related videos
//! and comments by cursor. Captions as WebVTT.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::{
    auth,
    site::{Call, Fail, Route, Site, Static, cut},
};

/// The one account of the copy and its password.
const DEMO: (&str, &str) = ("demo@example.test", "demo-pass");

/// How long a sign in lasts.
const TOKEN_SECONDS: i64 = 600;

/// The key of the link signature. It sits in the script of the watch page on purpose.
const KEY: &str = "video-link-signing-key-2026";

/// How long a link lasts that a playlist holds.
const LINK_SECONDS: u64 = 600;

/// Videos of a fresh catalog. Their ids are `v1` to `v36`.
const SEEDED: usize = 36;

const CHANNELS: [(&str, &str); 6] = [
    ("c1", "North Kitchen"),
    ("c2", "Trail Notes"),
    ("c3", "Desk Workshop"),
    ("c4", "Slow Garden"),
    ("c5", "Harbor Sailing"),
    ("c6", "Night Trains"),
];

const TITLES: [&str; 12] = [
    "One pot dinner in twenty minutes",
    "Three passes above the fog line",
    "A desk from two boards and a Sunday",
    "Pruning the old apple tree",
    "Docking in a crosswind",
    "Night train to the coast",
    "Sharpening three kitchen knives",
    "Packing a bag for four days",
    "Sanding by hand without scratches",
    "Growing salad on a window sill",
    "Reading a tide table",
    "A slow start before sunrise",
];

const REPLIES: [&str; 5] = [
    "This was the clearest explanation I found.",
    "What settings did you use for the last part?",
    "The fog shot at the end is worth the wait.",
    "Saved for the weekend.",
    "Came for the title and stayed for the sound.",
];

/// The qualities of every stream and what each shows.
const QUALITIES: [(&str, &str); 2] = [("1600k", "1280x720"), ("800k", "854x480")];

/// Segments of a video. Each is four seconds long.
const SEGMENTS: usize = 12;

/// The languages of the captions.
const CAPTIONS: [&str; 3] = ["en", "de", "ja"];

/// Everything a run can change. Fresh data is the same for every run.
#[derive(Default)]
pub struct State {
    likes: BTreeSet<String>,
    subscriptions: BTreeSet<String>,
    /// Comments the account wrote.
    written: Vec<(String, Value)>,
    /// Where a signed in viewer stopped. By video.
    history: BTreeMap<String, u64>,
    deleted: bool,
}

pub struct Video;
impl Site for Video {
    type State = State;
    const NAME: &'static str = "video";
    const PORT: u16 = 8203;
    const FILES: &'static [Static] = &[
        Static {
            path: "/",
            content_type: "text/html; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/video/index.html"),
        },
        Static {
            path: "/app.js",
            content_type: "text/javascript; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/video/app.js"),
        },
        Static {
            path: "/video.css",
            content_type: "text/css; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/video/video.css"),
        },
    ];
    const ROUTES: &'static [Route<State>] = &[
        Route::get("/api/videos", videos).allows(&["cursor", "limit"]),
        Route::get("/api/search", search)
            .needs(&["q"])
            .allows(&["cursor"]),
        Route::get("/api/search/suggest", suggest).needs(&["q"]),
        Route::get("/api/trending", trending),
        Route::get("/api/videos/{id}", video),
        Route::get("/api/videos/{id}/stats", stats),
        Route::get("/api/videos/{id}/related", related).allows(&["cursor"]),
        Route::get("/api/videos/{id}/comments", comments).allows(&["cursor"]),
        Route::post("/api/videos/{id}/comments", comment)
            .for_user()
            .body(&[("text", "string")]),
        Route::post("/api/videos/{id}/progress", progress).body(&[("position", "integer")]),
        Route::put("/api/videos/{id}/like", like).for_user(),
        Route::delete("/api/videos/{id}/like", unlike)
            .for_user()
            .status(200),
        Route::get("/api/videos/{id}/captions/{lang}", captions).raw("text/vtt", ""),
        Route::put("/api/subscriptions/{id}", subscribe).for_user(),
        Route::delete("/api/subscriptions/{id}", unsubscribe)
            .for_user()
            .status(200),
        // The master comes first: `master.m3u8` also fills `{quality}.m3u8`.
        Route::get("/api/stream/{id}/master.m3u8", master)
            .needs(&["expires", "sig"])
            .raw("application/vnd.apple.mpegurl", ""),
        Route::get("/api/stream/{id}/{quality}.m3u8", playlist)
            .needs(&["expires", "sig"])
            .raw("application/vnd.apple.mpegurl", ""),
        Route::get("/api/stream/{id}/{quality}/{segment}", segment)
            .needs(&["expires", "sig"])
            .raw("video/mp2t", ""),
        Route::get("/api/me/history", history).for_user(),
        Route::post("/api/report", report).body(&[("videoId", "string"), ("reason", "string")]),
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
        include_str!("../../../test-fixtures/api-scan-sites/video/ground-truth.json");
}

// Catalog and search.

/// Video `number` of the catalog. The same ones on every run.
fn seeded(number: usize) -> Value {
    json!({
        "id": format!("v{}", number + 1),
        "title": TITLES[number * 5 % TITLES.len()],
        "channel": CHANNELS[number % CHANNELS.len()].1,
        "channelId": CHANNELS[number % CHANNELS.len()].0,
        "seconds": SEGMENTS * 4,
        "views": number * 7_919 % 100_000,
        "hue": number * 37 % 360,
        "likes": number * 131 % 4_000,
    })
}

/// The number of a video of the catalog in the id.
fn number_of(id: &str) -> Option<usize> {
    id.trim_start_matches('v')
        .parse::<usize>()
        .ok()
        .filter(|number| (1..=SEEDED).contains(number))
        .map(|number| number - 1)
}

/// What most people watch this hour. The page that showed it is gone.
fn trending(_: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
    let videos: Vec<Value> = (0..5).map(seeded).collect();
    Ok(json!({ "videos": videos }))
}

fn videos(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let all: Vec<Value> = (0..SEEDED).map(seeded).collect();
    let (videos, next) = cut(&all, call, 6);
    Ok(json!({ "videos": videos, "next": next }))
}

fn suggest(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let needle = call.param("q").unwrap_or_default().to_lowercase();
    let titles: Vec<&str> = TITLES
        .iter()
        .filter(|title| title.to_lowercase().contains(&needle))
        .take(5)
        .copied()
        .collect();
    Ok(json!({ "titles": titles }))
}

fn search(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let needle = call.param("q").unwrap_or_default().to_lowercase();
    let found: Vec<Value> = (0..SEEDED)
        .map(seeded)
        .filter(|video| {
            video["title"]
                .as_str()
                .unwrap_or_default()
                .to_lowercase()
                .contains(&needle)
                || video["channel"]
                    .as_str()
                    .unwrap_or_default()
                    .to_lowercase()
                    .contains(&needle)
        })
        .collect();
    let (videos, next) = cut(&found, call, 6);
    Ok(json!({ "videos": videos, "next": next }))
}

// The watch page.

fn video(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let Some(number) = number_of(call.path("id")) else {
        return Err(Fail::not_found(call.path("id")));
    };
    let signed_in = call.user["sub"] == DEMO.0;
    let id = format!("v{}", number + 1);
    let channel = CHANNELS[number % CHANNELS.len()].0;
    let mut page = seeded(number);
    page["liked"] = json!(signed_in && state.likes.contains(&id));
    page["subscribed"] = json!(signed_in && state.subscriptions.contains(channel));
    page["resumed"] = json!(state.history.get(&id));
    Ok(page)
}

/// What the maker of a video sees. The page that showed it is gone.
fn stats(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let Some(number) = number_of(call.path("id")) else {
        return Err(Fail::not_found(call.path("id")));
    };
    let seeded = seeded(number);
    Ok(json!({
        "views": seeded["views"],
        "likes": seeded["likes"].as_u64().unwrap_or(0) + u64::from(state.likes.contains(call.path("id"))),
        "averageWatched": 19,
    }))
}

/// The videos after this one. The catalog wraps around at its end.
fn related(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let Some(number) = number_of(call.path("id")) else {
        return Err(Fail::not_found(call.path("id")));
    };
    let all: Vec<Value> = (1..SEEDED)
        .map(|step| seeded((number + step) % SEEDED))
        .collect();
    let (videos, next) = cut(&all, call, 4);
    Ok(json!({ "videos": videos, "next": next }))
}

/// Comment `at` of the video with that number.
fn seeded_comment(number: usize, at: usize) -> Value {
    json!({
        "id": format!("c{number}-{at}"),
        "author": CHANNELS[(number + at * 5) % CHANNELS.len()].1,
        "text": REPLIES[(number + at * 2) % REPLIES.len()],
    })
}

fn comments(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let Some(number) = number_of(call.path("id")) else {
        return Err(Fail::not_found(call.path("id")));
    };
    let id = format!("v{}", number + 1);
    let all: Vec<Value> = state
        .written
        .iter()
        .filter(|(video, _)| *video == id)
        .map(|(_, comment)| comment.clone())
        .chain((0..number % 5 + 2).map(|at| seeded_comment(number, at)))
        .collect();
    let (comments, next) = cut(&all, call, 3);
    Ok(json!({ "comments": comments, "next": next }))
}

fn comment(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let id = call.path("id").to_owned();
    if number_of(&id).is_none() {
        return Err(Fail::not_found(&id));
    }
    let comment = json!({
        "id": format!("c-new-{}", state.written.len() + 1),
        "author": "Demo Shopper",
        "text": call.text("text"),
    });
    state.written.insert(0, (id, comment.clone()));
    Ok(comment)
}

/// Where the player is. It reports every five seconds while a video plays.
fn progress(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let id = call.path("id").to_owned();
    if number_of(&id).is_none() {
        return Err(Fail::not_found(&id));
    }
    let position = u64::try_from(call.number("position")).unwrap_or(0);
    if call.user["sub"] == DEMO.0 {
        let watched = state.history.entry(id).or_default();
        *watched = (*watched).max(position);
    }
    Ok(json!({ "savedAt": position, "seconds": SEGMENTS * 4 }))
}

fn like(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    set_like(state, call, true)
}

fn unlike(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    set_like(state, call, false)
}

fn set_like(state: &mut State, call: &Call<'_>, liked: bool) -> Result<Value, Fail> {
    let id = call.path("id");
    let Some(number) = number_of(id) else {
        return Err(Fail::not_found(id));
    };
    if liked {
        state.likes.insert(id.to_owned());
    } else {
        state.likes.remove(id);
    }
    let seeded = seeded(number);
    Ok(
        json!({ "id": id, "liked": liked, "likes": seeded["likes"].as_u64().unwrap_or(0) + u64::from(liked) }),
    )
}

fn subscribe(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    set_subscription(state, call, true)
}

fn unsubscribe(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    set_subscription(state, call, false)
}

fn set_subscription(state: &mut State, call: &Call<'_>, on: bool) -> Result<Value, Fail> {
    let id = call.path("id");
    if !CHANNELS.iter().any(|(channel, _)| *channel == id) {
        return Err(Fail::not_found(id));
    }
    if on {
        state.subscriptions.insert(id.to_owned());
    } else {
        state.subscriptions.remove(id);
    }
    Ok(json!({ "id": id, "subscribed": on }))
}

/// The captions of a video in one language as WebVTT.
fn captions(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let id = call.path("id").to_owned();
    let lang = call.path("lang").to_owned();
    if number_of(&id).is_none() || !CAPTIONS.contains(&lang.as_str()) {
        return Err(Fail::not_found(&format!("{id}/{lang}")));
    }
    let cues = (0..SEGMENTS)
        .map(|at| {
            format!(
                "00:00:{:02}.000 --> 00:00:{:02}.000\nCaption {lang} line {}.\n",
                at * 4,
                at * 4 + 4,
                at + 1
            )
        })
        .collect::<String>();
    Ok(Value::String(format!("WEBVTT\n\n{cues}")))
}

fn history(state: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
    let videos: Vec<Value> = state
        .history
        .iter()
        .filter_map(|(id, position)| {
            let number = number_of(id)?;
            let mut watched = seeded(number);
            watched["position"] = json!(position);
            Some(watched)
        })
        .collect();
    Ok(json!({ "videos": videos }))
}

// The stream: a master names the qualities and each playlist names its segments. Every
// link carries an expiry and a signature over the path and the expiry.

/// The signature of a link: FNV-1a over the key and the path and the expiry.
fn sign(path: &str, expires: u64) -> String {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in format!("{KEY}|{path}|{expires}").bytes() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    format!("{hash:08x}")
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// A link of the copy: its path with an expiry and the signature of both.
fn link(path: &str) -> String {
    let expires = now() + LINK_SECONDS;
    format!("{path}?expires={expires}&sig={}", sign(path, expires))
}

/// Whether the call carries its link signed and before its expiry.
fn signed(call: &Call<'_>) -> Result<(), Fail> {
    let expires = call
        .param("expires")
        .and_then(|text| text.parse::<u64>().ok())
        .unwrap_or(0);
    if call.param("sig") != Some(sign(&call.request.path, expires).as_str()) {
        return Err(Fail::new(403, "bad_signature"));
    }
    if expires <= now() {
        return Err(Fail::new(403, "expired_link"));
    }
    Ok(())
}

fn master(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    signed(call)?;
    let id = call.path("id").to_owned();
    let streams = QUALITIES
        .iter()
        .map(|(quality, resolution)| {
            let bandwidth: u32 = quality.trim_end_matches('k').parse().unwrap_or(0) * 1_000;
            let playlist = link(&format!("/api/stream/{id}/{quality}.m3u8"));
            format!("#EXT-X-STREAM-INF:BANDWIDTH={bandwidth},RESOLUTION={resolution}\n{playlist}\n")
        })
        .collect::<String>();
    Ok(Value::String(format!("#EXTM3U\n{streams}")))
}

fn playlist(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    signed(call)?;
    let id = call.path("id").to_owned();
    let quality = call.path("quality").to_owned();
    if !QUALITIES.iter().any(|(known, _)| *known == quality) {
        return Err(Fail::not_found(&quality));
    }
    let segments = (0..SEGMENTS)
        .map(|at| {
            format!(
                "#EXTINF:4.0,\n{}\n",
                link(&format!("/api/stream/{id}/{quality}/seg-{at}.ts"))
            )
        })
        .collect::<String>();
    Ok(Value::String(format!(
        "#EXTM3U\n#EXT-X-TARGETDURATION:4\n#EXT-X-MEDIA-SEQUENCE:0\n{segments}#EXT-X-ENDLIST\n"
    )))
}

/// One piece of a stream: four packets of 188 bytes that each start with the sync byte.
/// Every byte stays under 128 so that one string can carry them.
fn segment(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    signed(call)?;
    let name = call.path("segment").to_owned();
    let Some(number) = name
        .trim_start_matches("seg-")
        .trim_end_matches(".ts")
        .parse::<usize>()
        .ok()
        .filter(|at| *at < SEGMENTS)
    else {
        return Err(Fail::not_found(&name));
    };
    let mut bytes = format!("G{number:03}");
    bytes.extend(std::iter::repeat_n('x', 188 * 4 - bytes.len()));
    Ok(Value::String(bytes))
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
    state.history.clear();
    Ok(Value::Null)
}

/// A call that no page makes any more.
fn report(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(json!({ "reported": call.text("videoId"), "reason": call.text("reason") }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{site::testkit, truth};
    use std::sync::Mutex;

    const LOGIN: &str = r#"{"user":"demo@example.test","password":"demo-pass"}"#;

    /// The text of a raw answer.
    fn text(answer: &crate::http::Response) -> (u16, String) {
        (
            answer.status,
            String::from_utf8_lossy(&answer.body).into_owned(),
        )
    }

    #[test]
    fn the_key_agrees_with_the_routes_and_the_pages() {
        truth::check::<Video>(Video::KEY).expect("the key agrees");
    }

    #[test]
    fn a_stream_follows_its_manifest_chain_on_signed_links() {
        let state = Mutex::new(State::default());
        let get = |target: &str| text(&testkit::call::<Video>(&state, "GET", target, None, "", ""));
        let master_path = "/api/stream/v3/master.m3u8";
        assert_eq!(
            get(&format!(
                "{master_path}?expires=1&sig={}",
                sign(master_path, 1)
            ))
            .0,
            403
        );
        assert_eq!(
            get(&format!("{master_path}?expires=9999999999&sig=00000000")).0,
            403
        );
        let (status, master) = get(&link(master_path));
        assert_eq!(status, 200);
        let first_playlist = master
            .lines()
            .find(|line| line.starts_with("/api/"))
            .expect("a playlist")
            .to_owned();
        let (status, playlist) = get(&first_playlist);
        assert_eq!(status, 200);
        let segments: Vec<&str> = playlist
            .lines()
            .filter(|line| line.starts_with("/api/"))
            .collect();
        assert_eq!(segments.len(), SEGMENTS);
        let (status, piece) = get(segments[0]);
        assert_eq!((status, piece.len(), &piece[..4]), (200, 188 * 4, "G000"));
        // A link that is signed well and names a segment that does not exist.
        let beyond = "/api/stream/v3/1600k/seg-12.ts";
        let expires = now() + 60;
        assert_eq!(
            get(&format!(
                "{beyond}?expires={expires}&sig={}",
                sign(beyond, expires)
            ))
            .0,
            404
        );
    }

    #[test]
    fn the_player_reports_where_a_signed_in_viewer_stops() {
        let state = Mutex::new(State::default());
        let anonymous = testkit::call::<Video>(
            &state,
            "POST",
            "/api/videos/v3/progress",
            None,
            "",
            r#"{"position":8}"#,
        );
        assert_eq!(anonymous.status, 201);
        let token = testkit::body(&testkit::call::<Video>(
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
        let call = |method: &str, target: &str, body: &str| {
            testkit::call::<Video>(&state, method, target, Some(&token), "", body)
        };
        call("POST", "/api/videos/v3/progress", r#"{"position":8}"#);
        call("POST", "/api/videos/v3/progress", r#"{"position":4}"#);
        assert_eq!(
            testkit::body(&call("GET", "/api/me/history", ""))["videos"][0]["position"],
            8
        );
        assert_eq!(
            testkit::body(&call("GET", "/api/videos/v3", ""))["resumed"],
            8
        );
        assert_eq!(
            testkit::body(&call("PUT", "/api/subscriptions/c4", "{}")),
            json!({ "id": "c4", "subscribed": true })
        );
        assert_eq!(
            testkit::body(&call("PUT", "/api/videos/v32/like", "{}"))["likes"],
            31 * 131 % 4_000 + 1
        );
    }

    #[test]
    fn the_captions_are_webvtt_in_one_language() {
        let state = Mutex::new(State::default());
        let (status, captions) = text(&testkit::call::<Video>(
            &state,
            "GET",
            "/api/videos/v3/captions/en",
            None,
            "",
            "",
        ));
        assert_eq!(status, 200);
        assert!(captions.starts_with("WEBVTT\n"), "{captions}");
        assert_eq!(captions.matches(" --> ").count(), SEGMENTS);
        assert_eq!(
            testkit::call::<Video>(&state, "GET", "/api/videos/v3/captions/fr", None, "", "")
                .status,
            404
        );
    }
}
