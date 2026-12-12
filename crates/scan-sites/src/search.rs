//! The search copy: a search portal with pages by number and suggestions that come as
//! JSONP and a beacon that goes out as the visitor leaves. A docs site whose search
//! lives in a script that loads with its route.

use serde_json::{Value, json};

use crate::{
    auth,
    site::{Call, Fail, Route, Site, Static},
};

/// The one account of the copy and its password.
const DEMO: (&str, &str) = ("demo@example.test", "demo-pass");

/// How long a sign in lasts.
const TOKEN_SECONDS: i64 = 600;

/// What the forty results of the portal say. The first six hold the word recipe.
const TITLES: [&str; 10] = [
    "A week of simple recipes",
    "Recipe cards for students",
    "The recipe notebook",
    "Ten recipes with five ingredients",
    "A recipe for rainy Sundays",
    "Recipes from the night market",
    "Weather on the coast in March",
    "A guide to city trees",
    "Reading a tide table",
    "Trains at night and why they run",
];

/// Results of the portal in all.
const RESULTS: usize = 40;

/// What a misspelled query meant.
const SPELLING: [(&str, &str); 2] = [("recipie", "recipe"), ("wether", "weather")];

/// The versions of the docs and the pages of each.
const VERSIONS: [&str; 2] = ["v1", "v2"];

const PAGES: [(&str, &str); 5] = [
    ("/guides/start", "Start here"),
    ("/guides/search", "Search syntax"),
    ("/api/auth", "Authentication"),
    ("/api/errors", "Error codes"),
    ("/cli/install", "Install the tool"),
];

/// Everything a run can change.
#[derive(Default)]
pub struct State {
    deleted: bool,
}

pub struct Search;
impl Site for Search {
    type State = State;
    const NAME: &'static str = "search";
    const PORT: u16 = 8204;
    const FILES: &'static [Static] = &[
        Static {
            path: "/",
            content_type: "text/html; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/search/index.html"),
        },
        Static {
            path: "/app.js",
            content_type: "text/javascript; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/search/app.js"),
        },
        Static {
            path: "/search.css",
            content_type: "text/css; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/search/search.css"),
        },
        Static {
            path: "/assets/docs.js",
            content_type: "text/javascript; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/search/assets/docs.js"),
        },
    ];
    const ROUTES: &'static [Route<State>] = &[
        Route::get("/api/search", search)
            .needs(&["q"])
            .allows(&["page", "per_page"]),
        Route::get("/api/suggest", suggest)
            .needs(&["callback", "q"])
            .raw("application/javascript; charset=utf-8", ""),
        Route::get("/api/images", images)
            .needs(&["q"])
            .allows(&["page"])
            .needs_header("x-requested-with"),
        Route::post("/api/beacon", beacon)
            .status(200)
            .body(&[("event", "string"), ("query", "string")]),
        Route::get("/api/docs/versions", versions),
        Route::get("/api/docs/{version}/toc", toc),
        Route::get("/api/docs/{version}/page", docs_page).needs(&["path"]),
        Route::post("/api/docs/{version}/search", docs_search)
            .body(&[("query", "string"), ("filters", "object")]),
        Route::post("/api/docs/feedback", feedback)
            .status(200)
            .body(&[("page", "string"), ("helpful", "boolean")]),
        // Calls that no page makes any more.
        Route::get("/api/search/operators", operators).needs(&["q"]),
        Route::get("/api/trends", trends)
            .needs(&["callback"])
            .raw("application/javascript; charset=utf-8", ""),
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
        include_str!("../../../test-fixtures/api-scan-sites/search/ground-truth.json");
}

// The portal.

/// Result `number` of the portal: what it says and where it goes.
fn result(number: usize) -> Value {
    json!({
        "title": format!("{} ({})", TITLES[number % TITLES.len()], number + 1),
        "url": format!("https://site{}.example/page{}", number % 7 + 1, number + 1),
        "snippet": format!("{} explained with an example.", TITLES[number % TITLES.len()]),
    })
}

/// Whether every word of `needle` turns up in the title or the url of a result.
fn matches(result: &Value, needle: &str) -> bool {
    let text = format!(
        "{} {}",
        result["title"].as_str().unwrap_or_default(),
        result["url"].as_str().unwrap_or_default()
    )
    .to_lowercase();
    needle.split_whitespace().all(|word| text.contains(word))
}

/// One page of results by number. The `Link` header names the pages around it.
fn search(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let typed = call.param("q").unwrap_or_default().to_lowercase();
    let corrected = SPELLING
        .iter()
        .find(|(wrong, _)| typed.split_whitespace().any(|word| word == *wrong))
        .map(|(wrong, right)| typed.replace(*wrong, right));
    let needle = corrected.clone().unwrap_or_else(|| typed.clone());
    let found: Vec<Value> = (0..RESULTS)
        .map(result)
        .filter(|found| matches(found, &needle))
        .collect();
    let size = call
        .param("per_page")
        .and_then(|size| size.parse::<usize>().ok())
        .unwrap_or(10)
        .clamp(1, 50);
    let page = call
        .param("page")
        .and_then(|page| page.parse::<usize>().ok())
        .unwrap_or(1)
        .max(1);
    let pages = found.len().div_ceil(size);
    let mut links = Vec::new();
    if page > 1 {
        links.push(format!(
            "</api/search?q={needle}&page={}&per_page={size}>; rel=\"prev\"",
            page - 1
        ));
    }
    if page < pages {
        links.push(format!(
            "</api/search?q={needle}&page={}&per_page={size}>; rel=\"next\"",
            page + 1
        ));
        links.push(format!(
            "</api/search?q={needle}&page={pages}&per_page={size}>; rel=\"last\""
        ));
    }
    if !links.is_empty() {
        call.set_header("link", &links.join(", "));
    }
    let results = found
        .into_iter()
        .skip((page - 1) * size)
        .take(size)
        .collect::<Vec<_>>();
    Ok(json!({
        "query": typed,
        "corrected": corrected,
        "results": results,
        "page": page,
        "pages": pages,
    }))
}

/// The suggestions come as JavaScript that calls the function of the page. A script
/// tag asks for them and not `fetch`.
fn suggest(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let callback = call.param("callback").unwrap_or_default();
    if callback.is_empty()
        || !callback.chars().enumerate().all(|(at, letter)| {
            letter == '_'
                || letter == '$'
                || (letter.is_ascii_alphanumeric() && (at > 0 || !letter.is_ascii_digit()))
        })
    {
        return Err(Fail::new(400, "bad_callback"));
    }
    let needle = call.param("q").unwrap_or_default().to_lowercase();
    let titles: Vec<&str> = TITLES
        .iter()
        .filter(|title| title.to_lowercase().contains(&needle))
        .take(5)
        .copied()
        .collect();
    let body = json!({ "suggestions": titles }).to_string();
    Ok(Value::String(format!("{callback}({body});")))
}

/// The images of a tab. An older call: it names itself with a header.
fn images(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let needle = call.param("q").unwrap_or_default().to_lowercase();
    let found: Vec<Value> = (0..RESULTS)
        .filter(|number| {
            TITLES[*number % TITLES.len()]
                .to_lowercase()
                .contains(&needle)
        })
        .map(|number| json!({ "title": TITLES[number % TITLES.len()], "hue": number * 37 % 360 }))
        .collect();
    let page = call
        .param("page")
        .and_then(|page| page.parse::<usize>().ok())
        .unwrap_or(1)
        .max(1);
    let pages = found.len().div_ceil(10);
    let images = found
        .into_iter()
        .skip((page - 1) * 10)
        .take(10)
        .collect::<Vec<_>>();
    Ok(json!({ "images": images, "page": page, "pages": pages }))
}

/// What the page reports when a visitor leaves: `sendBeacon` sends it and the page
/// never reads the answer.
fn beacon(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(json!({ "ok": true, "event": call.text("event") }))
}

// The docs.

fn versions(_: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(json!({ "versions": VERSIONS, "current": VERSIONS[VERSIONS.len() - 1] }))
}

/// The version of the path. `Err` names it when the docs have no such version.
fn version(call: &Call<'_>) -> Result<&'static str, Fail> {
    let named = call.path("version");
    VERSIONS
        .iter()
        .find(|version| **version == named)
        .copied()
        .ok_or_else(|| Fail::not_found(named))
}

fn toc(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    version(call)?;
    let pages: Vec<Value> = PAGES
        .iter()
        .map(|(path, title)| json!({ "path": path, "title": title }))
        .collect();
    Ok(json!({ "pages": pages }))
}

/// The search of the docs: a POST with the query and a nested object of filters.
fn docs_search(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let version = version(call)?;
    let needle = call.text("query").to_lowercase();
    let hits: Vec<Value> = PAGES
        .iter()
        .filter(|(_, title)| title.to_lowercase().contains(&needle) || needle.is_empty())
        .map(|(path, title)| json!({ "path": path, "title": title, "excerpt": format!("{title} in {version}.") }))
        .collect();
    Ok(json!({ "version": version, "hits": hits }))
}

/// One page of the docs by its path.
fn docs_page(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let version = version(call)?;
    let path = call.param("path").unwrap_or_default();
    let Some((_, title)) = PAGES.iter().find(|(known, _)| *known == path) else {
        return Err(Fail::not_found(path));
    };
    Ok(json!({
        "path": path,
        "title": title,
        "html": format!("<p>{title} as the docs of {version} tell it.</p>"),
    }))
}

/// Whether a page helped. Two buttons send it.
fn feedback(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(json!({ "page": call.text("page"), "helpful": call.fields["helpful"] }))
}

// Calls that no page makes any more. They sit in the script for pages that are gone.

/// The search of operators like `title:` and `from:`. The box that took them is gone.
fn operators(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(json!({ "query": call.param("q"), "results": [] }))
}

/// What people search this hour. It came as JSONP like the suggestions.
fn trends(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let callback = call.param("callback").unwrap_or_default();
    Ok(Value::String(format!(
        "{callback}({});",
        json!({ "trends": TITLES.iter().take(3).collect::<Vec<_>>() })
    )))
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

    /// The header of an answer by name.
    fn header(answer: &crate::http::Response, name: &str) -> String {
        answer
            .headers
            .iter()
            .find(|(key, _)| *key == name)
            .map_or(String::new(), |(_, value)| value.clone())
    }

    #[test]
    fn the_key_agrees_with_the_routes_and_the_pages() {
        truth::check::<Search>(Search::KEY).expect("the key agrees");
    }

    #[test]
    fn a_search_pages_by_number_and_names_the_neighbours_in_a_link_header() {
        let state = Mutex::new(State::default());
        let get = |target: &str| testkit::call::<Search>(&state, "GET", target, None, "", "");
        let first = get("/api/search?q=recipe");
        let page = testkit::body(&first);
        assert_eq!(
            (
                page["results"].as_array().expect("results").len(),
                page["pages"].as_u64()
            ),
            (10, Some(3))
        );
        assert_eq!(
            header(&first, "link"),
            "</api/search?q=recipe&page=2&per_page=10>; rel=\"next\", </api/search?q=recipe&page=3&per_page=10>; rel=\"last\""
        );
        let second = header(&get("/api/search?q=recipe&page=2"), "link");
        assert!(
            second.contains("rel=\"prev\"") && second.contains("rel=\"next\""),
            "{second}"
        );
        assert_eq!(
            header(&get("/api/search?q=recipe&page=3"), "link"),
            "</api/search?q=recipe&page=2&per_page=10>; rel=\"prev\""
        );
        assert_eq!(header(&get("/api/search?q=trains"), "link"), "");
    }

    #[test]
    fn a_misspelled_query_is_corrected_and_searched_with_the_right_word() {
        let state = Mutex::new(State::default());
        let page = testkit::body(&testkit::call::<Search>(
            &state,
            "GET",
            "/api/search?q=recipie",
            None,
            "",
            "",
        ));
        assert_eq!(
            (page["query"].as_str(), page["corrected"].as_str()),
            (Some("recipie"), Some("recipe"))
        );
        assert_eq!(page["pages"], 3);
        assert_eq!(
            testkit::body(&testkit::call::<Search>(
                &state,
                "GET",
                "/api/search?q=kitchen",
                None,
                "",
                ""
            ))["corrected"],
            Value::Null
        );
    }

    #[test]
    fn suggestions_and_trends_come_as_javascript_that_calls_the_function() {
        let state = Mutex::new(State::default());
        let script = testkit::call::<Search>(
            &state,
            "GET",
            "/api/suggest?callback=show&q=rec",
            None,
            "",
            "",
        );
        assert_eq!(script.content_type, "application/javascript; charset=utf-8");
        let text = String::from_utf8_lossy(&script.body).into_owned();
        assert_eq!(&text[..5], "show(");
        assert_eq!(&text[text.len() - 2..], ");");
        let trends =
            testkit::call::<Search>(&state, "GET", "/api/trends?callback=fill", None, "", "");
        assert!(
            String::from_utf8_lossy(&trends.body)
                .starts_with("fill({\"trends\":[\"A week of simple recipes\"")
        );
        let bad = testkit::call::<Search>(
            &state,
            "GET",
            "/api/suggest?callback=a(b)&q=rec",
            None,
            "",
            "",
        );
        assert_eq!(
            (bad.status, testkit::body(&bad)["error"].as_str()),
            (400, Some("bad_callback"))
        );
    }

    #[test]
    fn images_need_the_header_that_names_an_xhr_and_the_docs_know_their_versions() {
        let state = Mutex::new(State::default());
        let refused = testkit::call::<Search>(&state, "GET", "/api/images?q=recipe", None, "", "");
        assert_eq!(
            (refused.status, testkit::body(&refused)["error"].as_str()),
            (400, Some("missing_header"))
        );
        let allowed = testkit::call::<Search>(
            &state,
            "GET",
            "/api/images?q=recipe",
            None,
            "X-Requested-With: XMLHttpRequest\r\n",
            "",
        );
        assert_eq!(
            testkit::body(&allowed)["images"]
                .as_array()
                .expect("images")
                .len(),
            10
        );
        let found = testkit::body(&testkit::call::<Search>(
            &state,
            "POST",
            "/api/docs/v2/search",
            None,
            "",
            r#"{"query":"auth","filters":{"lang":"en"}}"#,
        ));
        assert_eq!(
            (
                found["hits"][0]["path"].as_str(),
                found["hits"][0]["excerpt"].as_str()
            ),
            (Some("/api/auth"), Some("Authentication in v2."))
        );
        assert_eq!(
            testkit::call::<Search>(
                &state,
                "POST",
                "/api/docs/v9/search",
                None,
                "",
                r#"{"query":"auth","filters":{}}"#
            )
            .status,
            404
        );
        let page = testkit::body(&testkit::call::<Search>(
            &state,
            "GET",
            "/api/docs/v1/page?path=/cli/install",
            None,
            "",
            "",
        ));
        assert_eq!(
            page["html"],
            "<p>Install the tool as the docs of v1 tell it.</p>"
        );
    }
}
