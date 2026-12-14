//! The map copy: tiles that the page names by zoom and two coordinates out of a style.
//! Places near the middle of the map after each move. A dashboard with a range picker
//! and a query with nested filters and a CSV export and a stream.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::{
    auth,
    site::{Call, Fail, Route, Site, Static},
};

/// The one account of the copy and its password.
const DEMO: (&str, &str) = ("demo@example.test", "demo-pass");

/// How long a sign in lasts.
const TOKEN_SECONDS: i64 = 600;

/// The zoom levels of the map. A level `z` holds `2^z` by `2^z` tiles.
const ZOOMS: u64 = 7;

/// The places of the map: name and latitude and longitude.
const PLACES: [(&str, f64, f64); 6] = [
    ("Harbor Gate", 38.70, -9.14),
    ("Old Market", 38.71, -9.13),
    ("Tram Stop 4", 38.72, -9.15),
    ("River Bath", 38.69, -9.12),
    ("Castle Hill", 38.73, -9.16),
    ("Night Bakery", 38.70, -9.11),
];

const REGIONS: [&str; 3] = ["north", "center", "south"];
const METRICS: [&str; 3] = ["visits", "orders", "errors"];
const LAYERS: [(&str, &str); 3] = [
    ("traffic", "Traffic"),
    ("air", "Air quality"),
    ("bikes", "Bike lanes"),
];

/// Everything a run can change.
#[derive(Default)]
pub struct State {
    /// The layers that are on.
    layers: BTreeSet<String>,
    deleted: bool,
}

pub struct Map;
impl Site for Map {
    type State = State;
    const NAME: &'static str = "map";
    const PORT: u16 = 8207;
    const FILES: &'static [Static] = &[
        Static {
            path: "/",
            content_type: "text/html; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/map/index.html"),
        },
        Static {
            path: "/app.js",
            content_type: "text/javascript; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/map/app.js"),
        },
        Static {
            path: "/map.css",
            content_type: "text/css; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/map/map.css"),
        },
    ];
    const ROUTES: &'static [Route<State>] = &[
        Route::get("/api/map/style", style),
        Route::get("/api/map/sprites", sprites),
        Route::get("/api/tiles/{z}/{x}/{y}.pbf", tile).raw("application/x-protobuf", ""),
        Route::get("/api/places/near", near)
            .needs(&["lat", "lng"])
            .allows(&["radius"]),
        Route::get("/api/geocode", geocode).needs(&["q"]),
        Route::get("/api/layers", layers),
        Route::put("/api/layers/{id}", layer).body(&[("on", "boolean")]),
        Route::get("/api/stats/series", series).needs(&["range"]),
        // A query reads and so it answers 200 and not the 201 of a POST that creates.
        Route::post("/api/stats/query", query).status(200).body(&[
            ("metric", "string"),
            ("range", "string"),
            ("filters", "object"),
        ]),
        Route::get("/api/stats/export.csv", export_csv)
            .allows(&["range"])
            .raw("text/csv", "visits.csv"),
        Route::get("/api/stats/live", live).stream(),
        // Calls that no page makes any more.
        Route::post("/api/map/feedback", feedback)
            .status(200)
            .body(&[("lat", "number"), ("lng", "number"), ("note", "string")]),
        Route::get("/api/elevation/{z}/{x}/{y}.png", elevation),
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
        include_str!("../../../test-fixtures/api-scan-sites/map/ground-truth.json");
}

// The map.

/// The style names the tile pattern. The page fills its three holes for every tile.
fn style(_: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(json!({
        "tiles": "/api/tiles/{z}/{x}/{y}.pbf",
        "sprites": "/api/map/sprites",
        "zooms": ZOOMS,
    }))
}

fn sprites(_: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(json!({ "images": ["marker", "pin", "dot"] }))
}

/// One tile: a piece of text that names itself. Every byte stays under 128.
fn tile(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let number = |name: &str| call.path(name).parse::<u64>().ok();
    let nowhere = || {
        Fail::not_found(&format!(
            "{}/{}/{}",
            call.path("z"),
            call.path("x"),
            call.path("y")
        ))
    };
    let (Some(z), Some(x), Some(y)) = (number("z"), number("x"), number("y")) else {
        return Err(nowhere());
    };
    let Some(side) = 2_u64.checked_pow(u32::try_from(z).unwrap_or(u32::MAX)) else {
        return Err(nowhere());
    };
    if z >= ZOOMS || x >= side || y >= side {
        return Err(nowhere());
    }
    let mut text = format!("TILE {z}/{x}/{y} ");
    text.extend(std::iter::repeat_n('.', 48 - text.len()));
    Ok(Value::String(text))
}

/// How far a point is from another in meters. Good enough for six places.
fn meters(lat: f64, lng: f64, from_lat: f64, from_lng: f64) -> f64 {
    ((lat - from_lat).hypot(lng - from_lng) * 111_000.0).abs()
}

/// The places around the middle of the map.
fn near(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let point = |name: &str| call.param(name).and_then(|value| value.parse::<f64>().ok());
    let (Some(lat), Some(lng)) = (point("lat"), point("lng")) else {
        return Err(Fail::new(400, "bad_point"));
    };
    let radius: f64 = call
        .param("radius")
        .and_then(|radius| radius.parse().ok())
        .unwrap_or(500.0);
    let places: Vec<Value> = PLACES
        .iter()
        .filter(|(_, place_lat, place_lng)| meters(*place_lat, *place_lng, lat, lng) <= radius)
        .map(|(name, lat, lng)| json!({ "name": name, "lat": lat, "lng": lng }))
        .collect();
    Ok(json!({ "places": places }))
}

/// A place by name after each pause in the typing.
fn geocode(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let needle = call.param("q").unwrap_or_default().to_lowercase();
    let results: Vec<Value> = PLACES
        .iter()
        .filter(|(name, _, _)| name.to_lowercase().contains(&needle))
        .map(|(name, lat, lng)| json!({ "name": name, "lat": lat, "lng": lng }))
        .collect();
    Ok(json!({ "results": results }))
}

/// The layers of the map and whether each is on.
fn layers(state: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
    let layers: Vec<Value> = LAYERS
        .iter()
        .map(|(id, name)| json!({ "id": id, "name": name, "on": state.layers.contains(*id) }))
        .collect();
    Ok(json!({ "layers": layers }))
}

/// Switches one layer on or off.
fn layer(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let id = call.path("id");
    if !LAYERS.iter().any(|(known, _)| *known == id) {
        return Err(Fail::not_found(id));
    }
    if call.fields["on"] == true {
        state.layers.insert(id.to_owned());
    } else {
        state.layers.remove(id);
    }
    Ok(json!({ "id": id, "on": call.fields["on"] }))
}

// The dashboard.

/// How many points a range holds.
fn points(range: &str) -> Option<u64> {
    match range {
        "24h" => Some(24),
        "7d" => Some(7),
        "30d" => Some(30),
        _ => None,
    }
}

fn series(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let range = call.param("range").unwrap_or_default();
    let Some(count) = points(range) else {
        return Err(Fail::new(400, "bad_range"));
    };
    let series: Vec<Value> = (0..count)
        .map(|at| json!([at, (at * 7 + count) % 50]))
        .collect();
    Ok(json!({ "range": range, "points": series }))
}

/// A metric over a range for the regions of the filters.
fn query(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let (metric, range) = (call.text("metric"), call.text("range"));
    if !METRICS.contains(&metric) {
        return Err(Fail::new(422, "bad_metric"));
    }
    let Some(count) = points(range) else {
        return Err(Fail::new(422, "bad_range"));
    };
    let wanted: Vec<&str> = call.fields["filters"]["regions"]
        .as_array()
        .map(|regions| {
            regions
                .iter()
                .filter_map(|region| region.as_str())
                .collect()
        })
        .unwrap_or_else(|| REGIONS.to_vec());
    let rows: Vec<Value> = REGIONS
        .iter()
        .filter(|region| wanted.contains(region))
        .enumerate()
        .map(|(at, region)| json!({ "region": region, "metric": metric, "range": range, "value": at as u64 * count + 3 }))
        .collect();
    Ok(json!({ "metric": metric, "range": range, "rows": rows }))
}

/// The series of a range as a CSV the browser saves.
fn export_csv(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let range = call.param("range").unwrap_or("7d");
    let Some(count) = points(range) else {
        return Err(Fail::new(400, "bad_range"));
    };
    let mut csv = String::from("day,value\n");
    for at in 0..count {
        csv.push_str(&format!("{at},{}\n", (at * 7 + count) % 50));
    }
    Ok(Value::String(csv))
}

/// A number that moves. The stream ends after its events and the browser opens it again.
fn live(_: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(json!([
        [0, "event: visits\ndata: {\"value\":12}\n\n"],
        [3000, "event: visits\ndata: {\"value\":15}\n\n"],
        [3000, "event: visits\ndata: {\"value\":11}\n\n"],
        [3000, "event: visits\ndata: {\"value\":19}\n\n"],
    ]))
}

// Calls that no page makes any more. They sit in the script for pages that are gone.

fn feedback(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(json!({ "sent": true, "lat": call.fields["lat"], "lng": call.fields["lng"] }))
}

fn elevation(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(json!({ "tile": format!("{}/{}/{}", call.path("z"), call.path("x"), call.path("y")) }))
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
        "user": { "email": DEMO.0, "name": "Demo Mapper" },
    }))
}

fn me(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(json!({ "user": { "email": call.user["sub"], "name": "Demo Mapper" } }))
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

    /// The text of a raw answer.
    fn text(answer: &crate::http::Response) -> (u16, String, String) {
        (
            answer.status,
            answer.content_type.clone(),
            String::from_utf8_lossy(&answer.body).into_owned(),
        )
    }

    #[test]
    fn the_key_agrees_with_the_routes_and_the_pages() {
        truth::check::<Map>(Map::KEY).expect("the key agrees");
    }

    #[test]
    fn the_style_names_the_tile_pattern_and_a_tile_holds_its_three_numbers() {
        let state = Mutex::new(State::default());
        let get = |target: &str| testkit::call::<Map>(&state, "GET", target, None, "", "");
        assert_eq!(
            testkit::body(&get("/api/map/style"))["tiles"],
            "/api/tiles/{z}/{x}/{y}.pbf"
        );
        let (status, kind, body) = text(&get("/api/tiles/3/4/5.pbf"));
        assert_eq!(
            (status, kind.as_str(), body.starts_with("TILE 3/4/5")),
            (200, "application/x-protobuf", true),
            "{body}"
        );
        // A zoom holds 2^z tiles on a side. Beyond that and beyond the last zoom is nothing.
        for nowhere in [
            "/api/tiles/3/8/0.pbf",
            "/api/tiles/7/0/0.pbf",
            "/api/tiles/3/0/8.pbf",
        ] {
            assert_eq!(get(nowhere).status, 404, "{nowhere}");
        }
        assert_eq!(get("/api/tiles/6/63/63.pbf").status, 200);
    }

    #[test]
    fn places_come_near_a_point_and_by_name_after_typing() {
        let state = Mutex::new(State::default());
        let get = |target: &str| testkit::call::<Map>(&state, "GET", target, None, "", "");
        let near = testkit::body(&get("/api/places/near?lat=38.70&lng=-9.14&radius=1600"));
        assert_eq!(near["places"].as_array().expect("places").len(), 2);
        assert_eq!(near["places"][0]["name"], "Harbor Gate");
        assert_eq!(get("/api/places/near?lng=-9.14").status, 400);
        assert_eq!(get("/api/places/near?lat=a&lng=b").status, 400);
        assert_eq!(
            testkit::body(&get("/api/geocode?q=har"))["results"][0]["name"],
            "Harbor Gate"
        );
    }

    #[test]
    fn the_dashboard_answers_a_range_a_query_with_filters_a_csv_and_a_stream() {
        let state = Mutex::new(State::default());
        let call = |method: &str, target: &str, body: &str| {
            testkit::call::<Map>(&state, method, target, None, "", body)
        };
        assert_eq!(
            testkit::body(&call("GET", "/api/stats/series?range=7d", ""))["points"]
                .as_array()
                .expect("points")
                .len(),
            7
        );
        assert_eq!(call("GET", "/api/stats/series?range=week", "").status, 400);
        let query = call(
            "POST",
            "/api/stats/query",
            r#"{"metric":"orders","range":"24h","filters":{"regions":["north","south"]}}"#,
        );
        // A query reads and creates nothing.
        assert_eq!(query.status, 200);
        let asked = testkit::body(&query);
        let regions: Vec<&str> = asked["rows"]
            .as_array()
            .expect("rows")
            .iter()
            .map(|row| row["region"].as_str().expect("a region"))
            .collect();
        assert_eq!(regions, ["north", "south"]);
        assert_eq!(
            call(
                "POST",
                "/api/stats/query",
                r#"{"metric":"profit","range":"7d","filters":{}}"#
            )
            .status,
            422
        );
        let (status, kind, csv) = text(&call("GET", "/api/stats/export.csv?range=24h", ""));
        assert_eq!(
            (status, kind.as_str(), csv.lines().count()),
            (200, "text/csv", 25)
        );
        assert_eq!(csv.lines().next(), Some("day,value"));
        let stream = call("GET", "/api/stats/live", "");
        assert_eq!((stream.status, stream.events.len()), (200, 4));
    }

    #[test]
    fn a_layer_switches_on_and_off() {
        let state = Mutex::new(State::default());
        let call =
            |target: &str, body: &str| testkit::call::<Map>(&state, "PUT", target, None, "", body);
        assert_eq!(
            testkit::body(&call("/api/layers/traffic", r#"{"on":true}"#)),
            json!({ "id": "traffic", "on": true })
        );
        assert_eq!(
            testkit::body(&testkit::call::<Map>(
                &state,
                "GET",
                "/api/layers",
                None,
                "",
                ""
            ))["layers"][0]["on"],
            true
        );
        assert_eq!(
            testkit::body(&call("/api/layers/traffic", r#"{"on":false}"#))["on"],
            false
        );
        assert_eq!(call("/api/layers/traffic", r#"{"on":"yes"}"#).status, 400);
        assert_eq!(call("/api/layers/heat", r#"{"on":true}"#).status, 404);
    }
}
