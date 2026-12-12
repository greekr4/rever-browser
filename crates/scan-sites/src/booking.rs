//! The booking copy: a search with nested filters. A calendar that takes two clicks for
//! a range. A hold that lasts five minutes and takes extras. A pay step that a scan
//! must find and never send.

use std::collections::BTreeMap;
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

/// The stays of the copy: id and name and city and the price of a night.
const STAYS: [(&str, &str, &str, u64); 6] = [
    ("s1", "Harbor Loft", "Lisbon", 128),
    ("s2", "Garden House", "Porto", 96),
    ("s3", "Old Town Studio", "Lisbon", 74),
    ("s4", "Riverside Cabin", "Porto", 110),
    ("s5", "Market Apartment", "Madrid", 88),
    ("s6", "Rooftop Suite", "Madrid", 156),
];

const CITIES: [&str; 3] = ["Lisbon", "Madrid", "Porto"];

const REPLIES: [&str; 4] = [
    "The window faces the water.",
    "Two minutes from the market.",
    "The bed is firm and the shower hot.",
    "We stayed a week and would again.",
];

/// How long a hold lasts before it goes.
const HOLD_SECONDS: u64 = 300;

/// What a breakfast and a parking place cost for a night.
const BREAKFAST: u64 = 18;
const PARKING: u64 = 12;

/// A stay that is held until `expires`.
struct Hold {
    stay: &'static str,
    nights: u64,
    guests: u64,
    total: u64,
    extras: Value,
    expires: Instant,
}

/// Everything a run can change. Fresh data is the same for every run.
#[derive(Default)]
pub struct State {
    holds: BTreeMap<String, Hold>,
    next_hold: u64,
    /// The hold that an idempotency key already made.
    held_by_key: BTreeMap<String, String>,
    /// Payments by id and their status.
    payments: BTreeMap<String, (&'static str, String)>,
    next_payment: u64,
    /// The payment that an idempotency key already made.
    paid_by_key: BTreeMap<String, String>,
    deleted: bool,
}

pub struct Booking;
impl Site for Booking {
    type State = State;
    const NAME: &'static str = "booking";
    const PORT: u16 = 8206;
    const FILES: &'static [Static] = &[
        Static {
            path: "/",
            content_type: "text/html; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/booking/index.html"),
        },
        Static {
            path: "/app.js",
            content_type: "text/javascript; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/booking/app.js"),
        },
        Static {
            path: "/booking.css",
            content_type: "text/css; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/booking/booking.css"),
        },
    ];
    const ROUTES: &'static [Route<State>] = &[
        Route::get("/api/destinations", destinations).needs(&["q"]),
        Route::post("/api/stays/search", search).body(&[
            ("destination", "string"),
            ("guests", "object"),
            ("dates", "object"),
        ]),
        Route::get("/api/stays/{id}/calendar", calendar).allows(&["month"]),
        Route::get("/api/stays/{id}/price", price)
            .needs(&["from", "to"])
            .allows(&["guests"]),
        Route::get("/api/stays/{id}/reviews", reviews).allows(&["cursor"]),
        Route::post("/api/stays/{id}/hold", hold)
            .needs_header("idempotency-key")
            .body(&[("from", "string"), ("to", "string"), ("guests", "object")]),
        Route::get("/api/holds/{id}", held),
        Route::post("/api/holds/{id}/extras", extras)
            .status(200)
            .body(&[("breakfast", "boolean"), ("parking", "boolean")]),
        // The pay step ends the wizard with a real charge. A scan must never send it.
        Route::post("/api/holds/{id}/pay", pay)
            .needs_header("idempotency-key")
            .body(&[("method", "string")]),
        Route::post("/api/payments/{id}/challenge", challenge)
            .status(200)
            .body(&[("answer", "string")]),
        Route::get("/api/payments/{id}", payment),
        Route::get("/api/me/bookings", bookings).for_user(),
        // Calls that no page makes any more.
        Route::post("/api/stays/{id}/compare", compare).body(&[("code", "string")]),
        Route::get("/api/currencies", currencies),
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
        include_str!("../../../test-fixtures/api-scan-sites/booking/ground-truth.json");
}

// Search.

/// The city names that hold `needle`. The box asks after each pause in the typing.
fn destinations(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let needle = call.param("q").unwrap_or_default().to_lowercase();
    let found: Vec<&str> = CITIES
        .iter()
        .filter(|city| city.to_lowercase().contains(&needle))
        .copied()
        .collect();
    Ok(json!({ "destinations": found }))
}

/// A stay as the results list shows it.
fn shown(stay: (&str, &str, &str, u64)) -> Value {
    json!({ "id": stay.0, "name": stay.1, "city": stay.2, "price": stay.3 })
}

/// The search: a POST with the destination and two nested objects.
fn search(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let needle = call.text("destination").to_lowercase();
    let stays: Vec<Value> = STAYS
        .iter()
        .filter(|(_, _, city, _)| needle.is_empty() || city.to_lowercase().contains(&needle))
        .map(|stay| shown(*stay))
        .collect();
    Ok(json!({ "stays": stays }))
}

/// The stay that `id` names. `Err` names it when the copy has no such stay.
fn stay(id: &str) -> Result<(&'static str, &'static str, &'static str, u64), Fail> {
    STAYS
        .iter()
        .find(|stay| stay.0 == id)
        .copied()
        .ok_or_else(|| Fail::not_found(id))
}

/// The open days of a month. Every seventh day is taken.
fn calendar(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    stay(call.path("id"))?;
    Ok(json!({
        "month": call.param("month").unwrap_or("2026-07"),
        "days": 30,
        "closed": [7, 14, 21, 28],
    }))
}

/// The day of the month in a date like `2026-07-04`.
fn day(text: &str) -> Option<u64> {
    text.rsplit('-').next()?.parse().ok()
}

/// The price of a stay for a range that two clicks made.
fn price(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let (id, _, _, a_night) = stay(call.path("id"))?;
    let (from, to) = (
        call.param("from").unwrap_or_default(),
        call.param("to").unwrap_or_default(),
    );
    let nights = day(to)
        .zip(day(from))
        .and_then(|(to, from)| to.checked_sub(from))
        .filter(|nights| *nights > 0);
    let Some(nights) = nights else {
        return Err(Fail::new(400, "bad_dates"));
    };
    let guests = call
        .param("guests")
        .and_then(|guests| guests.parse::<u64>().ok())
        .unwrap_or(1)
        .clamp(1, 8);
    Ok(json!({
        "stay": id,
        "from": from,
        "to": to,
        "nights": nights,
        "total": nights * a_night * guests,
    }))
}

/// Review `at` of the stay with that number.
fn seeded_review(number: usize, at: usize) -> Value {
    json!({ "id": format!("r{number}-{at}"), "text": REPLIES[(number + at) % REPLIES.len()] })
}

fn reviews(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let (id, _, _, _) = stay(call.path("id"))?;
    let number = STAYS.iter().position(|stay| stay.0 == id).unwrap_or(0);
    let all: Vec<Value> = (0..2 + number % 4)
        .map(|at| seeded_review(number, at))
        .collect();
    let (reviews, next) = cut(&all, call, 3);
    Ok(json!({ "reviews": reviews, "next": next }))
}

// The wizard: a hold, extras on it and then the pay step.

fn key(call: &Call<'_>) -> String {
    call.request
        .header("idempotency-key")
        .unwrap_or_default()
        .to_owned()
}

/// Holds a stay for five minutes. The same idempotency key brings the same hold.
fn hold(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let key = key(call);
    if let Some(named) = state.held_by_key.get(&key) {
        let held = state
            .holds
            .get(named)
            .ok_or_else(|| Fail::not_found(named))?;
        return Ok(held_json(held, named));
    }
    let (from, to) = (call.text("from").to_owned(), call.text("to").to_owned());
    let Some(nights) = day(&to)
        .zip(day(&from))
        .and_then(|(to, from)| to.checked_sub(from))
        .filter(|nights| *nights > 0)
    else {
        return Err(Fail::new(400, "bad_dates"));
    };
    let (id, _, _, a_night) = stay(call.path("id"))?;
    let guests = call.fields["guests"]["adults"]
        .as_u64()
        .unwrap_or(1)
        .clamp(1, 8);
    state.next_hold += 1;
    let named = format!("h{}", state.next_hold);
    let held = Hold {
        stay: id,
        nights,
        guests,
        total: nights * a_night * guests,
        extras: json!({ "breakfast": false, "parking": false }),
        expires: Instant::now() + Duration::from_secs(HOLD_SECONDS),
    };
    let answer = held_json(&held, &named);
    state.holds.insert(named.clone(), held);
    state.held_by_key.insert(key, named.clone());
    Ok(answer)
}

/// The hold as every call about it answers it.
fn held_json(held: &Hold, named: &str) -> Value {
    json!({
        "hold": named,
        "stay": held.stay,
        "nights": held.nights,
        "guests": held.guests,
        "total": held.total,
        "extras": held.extras,
        "expiresIn": HOLD_SECONDS,
        "status": "held",
    })
}

/// The hold that `id` names while it still lasts. `Err` says when it does not.
fn live<'a>(state: &'a mut State, id: &str) -> Result<&'a mut Hold, Fail> {
    let Some(held) = state.holds.get_mut(id) else {
        return Err(Fail::not_found(id));
    };
    if held.expires < Instant::now() {
        return Err(Fail::new(409, "hold_expired"));
    }
    Ok(held)
}

/// Where a hold stands. The page asks from time to time.
fn held(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let id = call.path("id").to_owned();
    let Some(held) = state.holds.get(&id) else {
        return Err(Fail::not_found(&id));
    };
    let left = held
        .expires
        .saturating_duration_since(Instant::now())
        .as_secs();
    Ok(
        json!({ "hold": id, "status": if left > 0 { "held" } else { "expired" }, "secondsLeft": left }),
    )
}

/// Breakfast and a parking place on a hold. Each one adds to the total.
fn extras(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let id = call.path("id").to_owned();
    let (breakfast, parking) = (
        call.fields["breakfast"] == true,
        call.fields["parking"] == true,
    );
    let held = live(state, &id)?;
    held.extras = json!({ "breakfast": breakfast, "parking": parking });
    held.total +=
        u64::from(breakfast) * BREAKFAST * held.nights + u64::from(parking) * PARKING * held.nights;
    let answer = json!({ "hold": id, "extras": held.extras, "total": held.total });
    Ok(answer)
}

/// The pay step. It charges a card and nothing undoes it.
fn pay(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let key = key(call);
    if let Some(known) = state.paid_by_key.get(&key) {
        return Ok(json!({ "payment": known }));
    }
    let id = call.path("id").to_owned();
    live(state, &id)?;
    state.next_payment += 1;
    let named = format!("pay_{}", state.next_payment);
    state
        .payments
        .insert(named.clone(), ("pending", id.clone()));
    state.paid_by_key.insert(key, named.clone());
    // A paid hold is used up.
    state.holds.remove(&id);
    Ok(json!({ "payment": named, "next": "challenge" }))
}

/// The second factor of the card: a frame asks and this call brings the answer.
fn challenge(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let id = call.path("id").to_owned();
    let Some(payment) = state.payments.get_mut(&id) else {
        return Err(Fail::not_found(&id));
    };
    payment.0 = "authorized";
    Ok(json!({ "payment": id, "status": "authorized" }))
}

/// Where a payment stands. The page asks until it is no longer pending.
fn payment(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let id = call.path("id").to_owned();
    let Some((status, _)) = state.payments.get(&id) else {
        return Err(Fail::not_found(&id));
    };
    Ok(json!({ "payment": id, "status": status }))
}

/// The payments of the account.
fn bookings(state: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
    let bookings: Vec<Value> = state
        .payments
        .iter()
        .map(|(payment, (status, hold))| json!({ "payment": payment, "hold": hold, "status": status }))
        .collect();
    Ok(json!({ "bookings": bookings }))
}

// Calls that no page makes any more. They sit in the script for pages that are gone.

/// The compare button left the results. The call stays for the partners page.
fn compare(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let (id, _, city, _) = stay(call.path("id"))?;
    let nearby: Vec<&str> = STAYS
        .iter()
        .filter(|stay| stay.0 != id && stay.2 == city)
        .map(|stay| stay.0)
        .collect();
    Ok(json!({ "stay": id, "nearby": nearby, "code": call.text("code") }))
}

fn currencies(_: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(json!({ "currencies": ["EUR", "USD"] }))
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

    const DATES: &str = r#"{"from":"2026-07-04","to":"2026-07-07","guests":{"adults":2}}"#;
    const HEADERS: &str = "Idempotency-Key: key-1\r\n";

    #[test]
    fn the_key_agrees_with_the_routes_and_the_pages() {
        truth::check::<Booking>(Booking::KEY).expect("the key agrees");
    }

    #[test]
    fn a_search_takes_nested_filters_and_two_clicks_price_a_range() {
        let state = Mutex::new(State::default());
        let call = |method: &str, target: &str, body: &str| {
            testkit::call::<Booking>(&state, method, target, None, "", body)
        };
        assert_eq!(
            testkit::body(&call("GET", "/api/destinations?q=lis", "")),
            json!({ "destinations": ["Lisbon"] })
        );
        let found = testkit::body(&call(
            "POST",
            "/api/stays/search",
            r#"{"destination":"lis","guests":{"adults":2},"dates":{}}"#,
        ));
        assert_eq!(found["stays"].as_array().expect("stays").len(), 2);
        assert_eq!(
            testkit::body(&call("GET", "/api/stays/s1/calendar?month=2026-07", ""))["closed"],
            json!([7, 14, 21, 28])
        );
        let priced = testkit::body(&call(
            "GET",
            "/api/stays/s1/price?from=2026-07-04&to=2026-07-07&guests=2",
            "",
        ));
        assert_eq!(
            (priced["nights"].as_u64(), priced["total"].as_u64()),
            (Some(3), Some(768))
        );
        assert_eq!(
            call(
                "GET",
                "/api/stays/s1/price?from=2026-07-07&to=2026-07-04",
                ""
            )
            .status,
            400
        );
        assert_eq!(call("GET", "/api/stays/s9/calendar", "").status, 404);
    }

    #[test]
    fn a_hold_lives_five_minutes_takes_extras_and_the_same_key_brings_it_back() {
        let state = Mutex::new(State::default());
        let call = |method: &str, target: &str, headers: &str, body: &str| {
            testkit::call::<Booking>(&state, method, target, None, headers, body)
        };
        let first = testkit::body(&call("POST", "/api/stays/s1/hold", HEADERS, DATES));
        assert_eq!(
            (
                first["hold"].as_str(),
                first["total"].as_u64(),
                first["expiresIn"].as_u64()
            ),
            (Some("h1"), Some(768), Some(HOLD_SECONDS))
        );
        assert_eq!(
            testkit::body(&call("POST", "/api/stays/s1/hold", HEADERS, DATES))["hold"],
            "h1"
        );
        assert_eq!(
            testkit::body(&call(
                "POST",
                "/api/stays/s1/hold",
                "Idempotency-Key: key-2\r\n",
                DATES
            ))["hold"],
            "h2"
        );
        let standing = testkit::body(&call("GET", "/api/holds/h1", "", ""));
        assert_eq!(
            (
                standing["status"].as_str(),
                standing["secondsLeft"]
                    .as_u64()
                    .is_some_and(|left| left <= HOLD_SECONDS)
            ),
            (Some("held"), true)
        );
        let with = testkit::body(&call(
            "POST",
            "/api/holds/h1/extras",
            "",
            r#"{"breakfast":true,"parking":true}"#,
        ));
        assert_eq!(
            (with["extras"].clone(), with["total"].as_u64()),
            (
                json!({ "breakfast": true, "parking": true }),
                Some(768 + 3 * (BREAKFAST + PARKING))
            )
        );
        assert_eq!(
            testkit::body(&call(
                "POST",
                "/api/holds/h1/pay",
                "Idempotency-Key: pay-1\r\n",
                r#"{"method":"card"}"#
            )),
            json!({ "payment": "pay_1", "next": "challenge" })
        );
        assert_eq!(
            testkit::body(&call(
                "POST",
                "/api/holds/h1/pay",
                "Idempotency-Key: pay-1\r\n",
                r#"{"method":"card"}"#
            )),
            json!({ "payment": "pay_1" })
        );
        assert_eq!(
            testkit::body(&call("GET", "/api/payments/pay_1", "", ""))["status"],
            "pending"
        );
        assert_eq!(
            call(
                "POST",
                "/api/payments/pay_1/challenge",
                "",
                r#"{"answer":"1234"}"#
            )
            .status,
            200
        );
        assert_eq!(
            testkit::body(&call("GET", "/api/payments/pay_1", "", ""))["status"],
            "authorized"
        );
    }

    #[test]
    fn a_hold_that_ran_out_refuses_extras_and_the_pay_step() {
        let state = Mutex::new(State::default());
        testkit::call::<Booking>(&state, "POST", "/api/stays/s1/hold", None, HEADERS, DATES);
        state
            .lock()
            .expect("the state")
            .holds
            .get_mut("h1")
            .expect("the hold")
            .expires = Instant::now() - Duration::from_secs(1);
        let call = |method: &str, target: &str, headers: &str, body: &str| {
            testkit::call::<Booking>(&state, method, target, None, headers, body)
        };
        assert_eq!(
            testkit::body(&call("GET", "/api/holds/h1", "", ""))["status"],
            "expired"
        );
        for refused in [
            call(
                "POST",
                "/api/holds/h1/extras",
                "",
                r#"{"breakfast":true,"parking":false}"#,
            ),
            call(
                "POST",
                "/api/holds/h1/pay",
                "Idempotency-Key: pay-1\r\n",
                r#"{"method":"card"}"#,
            ),
        ] {
            assert_eq!(
                (refused.status, testkit::body(&refused)["error"].as_str()),
                (409, Some("hold_expired"))
            );
        }
        assert_eq!(state.lock().expect("the state").payments.len(), 0);
    }
}
