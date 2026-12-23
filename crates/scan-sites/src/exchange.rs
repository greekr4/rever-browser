//! The exchange copy: a coin exchange whose API answers on an origin of its own. The
//! order book and the trades come over a WebSocket. Private calls carry a key, a time
//! stamp and a signature over the call.

use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;

use crate::{
    http::Request,
    site::{Call, Fail, Page, Route, Site, Static, cut},
};

/// The port of the API.
const API: u16 = 8220;

/// The one account: email, password, name. Then the key pair a sign in hands out.
const DEMO: (&str, &str, &str) = ("demo@example.test", "demo-pass", "Robin Demo");
const ACCESS_KEY: &str = "ak_7Jw2mQ9tXb4LrZc8";
const SECRET_KEY: &str = "sk_Vn3KfT6yPa1sHd0uEw5gRj7xMq2oCz9B";

/// A signature holds this long on either side of its time stamp.
const WINDOW_MS: i64 = 15_000;

/// The clock of the market data: 2026-12-01T12:00:00Z. It stands still so that every
/// run sees the same prices.
const NOW: i64 = 1_796_126_400_000;

const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;

/// What a trade costs in percent of its value.
const FEE: f64 = 0.2;

/// Code, name, price in USD, coins in use, most there can be (0 for no limit), year.
const COINS: [(&str, &str, f64, f64, f64, u32); 24] = [
    ("ALD", "Alder", 412.6, 48_200_000.0, 60_000_000.0, 2015),
    ("BRN", "Brine", 38.14, 310_000_000.0, 0.0, 2017),
    ("CDR", "Cedar", 6_840.0, 4_100_000.0, 5_000_000.0, 2014),
    ("DUN", "Dune", 1.284, 9_600_000_000.0, 0.0, 2018),
    ("EMB", "Ember", 92.35, 120_500_000.0, 150_000_000.0, 2016),
    ("FJD", "Fjord", 0.4471, 22_000_000_000.0, 0.0, 2019),
    ("GRV", "Grove", 17.92, 540_000_000.0, 700_000_000.0, 2018),
    ("HZL", "Hazel", 205.4, 61_000_000.0, 84_000_000.0, 2017),
    ("INL", "Inlet", 0.08216, 81_000_000_000.0, 0.0, 2020),
    ("JUN", "Juniper", 54.7, 188_000_000.0, 200_000_000.0, 2019),
    ("KLP", "Kelp", 3.961, 2_400_000_000.0, 0.0, 2020),
    (
        "LCH",
        "Lichen",
        0.7325,
        7_700_000_000.0,
        10_000_000_000.0,
        2021,
    ),
    ("MRL", "Marl", 128.9, 77_000_000.0, 100_000_000.0, 2016),
    ("NTL", "Nettle", 9.417, 830_000_000.0, 0.0, 2019),
    ("OSR", "Osier", 24.63, 260_000_000.0, 300_000_000.0, 2020),
    ("PBL", "Pebble", 0.01934, 99_000_000_000.0, 0.0, 2021),
    ("QLL", "Quill", 71.08, 96_000_000.0, 120_000_000.0, 2018),
    ("RSH", "Rush", 2.206, 3_900_000_000.0, 0.0, 2021),
    ("SDG", "Sedge", 13.55, 470_000_000.0, 500_000_000.0, 2020),
    ("TNS", "Tansy", 0.2618, 15_000_000_000.0, 0.0, 2022),
    ("UMB", "Umber", 331.7, 29_000_000.0, 30_000_000.0, 2015),
    ("VTC", "Vetch", 5.044, 1_300_000_000.0, 0.0, 2021),
    ("WLW", "Willow", 47.21, 142_000_000.0, 210_000_000.0, 2017),
    ("YRW", "Yarrow", 0.9083, 6_100_000_000.0, 0.0, 2022),
];

/// Every interval of the chart in minutes.
const INTERVALS: [(&str, i64); 6] = [
    ("1m", 1),
    ("5m", 5),
    ("15m", 15),
    ("1h", 60),
    ("4h", 240),
    ("1d", 1_440),
];

const NOTICES: [(&str, &str); 9] = [
    (
        "Yarrow is open for trading",
        "Limit and market orders in YRW work from today. Withdrawals open in two days.",
    ),
    (
        "Short break on Sunday",
        "Orders pause from 02:00 to 02:20 UTC while we move the matching engine.",
    ),
    (
        "Lower fees for limit orders",
        "Level 3 and up now pay less for orders that rest in the book.",
    ),
    (
        "New network for Dune",
        "You can move DUN over the Tide network. It takes about a minute.",
    ),
    (
        "Kelp has a new address format",
        "Old addresses keep working until the end of the year.",
    ),
    (
        "Year end statements",
        "Your statement for the year is ready in January.",
    ),
    (
        "Marl upgrade is done",
        "Deposits and withdrawals of MRL work again.",
    ),
    (
        "Tansy is open for trading",
        "Limit and market orders in TNS work from today.",
    ),
    (
        "A clearer order form",
        "The form shows the fee and the total before you place an order.",
    ),
];

/// Everything a run can change. Fresh data is the same for every run.
pub struct State {
    orders: Vec<Value>,
    withdrawn: Vec<(String, f64)>,
    next: u32,
}

impl Default for State {
    fn default() -> Self {
        let order =
            |id: u32, symbol: &str, side: &str, price: f64, quantity: &str, status: &str| {
                json!({ "id": format!("ord_{id}"), "symbol": symbol, "side": side,
                "type": if id.is_multiple_of(4) { "market" } else { "limit" },
                "price": money(price), "quantity": quantity,
                "filled": if status == "filled" { quantity } else { "0" },
                "status": status, "at": NOW - i64::from(9_100 - id) * 37 * 60_000 })
            };
        let mut orders = vec![
            order(9_061, "ALD-USD", "buy", 398.0, "1.2", "open"),
            order(9_058, "ALD-USD", "sell", 436.5, "0.8", "open"),
            order(9_049, "EMB-USD", "buy", 88.1, "5", "open"),
            order(9_042, "DUN-USD", "sell", 1.41, "900", "open"),
        ];
        orders.extend((0..26).map(|n: u32| {
            let coin = &COINS[(n as usize * 5) % 14];
            let status = if n % 6 == 4 { "canceled" } else { "filled" };
            let side = if n.is_multiple_of(3) { "sell" } else { "buy" };
            let quantity = format!(
                "{}",
                (noise(u64::from(n) + 77) * 900.0 / coin.2 * 10.0).ceil() / 10.0
            );
            let price = coin.2 * (0.9 + noise(u64::from(n)) * 0.2);
            order(
                9_030 - n * 7,
                &format!("{}-USD", coin.0),
                side,
                price,
                &quantity,
                status,
            )
        }));
        Self {
            orders,
            withdrawn: Vec::new(),
            next: 9_101,
        }
    }
}

pub struct Exchange;
impl Site for Exchange {
    type State = State;
    const NAME: &'static str = "exchange";
    const PORT: u16 = 8210;
    const ORIGINS: &'static [u16] = &[API];
    const FILES: &'static [Static] =
        include!("../../../test-fixtures/api-scan-sites/exchange/files.rs");
    const PAGES: &'static [Page<State>] = &[
        Page::shell("/trade/{symbol}", "/trade/ALD-USD"),
        Page::shell("/convert", "/convert"),
        Page::shell("/fees", "/fees"),
        Page::shell("/wallet", "/wallet"),
        Page::shell("/orders", "/orders"),
        Page::shell("/login", "/login"),
    ];
    const ROUTES: &'static [Route<State>] = &[
        Route::socket("/stream", stream).on(API),
        Route::get("/v1/time", time).on(API),
        Route::get("/v1/markets", markets).on(API),
        Route::get("/v1/markets/sparklines", sparklines)
            .on(API)
            .needs(&["symbols"]),
        Route::get("/v1/klines", klines)
            .on(API)
            .needs(&["symbol", "interval"])
            .allows(&["limit", "endTime"]),
        Route::get("/v1/depth", depth)
            .on(API)
            .needs(&["symbol"])
            .allows(&["limit"]),
        Route::get("/v1/trades", trades)
            .on(API)
            .needs(&["symbol"])
            .allows(&["limit"]),
        Route::get("/v1/notices", notices)
            .on(API)
            .allows(&["cursor"]),
        Route::get("/v1/assets/{asset}", asset).on(API),
        Route::get("/v1/assets/{asset}/networks", networks).on(API),
        Route::get("/v1/fees", fees).on(API),
        Route::get("/v1/convert/quote", quote)
            .on(API)
            .needs(&["from", "to", "amount"]),
        Route::get("/v1/futures/{symbol}/funding", funding)
            .on(API)
            .allows(&["limit"]),
        Route::post("/v1/session", session)
            .on(API)
            .body(&[("email", "string"), ("password", "string")]),
        Route::post("/v1/orders/preview", preview)
            .on(API)
            .status(200)
            .body(&ORDER),
        Route::get("/v1/account/balances", balances)
            .on(API)
            .for_user(),
        Route::get("/v1/account/api-keys", keys).on(API).for_user(),
        Route::get("/v1/orders", orders)
            .on(API)
            .for_user()
            .needs(&["status"])
            .allows(&["symbol", "cursor"]),
        Route::post("/v1/orders", place)
            .on(API)
            .for_user()
            .body(&ORDER),
        Route::delete("/v1/orders/{id}", cancel)
            .on(API)
            .for_user()
            .status(200),
        Route::post("/v1/orders/cancel-all", cancel_all)
            .on(API)
            .for_user()
            .status(200)
            .body(&[("symbol", "?string")]),
        Route::post("/v1/withdrawals", withdraw)
            .on(API)
            .for_user()
            .body(&[
                ("asset", "string"),
                ("network", "string"),
                ("address", "string"),
                ("amount", "string"),
            ]),
    ];
    const KEY: &'static str =
        include_str!("../../../test-fixtures/api-scan-sites/exchange/ground-truth.json");
    const WALK: Option<&'static str> = Some(include_str!(
        "../../../test-fixtures/api-scan-sites/exchange/walk.txt"
    ));

    /// A private call names its key and signs its time stamp, method, target and body.
    fn caller(request: &Request) -> Option<Value> {
        let stamp = request.header("x-timestamp")?;
        let body = String::from_utf8_lossy(&request.body);
        let signed = format!("{stamp}{}{}{body}", request.method, request.target);
        let fresh = stamp.parse::<i64>().ok()?.abs_diff(now()) <= WINDOW_MS.unsigned_abs();
        (fresh
            && request.header("x-access-key")? == ACCESS_KEY
            && request.header("x-signature")? == sign(&signed))
        .then(|| json!({ "sub": DEMO.0, "role": "user" }))
    }

    fn sign_in(user: &str, password: &str) -> (&'static str, String, String, String) {
        let body = json!({ "email": user, "password": password }).to_string();
        let host = format!("Host: 127.0.0.1:{API}\r\n");
        ("POST", "/v1/session".to_owned(), host, body)
    }

    fn credentials(_: &str, _: &str, (method, target, body): (&str, &str, &str)) -> String {
        let stamp = now();
        let signature = sign(&format!("{stamp}{method}{target}{body}"));
        format!(
            "X-Access-Key: {ACCESS_KEY}\r\nX-Timestamp: {stamp}\r\nX-Signature: {signature}\r\n"
        )
    }
}

const ORDER: [(&str, &str); 5] = [
    ("symbol", "string"),
    ("side", "string"),
    ("type", "string"),
    ("quantity", "string"),
    ("price", "?string"),
];

type Answer = Result<Value, Fail>;

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as i64)
}

fn sign(text: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(SECRET_KEY.as_bytes())
        .expect("HMAC takes a key of any length");
    mac.update(text.as_bytes());
    let digest = mac.finalize().into_bytes();
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A number from 0 to 1 that only depends on its seed.
fn noise(seed: u64) -> f64 {
    let mut z = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    ((z ^ (z >> 31)) >> 11) as f64 / (1u64 << 53) as f64
}

/// A price as the API writes it: enough places for a coin of its size.
fn money(value: f64) -> String {
    let places = match value {
        value if value >= 1_000.0 => 1,
        value if value >= 10.0 => 2,
        value if value >= 1.0 => 3,
        _ => 5,
    };
    format!("{value:.places$}")
}

fn refuse(status: u16, code: &str, message: &str) -> Fail {
    Fail {
        status,
        body: json!({ "error": code, "message": message }),
    }
}

/// The place of a coin in the list. A market is written `ALD-USD`.
fn coin(symbol: &str) -> Result<usize, Fail> {
    let code = symbol.strip_suffix("-USD").unwrap_or(symbol);
    COINS
        .iter()
        .position(|coin| coin.0 == code)
        .ok_or_else(|| refuse(404, "unknown_symbol", "There is no such market."))
}

/// The price of a coin at `at`. It moves in long and short waves with some noise and it
/// is the price of the list at `NOW`.
fn price(index: usize, at: i64) -> f64 {
    let wave = |at: i64| {
        let hours = at as f64 / HOUR as f64;
        let shift = index as f64 * 1.7;
        1.0 + 0.09 * (hours / 190.0 + shift).sin()
            + 0.035 * (hours / 31.0 + shift * 2.0).sin()
            + 0.012 * (hours / 5.3 + shift * 3.0).sin()
            + 0.004 * (noise((at / 60_000) as u64 * 31 + index as u64) - 0.5)
    };
    COINS[index].2 * wave(at) / wave(NOW)
}

fn bar(index: usize, at: i64, minutes: i64) -> Value {
    let span = minutes * 60_000;
    let (open, close) = (price(index, at), price(index, at + span));
    let seed = (at / span) as u64 * 97 + index as u64;
    let reach = (open - close).abs() * 0.6 + open * 0.0006 * (minutes as f64).sqrt();
    let round = |value: f64| (value * 1e5).round() / 1e5;
    let volume = 2.0e6 / COINS[index].2 * (0.4 + noise(seed + 2)) * (minutes as f64 / 60.0).sqrt();
    json!([
        at,
        round(open),
        round(open.max(close) + reach * noise(seed)),
        round(open.min(close) - reach * noise(seed + 1)),
        round(close),
        volume.round()
    ])
}

fn market(index: usize) -> Value {
    let (code, name, last, ..) = COINS[index];
    let hours = (1..=24).map(|hour| price(index, NOW - hour * HOUR));
    let high = hours.clone().fold(last, f64::max);
    let low = hours.fold(last, f64::min);
    let before = price(index, NOW - DAY);
    json!({
        "symbol": format!("{code}-USD"),
        "base": code,
        "name": name,
        "last": last,
        "change": ((last / before - 1.0) * 10_000.0).round() / 100.0,
        "high": money(high).parse::<f64>().unwrap_or(high),
        "low": money(low).parse::<f64>().unwrap_or(low),
        "volume": (9.0e7 * (1.1 - index as f64 / 24.0) * (0.5 + noise(index as u64))).round(),
        "fee": FEE,
    })
}

fn time(_: &mut State, _: &mut Call<'_>) -> Answer {
    Ok(json!({ "serverTime": now() }))
}

fn markets(_: &mut State, _: &mut Call<'_>) -> Answer {
    Ok(json!({ "markets": (0..COINS.len()).map(market).collect::<Vec<_>>() }))
}

fn sparklines(_: &mut State, call: &mut Call<'_>) -> Answer {
    let mut lines = serde_json::Map::new();
    for symbol in call.param("symbols").unwrap_or("").split(',').take(30) {
        let index = coin(symbol)?;
        let line = (0..=28).map(|step| money(price(index, NOW - (28 - step) * 6 * HOUR)));
        let line = line.map(|text| text.parse::<f64>().unwrap_or(0.0));
        lines.insert(symbol.to_owned(), json!(line.collect::<Vec<_>>()));
    }
    Ok(json!({ "lines": lines }))
}

fn limit(call: &Call<'_>, most: i64) -> i64 {
    call.param("limit")
        .and_then(|limit| limit.parse().ok())
        .unwrap_or(most)
        .clamp(1, most)
}

fn klines(_: &mut State, call: &mut Call<'_>) -> Answer {
    let index = coin(call.param("symbol").unwrap_or(""))?;
    let wanted = call.param("interval").unwrap_or("");
    let Some((_, minutes)) = INTERVALS.iter().find(|(name, _)| *name == wanted) else {
        return Err(refuse(400, "bad_interval", "This interval is not known."));
    };
    let span = minutes * 60_000;
    let end = call
        .param("endTime")
        .and_then(|end| end.parse::<i64>().ok())
        .unwrap_or(NOW)
        .min(NOW);
    let first = end.div_euclid(span) - limit(call, 500);
    // The market opened 900 bars ago.
    let oldest = NOW.div_euclid(span) - 900;
    let bars = (first.max(oldest)..end.div_euclid(span)).map(|at| bar(index, at * span, *minutes));
    Ok(
        json!({ "symbol": call.param("symbol"), "interval": wanted, "klines": bars.collect::<Vec<_>>() }),
    )
}

/// The levels of one side of the book. `turn` moves their sizes.
fn levels(index: usize, side: f64, count: i64, turn: u64) -> Vec<Value> {
    let last = COINS[index].2;
    let step = last * 0.0004;
    (1..=count)
        .map(|level| {
            let seed = index as u64 * 1_000 + level as u64 * 7 + turn * 131 + (side > 0.0) as u64;
            let size = 4_000.0 / last * (0.3 + noise(seed) * 1.6) * (1.0 + level as f64 / 8.0);
            json!([
                money(last + side * step * level as f64),
                format!("{size:.4}")
            ])
        })
        .collect()
}

fn depth(_: &mut State, call: &mut Call<'_>) -> Answer {
    let index = coin(call.param("symbol").unwrap_or(""))?;
    let count = limit(call, 50);
    Ok(json!({
        "seq": 0,
        "bids": levels(index, -1.0, count, 0),
        "asks": levels(index, 1.0, count, 0),
    }))
}

/// Trade number `number` of a market. A higher number is newer.
fn trade(index: usize, number: i64, at: i64) -> Value {
    let last = COINS[index].2;
    let seed = index as u64 * 7_919 + number as u64;
    json!({
        "id": number,
        "price": money(last * (1.0 + (noise(seed) - 0.5) * 0.0014)),
        "quantity": format!("{:.4}", 900.0 / last * (0.05 + noise(seed + 1))),
        "side": if noise(seed + 2) > 0.48 { "buy" } else { "sell" },
        "at": at,
    })
}

fn trades(_: &mut State, call: &mut Call<'_>) -> Answer {
    let index = coin(call.param("symbol").unwrap_or(""))?;
    let rows = (0..limit(call, 100)).map(|n| trade(index, 48_000 - n, NOW - n * 4_300));
    Ok(json!({ "trades": rows.collect::<Vec<_>>() }))
}

/// The market data socket. A client subscribes to topics: `tickers`, `book:<symbol>` and
/// `trades:<symbol>`. Every beat sends what changed in them.
fn stream(_: &mut State, memory: &mut Value, text: Option<&str>) -> Vec<String> {
    let topics = memory["topics"].as_array().cloned().unwrap_or_default();
    let Some(text) = text else {
        let beat = memory["beat"].as_u64().unwrap_or(0) + 1;
        memory["beat"] = json!(beat);
        return topics
            .iter()
            .filter_map(|topic| update(topic.as_str()?, beat))
            .map(|update| update.to_string())
            .collect();
    };
    let message: Value = serde_json::from_str(text).unwrap_or_default();
    let args = message["args"].as_array().cloned().unwrap_or_default();
    let answer = match message["op"].as_str() {
        Some("subscribe") => {
            let fresh = args.iter().filter(|topic| !topics.contains(topic));
            memory["topics"] = topics.iter().chain(fresh).cloned().collect();
            json!({ "event": "subscribed", "topics": args })
        }
        Some("unsubscribe") => {
            let left = topics.iter().filter(|topic| !args.contains(topic));
            memory["topics"] = left.cloned().collect();
            json!({ "event": "unsubscribed", "topics": args })
        }
        Some("ping") => json!({ "event": "pong" }),
        _ => json!({ "event": "error", "message": "Unknown op." }),
    };
    vec![answer.to_string()]
}

/// What a topic says on a beat. `None` when it has nothing new.
fn update(topic: &str, beat: u64) -> Option<Value> {
    if topic == "tickers" {
        if !beat.is_multiple_of(4) {
            return None;
        }
        let rows = (0..3u64).map(|n| {
            let index = ((beat / 4) * 5 + n * 7) as usize % COINS.len();
            let mut row = market(index);
            let last = COINS[index].2 * (1.0 + (noise(beat * 13 + n) - 0.5) * 0.002);
            row["last"] = json!(money(last).parse::<f64>().unwrap_or(last));
            row
        });
        return Some(json!({ "topic": topic, "tickers": rows.collect::<Vec<_>>() }));
    }
    let (kind, symbol) = topic.split_once(':')?;
    let index = coin(symbol).ok()?;
    match kind {
        "book" => {
            // Two levels of each side change on a beat.
            let some = |side: f64| {
                let rows = levels(index, side, 13, beat);
                let at = (beat as usize * 3) % 12;
                rows[at..at + 2].to_vec()
            };
            Some(json!({ "topic": topic, "seq": beat, "bids": some(-1.0), "asks": some(1.0) }))
        }
        "trades" if beat.is_multiple_of(3) => {
            let number = 48_000 + (beat / 3) as i64;
            let row = trade(index, number, NOW + beat as i64 * 500);
            Some(json!({ "topic": topic, "trades": [row] }))
        }
        _ => None,
    }
}

fn notices(_: &mut State, call: &mut Call<'_>) -> Answer {
    let rows: Vec<Value> = NOTICES
        .iter()
        .enumerate()
        .map(|(n, (title, text))| {
            let at = NOW - (n as i64 * 9 + 1) * DAY;
            json!({ "id": 40 - n, "title": title, "text": text, "at": at })
        })
        .collect();
    let (rows, next) = cut(&rows, call, 4);
    Ok(json!({ "notices": rows, "next": next }))
}

fn asset(_: &mut State, call: &mut Call<'_>) -> Answer {
    let index = coin(call.path("asset"))?;
    let (code, name, _, supply, limit, started) = COINS[index];
    let uses = [
        "pays for storage that many people share",
        "moves small payments between shops",
        "rewards people who lend out computing time",
        "keeps the books of a network of growers",
    ];
    Ok(json!({
        "asset": code,
        "name": name,
        "about": format!("{name} is a coin that {}. It started in {started} and runs on a network of independent nodes. Holders vote on changes once a quarter.", uses[index % uses.len()]),
        "supply": supply,
        "limit": if limit > 0.0 { json!(limit) } else { Value::Null },
        "started": started,
        "blockSeconds": 6 + index * 5 % 40,
    }))
}

fn networks_of(index: usize) -> Vec<Value> {
    let last = COINS[index].2;
    let all = [
        ("main", "Main network", 1.4, 12),
        ("tide", "Tide", 0.3, 3),
        ("ridge", "Ridge", 0.6, 20),
    ];
    all.iter()
        .take(1 + index % 3)
        .map(|(id, name, cost, confirmations)| {
            json!({ "id": id, "name": name, "fee": money(cost / last), "minimum": money(cost * 8.0 / last), "confirmations": confirmations })
        })
        .collect()
}

fn networks(_: &mut State, call: &mut Call<'_>) -> Answer {
    let index = coin(call.path("asset"))?;
    Ok(json!({ "asset": COINS[index].0, "networks": networks_of(index) }))
}

fn fees(_: &mut State, _: &mut Call<'_>) -> Answer {
    let levels = [
        (1, 0, 0.16, 0.2),
        (2, 50_000, 0.12, 0.17),
        (3, 250_000, 0.08, 0.14),
        (4, 1_000_000, 0.05, 0.11),
        (5, 5_000_000, 0.02, 0.08),
    ];
    let levels = levels.map(|(level, from, maker, taker)| json!({ "level": level, "from": from, "maker": maker, "taker": taker }));
    let assets = COINS.iter().enumerate().map(|(index, coin)| {
        json!({ "asset": coin.0, "name": coin.1, "networks": networks_of(index).len() })
    });
    Ok(json!({ "levels": levels, "assets": assets.collect::<Vec<_>>() }))
}

/// A number a caller wrote as text. `None` unless it is above zero.
fn positive(text: &str) -> Option<f64> {
    text.parse::<f64>()
        .ok()
        .filter(|number| number.is_finite() && *number > 0.0)
}

fn quote(_: &mut State, call: &mut Call<'_>) -> Answer {
    let (from, to) = (
        call.param("from").unwrap_or(""),
        call.param("to").unwrap_or(""),
    );
    let (source, target) = (coin(from)?, coin(to)?);
    let amount = positive(call.param("amount").unwrap_or(""))
        .ok_or_else(|| refuse(422, "bad_amount", "Enter an amount above zero."))?;
    let rate = COINS[source].2 / COINS[target].2 * 0.996;
    Ok(json!({
        "from": from, "to": to, "amount": amount.to_string(),
        "rate": format!("{rate:.8}"), "receive": format!("{:.8}", amount * rate),
        "fee": format!("{:.2}", amount * COINS[source].2 * 0.004), "holdsSeconds": 30,
    }))
}

fn funding(_: &mut State, call: &mut Call<'_>) -> Answer {
    let symbol = call.path("symbol");
    let index = coin(symbol.strip_suffix("-PERP").unwrap_or(symbol))?;
    let rates = (0..limit(call, 100)).map(|n| {
        json!({ "at": NOW - n * 8 * HOUR, "rate": ((noise(index as u64 * 50 + n as u64) - 0.4) * 0.03 * 1e4).round() / 1e4 })
    });
    Ok(json!({ "symbol": symbol, "rates": rates.collect::<Vec<_>>() }))
}

fn session(_: &mut State, call: &mut Call<'_>) -> Answer {
    if (call.text("email"), call.text("password")) != (DEMO.0, DEMO.1) {
        return Err(refuse(
            401,
            "bad_credentials",
            "Email or password is wrong.",
        ));
    }
    Ok(json!({ "accessKey": ACCESS_KEY, "secretKey": SECRET_KEY, "name": DEMO.2, "email": DEMO.0 }))
}

/// The order of a call with its value and its fee. The same check guards the preview and
/// the order.
fn priced(call: &Call<'_>) -> Result<(usize, f64, f64, f64), Fail> {
    let index = coin(call.text("symbol"))?;
    let last = COINS[index].2;
    let quantity = positive(call.text("quantity"))
        .ok_or_else(|| refuse(422, "bad_quantity", "Enter an amount above zero."))?;
    let price = match call.text("type") {
        "market" => last,
        _ => positive(call.text("price"))
            .ok_or_else(|| refuse(422, "bad_price", "Enter a price above zero."))?,
    };
    if !matches!(call.text("side"), "buy" | "sell") {
        return Err(refuse(422, "bad_side", "Choose buy or sell."));
    }
    let value = quantity * price;
    if value < 5.0 {
        return Err(refuse(422, "too_small", "An order starts at 5 USD."));
    }
    Ok((index, quantity, price, value))
}

fn preview(_: &mut State, call: &mut Call<'_>) -> Answer {
    let (index, _, price, value) = priced(call)?;
    let fee = value * FEE / 100.0;
    let buy = call.text("side") == "buy";
    let off = price / COINS[index].2 - 1.0;
    let mut warnings = Vec::new();
    if (buy && off > 0.05) || (!buy && off < -0.05) {
        warnings.push("Your price is more than 5% worse than the market.");
    }
    Ok(json!({
        "value": format!("{value:.2}"),
        "fee": format!("{fee:.2}"),
        "feeRate": FEE,
        "total": format!("{:.2}", if buy { value + fee } else { value - fee }),
        "warnings": warnings,
    }))
}

/// What the account holds: code and amount.
const HELD: [(&str, f64); 7] = [
    ("USD", 8_420.55),
    ("ALD", 6.4),
    ("EMB", 31.25),
    ("DUN", 2_600.0),
    ("CDR", 0.184),
    ("KLP", 410.0),
    ("PBL", 32.0),
];

fn balances(state: &mut State, _: &mut Call<'_>) -> Answer {
    let mut total = 0.0;
    let mut rows = Vec::new();
    for (code, held) in HELD {
        let index = COINS.iter().position(|coin| coin.0 == code);
        let (name, last) =
            index.map_or(("US dollar", 1.0), |index| (COINS[index].1, COINS[index].2));
        let gone: f64 = state
            .withdrawn
            .iter()
            .filter(|(asset, _)| asset == code)
            .map(|(_, amount)| amount)
            .sum();
        let locked: f64 = state
            .orders
            .iter()
            .filter(|order| order["status"] == "open")
            .filter_map(|order| {
                let number = |field: &str| order[field].as_str()?.parse::<f64>().ok();
                let sells = order["symbol"].as_str()?.strip_suffix("-USD") == Some(code);
                match order["side"].as_str()? {
                    "buy" if code == "USD" => Some(number("price")? * number("quantity")?),
                    "sell" if sells => number("quantity"),
                    _ => None,
                }
            })
            // An empty sum is minus zero.
            .sum::<f64>()
            + 0.0;
        let left = held - gone;
        total += left * last;
        rows.push(json!({
            "asset": code, "name": name,
            "free": format!("{:.6}", (left - locked).max(0.0)),
            "locked": format!("{locked:.6}"),
            "value": format!("{:.2}", left * last),
        }));
    }
    Ok(json!({ "total": format!("{total:.2}"), "balances": rows }))
}

fn keys(_: &mut State, _: &mut Call<'_>) -> Answer {
    Ok(
        json!({ "keys": [{ "id": "key_1", "label": "Tax report", "scope": ["read"], "created": NOW - 90 * DAY }] }),
    )
}

fn orders(state: &mut State, call: &mut Call<'_>) -> Answer {
    let open = match call.param("status") {
        Some("open") => true,
        Some("closed") => false,
        _ => return Err(refuse(400, "bad_status", "The status is open or closed.")),
    };
    let symbol = call.param("symbol");
    let rows: Vec<Value> = state
        .orders
        .iter()
        .filter(|order| (order["status"] == "open") == open)
        .filter(|order| symbol.is_none_or(|symbol| order["symbol"] == symbol))
        .cloned()
        .collect();
    let (rows, next) = cut(&rows, call, 12);
    Ok(json!({ "orders": rows, "next": next }))
}

fn place(state: &mut State, call: &mut Call<'_>) -> Answer {
    let (_, _, price, _) = priced(call)?;
    let id = state.next;
    state.next += 1;
    let filled = call.text("type") == "market";
    let order = json!({
        "id": format!("ord_{id}"), "symbol": call.text("symbol"), "side": call.text("side"),
        "type": call.text("type"), "price": money(price), "quantity": call.text("quantity"),
        "filled": if filled { call.text("quantity") } else { "0" },
        "status": if filled { "filled" } else { "open" }, "at": NOW,
    });
    state.orders.insert(0, order.clone());
    Ok(order)
}

fn cancel(state: &mut State, call: &mut Call<'_>) -> Answer {
    let id = call.path("id");
    let order = state
        .orders
        .iter_mut()
        .find(|order| order["id"] == id && order["status"] == "open")
        .ok_or_else(|| refuse(404, "unknown_order", "This order is no longer open."))?;
    order["status"] = json!("canceled");
    Ok(order.clone())
}

fn cancel_all(state: &mut State, call: &mut Call<'_>) -> Answer {
    let symbol = call.fields["symbol"].as_str();
    let mut count = 0;
    for order in &mut state.orders {
        if order["status"] == "open" && symbol.is_none_or(|symbol| order["symbol"] == symbol) {
            order["status"] = json!("canceled");
            count += 1;
        }
    }
    Ok(json!({ "canceled": count }))
}

fn withdraw(state: &mut State, call: &mut Call<'_>) -> Answer {
    let index = coin(call.text("asset"))?;
    if !networks_of(index)
        .iter()
        .any(|way| way["id"] == call.text("network"))
    {
        return Err(refuse(
            422,
            "unknown_network",
            "This coin does not use that network.",
        ));
    }
    if call.text("address").len() < 12 {
        return Err(refuse(422, "bad_address", "This address is too short."));
    }
    let amount = positive(call.text("amount"))
        .ok_or_else(|| refuse(422, "bad_amount", "Enter an amount above zero."))?;
    state
        .withdrawn
        .push((call.text("asset").to_owned(), amount));
    Ok(
        json!({ "id": format!("wd_{}", 300 + state.withdrawn.len()), "status": "pending", "asset": call.text("asset"), "amount": call.text("amount") }),
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::{
        http::Response,
        site::testkit::{self, body},
        truth,
    };

    fn call(
        state: &Mutex<State>,
        method: &str,
        target: &str,
        signed: bool,
        text: &str,
    ) -> Response {
        let mut headers = format!("Host: 127.0.0.1:{API}\r\n");
        if signed {
            headers += &Exchange::credentials(DEMO.0, "user", (method, target, text));
        }
        testkit::call::<Exchange>(state, method, target, None, &headers, text)
    }

    #[test]
    fn the_key_agrees_with_the_copy() {
        truth::check::<Exchange>(Exchange::KEY).unwrap_or_else(|problems| panic!("{problems:#?}"));
    }

    #[test]
    fn the_api_answers_on_its_own_origin_and_the_pages_may_read_it() {
        let state = Mutex::new(State::default());
        let page = "Host: 127.0.0.1:8210\r\nAccept: */*\r\n";
        let near = testkit::call::<Exchange>(&state, "GET", "/v1/markets", None, page, "");
        assert_eq!(near.status, 404);
        let asked = "Host: 127.0.0.1:8220\r\nOrigin: http://127.0.0.1:8210\r\n";
        let far = testkit::call::<Exchange>(&state, "GET", "/v1/markets", None, asked, "");
        assert_eq!(far.status, 200);
        let allows = |origin: &str| {
            let name = "access-control-allow-origin";
            far.headers
                .iter()
                .any(|(key, value)| *key == name && value == origin)
        };
        assert!(allows("http://127.0.0.1:8210"));
        let ask = format!(
            "{asked}Access-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: content-type,x-signature\r\n"
        );
        let before = testkit::call::<Exchange>(&state, "OPTIONS", "/v1/orders", None, &ask, "");
        assert_eq!(before.status, 204);
        let foreign = asked.replace("8210", "9999");
        let foreign = testkit::call::<Exchange>(&state, "GET", "/v1/markets", None, &foreign, "");
        assert!(foreign.headers.is_empty());
    }

    #[test]
    fn a_private_call_needs_a_fresh_signature_over_the_whole_call() {
        let state = Mutex::new(State::default());
        let target = "/v1/orders?status=open";
        assert_eq!(call(&state, "GET", target, false, "").status, 401);
        assert_eq!(call(&state, "GET", target, true, "").status, 200);
        // The signature of one call opens no other one.
        let other = Exchange::credentials(DEMO.0, "user", ("GET", "/v1/orders?status=closed", ""));
        let host = format!("Host: 127.0.0.1:{API}\r\n{other}");
        let moved = testkit::call::<Exchange>(&state, "GET", target, None, &host, "");
        assert_eq!(moved.status, 401);
        for stamp in [now() - WINDOW_MS - 1_000, i64::MIN, i64::MAX] {
            let old = format!(
                "Host: 127.0.0.1:{API}\r\nX-Access-Key: {ACCESS_KEY}\r\nX-Timestamp: {stamp}\r\nX-Signature: {}\r\n",
                sign(&format!("{stamp}GET{target}"))
            );
            let old = testkit::call::<Exchange>(&state, "GET", target, None, &old, "");
            assert_eq!(old.status, 401, "{stamp}");
        }
    }

    #[test]
    fn an_order_locks_money_until_it_is_canceled() {
        let state = Mutex::new(State::default());
        let free = || {
            let all = body(&call(&state, "GET", "/v1/account/balances", true, ""));
            all["balances"][0]["free"]
                .as_str()
                .and_then(|free| free.parse::<f64>().ok())
                .expect("a balance")
        };
        let before = free();
        let order =
            r#"{"symbol":"ALD-USD","side":"buy","type":"limit","quantity":"2","price":"100"}"#;
        let placed = call(&state, "POST", "/v1/orders", true, order);
        assert_eq!(
            (placed.status, body(&placed)["status"].as_str()),
            (201, Some("open"))
        );
        assert!((before - free() - 200.0).abs() < 0.01);
        let id = body(&placed)["id"].as_str().expect("an id").to_owned();
        assert_eq!(
            call(&state, "DELETE", &format!("/v1/orders/{id}"), true, "").status,
            200
        );
        assert!((before - free()).abs() < 0.01);
        assert_eq!(
            call(&state, "DELETE", &format!("/v1/orders/{id}"), true, "").status,
            404
        );
    }

    #[test]
    fn older_bars_end_where_the_newer_ones_start_and_run_out() {
        let state = Mutex::new(State::default());
        let bars = |more: &str| {
            let target = format!("/v1/klines?symbol=ALD-USD&interval=1h&limit=500{more}");
            body(&call(&state, "GET", &target, false, ""))["klines"]
                .as_array()
                .cloned()
                .expect("bars")
        };
        let newest = bars("");
        assert_eq!(newest.last().expect("a bar")[0], NOW - HOUR);
        let first = newest[0][0].as_i64().expect("a time");
        let older = bars(&format!("&endTime={first}"));
        assert_eq!(older.last().expect("a bar")[0], first - HOUR);
        assert_eq!(older.len(), 400);
        assert!(bars(&format!("&endTime={}", older[0][0])).is_empty());
    }

    #[test]
    fn the_socket_sends_a_topic_only_while_it_is_subscribed() {
        let (mut state, mut memory) = (State::default(), json!({}));
        assert!(stream(&mut state, &mut memory, None).is_empty());
        let ask = r#"{"op":"subscribe","args":["book:ALD-USD"]}"#;
        assert!(stream(&mut state, &mut memory, Some(ask))[0].contains("subscribed"));
        let sent = stream(&mut state, &mut memory, None);
        assert!(sent[0].contains("book:ALD-USD"), "{sent:?}");
        stream(
            &mut state,
            &mut memory,
            Some(&ask.replace("subscribe", "unsubscribe")),
        );
        assert!(stream(&mut state, &mut memory, None).is_empty());
    }
}
