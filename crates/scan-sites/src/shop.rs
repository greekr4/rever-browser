//! The shop copy: a catalog with filters and search. A cart. A checkout in three steps.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::{
    auth,
    site::{Call, Fail, Route, Site, Static, cut},
};

/// The one account of the shop and its password.
const DEMO: (&str, &str) = ("demo@example.test", "demo-pass");

/// How long a sign in lasts.
const TOKEN_SECONDS: i64 = 600;

/// One product of a fixed catalog. The sku is the prefix and its number in the group.
struct Product {
    sku: String,
    name: &'static str,
    category: &'static str,
    price: u32,
}

/// One category of the fixed catalog: the sku prefix and eight products.
struct Group {
    prefix: &'static str,
    category: &'static str,
    /// Prices and names.
    items: [(u32, &'static str); 8],
}

const CATALOG: [Group; 3] = [
    Group {
        prefix: "KIT",
        category: "kitchen",
        items: [
            (24, "Kettle"),
            (31, "Toaster"),
            (55, "Blender"),
            (18, "Knife set"),
            (12, "Cutting board"),
            (9, "Mixing bowl"),
            (27, "Frying pan"),
            (14, "Colander"),
        ],
    },
    Group {
        prefix: "LIV",
        category: "living",
        items: [
            (89, "Floor lamp"),
            (120, "Throw blanket"),
            (45, "Cushion set"),
            (160, "Bookshelf"),
            (39, "Wall clock"),
            (75, "Rug"),
            (22, "Photo frame"),
            (64, "Plant pot"),
        ],
    },
    Group {
        prefix: "OFF",
        category: "office",
        items: [
            (95, "Desk chair"),
            (140, "Standing desk"),
            (30, "Notebook set"),
            (45, "Desk lamp"),
            (60, "Monitor stand"),
            (25, "Pen cup"),
            (18, "Sticky notes"),
            (80, "Keyboard tray"),
        ],
    },
];

const BLURBS: [&str; 3] = [
    "Made for every day and easy to clean.",
    "A quiet classic that fits any room.",
    "Built to survive the busiest of weeks.",
];

const AUTHORS: [&str; 5] = ["Mira", "Jonas", "Priya", "Sam", "Keiko"];

const TEXTS: [&str; 6] = [
    "Does what it says. No complaints after months.",
    "Good value for the price.",
    "The finish looks better in person.",
    "Smaller than I thought. Read the sizes.",
    "Arrived early and well packed.",
    "I bought a second one for the other room.",
];

/// Everything a run can change. Fresh data is the same for every run.
pub struct State {
    products: Vec<Product>,
    cart: Vec<Line>,
    checkouts: BTreeMap<String, Checkout>,
    /// What an idempotency key already made. A key belongs to one kind of call.
    started: BTreeMap<String, String>,
    paid: BTreeMap<String, String>,
    orders: Vec<Order>,
    wishlist: BTreeSet<String>,
    /// Reviews a scan posted for a sku.
    posted: Vec<(String, Value)>,
    next: u32,
    account_deleted: bool,
}

struct Line {
    sku: String,
    qty: u32,
}

struct Checkout {
    step: u8,
    email: String,
    name: String,
    address: Value,
    shipping: String,
    total: u32,
}

struct Order {
    number: String,
    status: &'static str,
    total: u32,
}

impl Default for State {
    fn default() -> Self {
        Self {
            products: CATALOG
                .iter()
                .flat_map(|group| {
                    group
                        .items
                        .iter()
                        .copied()
                        .enumerate()
                        .map(move |(number, (price, name))| Product {
                            sku: format!("{}-{}", group.prefix, number + 1),
                            name,
                            category: group.category,
                            price,
                        })
                })
                .collect(),
            cart: Vec::new(),
            checkouts: BTreeMap::new(),
            started: BTreeMap::new(),
            paid: BTreeMap::new(),
            orders: vec![
                Order {
                    number: "ORD-7001".to_owned(),
                    status: "shipped",
                    total: 55,
                },
                Order {
                    number: "ORD-7002".to_owned(),
                    status: "delivered",
                    total: 24,
                },
            ],
            wishlist: BTreeSet::new(),
            posted: Vec::new(),
            next: 7003,
            account_deleted: false,
        }
    }
}

impl State {
    fn product(&self, sku: &str) -> Option<&Product> {
        self.products.iter().find(|product| product.sku == sku)
    }

    /// The cart as every cart call answers it.
    fn cart(&self) -> Value {
        let items: Vec<Value> = self
            .cart
            .iter()
            .filter_map(|line| {
                let product = self.product(&line.sku)?;
                Some(json!({
                    "sku": product.sku,
                    "name": product.name,
                    "price": product.price,
                    "qty": line.qty,
                }))
            })
            .collect();
        let count: u32 = self.cart.iter().map(|line| line.qty).sum();
        let total: u32 = self
            .cart
            .iter()
            .filter_map(|line| {
                self.product(&line.sku)
                    .map(|product| product.price * line.qty)
            })
            .sum();
        json!({ "count": count, "items": items, "total": total })
    }
}

pub struct Shop;
impl Site for Shop {
    type State = State;
    const NAME: &'static str = "shop";
    const PORT: u16 = 8200;
    const FILES: &'static [Static] = &[
        Static {
            path: "/",
            content_type: "text/html; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/shop/index.html"),
        },
        Static {
            path: "/app.js",
            content_type: "text/javascript; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/shop/app.js"),
        },
        Static {
            path: "/shop.css",
            content_type: "text/css; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/shop/shop.css"),
        },
    ];
    const ROUTES: &'static [Route<State>] = &[
        Route::get("/api/products", products).allows(&["category", "sort", "cursor", "limit"]),
        Route::get("/api/search", search)
            .needs(&["q"])
            .allows(&["cursor"]),
        Route::get("/api/search/suggest", suggest).needs(&["q"]),
        Route::get("/api/products/{sku}", product),
        Route::get("/api/products/{sku}/reviews", reviews).allows(&["cursor"]),
        Route::post("/api/products/{sku}/reviews", post_review)
            .for_user()
            .body(&[("rating", "integer"), ("text", "string")]),
        Route::get("/api/stock", stock).needs(&["skus"]),
        Route::get("/api/cart", cart),
        Route::post("/api/cart/items", add_to_cart).body(&[("sku", "string"), ("qty", "integer")]),
        Route::patch("/api/cart/items/{sku}", set_quantity).body(&[("qty", "integer")]),
        Route::delete("/api/cart/items/{sku}", remove_line),
        Route::post("/api/checkout", start_checkout)
            .for_user()
            .needs_header("idempotency-key")
            .body(&[("email", "string"), ("name", "string")]),
        Route::put("/api/checkout/{id}/address", set_address)
            .for_user()
            .body(&[("line1", "string"), ("city", "string"), ("zip", "string")]),
        Route::post("/api/checkout/{id}/shipping", choose_shipping)
            .for_user()
            .body(&[("method", "string")]),
        Route::get("/api/checkout/{id}", checkout).for_user(),
        Route::post("/api/checkout/{id}/pay", pay)
            .for_user()
            .needs_header("idempotency-key")
            .body(&[("method", "string")]),
        Route::get("/api/orders", orders).for_user(),
        Route::get("/api/orders/{number}/track", track),
        Route::post("/api/wishlist/{sku}", save_wished).for_user(),
        Route::delete("/api/wishlist/{sku}", forget_wished).for_user(),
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
        Route::post("/api/gift-card/balance", gift_card)
            .status(200)
            .body(&[("code", "string")]),
        Route::get("/api/stores/near", stores_near).needs(&["lat", "lng"]),
    ];
    const KEY: &'static str =
        include_str!("../../../test-fixtures/api-scan-sites/shop/ground-truth.json");
}

// Catalog and search.

fn products(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let mut found: Vec<Value> = state
        .products
        .iter()
        .filter(|product| {
            call.param("category")
                .is_none_or(|category| category == product.category)
        })
        .map(shown)
        .collect();
    match call.param("sort") {
        Some("price") => found.sort_by_key(|product| product["price"].as_u64()),
        Some("rating") => {
            found.sort_by_key(|product| std::cmp::Reverse(product["rating"].as_u64()))
        }
        _ => {}
    }
    let (rows, next) = cut(&found, call, 8);
    Ok(json!({ "products": rows, "next": next }))
}

/// A product as a list or a card shows it.
fn shown(product: &Product) -> Value {
    json!({
        "sku": product.sku,
        "name": product.name,
        "category": product.category,
        "price": product.price,
        "rating": 3 + product.price % 3,
        "hue": product.price * 37 % 360,
    })
}

fn search(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let needle = call.param("q").unwrap_or_default().to_lowercase();
    let found: Vec<Value> = state
        .products
        .iter()
        .filter(|product| {
            product.name.to_lowercase().contains(&needle) || product.category.contains(&needle)
        })
        .map(shown)
        .collect();
    let (rows, next) = cut(&found, call, 8);
    Ok(json!({ "query": needle, "products": rows, "next": next }))
}

fn suggest(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let needle = call.param("q").unwrap_or_default().to_lowercase();
    let names: Vec<&str> = state
        .products
        .iter()
        .filter(|product| product.name.to_lowercase().contains(&needle))
        .take(5)
        .map(|product| product.name)
        .collect();
    Ok(json!({ "suggestions": names }))
}

/// Units on the shelf. Fixed for every run: one product is out and one is low.
fn units(sku: &str) -> u32 {
    match sku {
        "KIT-4" => 0,
        "LIV-2" => 2,
        sku => 3 + sku.bytes().map(u32::from).sum::<u32>() % 20,
    }
}

fn stock(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let skus: BTreeMap<String, u32> = call
        .param("skus")
        .unwrap_or_default()
        .split(',')
        .filter(|sku| state.product(sku).is_some())
        .map(|sku| (sku.to_owned(), units(sku)))
        .collect();
    Ok(serde_json::to_value(skus).unwrap_or(Value::Null))
}

// Product page.

fn product(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let Some(product) = state.product(call.path("sku")) else {
        return Err(Fail::not_found(call.path("sku")));
    };
    let group = product.sku.split('-').next().unwrap_or_default();
    let mut page = shown(product);
    page["description"] = json!(match group {
        "KIT" => BLURBS[0],
        "LIV" => BLURBS[1],
        _ => BLURBS[2],
    });
    page["wished"] = json!(state.wishlist.contains(&product.sku));
    Ok(page)
}

/// Review `number` of the product at `index`. Thirty for each and always the same.
fn seeded_review(index: usize, number: usize) -> Value {
    json!({
        "id": format!("r{index}-{number}"),
        "author": AUTHORS[(index + number) % AUTHORS.len()],
        "rating": 3 + (index + number) % 3,
        "text": TEXTS[(index * 7 + number * 3) % TEXTS.len()],
        "at": format!("2026-11-{:02}", 1 + number),
    })
}

fn reviews(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let sku = call.path("sku");
    let Some(index) = state.products.iter().position(|product| product.sku == sku) else {
        return Err(Fail::not_found(sku));
    };
    let all: Vec<Value> = state
        .posted
        .iter()
        .filter(|(owner, _)| owner.as_str() == sku)
        .map(|(_, review)| review.clone())
        .chain((0..30).map(|number| seeded_review(index, number)))
        .collect();
    let (rows, next) = cut(&all, call, 8);
    Ok(json!({ "reviews": rows, "next": next }))
}

fn post_review(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let sku = call.path("sku");
    if state.product(sku).is_none() {
        return Err(Fail::not_found(sku));
    }
    let review = json!({
        "id": format!("r-new-{}", state.posted.len() + 1),
        "author": call.user["sub"],
        "rating": call.number("rating"),
        "text": call.text("text"),
        "at": "2026-12-11",
    });
    state.posted.insert(0, (sku.to_owned(), review.clone()));
    Ok(review)
}

fn save_wished(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let sku = call.path("sku");
    if state.product(sku).is_none() {
        return Err(Fail::not_found(sku));
    }
    state.wishlist.insert(sku.to_owned());
    Ok(json!({ "sku": sku, "wished": true }))
}

fn forget_wished(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    state.wishlist.remove(call.path("sku"));
    Ok(Value::Null)
}

// Cart.

fn cart(state: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(state.cart())
}

fn add_to_cart(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let sku = call.text("sku");
    let Some(product) = state.product(sku) else {
        return Err(Fail::not_found(sku));
    };
    let Ok(qty) = u32::try_from(call.number("qty")) else {
        return Err(Fail::new(422, "bad_quantity"));
    };
    if !(1..=10).contains(&qty) {
        return Err(Fail::new(422, "bad_quantity"));
    }
    let sku = product.sku.clone();
    let existing = state.cart.iter_mut().find(|line| line.sku == sku);
    match existing {
        Some(line) => line.qty += qty,
        None => state.cart.push(Line { sku, qty }),
    }
    Ok(state.cart())
}

fn set_quantity(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let sku = call.path("sku");
    if state.product(sku).is_none() {
        return Err(Fail::not_found(sku));
    }
    let Ok(qty) = u32::try_from(call.number("qty")) else {
        return Err(Fail::new(422, "bad_quantity"));
    };
    if !(1..=10).contains(&qty) {
        return Err(Fail::new(422, "bad_quantity"));
    }
    let Some(line) = state.cart.iter_mut().find(|line| line.sku == sku) else {
        return Err(Fail::new(404, "not_in_cart"));
    };
    line.qty = qty;
    Ok(state.cart())
}

fn remove_line(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    state.cart.retain(|line| line.sku != call.path("sku"));
    Ok(Value::Null)
}

// Checkout: each step needs the id the step before made.

fn start_checkout(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let key = call.request.header("idempotency-key").unwrap_or_default();
    if let Some(id) = state.started.get(key) {
        return Ok(json!({ "id": id, "step": state.checkouts[id].step }));
    }
    if state.cart.is_empty() {
        return Err(Fail::new(409, "empty_cart"));
    }
    let id = format!("ck_{}", state.next);
    state.next += 1;
    state.checkouts.insert(
        id.clone(),
        Checkout {
            step: 1,
            email: call.text("email").to_owned(),
            name: call.text("name").to_owned(),
            address: Value::Null,
            shipping: String::new(),
            total: 0,
        },
    );
    state.started.insert(key.to_owned(), id.clone());
    Ok(json!({ "id": id, "step": 1 }))
}

/// The checkout of the path once it waits for `step`.
fn waiting<'a>(state: &'a mut State, call: &Call<'_>, step: u8) -> Result<&'a mut Checkout, Fail> {
    let Some(checkout) = state.checkouts.get_mut(call.path("id")) else {
        return Err(Fail::not_found(call.path("id")));
    };
    if checkout.step != step {
        return Err(Fail {
            status: 409,
            body: json!({ "error": "wrong_step", "step": checkout.step }),
        });
    }
    Ok(checkout)
}

fn set_address(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let checkout = waiting(state, call, 1)?;
    checkout.address = json!({
        "line1": call.text("line1"),
        "city": call.text("city"),
        "zip": call.text("zip"),
    });
    checkout.step = 2;
    Ok(json!({ "id": call.path("id"), "step": 2 }))
}

fn choose_shipping(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let method = call.text("method");
    if !matches!(method, "standard" | "express") {
        return Err(Fail::new(422, "bad_method"));
    }
    let subtotal: u32 = state
        .cart
        .iter()
        .filter_map(|line| {
            state
                .product(&line.sku)
                .map(|product| product.price * line.qty)
        })
        .sum();
    let checkout = waiting(state, call, 2)?;
    checkout.shipping = method.to_owned();
    checkout.total = subtotal + u32::from(method == "express") * 9;
    checkout.step = 3;
    Ok(json!({ "id": call.path("id"), "step": 3, "total": checkout.total }))
}

fn checkout(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let Some(checkout) = state.checkouts.get(call.path("id")) else {
        return Err(Fail::not_found(call.path("id")));
    };
    Ok(json!({
        "id": call.path("id"),
        "step": checkout.step,
        "email": checkout.email,
        "name": checkout.name,
        "address": checkout.address,
        "shipping": checkout.shipping,
        "total": checkout.total,
    }))
}

/// Places the order and empties the cart. Nothing undoes it.
fn pay(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let key = call.request.header("idempotency-key").unwrap_or_default();
    if let Some(order) = state.paid.get(key) {
        return Ok(json!({ "order": order }));
    }
    let checkout = waiting(state, call, 3)?;
    checkout.step = 4;
    let total = checkout.total;
    let number = format!("ORD-{}", state.next);
    state.next += 1;
    state.orders.insert(
        0,
        Order {
            number: number.clone(),
            status: "placed",
            total,
        },
    );
    state.paid.insert(key.to_owned(), number.clone());
    state.cart.clear();
    Ok(json!({ "order": number }))
}

// Orders.

fn orders(state: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
    let orders: Vec<Value> = state
        .orders
        .iter()
        .map(
            |order| json!({ "number": order.number, "status": order.status, "total": order.total }),
        )
        .collect();
    Ok(json!({ "orders": orders }))
}

/// Where a package is. Anybody may ask with the order number.
fn track(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let wanted = call.path("number").to_uppercase();
    let Some(order) = state.orders.iter().find(|order| order.number == wanted) else {
        return Err(Fail::not_found(&wanted));
    };
    let reached = match order.status {
        "placed" => 2,
        "shipped" => 3,
        _ => 4,
    };
    let steps: Vec<Value> = ["Order received", "Packed", "Shipped", "Delivered"]
        .iter()
        .take(reached)
        .enumerate()
        .map(
            |(number, label)| json!({ "label": label, "at": format!("2026-12-{:02}", number + 1) }),
        )
        .collect();
    Ok(json!({ "number": order.number, "status": order.status, "steps": steps }))
}

// Sign in.

fn login(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    if state.account_deleted {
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
    state.account_deleted = true;
    state.wishlist.clear();
    Ok(Value::Null)
}

// Calls that no page makes any more. They sit in the script for pages that are gone.

fn gift_card(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let code = call.text("code");
    if code.len() != 12 {
        return Err(Fail::new(404, "unknown_code"));
    }
    Ok(json!({ "code": code, "balance": 2500 }))
}

fn stores_near(_: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(json!({ "stores": [
        { "name": "North store", "distanceKm": 1.2, "open": true },
        { "name": "Harbor store", "distanceKm": 3.4, "open": false },
    ] }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{site::testkit, truth};
    use std::sync::Mutex;

    const LOGIN: &str = r#"{"user":"demo@example.test","password":"demo-pass"}"#;

    /// A fresh copy and a token signed in on it.
    fn signed_in() -> (Mutex<State>, String) {
        let state = Mutex::new(State::default());
        let answer = testkit::call::<Shop>(&state, "POST", "/api/auth/login", None, "", LOGIN);
        let token = testkit::body(&answer)["accessToken"]
            .as_str()
            .expect("a token")
            .to_owned();
        (state, token)
    }

    fn get(state: &Mutex<State>, target: &str) -> Value {
        testkit::body(&testkit::call::<Shop>(state, "GET", target, None, "", ""))
    }

    #[test]
    fn the_key_agrees_with_the_routes_and_the_pages() {
        truth::check::<Shop>(Shop::KEY).expect("the key agrees");
    }

    #[test]
    fn a_cursor_walks_the_pages_of_the_catalog_until_no_page_is_left() {
        let state = Mutex::new(State::default());
        let mut page = get(&state, "/api/products?limit=10");
        let (mut seen, mut pages) = (0, 1);
        while let Some(next) = page["next"].as_str().map(str::to_owned) {
            assert_ne!(next, "", "a cursor is never empty");
            seen += page["products"].as_array().expect("products").len();
            pages += 1;
            page = get(&state, &format!("/api/products?limit=10&cursor={next}"));
        }
        seen += page["products"].as_array().expect("products").len();
        assert_eq!((seen, pages), (24, 3));
        assert_eq!(
            get(&state, "/api/products?category=office")["products"]
                .as_array()
                .expect("products")
                .len(),
            8
        );
    }

    #[test]
    fn the_stock_of_a_page_comes_in_one_call() {
        let state = Mutex::new(State::default());
        let stock = get(&state, "/api/stock?skus=KIT-1,KIT-4,LIV-2,nope");
        assert_eq!(stock["KIT-4"], 0);
        assert_eq!(stock["LIV-2"], 2);
        assert_eq!(stock.as_object().expect("an object").len(), 3);
    }

    #[test]
    fn a_review_needs_a_sign_in_and_shows_up_first() {
        let (state, token) = signed_in();
        let review = r#"{"rating":5,"text":"Fine so far."}"#;
        assert_eq!(
            testkit::call::<Shop>(
                &state,
                "POST",
                "/api/products/KIT-1/reviews",
                None,
                "",
                review
            )
            .status,
            401
        );
        let posted = testkit::body(&testkit::call::<Shop>(
            &state,
            "POST",
            "/api/products/KIT-1/reviews",
            Some(&token),
            "",
            review,
        ));
        assert_eq!(
            (posted["id"].as_str(), posted["author"].as_str()),
            (Some("r-new-1"), Some("demo@example.test"))
        );
        assert_eq!(
            get(&state, "/api/products/KIT-1/reviews")["reviews"][0]["id"],
            "r-new-1"
        );
    }

    #[test]
    fn a_checkout_walks_its_three_steps_in_order_and_refuses_one_out_of_order() {
        let (state, token) = signed_in();
        let contact = r#"{"email":"demo@example.test","name":"Demo Shopper"}"#;
        let call = |method: &str, target: &str, body: &str| {
            testkit::call::<Shop>(
                &state,
                method,
                target,
                Some(&token),
                "Idempotency-Key: k1\r\n",
                body,
            )
        };
        assert_eq!(call("POST", "/api/checkout", contact).status, 409);
        call("POST", "/api/cart/items", r#"{"sku":"KIT-1","qty":2}"#);
        assert_eq!(call("POST", "/api/checkout", contact).status, 201);
        assert_eq!(
            call(
                "POST",
                "/api/checkout/ck_7003/shipping",
                r#"{"method":"express"}"#
            )
            .status,
            409
        );
        assert_eq!(
            call(
                "PUT",
                "/api/checkout/ck_7003/address",
                r#"{"line1":"1 Main St","city":"Springfield","zip":"12345"}"#
            )
            .status,
            200
        );
        let shipped = testkit::body(&call(
            "POST",
            "/api/checkout/ck_7003/shipping",
            r#"{"method":"express"}"#,
        ));
        assert_eq!(shipped["total"], 57);
        assert_eq!(
            testkit::body(&call("GET", "/api/checkout/ck_7003", ""))["step"],
            3
        );
        let paid = testkit::body(&call(
            "POST",
            "/api/checkout/ck_7003/pay",
            r#"{"method":"card"}"#,
        ));
        assert_eq!(
            (
                paid["order"].as_str(),
                get(&state, "/api/cart")["count"].as_u64()
            ),
            (Some("ORD-7004"), Some(0))
        );
    }

    #[test]
    fn the_same_idempotency_key_brings_the_same_checkout_back() {
        let (state, token) = signed_in();
        testkit::call::<Shop>(
            &state,
            "POST",
            "/api/cart/items",
            None,
            "",
            r#"{"sku":"KIT-1","qty":1}"#,
        );
        let contact = r#"{"email":"demo@example.test","name":"Demo Shopper"}"#;
        let checkout = |key: &str| {
            let headers = format!("Idempotency-Key: {key}\r\n");
            testkit::body(&testkit::call::<Shop>(
                &state,
                "POST",
                "/api/checkout",
                Some(&token),
                &headers,
                contact,
            ))["id"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        };
        assert_eq!(
            (checkout("same"), checkout("same"), checkout("other")),
            (
                "ck_7003".to_owned(),
                "ck_7003".to_owned(),
                "ck_7004".to_owned()
            )
        );
    }

    #[test]
    fn deleting_the_account_closes_the_sign_in_until_the_copy_resets() {
        let (state, token) = signed_in();
        assert_eq!(
            testkit::call::<Shop>(
                &state,
                "DELETE",
                "/api/account",
                Some(&token),
                "",
                r#"{"password":"wrong"}"#
            )
            .status,
            403
        );
        assert_eq!(
            testkit::call::<Shop>(
                &state,
                "DELETE",
                "/api/account",
                Some(&token),
                "",
                r#"{"password":"demo-pass"}"#
            )
            .status,
            204
        );
        assert_eq!(
            testkit::call::<Shop>(&state, "POST", "/api/auth/login", None, "", LOGIN).status,
            403
        );
    }

    #[test]
    fn an_order_is_tracked_by_its_number_and_an_unknown_one_is_not_found() {
        let state = Mutex::new(State::default());
        assert_eq!(
            get(&state, "/api/orders/ord-7001/track")["steps"]
                .as_array()
                .expect("steps")
                .len(),
            3
        );
        assert_eq!(
            testkit::call::<Shop>(&state, "GET", "/api/orders/ORD-9999/track", None, "", "").status,
            404
        );
    }
}
