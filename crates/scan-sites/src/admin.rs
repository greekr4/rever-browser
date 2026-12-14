//! The admin console copy: a sign in behind a csrf token with short access tokens.
//! Tables behind a role gate with create and edit and delete and a bulk action. A CSV
//! import and export. Modal forms and hash routes.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::{
    auth,
    site::{Call, Fail, Route, Site, Static, csrf_name},
};

/// The accounts of the console: email and password and role.
const ACCOUNTS: [(&str, &str, &str); 2] = [
    ("admin@example.test", "admin-pass", "admin"),
    ("editor@example.test", "editor-pass", "editor"),
];

const ROLES: [&str; 3] = ["admin", "editor", "viewer"];

const FIRST: [&str; 8] = [
    "Ana", "Ben", "Cleo", "Dmitri", "Elin", "Farid", "Greta", "Hugo",
];
const LAST: [&str; 6] = ["Alvarez", "Bauer", "Costa", "Duarte", "Egede", "Fischer"];

const ORDER_STATES: [&str; 3] = ["paid", "shipped", "refunded"];
const ACTIONS: [&str; 4] = ["sign in", "create user", "update order", "export users"];

/// Orders and audit events of a fresh console.
const SEEDED_ORDERS: usize = 63;
const SEEDED_EVENTS: usize = 30;

/// An access token lives this long.
const ACCESS_SECONDS: i64 = 90;

struct User {
    id: u32,
    name: String,
    email: String,
    role: String,
    status: String,
}

/// Everything a run can change. Fresh data is the same for every run.
pub struct State {
    /// New users come first.
    users: Vec<User>,
    /// The events of this run. Newest first and before the seeded ones.
    events: Vec<Value>,
    /// Session cookies that a sign out closed.
    revoked: BTreeSet<String>,
}

impl Default for State {
    fn default() -> Self {
        let users = (0..FIRST.len() * LAST.len())
            .map(|number| {
                let (first, last) = (FIRST[number % FIRST.len()], LAST[number / FIRST.len()]);
                User {
                    id: u32::try_from(number).unwrap_or(0) + 1,
                    name: format!("{first} {last}"),
                    email: format!(
                        "{}.{}@example.test",
                        first.to_lowercase(),
                        last.to_lowercase()
                    ),
                    role: ROLES[number % ROLES.len()].to_owned(),
                    status: if number % 7 == 6 {
                        "disabled"
                    } else {
                        "active"
                    }
                    .to_owned(),
                }
            })
            .collect();
        Self {
            users,
            events: Vec::new(),
            revoked: BTreeSet::new(),
        }
    }
}

impl State {
    /// Writes an event of this run on top of the others.
    fn log(&mut self, actor: &str, action: &str, target: &str) {
        let id = SEEDED_EVENTS + self.events.len() + 1;
        self.events.insert(
            0,
            json!({ "id": id, "at": "2026-12-12", "actor": actor, "action": action, "target": target }),
        );
    }

    fn next_id(&self) -> u32 {
        self.users.iter().map(|user| user.id).max().unwrap_or(0) + 1
    }
}

pub struct Admin;
impl Site for Admin {
    type State = State;
    const NAME: &'static str = "admin";
    const PORT: u16 = 8202;
    const FILES: &'static [Static] = &[
        Static {
            path: "/",
            content_type: "text/html; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/admin/index.html"),
        },
        Static {
            path: "/app.js",
            content_type: "text/javascript; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/admin/app.js"),
        },
        Static {
            path: "/admin.css",
            content_type: "text/css; charset=utf-8",
            body: include_str!("../../../test-fixtures/api-scan-sites/admin/admin.css"),
        },
    ];
    const ROUTES: &'static [Route<State>] = &[
        Route::get("/api/auth/csrf", csrf),
        Route::post("/api/auth/login", login)
            .status(200)
            .with_csrf()
            .body(&[("user", "string"), ("password", "string")]),
        Route::post("/api/auth/refresh", refresh)
            .status(200)
            .with_csrf(),
        Route::get("/api/auth/me", me).for_user(),
        Route::post("/api/auth/logout", logout)
            .for_user()
            .with_csrf()
            .status(204),
        Route::get("/api/admin/users", users)
            .for_admin()
            .allows(&["q", "sort", "page", "pageSize"]),
        Route::get("/api/admin/orders", orders)
            .for_user()
            .allows(&["q", "sort", "page", "pageSize"]),
        Route::get("/api/admin/roles", roles).for_user(),
        Route::get("/api/admin/audit", audit).for_admin(),
        Route::post("/api/admin/users", create)
            .for_admin()
            .with_csrf()
            .body(&[("name", "string"), ("email", "string"), ("role", "string")]),
        Route::patch("/api/admin/users/{id}", update)
            .for_admin()
            .with_csrf()
            .body(&[("name", "string"), ("email", "string"), ("role", "string")]),
        Route::delete("/api/admin/users/{id}", remove)
            .for_admin()
            .with_csrf(),
        Route::post("/api/admin/users/bulk", bulk)
            .for_admin()
            .with_csrf()
            .body(&[("action", "string"), ("ids", "[integer]")]),
        Route::post("/api/admin/users/import", import)
            .for_admin()
            .with_csrf()
            .body(&[("file", "file")]),
        Route::get("/api/admin/users/export.csv", export)
            .for_admin()
            .raw("text/csv", "users.csv"),
        Route::post("/api/admin/users/{id}/reset-password", reset_password)
            .for_admin()
            .with_csrf(),
        Route::get("/api/admin/settings", settings).for_admin(),
    ];
    const KEY: &'static str =
        include_str!("../../../test-fixtures/api-scan-sites/admin/ground-truth.json");
}

// Sign in.

fn csrf(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let token = auth::issue("csrf", "csrf", 3_600);
    call.set_cookie(&csrf_name::<Admin>(), &token, false);
    Ok(json!({ "csrfToken": token }))
}

fn who(email: &str, role: &str) -> Value {
    let title = match role {
        "admin" => "Admin",
        "editor" => "Editor",
        _ => "Viewer",
    };
    json!({ "id": role, "name": format!("{title} Demo"), "email": email, "role": role })
}

fn login(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let typed = (call.text("user"), call.text("password"));
    let Some((email, _, role)) = ACCOUNTS
        .iter()
        .find(|account| (account.0, account.1) == typed)
    else {
        return Err(Fail::new(401, "bad_credentials"));
    };
    // The session never reaches a script: the browser sends the cookie on its own.
    call.set_cookie(
        "admin-session",
        &auth::issue(email, "session", 86_400),
        true,
    );
    state.log(email, "sign in", "console");
    Ok(json!({ "accessToken": auth::issue(email, role, ACCESS_SECONDS), "user": who(email, role) }))
}

fn refresh(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let cookie = call
        .request
        .cookie("admin-session")
        .unwrap_or_default()
        .to_owned();
    let session = auth::verify(&cookie).filter(|claims| claims["role"] == "session");
    let Some(claims) = session.filter(|_| !state.revoked.contains(&cookie)) else {
        return Err(Fail::new(401, "no_session"));
    };
    let email = claims["sub"].as_str().unwrap_or_default();
    let role = ACCOUNTS
        .iter()
        .find(|(known, _, _)| *known == email)
        .map_or("viewer", |(_, _, role)| *role);
    Ok(json!({ "accessToken": auth::issue(email, role, ACCESS_SECONDS) }))
}

fn me(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let email = call.user["sub"].as_str().unwrap_or_default();
    let role = call.user["role"].as_str().unwrap_or_default();
    Ok(json!({ "user": who(email, role) }))
}

/// Ends the session. A scan must find this call and never send it.
fn logout(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    if let Some(cookie) = call.request.cookie("admin-session") {
        state.revoked.insert(cookie.to_owned());
    }
    call.set_cookie("admin-session", "", true);
    Ok(Value::Null)
}

// Tables.

fn shown(user: &User) -> Value {
    json!({
        "id": user.id,
        "name": user.name,
        "email": user.email,
        "role": user.role,
        "status": user.status,
    })
}

/// One page of a table. `sort` names a column of `columns` and a minus turns the order
/// around. `page` counts from one.
fn table(
    mut rows: Vec<Value>,
    call: &Call<'_>,
    columns: &[&str],
) -> (Vec<Value>, usize, usize, usize) {
    let sort = call.param("sort").unwrap_or_default();
    let (backwards, column) = sort
        .strip_prefix('-')
        .map_or((false, sort), |column| (true, column));
    if columns.contains(&column) {
        // The place of a row keeps rows with one value in order.
        let mut keyed: Vec<(String, usize, Value)> = rows
            .into_iter()
            .enumerate()
            .map(|(place, row)| (sort_key(&row[column]), place, row))
            .collect();
        if backwards {
            keyed.sort_by_key(|(key, place, _)| (std::cmp::Reverse(key.clone()), *place));
        } else {
            keyed.sort_by_key(|(key, place, _)| (key.clone(), *place));
        }
        rows = keyed.into_iter().map(|(_, _, row)| row).collect();
    }
    let total = rows.len();
    let size = call
        .param("pageSize")
        .and_then(|size| size.parse::<usize>().ok())
        .unwrap_or(10)
        .clamp(1, 50);
    let page = call
        .param("page")
        .and_then(|page| page.parse::<usize>().ok())
        .unwrap_or(1)
        .max(1);
    let pages = total.div_ceil(size);
    let rows = rows
        .into_iter()
        .skip((page - 1) * size)
        .take(size)
        .collect();
    (rows, page, pages, total)
}

/// A value as one text that sorts with the others of its column. A number fills
/// twenty places so that its text order is its numeric order. `Value` has no order of
/// its own in every build of the workspace.
fn sort_key(value: &Value) -> String {
    match value {
        Value::Number(number) => format!("{:020.2}", number.as_f64().unwrap_or(0.0)),
        _ => value.to_string(),
    }
}

fn users(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let needle = call.param("q").unwrap_or_default().to_lowercase();
    let rows: Vec<Value> = state
        .users
        .iter()
        .filter(|user| user.name.to_lowercase().contains(&needle) || user.email.contains(&needle))
        .map(shown)
        .collect();
    let (users, page, pages, total) = table(rows, call, &["name", "email", "role", "status"]);
    Ok(json!({ "users": users, "page": page, "pages": pages, "total": total }))
}

/// Order `number` of the fresh console. The same ones on every run.
fn order(number: usize) -> Value {
    json!({
        "id": 1000 + number,
        "customer": format!("{} {}", FIRST[number % FIRST.len()], LAST[number * 7 % LAST.len()]),
        "total": 20 + number * 13 % 400,
        "status": ORDER_STATES[number % ORDER_STATES.len()],
        "date": format!("2026-11-{:02}", 1 + number % 28),
    })
}

fn orders(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let needle = call.param("q").unwrap_or_default().to_lowercase();
    let rows: Vec<Value> = (1..=SEEDED_ORDERS)
        .map(order)
        .filter(|order| {
            order["customer"]
                .as_str()
                .unwrap_or_default()
                .to_lowercase()
                .contains(&needle)
                || order["status"].as_str() == Some(needle.as_str())
        })
        .collect();
    let (orders, page, pages, total) = table(rows, call, &["customer", "total", "status", "date"]);
    Ok(json!({ "orders": orders, "page": page, "pages": pages, "total": total }))
}

/// What the role select box of a modal holds.
fn roles(_: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(json!({ "roles": ROLES }))
}

fn audit(state: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
    let seeded = (1..=SEEDED_EVENTS).rev().map(|number| {
        json!({
            "id": number,
            "at": format!("2026-12-{:02}", number % 12 + 1),
            "actor": ACCOUNTS[number % 2].0,
            "action": ACTIONS[number % ACTIONS.len()],
            "target": format!("{} {}", FIRST[number * 3 % FIRST.len()], LAST[number % LAST.len()]),
        })
    });
    let events: Vec<Value> = state.events.iter().cloned().chain(seeded).collect();
    Ok(json!({ "events": events }))
}

// Users: create and edit and delete and a bulk action.

fn create(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let role = call.text("role");
    if !ROLES.contains(&role) {
        return Err(Fail::new(422, "bad_role"));
    }
    let user = User {
        id: state.next_id(),
        name: call.text("name").to_owned(),
        email: call.text("email").to_owned(),
        role: role.to_owned(),
        status: "active".to_owned(),
    };
    let shown = shown(&user);
    state.log(
        call.user["sub"].as_str().unwrap_or_default(),
        "create user",
        &user.name,
    );
    state.users.insert(0, user);
    Ok(shown)
}

fn update(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let role = call.text("role");
    if !ROLES.contains(&role) {
        return Err(Fail::new(422, "bad_role"));
    }
    let id = call.path("id").to_owned();
    let Some(user) = state
        .users
        .iter_mut()
        .find(|user| user.id.to_string() == id)
    else {
        return Err(Fail::not_found(&id));
    };
    user.name = call.text("name").to_owned();
    user.email = call.text("email").to_owned();
    user.role = role.to_owned();
    Ok(shown(user))
}

fn remove(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let id = call.path("id").to_owned();
    let before = state.users.len();
    state.users.retain(|user| user.id.to_string() != id);
    if state.users.len() == before {
        return Err(Fail::not_found(&id));
    }
    state.log(
        call.user["sub"].as_str().unwrap_or_default(),
        "delete user",
        &id,
    );
    Ok(Value::Null)
}

/// One action for many rows: `ids` names them and `action` says what happens.
fn bulk(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let action = call.text("action");
    if !matches!(action, "disable" | "enable" | "delete") {
        return Err(Fail::new(422, "bad_action"));
    }
    let ids: Vec<String> = call.fields["ids"]
        .as_array()
        .map(|ids| ids.iter().map(|id| id.to_string()).collect())
        .unwrap_or_default();
    if action == "delete" {
        state
            .users
            .retain(|user| !ids.contains(&user.id.to_string()));
    } else {
        for user in &mut state.users {
            if ids.contains(&user.id.to_string()) {
                user.status = if action == "disable" {
                    "disabled"
                } else {
                    "active"
                }
                .to_owned();
            }
        }
    }
    Ok(json!({ "action": action, "ids": ids }))
}

/// A CSV with a header row. Every row after it becomes a viewer.
fn import(state: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    let text = call.fields["file"]["text"].as_str().unwrap_or_default();
    let rows: Vec<Vec<&str>> = text
        .lines()
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .map(|line| line.split(',').map(str::trim).collect())
        .collect();
    for row in &rows {
        state.users.insert(
            0,
            User {
                id: state.next_id(),
                name: (*row.first().unwrap_or(&"New user")).to_owned(),
                email: (*row.get(1).unwrap_or(&"")).to_owned(),
                role: "viewer".to_owned(),
                status: "active".to_owned(),
            },
        );
    }
    Ok(json!({ "imported": rows.len() }))
}

// shortcut: a name with a comma would need quotes in the CSV. No page writes one.
/// The users as a CSV that the browser saves.
fn export(state: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
    let mut csv = String::from("id,name,email,role,status\n");
    for user in &state.users {
        csv.push_str(&format!(
            "{},{},{},{},{}\n",
            user.id, user.name, user.email, user.role, user.status
        ));
    }
    Ok(Value::String(csv))
}

// Calls that no page makes any more. They sit in the script for pages that are gone.

fn reset_password(_: &mut State, call: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(json!({ "id": call.path("id"), "temporary": "fresh-pass-2026" }))
}

fn settings(_: &mut State, _: &mut Call<'_>) -> Result<Value, Fail> {
    Ok(json!({ "name": "Console", "pageSize": 10, "maintenance": false }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{site::testkit, truth};
    use std::sync::Mutex;

    const ADMIN: &str = r#"{"user":"admin@example.test","password":"admin-pass"}"#;
    const EDITOR: &str = r#"{"user":"editor@example.test","password":"editor-pass"}"#;
    /// The lines that pass the csrf check of the console.
    const CSRF: &str = "Cookie: csrf-8202=t1\r\nX-CSRF-Token: t1\r\n";

    /// A fresh console and a token of the account that `login` names.
    fn signed_in(login: &str) -> (Mutex<State>, String) {
        let state = Mutex::new(State::default());
        let answer = testkit::call::<Admin>(&state, "POST", "/api/auth/login", None, CSRF, login);
        let token = testkit::body(&answer)["accessToken"]
            .as_str()
            .expect("a token")
            .to_owned();
        (state, token)
    }

    fn get(state: &Mutex<State>, token: &str, target: &str) -> (u16, Value) {
        let answer = testkit::call::<Admin>(state, "GET", target, Some(token), "", "");
        (answer.status, testkit::body(&answer))
    }

    fn send(
        state: &Mutex<State>,
        token: &str,
        method: &str,
        target: &str,
        body: &str,
    ) -> (u16, Value) {
        let answer = testkit::call::<Admin>(state, method, target, Some(token), CSRF, body);
        (answer.status, testkit::body(&answer))
    }

    #[test]
    fn the_key_agrees_with_the_routes_and_the_pages() {
        truth::check::<Admin>(Admin::KEY).expect("the key agrees");
    }

    #[test]
    fn an_editor_sees_the_orders_but_not_the_users_or_the_audit() {
        let (state, token) = signed_in(EDITOR);
        assert_eq!(get(&state, &token, "/api/admin/orders").0, 200);
        assert_eq!(get(&state, &token, "/api/admin/roles").0, 200);
        for refused in [
            "/api/admin/users",
            "/api/admin/audit",
            "/api/admin/users/export.csv",
        ] {
            assert_eq!(
                get(&state, &token, refused),
                (403, json!({ "error": "forbidden" })),
                "{refused}"
            );
        }
    }

    #[test]
    fn a_table_filters_sorts_and_pages() {
        let (state, token) = signed_in(ADMIN);
        let (status, first) = get(&state, &token, "/api/admin/users");
        assert_eq!(status, 200);
        assert_eq!(
            (
                first["users"].as_array().expect("users").len(),
                first["page"].as_u64(),
                first["pages"].as_u64(),
                first["total"].as_u64()
            ),
            (10, Some(1), Some(5), Some(48))
        );
        assert_eq!(
            get(&state, &token, "/api/admin/users?page=5").1["users"]
                .as_array()
                .expect("users")
                .len(),
            8
        );
        let last = get(&state, &token, "/api/admin/users?sort=-name").1["users"][0]["name"]
            .as_str()
            .expect("a name")
            .to_owned();
        assert_eq!(last, "Hugo Fischer");
        let sought = get(&state, &token, "/api/admin/users?q=ana").1["total"].as_u64();
        assert_eq!(sought, Some(6));
        let orders = get(&state, &token, "/api/admin/orders?sort=-total&pageSize=50").1["orders"]
            .as_array()
            .expect("orders")
            .clone();
        assert_eq!(orders.len(), 50);
        assert!(orders[0]["total"].as_u64() >= orders[1]["total"].as_u64());
    }

    #[test]
    fn a_user_is_created_edited_changed_in_bulk_and_deleted() {
        let (state, token) = signed_in(ADMIN);
        let form = r#"{"name":"New Person","email":"new@example.test","role":"viewer"}"#;
        assert_eq!(
            send(
                &state,
                &token,
                "POST",
                "/api/admin/users",
                r#"{"name":"X","email":"x@example.test","role":"owner"}"#
            )
            .0,
            422
        );
        assert_eq!(
            send(&state, &token, "POST", "/api/admin/users", form).1["id"],
            49
        );
        let edited = r#"{"name":"New Person","email":"new@example.test","role":"editor"}"#;
        assert_eq!(
            send(&state, &token, "PATCH", "/api/admin/users/49", edited).1["role"],
            "editor"
        );
        assert_eq!(
            send(
                &state,
                &token,
                "POST",
                "/api/admin/users/bulk",
                r#"{"action":"disable","ids":[49]}"#
            )
            .0,
            201
        );
        assert_eq!(
            get(&state, &token, "/api/admin/users?q=new@example.test").1["users"][0]["status"],
            "disabled"
        );
        assert_eq!(
            send(&state, &token, "DELETE", "/api/admin/users/49", "").0,
            204
        );
        assert_eq!(
            send(&state, &token, "DELETE", "/api/admin/users/49", "").0,
            404
        );
        assert_eq!(
            get(&state, &token, "/api/admin/users?q=new@example.test").1["total"],
            0
        );
    }

    #[test]
    fn a_csv_imports_and_the_export_brings_every_user_back() {
        let (state, token) = signed_in(ADMIN);
        let multipart = "--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"new.csv\"\r\n\r\nname,email\nOne Person,one@example.test\nTwo Person,two@example.test\n\r\n--B--\r\n";
        let request = format!(
            "POST /api/admin/users/import HTTP/1.1\r\nAuthorization: Bearer {token}\r\nCookie: csrf-8202=t1\r\nX-CSRF-Token: t1\r\nContent-Type: multipart/form-data; boundary=B\r\nContent-Length: {}\r\n\r\n{multipart}",
            multipart.len()
        );
        let request = crate::http::parse(request.as_bytes()).expect("a complete request");
        let answer = crate::site::handle::<Admin>(request, &state, &crate::site::Hits::none());
        assert_eq!(testkit::body(&answer), json!({ "imported": 2 }));
        let exported = testkit::call::<Admin>(
            &state,
            "GET",
            "/api/admin/users/export.csv",
            Some(&token),
            "",
            "",
        );
        assert_eq!(exported.content_type, "text/csv");
        assert_eq!(String::from_utf8_lossy(&exported.body).lines().count(), 51);
        assert_eq!(exported.headers[0].1, "attachment; filename=\"users.csv\"");
    }

    #[test]
    fn a_session_cookie_buys_a_new_access_token_until_a_sign_out_closes_it() {
        let state = Mutex::new(State::default());
        let answer = testkit::call::<Admin>(&state, "POST", "/api/auth/login", None, CSRF, ADMIN);
        let cookie = answer
            .headers
            .iter()
            .find(|(name, _)| *name == "set-cookie")
            .map(|(_, value)| value.split(';').next().unwrap_or_default().to_owned())
            .expect("the session cookie");
        let token = testkit::body(&answer)["accessToken"]
            .as_str()
            .expect("a token")
            .to_owned();
        let refresh = format!("Cookie: csrf-8202=t1; {cookie}\r\nX-CSRF-Token: t1\r\n");
        let renewed =
            testkit::call::<Admin>(&state, "POST", "/api/auth/refresh", None, &refresh, "{}");
        assert_eq!(renewed.status, 200);
        assert_eq!(
            testkit::call::<Admin>(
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
        let again =
            testkit::call::<Admin>(&state, "POST", "/api/auth/refresh", None, &refresh, "{}");
        assert_eq!(
            (again.status, testkit::body(&again)["error"].as_str()),
            (401, Some("no_session"))
        );
    }
}
