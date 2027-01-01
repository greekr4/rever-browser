//! The `graphql_introspect` tool.
//!
//! The response is untrusted JSON that the TypeScript walked without checking
//! its shape, so a malformed schema surfaced as the message of whatever
//! TypeError JavaScript threw. Those messages are reproduced here.

use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use rever_scope::ip_guard;
use rever_scope::own_send::{Admitted, Outgoing, admit};
use rever_scope::scope::{same_site, scope_block_for_url};
use rever_tools_api::caller::is_scans;
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef, ToolRegistry};
use rever_tools_api::utils::{Content, ToolResult, err, ok};
use serde_json::{Map, Value, json};

use crate::args::validate;
use crate::js::{
    is_truthy, js_join, json_parse, json_string, json_stringify, to_js_string, utf16_prefix,
};
use crate::traffic;

pub const INTROSPECTION_QUERY: &str = "query IntrospectionQuery { __schema { queryType { name } mutationType { name } types { kind name fields { name args { name } type { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } } } }";

/// One user type of an introspection response: its `kind`, `name` and the names
/// of its fields. A clean, structured view of `data.__schema.types` for callers
/// that need the schema's shape (e.g. `graphql_probe`'s recon), rather than the
/// quirk-faithful SDL text `graphql_introspect` builds for its own output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntrospectedType {
    pub kind: String,
    pub name: String,
    pub fields: Vec<String>,
}

/// The user types of a GraphQL introspection response body, or `None` when the
/// body carries no `data.__schema.types` array (introspection disabled or the
/// response was not an introspection result). An empty vector means
/// introspection is enabled but exposed no user types, so `Some(_)` is the
/// "introspection enabled" signal. `__`-prefixed meta types are left out.
pub fn introspection_types(body: &str) -> Option<Vec<IntrospectedType>> {
    let json: Value = serde_json::from_str(body).ok()?;
    let types = json
        .get("data")?
        .get("__schema")?
        .get("types")?
        .as_array()?;
    let mut out = Vec::new();
    for entry in types {
        let Some(name) = entry.get("name").and_then(Value::as_str) else {
            continue;
        };
        if name.starts_with("__") {
            continue;
        }
        let fields = entry
            .get("fields")
            .and_then(Value::as_array)
            .map(|fields| {
                fields
                    .iter()
                    .filter_map(|field| field.get("name").and_then(Value::as_str))
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        out.push(IntrospectedType {
            kind: entry
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            name: name.to_owned(),
            fields,
        });
    }
    Some(out)
}

/// The request headers of a captured request worth replaying for auth.
const REUSED_HEADERS: [&str; 4] = ["authorization", "cookie", "x-api-key", "x-auth-token"];

fn render_ref(t: Option<&Value>) -> String {
    if !is_truthy(t) {
        return "?".into();
    }
    let of_type = t.and_then(|t| t.get("ofType"));
    match t.and_then(|t| t.get("kind")).and_then(Value::as_str) {
        Some("NON_NULL") => render_ref(of_type) + "!",
        Some("LIST") => format!("[{}]", render_ref(of_type)),
        _ => {
            let name = t.and_then(|t| t.get("name"));
            if is_truthy(name) {
                to_js_string(name)
            } else {
                "?".into()
            }
        }
    }
}

/// `t.name && !t.name.startsWith('__')`.
fn is_user_type(t: &Value) -> Result<bool, String> {
    if t.is_null() {
        return Err("Cannot read properties of null (reading 'name')".into());
    }
    match t.get("name") {
        name if !is_truthy(name) => Ok(false),
        Some(Value::String(name)) => Ok(!name.starts_with("__")),
        _ => Err("t.name.startsWith is not a function".into()),
    }
}

fn field_line(f: &Value) -> Result<String, String> {
    if f.is_null() {
        return Err("Cannot read properties of null (reading 'args')".into());
    }
    // `f.args && f.args.length ? … f.args.map(…)`: anything with a truthy
    // `length` gets `.map` called on it, and only an array has one.
    let args = match f.get("args") {
        Some(Value::Array(args)) if !args.is_empty() => {
            let names = args
                .iter()
                .map(|a| match a {
                    Value::Null => Err("Cannot read properties of null (reading 'name')"),
                    a => Ok(a.get("name")),
                })
                .collect::<Result<Vec<_>, _>>()?;
            format!("({})", js_join(names.into_iter(), ", "))
        }
        Some(Value::String(args)) if !args.is_empty() => {
            return Err("f.args.map is not a function".into());
        }
        Some(Value::Object(args)) if is_truthy(args.get("length")) => {
            return Err("f.args.map is not a function".into());
        }
        _ => String::new(),
    };
    Ok(format!(
        "  {}{args}: {}",
        to_js_string(f.get("name")),
        render_ref(f.get("type"))
    ))
}

fn build_sdl(types: &[Value]) -> Result<String, String> {
    let mut out = Vec::new();
    for t in types {
        if !is_user_type(t)? {
            continue;
        }
        let keyword = match t.get("kind").and_then(Value::as_str) {
            Some("OBJECT") => "type",
            Some("INTERFACE") => "interface",
            Some("INPUT_OBJECT") => "input",
            _ => continue,
        };
        let fields = match t.get("fields") {
            fields if !is_truthy(fields) => continue,
            Some(Value::Array(fields)) => fields,
            _ => return Err("t.fields.map is not a function".into()),
        };
        let fields = fields
            .iter()
            .map(field_line)
            .collect::<Result<Vec<_>, _>>()?;
        out.push(format!(
            "{keyword} {} {{\n{}\n}}",
            to_js_string(t.get("name")),
            fields.join("\n")
        ));
    }
    Ok(out.join("\n\n"))
}

/// The tool's answer for a response body, or the message of the error the
/// TypeScript would have caught.
fn describe_response(status: u16, text: &str) -> Result<ToolResult, String> {
    let Ok(json) = json_parse(text) else {
        return Ok(err(format!(
            "response was not JSON (status {status}): {}",
            utf16_prefix(text, 300)
        )));
    };
    let schema = json.get("data").and_then(|data| data.get("__schema"));
    let types = schema.and_then(|schema| schema.get("types"));
    if !is_truthy(schema) || !is_truthy(types) {
        let head = json_stringify(
            &json!({
                "introspectionEnabled": false,
                "status": status,
                "note": "No __schema in the response — introspection appears disabled or blocked (a finding in itself).",
                "serverErrors": json.get("errors").cloned().unwrap_or(Value::Null),
            }),
            false,
        );
        // `raw` is written by hand: text.slice(0, 400) can end on half of a
        // surrogate pair, which JSON.stringify prints as a `\udXXX` escape.
        let raw: Vec<u16> = text.encode_utf16().take(400).collect();
        return Ok(ok(format!(
            "{},\"raw\":{}}}",
            head.strip_suffix('}').unwrap_or(&head),
            json_string(&raw)
        )));
    }
    let Some(Value::Array(types)) = types else {
        return Err("schema.types.filter is not a function".into());
    };
    let mut user_types = Vec::new();
    for t in types {
        if is_user_type(t)? {
            user_types.push(t);
        }
    }
    let type_names: Vec<String> = user_types
        .iter()
        .map(|t| {
            format!(
                "{} {}",
                to_js_string(t.get("kind")),
                to_js_string(t.get("name"))
            )
        })
        .collect();
    let sdl = build_sdl(types)?;

    let root_name = |key: &str| schema.and_then(|s| s.get(key)).and_then(|t| t.get("name"));
    let mut out = Map::new();
    out.insert("introspectionEnabled".into(), json!(true));
    // A root type the schema does not have is left out, as `undefined` was.
    for key in ["queryType", "mutationType"] {
        if let Some(name) = root_name(key) {
            out.insert(key.into(), name.clone());
        }
    }
    out.insert("typeCount".into(), json!(user_types.len()));
    out.insert("typeNames".into(), json!(type_names));
    out.insert("sdl".into(), json!(sdl));
    Ok(ok(json_stringify(&Value::Object(out), true)))
}

/// The most a query may take, from the connection to the last byte of the answer: what the
/// probes give `send()`.
const SEND_TIMEOUT: Duration = Duration::from_secs(15);

/// POSTs the introspection query `body` the way Node's `fetch` did and returns the
/// status with the body decoded as UTF-8. Errors carry the message `fetch`
/// rejected with.
async fn post_query(
    url: &str,
    headers: &[(String, String)],
    body: String,
    admitted: Admitted,
    limit: Duration,
) -> Result<(u16, String), String> {
    let parsed = reqwest::Url::parse(url).map_err(|_| format!("Failed to parse URL from {url}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!(
            "Request cannot be constructed from a URL that includes credentials: {url}"
        ));
    }
    // What Node's fetch sends on its own; a server or WAF may key on them.
    let mut header_map = HeaderMap::new();
    header_map.insert("accept-language", HeaderValue::from_static("*"));
    header_map.insert("sec-fetch-mode", HeaderValue::from_static("cors"));
    header_map.insert("user-agent", HeaderValue::from_static("node"));
    for (name, value) in headers {
        let header_name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| format!("Headers.append: \"{name}\" is an invalid header name."))?;
        let header_value = HeaderValue::from_bytes(value.as_bytes())
            .map_err(|_| format!("Headers.append: \"{value}\" is an invalid header value."))?;
        header_map.append(header_name, header_value);
    }
    let failed = |error: reqwest::Error, what: &str| {
        if error.is_timeout() {
            format!("no full answer within {limit:?}")
        } else {
            what.to_owned()
        }
    };
    // Up to 20 redirects as Node's fetch, and as `send()` on the site of `url` only.
    let redirects = reqwest::redirect::Policy::custom(move |attempt| {
        let (first, next) = (attempt.previous().first(), attempt.url().as_str());
        if attempt.previous().len() >= 20 {
            attempt.error("too many redirects")
        } else if first.is_some_and(|url| same_site(url.as_str(), next))
            && admitted.follows(attempt.status().as_u16(), next)
        {
            attempt.follow()
        } else {
            attempt.stop()
        }
    });
    // Node's fetch ignores proxy environment variables.
    let client = reqwest::Client::builder()
        .redirect(redirects)
        .no_proxy()
        .timeout(limit)
        .build()
        .map_err(|error| failed(error, "fetch failed"))?;
    let response = client
        .post(parsed)
        .headers(header_map)
        .body(body)
        .send()
        .await
        .map_err(|error| failed(error, "fetch failed"))?;
    let status = response.status().as_u16();
    let body = response
        .bytes()
        .await
        .map_err(|error| failed(error, "terminated"))?;
    // `Response.text()` drops a leading byte-order mark.
    let body = body.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&body);
    Ok((status, String::from_utf8_lossy(body).into_owned()))
}

/// The login of the captured request `request_id` for a query to `url`: its
/// [`REUSED_HEADERS`] when it was captured on the site of `url`, as a redirect takes a login
/// along ([`same_site`]). Else none, and what the answer says of it.
fn captured_login(
    ctx: &ToolContext,
    request_id: &str,
    url: &str,
) -> (Vec<(String, String)>, Option<String>) {
    let store = traffic(ctx);
    let Some(entry) = store.get(request_id) else {
        return (Vec::new(), None);
    };
    let login: Vec<(String, String)> = entry
        .request_headers
        .iter()
        .flatten()
        .filter(|(name, _)| REUSED_HEADERS.iter().any(|h| name.eq_ignore_ascii_case(h)))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    if login.is_empty() || same_site(&entry.url, url) {
        return (login, None);
    }
    // With its port: two apps of one machine differ in nothing else.
    let host = |url: &str| match reqwest::Url::parse(url) {
        Ok(url) => match (url.host_str().unwrap_or_default(), url.port()) {
            (host, Some(port)) => format!("{host}:{port}"),
            (host, None) => host.to_owned(),
        },
        Err(_) => "another address".to_owned(),
    };
    let note = format!(
        "[login not sent] Request {request_id} was captured on {}, so the query to {} carried none of its login. For a query with a login pass a requestId of that site.",
        host(&entry.url),
        host(url)
    );
    (Vec::new(), Some(note))
}

async fn graphql_introspect(ctx: &ToolContext, args: &Value) -> ToolResult {
    let text = |name: &str| args.get(name).and_then(Value::as_str);
    let url = text("url").unwrap_or("");
    let body = json_stringify(&json!({ "query": INTROSPECTION_QUERY }), false);
    // The login of the captured request goes along, so this client goes only where the
    // `send()` of the other tools does.
    let blocked = scope_block_for_url(Some(url)).or_else(|| ip_guard::refusal("POST", url));
    if let Some(blocked) = blocked {
        return err(blocked);
    }
    let admitted = if is_scans() {
        admit(Outgoing::new::<str>("POST", url, [], Some(&body)))
    } else {
        Ok(Admitted::default())
    };
    let admitted = match admitted {
        Ok(admitted) => admitted,
        Err(refusal) => return err(refusal),
    };
    let mut headers = vec![("content-type".to_owned(), "application/json".to_owned())];
    let mut note = None;
    if let Some(request_id) = text("requestId").filter(|id| !id.is_empty()) {
        let (login, left_out) = captured_login(ctx, request_id, url);
        headers.extend(login);
        note = left_out;
    }
    let answer = match post_query(url, &headers, body, admitted, SEND_TIMEOUT).await {
        Ok((status, body)) => describe_response(status, &body),
        Err(message) => Err(message),
    };
    let mut answer = answer.unwrap_or_else(err);
    answer
        .content
        .extend(note.map(|text| Content::Text { text }));
    answer
}

pub struct GraphqlIntrospect;

impl Tool for GraphqlIntrospect {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "graphql_introspect",
            "Run a GraphQL introspection query against an endpoint and reconstruct its schema (SDL: types, fields, and arguments). The fastest way to map a GraphQL API surface. Optionally reuse a captured request's headers (auth) by passing its requestId. If introspection is disabled the server will say so — that itself is a useful finding.",
            json!({
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "GraphQL endpoint URL (e.g. https://site/graphql)"
                    },
                    "requestId": {
                        "description": "Optional: reuse this captured request's headers (cookies/authorization). They are sent to the site they were captured on only",
                        "type": "string"
                    }
                },
                "required": ["url"],
                "$schema": "http://json-schema.org/draft-07/schema#"
            }),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            if let Err(invalid) = validate(&self.def(), &args) {
                return invalid;
            }
            graphql_introspect(ctx, &args).await
        })
    }
}

pub fn register(registry: &mut ToolRegistry) {
    registry.register(GraphqlIntrospect);
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread::JoinHandle;

    use rever_core::traffic::RequestPatch;

    use super::*;
    use crate::testing::{headers, request, run, store};

    const DISABLED_NOTE: &str = "No __schema in the response — introspection appears disabled or blocked (a finding in itself).";

    /// The answer for a response body: whether it is an error, and its text.
    fn describe(status: u16, body: &str) -> (bool, String) {
        match describe_response(status, body) {
            Ok(result) => match result.content.first() {
                Some(rever_tools_api::utils::Content::Text { text }) => {
                    (result.is_error, text.clone())
                }
                None => (result.is_error, String::new()),
            },
            Err(message) => (true, message),
        }
    }

    fn with_types(types: Value) -> String {
        json!({ "data": { "__schema": { "types": types } } }).to_string()
    }

    fn disabled(status: u16, server_errors: &str, raw: &str) -> String {
        format!(
            "{{\"introspectionEnabled\":false,\"status\":{status},\"note\":\"{DISABLED_NOTE}\",\"serverErrors\":{server_errors},\"raw\":{}}}",
            Value::from(raw)
        )
    }

    fn type_ref(kind: &str, name: Option<&str>, of_type: Value) -> Value {
        json!({ "kind": kind, "name": name, "ofType": of_type })
    }

    #[test]
    fn introspection_types_extracts_user_types_and_field_names() {
        let body = json!({ "data": { "__schema": { "types": [
            { "kind": "OBJECT", "name": "Query", "fields": [
                { "name": "user" }, { "name": "users" }
            ] },
            { "kind": "OBJECT", "name": "User", "fields": [
                { "name": "id" }, { "name": "email" }
            ] },
            // Meta types and nameless entries are left out.
            { "kind": "OBJECT", "name": "__Type", "fields": [{ "name": "x" }] },
            { "kind": "SCALAR", "name": "String" },
            { "kind": "OBJECT" }
        ] } } })
        .to_string();
        let types = introspection_types(&body).expect("enabled");
        assert_eq!(types.len(), 3);
        assert_eq!(types[0].name, "Query");
        assert_eq!(types[0].fields, ["user", "users"]);
        assert_eq!(types[1].fields, ["id", "email"]);
        // A type with no fields array yields an empty field list, not an error.
        assert_eq!(types[2].name, "String");
        assert!(types[2].fields.is_empty());
    }

    #[test]
    fn introspection_types_is_none_when_schema_absent() {
        for body in [
            "not json",
            "{}",
            r#"{"data":null}"#,
            r#"{"data":{"__schema":null}}"#,
            r#"{"data":{"__schema":{"types":"nope"}}}"#,
            r#"{"errors":[{"message":"introspection disabled"}]}"#,
        ] {
            assert!(introspection_types(body).is_none(), "{body}");
        }
        // An empty types array still means introspection is enabled.
        assert_eq!(
            introspection_types(r#"{"data":{"__schema":{"types":[]}}}"#),
            Some(Vec::new())
        );
    }

    #[test]
    fn rebuilds_schema_as_sdl() {
        let id = type_ref(
            "NON_NULL",
            None,
            type_ref("SCALAR", Some("ID"), Value::Null),
        );
        let user = type_ref("OBJECT", Some("User"), Value::Null);
        let users = type_ref(
            "NON_NULL",
            None,
            type_ref("LIST", None, type_ref("NON_NULL", None, user.clone())),
        );
        let node_list = type_ref(
            "LIST",
            None,
            type_ref("INTERFACE", Some("Node"), Value::Null),
        );
        let string = type_ref("SCALAR", Some("String"), Value::Null);
        let body = json!({ "data": { "__schema": {
            "queryType": { "name": "Query" },
            "mutationType": { "name": "Mutation" },
            "types": [
                { "kind": "OBJECT", "name": "Query", "fields": [
                    { "name": "user", "args": [{ "name": "id" }, { "name": "withPosts" }], "type": user },
                    { "name": "users", "args": [], "type": users },
                    { "name": "search", "args": [{ "name": "q" }], "type": node_list }
                ] },
                { "kind": "OBJECT", "name": "Mutation", "fields": [
                    { "name": "login", "args": [{ "name": "input" }], "type": string }
                ] },
                { "kind": "OBJECT", "name": "User", "fields": [
                    { "name": "id", "args": [], "type": id },
                    { "name": "이름", "type": string }
                ] },
                { "kind": "INTERFACE", "name": "Node", "fields": [{ "name": "id", "args": [], "type": id }] },
                { "kind": "INPUT_OBJECT", "name": "LoginInput", "fields": null },
                { "kind": "INPUT_OBJECT", "name": "Other", "fields": [] },
                { "kind": "ENUM", "name": "Role", "fields": null },
                { "kind": "SCALAR", "name": "String" },
                { "kind": "UNION", "name": "U", "fields": [{ "name": "x" }] },
                { "kind": "OBJECT", "name": "__Schema", "fields": [{ "name": "types", "args": [], "type": string }] },
                { "kind": "OBJECT", "name": "", "fields": [] },
                { "kind": "OBJECT", "fields": [] }
            ]
        } } });
        // The text the TypeScript tool returned for the same response.
        let expected = r#"{
  "introspectionEnabled": true,
  "queryType": "Query",
  "mutationType": "Mutation",
  "typeCount": 9,
  "typeNames": [
    "OBJECT Query",
    "OBJECT Mutation",
    "OBJECT User",
    "INTERFACE Node",
    "INPUT_OBJECT LoginInput",
    "INPUT_OBJECT Other",
    "ENUM Role",
    "SCALAR String",
    "UNION U"
  ],
  "sdl": "type Query {\n  user(id, withPosts): User\n  users: [User!]!\n  search(q): [Node]\n}\n\ntype Mutation {\n  login(input): String\n}\n\ntype User {\n  id: ID!\n  이름: String\n}\n\ninterface Node {\n  id: ID!\n}\n\ninput Other {\n\n}"
}"#;
        assert_eq!(
            describe(200, &body.to_string()),
            (false, expected.to_owned())
        );
    }

    #[test]
    fn reports_disabled_introspection_as_one_line_json() {
        // Numbers and key order of `serverErrors` are those of a JavaScript
        // round trip: integer keys first, 1.0 as 1, the big integer rounded.
        let body = r#"{"errors":[{"message":"introspection disabled","extensions":{"code":"X","n":1.0,"big":12345678901234567890,"2":"a","1":"b","f":1e21,"s":1e-7}}]}"#;
        let server_errors = r#"[{"message":"introspection disabled","extensions":{"1":"b","2":"a","code":"X","n":1,"big":12345678901234567000,"f":1e+21,"s":1e-7}}]"#;
        assert_eq!(
            describe(400, body),
            (false, disabled(400, server_errors, body))
        );
    }

    #[test]
    fn missing_schema_or_falsy_types_counts_as_disabled() {
        for body in [
            "null",
            "5",
            "[]",
            "\"just a string\"",
            r#"{"data":null}"#,
            r#"{"data":"x"}"#,
            r#"{"data":{"__schema":"abc"}}"#,
            r#"{"data":{"__schema":[]}}"#,
            r#"{"data":{"__schema":{"types":""}}}"#,
            r#"{"data":{"__schema":{"types":0}}}"#,
            r#"{"data":{"__schema":{"types":null}}}"#,
        ] {
            assert_eq!(
                describe(200, body),
                (false, disabled(200, "null", body)),
                "{body}"
            );
        }
    }

    #[test]
    fn disabled_response_raw_is_first_400_chars_of_body() {
        let body = format!("{{{}\"data\": {{}}, \"errors\": \"e\"}}", " ".repeat(500));
        let raw: String = body.chars().take(400).collect();
        assert_eq!(describe(200, &body), (false, disabled(200, "\"e\"", &raw)));
    }

    #[test]
    fn disabled_raw_cut_inside_surrogate_pair_escapes_the_half() {
        // 394 code units, then emoji: the cut at 400 falls inside the fourth one.
        let body = format!("{{\"e\":\"{}{}\"}}", "x".repeat(387), "😀".repeat(20));
        let (failed, text) = describe(200, &body);
        assert!(!failed);
        let expected_raw = format!(
            "\"raw\":\"{{\\\"e\\\":\\\"{}😀😀😀\\ud83d\"}}",
            "x".repeat(387)
        );
        assert!(text.ends_with(&expected_raw), "{text}");
        // A cut between characters leaves nothing behind.
        let body = format!("{{\"e\":\"{}{}\"}}", "x".repeat(388), "😀".repeat(20));
        let expected_raw = format!("\"raw\":\"{{\\\"e\\\":\\\"{}😀😀😀\"}}", "x".repeat(388));
        assert!(describe(200, &body).1.ends_with(&expected_raw));
    }

    #[test]
    fn empty_types_still_counts_as_enabled() {
        let expected = "{\n  \"introspectionEnabled\": true,\n  \"typeCount\": 0,\n  \"typeNames\": [],\n  \"sdl\": \"\"\n}";
        assert_eq!(
            describe(200, &with_types(json!([]))),
            (false, expected.to_owned())
        );
    }

    #[test]
    fn duplicate_key_uses_the_later_value() {
        let body = r#"{"data":{"__schema":{"types":[]}},"data":{"__schema":{"types":[{"kind":"ENUM","name":"Second"}]}}}"#;
        let (failed, text) = describe(200, body);
        assert!(!failed);
        assert!(text.contains("\"typeNames\": [\n    \"ENUM Second\"\n  ],"));
    }

    #[test]
    fn non_json_returns_status_and_first_300_chars_of_body() {
        assert_eq!(
            describe(404, "nope"),
            (true, "response was not JSON (status 404): nope".to_owned())
        );
        assert_eq!(
            describe(204, ""),
            (true, "response was not JSON (status 204): ".to_owned())
        );
        // 300 UTF-16 code units, not bytes or characters.
        let body = format!("<html>{}", "가".repeat(400));
        let (failed, text) = describe(403, &body);
        assert!(failed);
        assert_eq!(
            text,
            format!(
                "response was not JSON (status 403): <html>{}",
                "가".repeat(294)
            )
        );
        // The cut falls inside the emoji, which is left out whole.
        let body = format!("{}😀{}", "x".repeat(299), "y".repeat(200));
        assert_eq!(
            describe(200, &body).1,
            format!("response was not JSON (status 200): {}", "x".repeat(299))
        );
    }

    #[test]
    fn malformed_schema_fails_with_javascript_error_message() {
        let object = |fields: Value| json!([{ "kind": "OBJECT", "name": "A", "fields": fields }]);
        let cases = [
            (json!(5), "schema.types.filter is not a function"),
            (json!("abc"), "schema.types.filter is not a function"),
            (json!(true), "schema.types.filter is not a function"),
            (json!({ "a": 1 }), "schema.types.filter is not a function"),
            (
                json!([{ "kind": "OBJECT", "name": "A", "fields": [] }, null]),
                "Cannot read properties of null (reading 'name')",
            ),
            (
                json!([{ "name": 5 }]),
                "t.name.startsWith is not a function",
            ),
            (
                json!([{ "name": true }]),
                "t.name.startsWith is not a function",
            ),
            (object(json!({})), "t.fields.map is not a function"),
            (object(json!(true)), "t.fields.map is not a function"),
            (
                json!([{ "kind": "INPUT_OBJECT", "name": "A", "fields": 5 }]),
                "t.fields.map is not a function",
            ),
            (
                json!([{ "kind": "INTERFACE", "name": "A", "fields": "abc" }]),
                "t.fields.map is not a function",
            ),
            (
                object(json!([null])),
                "Cannot read properties of null (reading 'args')",
            ),
            (
                object(json!([{ "name": "x", "args": "abc" }])),
                "f.args.map is not a function",
            ),
            (
                object(json!([{ "name": "x", "args": { "length": 2 } }])),
                "f.args.map is not a function",
            ),
            (
                object(json!([{ "name": "x", "args": [null] }])),
                "Cannot read properties of null (reading 'name')",
            ),
        ];
        for (types, message) in cases {
            assert_eq!(
                describe(200, &with_types(types.clone())),
                (true, message.to_owned()),
                "{types}"
            );
        }
    }

    #[test]
    fn odd_values_are_written_via_javascript_string_conversion() {
        // Written as text: the literal is too deep for the json! macro.
        let body = r#"{ "data": { "__schema": {
            "queryType": { "name": null }, "mutationType": "str", "extra": 1,
            "types": [
                5, "x", true, [], {}, { "name": 0 }, { "name": "NoKind", "fields": [1] },
                { "kind": 5, "name": "NumKind" }, { "kind": null, "name": "NullKind" },
                { "kind": [1, [2, null]], "name": "ArrKind" }, { "kind": { "a": 1 }, "name": "ObjKind" },
                { "kind": true, "name": "BoolKind" }, { "kind": 1.5e21, "name": "BigKind" },
                { "kind": "OBJECT", "name": "T", "fields": [
                    5, "str", true, [], {},
                    { "name": null, "type": null }, { "name": 5, "type": "" }, { "name": [1, 2], "type": 0 },
                    { "name": { "a": 1 }, "type": { "kind": "LIST" } },
                    { "name": "a", "args": 5, "type": { "kind": "NON_NULL", "ofType": { "kind": "LIST", "ofType": { "name": "X" } } } },
                    { "name": "b", "args": "", "type": { "name": 5 } },
                    { "name": "c", "args": {}, "type": { "name": [1, 2] } },
                    { "name": "d", "args": { "length": 0 }, "type": { "name": {} } },
                    { "name": "e", "args": true, "type": { "name": true } },
                    { "name": "f", "args": [5, "s", {}, { "name": null }, { "name": 7 }, { "name": [1, null] }, { "name": "ok" }, []], "type": { "name": 1e21 } },
                    { "name": "g", "type": { "kind": "NON_NULL" } },
                    { "name": "h", "type": { "kind": "LIST", "ofType": { "kind": "NON_NULL", "ofType": 5 } } },
                    { "name": "i", "type": "Str" }, { "name": "j", "type": [1] },
                    { "name": "k", "type": { "kind": "non_null", "name": "lower", "ofType": { "name": "Z" } } }
                ] },
                { "kind": "INTERFACE", "name": "I", "fields": [] }
            ]
        } } }"#;
        // The text the TypeScript tool returned for the same response.
        let expected = r#"{
  "introspectionEnabled": true,
  "queryType": null,
  "typeCount": 9,
  "typeNames": [
    "undefined NoKind",
    "5 NumKind",
    "null NullKind",
    "1,2, ArrKind",
    "[object Object] ObjKind",
    "true BoolKind",
    "1.5e+21 BigKind",
    "OBJECT T",
    "INTERFACE I"
  ],
  "sdl": "type T {\n  undefined: ?\n  undefined: ?\n  undefined: ?\n  undefined: ?\n  undefined: ?\n  null: ?\n  5: ?\n  1,2: ?\n  [object Object]: [?]\n  a: [X]!\n  b: 5\n  c: 1,2\n  d: [object Object]\n  e: true\n  f(, , , , 7, 1,, ok, ): 1e+21\n  g: ?!\n  h: [?!]\n  i: ?\n  j: ?\n  k: lower\n}\n\ninterface I {\n\n}"
}"#;
        assert_eq!(describe(200, body), (false, expected.to_owned()));
    }

    /// Answers one connection per response, in order, and returns the requests read.
    fn serve(responses: Vec<(u16, &'static str, Vec<u8>)>) -> (String, JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a free local port");
        let port = listener.local_addr().expect("the bound address").port();
        let handle = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for (status, extra_header, body) in responses {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut request = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let text = String::from_utf8_lossy(&request).to_lowercase();
                    if let Some((head, sent)) = text.split_once("\r\n\r\n") {
                        let length = head
                            .lines()
                            .find_map(|line| line.strip_prefix("content-length: "))
                            .and_then(|length| length.parse::<usize>().ok())
                            .unwrap_or(0);
                        if sent.len() >= length {
                            break;
                        }
                    }
                    match stream.read(&mut chunk) {
                        Ok(read) if read > 0 => request.extend_from_slice(&chunk[..read]),
                        _ => break,
                    }
                }
                requests.push(String::from_utf8_lossy(&request).into_owned());
                let head = format!(
                    "HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Length: {}\r\n{extra_header}\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
            }
            requests
        });
        (format!("http://127.0.0.1:{port}"), handle)
    }

    const TINY_SCHEMA: &str = r#"{"errors":[{"message":"partial"}],"data":{"__schema":{"queryType":{"name":"Q"},"types":[{"kind":"OBJECT","name":"Q","fields":[{"name":"a","type":{"name":"Int"}}]}]}}}"#;
    const TINY_ANSWER: &str = "{\n  \"introspectionEnabled\": true,\n  \"queryType\": \"Q\",\n  \"typeCount\": 1,\n  \"typeNames\": [\n    \"OBJECT Q\"\n  ],\n  \"sdl\": \"type Q {\\n  a: Int\\n}\"\n}";

    #[tokio::test]
    async fn posts_introspection_query_and_parses_response() {
        let (base, server) = serve(vec![(200, "", TINY_SCHEMA.as_bytes().to_vec())]);
        let ctx = ToolContext::for_tests();
        let args = json!({ "url": format!("{base}/graphql") });
        assert_eq!(
            run(&GraphqlIntrospect, &ctx, args).await,
            (false, TINY_ANSWER.to_owned())
        );

        let requests = server.join().unwrap_or_default();
        let request = requests.first().map(String::as_str).unwrap_or("");
        assert!(
            request.starts_with("POST /graphql HTTP/1.1\r\n"),
            "{request}"
        );
        // The headers Node's fetch sent, and the body the TypeScript built.
        for line in [
            "content-type: application/json\r\n",
            "user-agent: node\r\n",
            "accept: */*\r\n",
            "accept-language: *\r\n",
            "sec-fetch-mode: cors\r\n",
            "content-length: 226\r\n",
        ] {
            assert!(request.contains(line), "{line:?} in {request}");
        }
        assert!(request.ends_with(
            "\r\n\r\n{\"query\":\"query IntrospectionQuery { __schema { queryType { name } mutationType { name } types { kind name fields { name args { name } type { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } } } }\"}"
        ));
        assert!(!request.contains("authorization"));
    }

    #[tokio::test]
    async fn reuses_only_auth_headers_of_captured_request() {
        let (base, server) = serve(vec![
            (200, "", b"{}".to_vec()),
            (200, "", b"{}".to_vec()),
            (200, "", b"{}".to_vec()),
        ]);
        let ctx = ToolContext::for_tests();
        store(
            &ctx,
            RequestPatch {
                request_headers: Some(headers(&[
                    ("AUTHORIZATION", "Bearer secret"),
                    ("cookie", "sid=1; theme=dark"),
                    ("X-Api-Key", "k-123"),
                    ("x-auth-token", "tok"),
                    ("x-csrf-token", "not reused"),
                    ("content-type", "text/plain"),
                    ("accept", "text/html"),
                ])),
                ..request("with-auth", &format!("{base}/api"))
            },
        );
        store(&ctx, request("no-headers", &format!("{base}/other")));
        for id in ["with-auth", "no-headers", "unknown"] {
            let args = json!({ "url": base, "requestId": id });
            let (failed, text) = run(&GraphqlIntrospect, &ctx, args).await;
            assert!(!failed);
            assert_eq!(text, disabled(200, "null", "{}"));
        }

        let requests = server.join().unwrap_or_default();
        let [with_auth, no_headers, unknown] = requests.as_slice() else {
            panic!("three requests expected, got {}", requests.len());
        };
        for line in [
            "authorization: Bearer secret\r\n",
            "cookie: sid=1; theme=dark\r\n",
            "x-api-key: k-123\r\n",
            "x-auth-token: tok\r\n",
            "content-type: application/json\r\n",
            "accept: */*\r\n",
        ] {
            assert!(with_auth.contains(line), "{line:?} in {with_auth}");
        }
        assert!(!with_auth.contains("x-csrf-token"));
        assert!(!with_auth.contains("text/plain"));
        for request in [no_headers, unknown] {
            assert!(!request.contains("authorization"));
            assert!(!request.contains("cookie"));
        }
    }

    #[tokio::test]
    async fn a_login_of_another_site_is_not_sent_and_the_answer_says_so() {
        // A public host, and another port of this machine, which is another app.
        let strange = ["https://shop.test/api", "http://127.0.0.1:1/api"];
        let (base, server) = serve(vec![(200, "", b"{}".to_vec()); 3]);
        let ctx = ToolContext::for_tests();
        let login = headers(&[("Authorization", "Bearer secret"), ("cookie", "sid=1")]);
        for (id, url) in [("shop", strange[0]), ("port", strange[1])] {
            let captured = RequestPatch {
                request_headers: Some(login.clone()),
                ..request(id, url)
            };
            store(&ctx, captured);
        }
        store(&ctx, request("open", strange[0]));
        let asked = base.trim_start_matches("http://");
        for (id, host) in [("shop", "shop.test"), ("port", "127.0.0.1:1")] {
            let args = json!({ "url": base, "requestId": id });
            let answer = GraphqlIntrospect.call(&ctx, args).await;
            let texts: Vec<&str> = answer
                .content
                .iter()
                .map(|Content::Text { text }| text.as_str())
                .collect();
            let note = format!(
                "[login not sent] Request {id} was captured on {host}, so the query to {asked} carried none of its login. For a query with a login pass a requestId of that site."
            );
            assert_eq!(texts, [disabled(200, "null", "{}"), note]);
        }
        // There was no login to leave out.
        let args = json!({ "url": base, "requestId": "open" });
        assert_eq!(GraphqlIntrospect.call(&ctx, args).await.content.len(), 1);
        let requests = server.join().unwrap_or_default();
        assert_eq!(requests.len(), 3);
        for request in requests {
            assert!(
                !request.contains("secret") && !request.contains("sid=1"),
                "{request}"
            );
        }
    }

    #[test]
    fn a_login_goes_to_another_host_of_its_site() {
        let ctx = ToolContext::for_tests();
        store(
            &ctx,
            RequestPatch {
                request_headers: Some(headers(&[("cookie", "sid=1"), ("accept", "*/*")])),
                ..request("www", "https://www.shop.test/")
            },
        );
        let sent = |url: &str| captured_login(&ctx, "www", url).0.len();
        assert_eq!(sent("https://api.shop.test/graphql"), 1);
        for url in [
            "https://shop.test.evil.test/graphql",
            "https://othershop.test/graphql",
            "https://192.0.2.1/graphql",
            "not a url",
        ] {
            assert_eq!(sent(url), 0, "{url}");
        }
    }

    #[tokio::test]
    async fn follows_redirects_and_tolerates_bom_and_broken_utf8() {
        let with_bom = [b"\xEF\xBB\xBF".as_slice(), TINY_SCHEMA.as_bytes()].concat();
        let (base, server) = serve(vec![
            (302, "Location: /moved\r\n", Vec::new()),
            (200, "", with_bom),
            (500, "", b"oops \xff\xfe {\xe2\x82".to_vec()),
        ]);
        let ctx = ToolContext::for_tests();
        let args = json!({ "url": format!("{base}/graphql") });
        assert_eq!(
            run(&GraphqlIntrospect, &ctx, args.clone()).await,
            (false, TINY_ANSWER.to_owned())
        );
        assert_eq!(
            run(&GraphqlIntrospect, &ctx, args).await,
            (
                true,
                "response was not JSON (status 500): oops \u{fffd}\u{fffd} {\u{fffd}".to_owned()
            )
        );
        let requests = server.join().unwrap_or_default();
        assert!(
            requests
                .get(1)
                .is_some_and(|r| r.contains(" /moved HTTP/1.1\r\n"))
        );
    }

    #[tokio::test]
    async fn unsendable_request_fails_with_fetch_error_message() {
        let ctx = ToolContext::for_tests();
        // A port nothing listens on: bound, read, and released.
        let closed = TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .map_or(1, |address| address.port());
        let cases = [
            ("not a url".to_owned(), "Failed to parse URL from not a url"),
            ("/relative".to_owned(), "Failed to parse URL from /relative"),
            (String::new(), "Failed to parse URL from "),
            ("ftp://127.0.0.1/x".to_owned(), "fetch failed"),
            (format!("http://127.0.0.1:{closed}/x"), "fetch failed"),
            (
                "https://u:p@127.0.0.1:1/x".to_owned(),
                "Request cannot be constructed from a URL that includes credentials: https://u:p@127.0.0.1:1/x",
            ),
            (
                "http://u@127.0.0.1:1/x".to_owned(),
                "Request cannot be constructed from a URL that includes credentials: http://u@127.0.0.1:1/x",
            ),
        ];
        for (url, message) in cases {
            assert_eq!(
                run(&GraphqlIntrospect, &ctx, json!({ "url": url })).await,
                (true, message.to_owned()),
                "{url}"
            );
        }
    }

    #[tokio::test]
    async fn a_server_that_never_answers_ends_the_query_at_its_limit() {
        use std::sync::mpsc;

        let limit = Duration::from_millis(300);
        // Nothing at all, and an answer that stops in its body.
        for part in ["", "HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\n{"] {
            let listener = TcpListener::bind("127.0.0.1:0").expect("a free local port");
            let address = listener.local_addr().expect("the bound address");
            let (done, over) = mpsc::channel::<()>();
            let server = std::thread::spawn(move || {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let _ = stream.read(&mut [0u8; 4096]);
                let _ = stream.write_all(part.as_bytes());
                // The connection stays open until the query is over.
                let _ = over.recv();
            });
            let url = format!("http://{address}");
            let query = post_query(&url, &[], "{}".to_owned(), Admitted::default(), limit);
            let answer = tokio::time::timeout(Duration::from_secs(10), query).await;
            drop(done);
            let _ = server.join();
            assert_eq!(
                answer.expect("the query ends by itself"),
                Err("no full answer within 300ms".to_owned()),
                "{part:?}"
            );
        }
    }

    #[tokio::test]
    async fn invalid_header_value_fails_with_fetch_error_message() {
        let ctx = ToolContext::for_tests();
        store(
            &ctx,
            RequestPatch {
                request_headers: Some(headers(&[("cookie", "a\nb")])),
                ..request("bad", "http://127.0.0.1:1/api")
            },
        );
        let args = json!({ "url": "http://127.0.0.1:1/x", "requestId": "bad" });
        assert_eq!(
            run(&GraphqlIntrospect, &ctx, args).await,
            (
                true,
                "Headers.append: \"a\nb\" is an invalid header value.".to_owned()
            )
        );
    }

    #[tokio::test]
    #[cfg_attr(windows, ignore = "Windows reaches no IPv4 address through IPv6")]
    async fn the_login_goes_only_where_the_other_tools_may_send() {
        use rever_scope::{fence, scope};

        let ctx = ToolContext::for_tests();
        let send = async |host: &str| {
            let args = json!({ "url": format!("https://{host}/graphql") });
            run(&GraphqlIntrospect, &ctx, args).await
        };
        // Loopback stays in scope for the tests that run beside this one.
        scope::set_scope(&["127.0.0.1", "own-site.invalid"]);
        let (failed, text) = send("elsewhere.invalid").await;
        assert!(failed && text.starts_with("Out of scope"), "{text}");
        // A query changes nothing, but without the yes a scan posts nothing there.
        fence::set_owned_hosts(&["own-site.invalid"]);
        fence::set_own_site_scan(Some(fence::OwnSiteScan::Held));
        fence::judge_tools();
        let held = send("own-site.invalid").await.1;
        let outside = rever_tools_api::caller::as_external(send("own-site.invalid"));
        let outside = outside.await.1;
        fence::set_own_site_scan(Some(fence::OwnSiteScan::Forms(
            "https://own-site.invalid/".to_owned(),
        )));
        fence::judge_tools();
        let allowed = send("own-site.invalid").await.1;
        scope::clear_scope();
        // Where a redirect leads is judged too. No rule takes this address for loopback.
        let (base, _server) = serve(vec![(307, "Location: /orders\r\n", Vec::new())]);
        let own = base.replace("127.0.0.1", "[::ffff:7f00:1]");
        fence::set_owned_hosts(&[own.trim_start_matches("http://")]);
        fence::set_own_site_scan(Some(fence::OwnSiteScan::Forms(own.clone())));
        fence::judge_tools();
        let args = json!({ "url": format!("{own}/graphql") });
        let led = run(&GraphqlIntrospect, &ctx, args).await.1;
        fence::set_own_site_scan(None);
        fence::clear_owned_hosts();
        assert_eq!(led, "response was not JSON (status 307): ");
        // Under the write fence it goes to no address inside the network.
        fence::acquire_fence();
        let inside = run(
            &GraphqlIntrospect,
            &ctx,
            json!({ "url": "http://192.0.2.1/graphql" }),
        );
        let inside = inside.await.1;
        fence::release_fence();
        assert!(inside.starts_with("fence active: ForbiddenIp"), "{inside}");
        assert!(held.starts_with(rever_scope::own_send::NOT_SENT), "{held}");
        assert_eq!(allowed, "fetch failed");
        // It asks for the user and not for the scan.
        assert_eq!(outside, "fetch failed");
    }

    #[tokio::test]
    async fn missing_or_non_string_url_is_validation_error() {
        let ctx = ToolContext::for_tests();
        let (failed, text) = run(&GraphqlIntrospect, &ctx, json!({})).await;
        assert!(failed);
        assert_eq!(
            text,
            "Input validation error: Invalid arguments for tool graphql_introspect: [\n  {\n    \"expected\": \"string\",\n    \"code\": \"invalid_type\",\n    \"path\": [\n      \"url\"\n    ],\n    \"message\": \"Invalid input: expected string, received undefined\"\n  }\n]"
        );
        let args = json!({ "url": 5, "requestId": 6 });
        let (failed, text) = run(&GraphqlIntrospect, &ctx, args).await;
        assert!(failed);
        assert_eq!(text.matches("expected string, received number").count(), 2);
    }
}
