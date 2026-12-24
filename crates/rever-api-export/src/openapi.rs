//! The bundle as an OpenAPI 3.1 document (`openapi.json`), the file other API tools
//! import. It says what `api.json` says: names and types, and no captured value.

use std::collections::BTreeSet;

use rever_cli_spec::cli_spec::{CliParam, CliParamKind, REQUESTED_WITH, Record, XHR};
use rever_core::call_kind::CallKind;
use serde_json::{Map, Value, json};

use crate::bundle::{ApiBundle, ApiEndpoint, JsonType, SentWith};

/// The version of the standard the document follows.
const OPENAPI: &str = "3.1.0";
/// The methods a path of the standard has a place for.
const METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

/// The operations of one path by method: the endpoint each describes, and the names of
/// the other commands with that method and path.
type Operations<'a> = Record<(&'a ApiEndpoint, Vec<&'a str>)>;

/// The OpenAPI document of `bundle`. Two paths that differ only in the names of their
/// slots are one path of the standard, which takes the names of the first.
pub fn openapi(bundle: &ApiBundle) -> Value {
    let mut items: Record<(&str, Operations<'_>)> = Record::new();
    let mut left_out: Vec<&str> = Vec::new();
    for endpoint in &bundle.endpoints {
        let command = &endpoint.command;
        let method = command.method.to_ascii_lowercase();
        if !METHODS.contains(&method.as_str()) {
            left_out.push(&command.name);
            continue;
        }
        let (_, operations) = items
            .entry(shape(&command.path))
            .or_insert_with(|| (command.path.as_str(), Record::new()));
        operations
            .entry(method)
            .and_modify(|(_, others)| others.push(&command.name))
            .or_insert_with(|| (endpoint, Vec::new()));
    }
    let paths: Map<String, Value> = items
        .values()
        .map(|(path, operations)| {
            let operations: Map<String, Value> = operations
                .iter()
                .map(|(method, (endpoint, others))| {
                    (method.clone(), operation(path, endpoint, others))
                })
                .collect();
            ((*path).to_owned(), Value::Object(operations))
        })
        .collect();

    let mut about = format!(
        "The API calls Rever Browser saw pages make to {}. This is what was observed and it is not complete: an endpoint or a field that no page used is not here.",
        bundle.base_url
    );
    if !left_out.is_empty() {
        about.push_str(&format!(
            " OpenAPI has no place for the method of {}.",
            left_out.join(", ")
        ));
    }
    let mut document = json!({
        "openapi": OPENAPI,
        // The standard wants a version, and no capture knows the one of the API.
        "info": { "title": bundle.title, "version": "0.0.0", "description": about },
        "servers": [{ "url": bundle.base_url }],
        "paths": paths,
    });
    let schemes: Map<String, Value> = bundle
        .auth
        .env
        .iter()
        .flatten()
        .map(|(header, _)| (scheme_name(header), scheme(header)))
        .collect();
    if !schemes.is_empty() {
        // Which calls need the sign-in is not known: all of its headers go with a call, or
        // none does. Where the capture says that only some of them went with every
        // signed-in call, those alone are enough too.
        let sign_in: Map<String, Value> = schemes
            .keys()
            .map(|name| (name.clone(), json!([])))
            .collect();
        let mut security = vec![json!(sign_in)];
        let every = bundle.auth.sent_with(SentWith::Every);
        let known = every.len() + bundle.auth.sent_with(SentWith::Part).len();
        if known == schemes.len() && (1..known).contains(&every.len()) {
            let part: Map<String, Value> = every
                .into_iter()
                .map(|header| (scheme_name(header), json!([])))
                .collect();
            security.push(json!(part));
        }
        security.push(json!({}));
        document["security"] = json!(security);
        document["components"] = json!({ "securitySchemes": schemes });
    }
    document
}

/// `path` with each slot as `{}`: two paths that differ only in the names of their slots
/// read the same.
pub(crate) fn shape(path: &str) -> String {
    let mut parts = path.split('{');
    let mut shape = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        shape.push('{');
        match part.split_once('}') {
            Some((_, rest)) => {
                shape.push('}');
                shape.push_str(rest);
            }
            None => shape.push_str(part),
        }
    }
    shape
}

/// The names of the slots of `path`, in order.
fn slots(path: &str) -> impl Iterator<Item = &str> {
    path.split('{')
        .skip(1)
        .filter_map(|part| part.split_once('}'))
        .map(|(name, _)| name)
}

/// The JSON Schema type of a flag outside a JSON body.
pub(crate) fn text_type(kind: CliParamKind) -> &'static str {
    match kind {
        CliParamKind::Int => "integer",
        kind => JsonType::of(None, kind).schema_type(),
    }
}

/// The JSON Schema type of the field `name` of the JSON body of `endpoint`.
pub(crate) fn json_type(endpoint: &ApiEndpoint, name: &str, param: &CliParam) -> &'static str {
    JsonType::of(endpoint.json_types.get(name).copied(), param.kind).schema_type()
}

/// The operation of `endpoint` under `path`, which may have other slot names than the
/// path of its command. `others` are the commands it stands for too.
fn operation(path: &str, endpoint: &ApiEndpoint, others: &[&str]) -> Value {
    let command = &endpoint.command;
    let mut operation = json!({ "operationId": command.name, "tags": [endpoint.tag] });
    let mut notes: Vec<String> = Vec::new();
    if let Some(summary) = &endpoint.summary {
        operation["summary"] = json!(summary.purpose);
        if !summary.detail.is_empty() {
            notes.push(summary.detail.clone());
        }
    }
    match command.kind {
        CallKind::WebSocket => notes.push("Pages opened a WebSocket here.".to_owned()),
        CallKind::EventStream => notes.push("The answer is an event stream.".to_owned()),
        _ => {}
    }
    if !command.session_headers.is_empty() {
        notes.push(format!(
            "Pages sent a session header with it: {}.",
            command.session_headers.join(", ")
        ));
    }
    if !others.is_empty() {
        notes.push(format!(
            "Other commands have the same method and path: {}. Only api.json has their flags.",
            others.join(", ")
        ));
    }
    if !notes.is_empty() {
        operation["description"] = json!(notes.join("\n\n"));
    }
    let parameters = parameters(path, endpoint);
    if !parameters.is_empty() {
        operation["parameters"] = json!(parameters);
    }
    if let Some(body) = request_body(endpoint) {
        operation["requestBody"] = body;
    }
    // Some sites answer with a number the standard has no key for, such as 999.
    let (key, said) = match endpoint.last_status {
        0 => ("default".to_owned(), "No status was seen.".to_owned()),
        status => {
            let known = (100..=599).contains(&status);
            let key = if known {
                status.to_string()
            } else {
                "default".to_owned()
            };
            (key, format!("The last status that was seen is {status}."))
        }
    };
    operation["responses"] = json!({ key: { "description": said } });
    operation
}

/// The path, query and header flags of `endpoint` as parameters under `path`.
fn parameters(path: &str, endpoint: &ApiEndpoint) -> Vec<Value> {
    let command = &endpoint.command;
    let mut parameters = Vec::new();
    // Every slot gets one. The command has no flag for a slot whose name reads as a
    // secret, so nothing is known of its type.
    let mut named = BTreeSet::new();
    for (name, own) in slots(path).zip(slots(&command.path)) {
        if named.insert(name) {
            let kind = command.params.get(own).map(|param| text_type(param.kind));
            let schema = kind.map_or_else(|| json!({}), schema);
            parameters.push(parameter("path", name, true, schema));
        }
    }
    for (place, flags) in [("query", &command.query), ("header", &command.headers)] {
        for (name, param) in flags {
            let schema = schema(text_type(param.kind));
            parameters.push(parameter(place, name, param.required, schema));
        }
    }
    if command.fixed_headers.contains_key(REQUESTED_WITH)
        && !command.headers.contains_key(REQUESTED_WITH)
    {
        let mut mark = parameter("header", REQUESTED_WITH, false, schema("string"));
        mark["description"] = json!(format!("Pages send {XHR}, and some servers want it."));
        parameters.push(mark);
    }
    parameters
}

fn parameter(place: &str, name: &str, required: bool, schema: Value) -> Value {
    let mut parameter = json!({ "name": name, "in": place });
    if required {
        parameter["required"] = json!(true);
    }
    parameter["schema"] = schema;
    parameter
}

/// The schema of a value of a JSON Schema type. Nothing is known of the items of an array.
fn schema(kind: &str) -> Value {
    match kind {
        "array" => json!({ "type": kind, "items": {} }),
        _ => json!({ "type": kind }),
    }
}

/// The body flags of `endpoint`, JSON, a form or both, each under the content type
/// `rever api call` sends it with. The bundle does not keep the header of the capture.
fn request_body(endpoint: &ApiEndpoint) -> Option<Value> {
    let command = &endpoint.command;
    let sent = command.body.as_ref();
    let json = sent.and_then(|body| body.json.as_ref());
    let form = sent.and_then(|body| body.form.as_ref());
    let mut content = Map::new();
    if let Some(fields) = json.filter(|fields| !fields.is_empty()) {
        let schema = object(fields, |name, param| json_type(endpoint, name, param));
        content.insert("application/json".to_owned(), json!({ "schema": schema }));
    }
    if let Some(fields) = form.filter(|fields| !fields.is_empty()) {
        let schema = object(fields, |_, param| text_type(param.kind));
        content.insert(
            "application/x-www-form-urlencoded".to_owned(),
            json!({ "schema": schema }),
        );
    }
    if command.multipart {
        let schema =
            json!({ "type": "object", "description": "The names of its fields are not known." });
        content.insert(
            "multipart/form-data".to_owned(),
            json!({ "schema": schema }),
        );
    }
    (!content.is_empty()).then(|| json!({ "content": content }))
}

/// The schema of an object of `fields`, each of the type `kind` says.
fn object(fields: &Record<CliParam>, kind: impl Fn(&str, &CliParam) -> &'static str) -> Value {
    let properties: Map<String, Value> = fields
        .iter()
        .map(|(name, param)| (name.clone(), schema(kind(name, param))))
        .collect();
    let required: Vec<&String> = fields
        .iter()
        .filter(|(_, param)| param.required)
        .map(|(name, _)| name)
        .collect();
    let mut object = json!({ "type": "object", "properties": properties });
    if !required.is_empty() {
        object["required"] = json!(required);
    }
    object
}

/// The sign-in header `header` as a security scheme, without its value.
fn scheme(header: &str) -> Value {
    let mut scheme = json!({ "type": "apiKey", "in": "header", "name": header });
    if header.eq_ignore_ascii_case("cookie") {
        // `"in": "cookie"` wants the name of one cookie, which no export holds.
        scheme["description"] = json!("The whole Cookie header of the signed-in page.");
    }
    scheme
}

/// `header` as the name of a component, which may hold letters, digits, `.`, `-` and `_`.
fn scheme_name(header: &str) -> String {
    header
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support;

    /// A bundle of `endpoints`, each a method, a path and what else its command holds.
    fn bundle_of(endpoints: &[(&str, &str, Value)]) -> ApiBundle {
        let endpoints: Vec<Value> = endpoints
            .iter()
            .enumerate()
            .map(|(at, (method, path, more))| {
                let mut endpoint = test_support::endpoint(&format!("command-{at}"), method, path);
                for (key, value) in more.as_object().expect("an object") {
                    match key.as_str() {
                        "jsonTypes" | "lastStatus" | "summary" => endpoint[key] = value.clone(),
                        _ => endpoint["command"][key] = value.clone(),
                    }
                }
                endpoint
            })
            .collect();
        test_support::bundle_with("https://a.test", endpoints)
    }

    /// The operation of `method` and `path` in the document of `bundle`.
    fn operation_of(bundle: &ApiBundle, path: &str, method: &str) -> Value {
        openapi(bundle)["paths"][path][method].clone()
    }

    fn flag(kind: &str) -> Value {
        json!({ "kind": kind, "required": false })
    }

    #[test]
    fn the_document_of_a_bundle_with_every_kind_of_flag() {
        let bundle = ApiBundle::from_json(
            &json!({
                "version": 1, "kind": "rever-api", "site": "a-test", "title": "a.test",
                "baseUrl": "https://a.test",
                "auth": { "mode": "env", "env": {
                    "cookie": "REVER_API_COOKIE", "authorization": "REVER_API_AUTHORIZATION"
                } },
                "endpoints": [
                    {
                        "command": {
                            "name": "get-items-id0", "desc": "", "method": "GET",
                            "path": "/items/{id0}", "effect": "read", "evidenceRequestIds": [],
                            "params": { "id0": { "kind": "string", "required": true } },
                            "query": { "page": flag("int"), "q": flag("string") },
                            "sessionHeaders": [], "responsePointers": ["id"]
                        },
                        "tag": "items", "calls": 9, "lastStatus": 200,
                        "summary": { "purpose": "Fetches one item.", "detail": "It takes a page." }
                    },
                    {
                        "command": {
                            "name": "post-orders", "desc": "", "method": "POST",
                            "path": "/orders", "effect": "write", "evidenceRequestIds": [],
                            "params": {}, "query": {},
                            "headers": { "x-tenant": flag("string") },
                            "fixedHeaders": { "x-requested-with": "XMLHttpRequest" },
                            "sessionHeaders": ["x-csrf-token"],
                            "body": { "json": {
                                "zip": flag("int"), "count": flag("int"), "gift": flag("bool"),
                                "lines": flag("array"), "note": { "kind": "string", "required": true }
                            } },
                            "responsePointers": []
                        },
                        "jsonTypes": { "zip": "string", "count": "number" },
                        "tag": "orders", "calls": 2, "lastStatus": 201
                    },
                    {
                        "command": {
                            "name": "post-search", "desc": "", "method": "POST",
                            "path": "/search", "effect": "read", "evidenceRequestIds": [],
                            "params": {}, "query": {}, "sessionHeaders": [],
                            "body": { "form": { "q": flag("string"), "limit": flag("int") } },
                            "responsePointers": []
                        },
                        "tag": "search", "calls": 1, "lastStatus": 0
                    }
                ]
            })
            .to_string(),
        )
        .expect("a bundle");

        assert_eq!(
            openapi(&bundle),
            json!({
                "openapi": "3.1.0",
                "info": {
                    "title": "a.test",
                    "version": "0.0.0",
                    "description": "The API calls Rever Browser saw pages make to https://a.test. This is what was observed and it is not complete: an endpoint or a field that no page used is not here."
                },
                "servers": [{ "url": "https://a.test" }],
                "paths": {
                    "/items/{id0}": { "get": {
                        "operationId": "get-items-id0",
                        "tags": ["items"],
                        "summary": "Fetches one item.",
                        "description": "It takes a page.",
                        "parameters": [
                            { "name": "id0", "in": "path", "required": true, "schema": { "type": "string" } },
                            { "name": "page", "in": "query", "schema": { "type": "integer" } },
                            { "name": "q", "in": "query", "schema": { "type": "string" } }
                        ],
                        "responses": { "200": { "description": "The last status that was seen is 200." } }
                    } },
                    "/orders": { "post": {
                        "operationId": "post-orders",
                        "tags": ["orders"],
                        "description": "Pages sent a session header with it: x-csrf-token.",
                        "parameters": [
                            { "name": "x-tenant", "in": "header", "schema": { "type": "string" } },
                            {
                                "name": "x-requested-with", "in": "header",
                                "schema": { "type": "string" },
                                "description": "Pages send XMLHttpRequest, and some servers want it."
                            }
                        ],
                        "requestBody": { "content": { "application/json": { "schema": {
                            "type": "object",
                            "properties": {
                                "zip": { "type": "string" },
                                "count": { "type": "number" },
                                "gift": { "type": "boolean" },
                                "lines": { "type": "array", "items": {} },
                                "note": { "type": "string" }
                            },
                            "required": ["note"]
                        } } } },
                        "responses": { "201": { "description": "The last status that was seen is 201." } }
                    } },
                    "/search": { "post": {
                        "operationId": "post-search",
                        "tags": ["search"],
                        "requestBody": { "content": { "application/x-www-form-urlencoded": { "schema": {
                            "type": "object",
                            "properties": {
                                "q": { "type": "string" },
                                "limit": { "type": "integer" }
                            }
                        } } } },
                        "responses": { "default": { "description": "No status was seen." } }
                    } }
                },
                "security": [{ "cookie": [], "authorization": [] }, {}],
                "components": { "securitySchemes": {
                    "cookie": {
                        "type": "apiKey", "in": "header", "name": "cookie",
                        "description": "The whole Cookie header of the signed-in page."
                    },
                    "authorization": { "type": "apiKey", "in": "header", "name": "authorization" }
                } }
            })
        );
    }

    #[test]
    fn every_path_slot_has_a_parameter() {
        // The compiler makes no flag of a slot whose name reads as a secret.
        let bundle = bundle_of(&[(
            "GET",
            "/files/{id0}/keys/{token}/{id1}.json",
            json!({ "params": {
                "id0": { "kind": "int", "required": true },
                "id1": { "kind": "string", "required": true }
            } }),
        )]);
        assert_eq!(
            operation_of(&bundle, "/files/{id0}/keys/{token}/{id1}.json", "get")["parameters"],
            json!([
                { "name": "id0", "in": "path", "required": true, "schema": { "type": "integer" } },
                { "name": "token", "in": "path", "required": true, "schema": {} },
                { "name": "id1", "in": "path", "required": true, "schema": { "type": "string" } }
            ])
        );
    }

    #[test]
    fn two_slot_names_are_one_path() {
        let slot =
            |name: &str| json!({ "params": { name: { "kind": "string", "required": true } } });
        let bundle = bundle_of(&[
            ("GET", "/a/{x}", slot("x")),
            ("DELETE", "/a/{y}", slot("y")),
        ]);
        let document = openapi(&bundle);
        let paths = document["paths"].as_object().expect("an object");
        assert_eq!(paths.keys().collect::<Vec<_>>(), ["/a/{x}"]);
        let named = |method: &str| paths["/a/{x}"][method]["parameters"].clone();
        assert_eq!(
            named("get"),
            json!([{ "name": "x", "in": "path", "required": true, "schema": { "type": "string" } }])
        );
        assert_eq!(named("get"), named("delete"));
    }

    #[test]
    fn a_second_command_of_a_method_and_path_is_named_in_the_first() {
        let bundle = bundle_of(&[
            ("POST", "/graphql", json!({})),
            ("POST", "/graphql", json!({})),
            ("POST", "/graphql", json!({})),
        ]);
        let operation = operation_of(&bundle, "/graphql", "post");
        assert_eq!(operation["operationId"], "command-0");
        assert_eq!(
            operation["description"],
            "Other commands have the same method and path: command-1, command-2. Only api.json has their flags."
        );
    }

    #[test]
    fn a_method_the_standard_lacks_is_named_and_no_operation() {
        let bundle = bundle_of(&[("PURGE", "/cache", json!({})), ("GET", "/a", json!({}))]);
        let document = openapi(&bundle);
        assert_eq!(
            document["paths"]
                .as_object()
                .expect("an object")
                .keys()
                .collect::<Vec<_>>(),
            ["/a"]
        );
        let about = document["info"]["description"].as_str().expect("text");
        assert!(about.ends_with("OpenAPI has no place for the method of command-0."));
    }

    #[test]
    fn a_body_of_two_kinds_and_a_multipart_form_have_a_content_type_each() {
        let bundle = bundle_of(&[
            (
                "POST",
                "/a",
                json!({
                    "body": { "json": { "a": flag("string") }, "form": { "b": flag("string") } },
                    "multipart": true
                }),
            ),
            ("GET", "/b", json!({ "body": {} })),
        ]);
        let content = operation_of(&bundle, "/a", "post")["requestBody"]["content"].clone();
        assert_eq!(
            content
                .as_object()
                .expect("an object")
                .keys()
                .collect::<Vec<_>>(),
            [
                "application/json",
                "application/x-www-form-urlencoded",
                "multipart/form-data"
            ]
        );
        assert_eq!(
            operation_of(&bundle, "/b", "get").get("requestBody"),
            None,
            "a body without a field is no body"
        );
    }

    #[test]
    fn an_open_connection_says_what_it_is() {
        let bundle = bundle_of(&[
            (
                "GET",
                "/live",
                json!({ "kind": "webSocket", "lastStatus": 101 }),
            ),
            (
                "GET",
                "/news",
                json!({ "kind": "eventStream", "lastStatus": 0 }),
            ),
        ]);
        let live = operation_of(&bundle, "/live", "get");
        assert_eq!(live["description"], "Pages opened a WebSocket here.");
        assert!(live["responses"].get("101").is_some());
        assert_eq!(
            operation_of(&bundle, "/news", "get")["description"],
            "The answer is an event stream."
        );
    }

    #[test]
    fn the_headers_of_every_signed_in_call_alone_are_enough_too() {
        let security = |sent: Value| {
            let mut value: Value = serde_json::from_str(test_support::BUNDLE).expect("JSON");
            value["auth"]["sent"] = sent;
            let bundle = ApiBundle::from_json(&value.to_string()).expect("a bundle");
            openapi(&bundle)["security"].clone()
        };
        let all = json!({ "cookie": [], "authorization": [] });
        assert_eq!(
            security(json!({ "cookie": "every", "authorization": "some" })),
            json!([all, { "cookie": [] }, {}])
        );
        // Nothing is said where no header went with every call, where all did, or where one
        // is not known.
        for sent in [
            json!({ "cookie": "some", "authorization": "some" }),
            json!({ "cookie": "every", "authorization": "every" }),
            json!({ "cookie": "every" }),
        ] {
            assert_eq!(security(sent), json!([all, {}]));
        }
    }

    #[test]
    fn a_bundle_without_a_sign_in_names_no_security() {
        let document = openapi(&bundle_of(&[("GET", "/a", json!({}))]));
        assert_eq!(
            (document.get("security"), document.get("components")),
            (None, None)
        );
    }

    #[test]
    fn a_status_outside_the_standard_is_the_default_response() {
        let bundle = bundle_of(&[("GET", "/a", json!({ "lastStatus": 999 }))]);
        let responses = operation_of(&bundle, "/a", "get")["responses"].clone();
        assert_eq!(
            responses,
            json!({ "default": { "description": "The last status that was seen is 999." } })
        );
    }
}
