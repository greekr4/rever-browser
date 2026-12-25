//! The bundle as an OpenAPI 3.1 document (`openapi.json`), the file other API tools
//! import. It says what `api.json` says: names and types, and no captured value.

use std::collections::BTreeSet;

use rever_cli_spec::cli_spec::{
    BodyKind, CliParam, CliParamKind, Kinds, REQUESTED_WITH, Record, XHR, decode_uri_component,
};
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
    let sign_in: Vec<&str> = bundle
        .auth
        .env
        .iter()
        .flatten()
        .map(|(header, _)| header.as_str())
        .collect();
    if sign_in.len() > 1 {
        // Postman and Bruno take the first and drop the rest without a word.
        about.push_str(&format!(
            " The sign-in has {} headers: {}. A tool that takes one of them needs the rest added by hand.",
            sign_in.len(),
            sign_in.join(", ")
        ));
    }
    let mut document = json!({
        "openapi": OPENAPI,
        // The standard wants a version, and no capture knows the one of the API.
        "info": { "title": bundle.title, "version": "0.0.0", "description": about },
        "servers": [{ "url": bundle.base_url }],
        "paths": paths,
        // Empty says the same as left out, and the checkers of such files ask for it.
        "security": [],
    });
    let schemes: Map<String, Value> = sign_in
        .into_iter()
        .map(|header| (scheme_name(header), scheme(header)))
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

/// The JSON Schema types of a flag outside a JSON body: each it was seen with.
pub(crate) fn text_types(param: &CliParam) -> Vec<&'static str> {
    let types = param.seen().iter().map(|kind| match kind {
        CliParamKind::Int => "integer",
        kind => JsonType::of(kind).schema_type(),
    });
    types.collect()
}

/// The JSON Schema types of the field `name` of the JSON body of `endpoint`: the one the
/// bundle states, or else each it was seen with.
pub(crate) fn json_types(
    endpoint: &ApiEndpoint,
    name: &str,
    param: &CliParam,
) -> Vec<&'static str> {
    match endpoint.json_types.get(name) {
        Some(stated) => vec![stated.schema_type()],
        None => {
            let seen = param.seen().iter();
            seen.map(|kind| JsonType::of(kind).schema_type()).collect()
        }
    }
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
    } else {
        let method = command.method.to_ascii_uppercase();
        operation["summary"] = json!(format!("{method} {}", readable(path)));
    }
    match command.kind {
        CallKind::WebSocket => notes.push("Pages opened a WebSocket here.".to_owned()),
        CallKind::EventStream => notes.push("The answer is an event stream.".to_owned()),
        _ => {}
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
    let mut response = json!({ "description": said });
    if !command.response_pointers.is_empty() {
        let schema = answer(&command.response_pointers);
        response["content"] = json!({ "application/json": { "schema": schema } });
    }
    operation["responses"] = json!({ key: response });
    operation
}

/// The schema of an answer with the names `pointers` hold. The compiler keeps no type of
/// them, no name of a secret, and twelve at most.
fn answer(pointers: &[String]) -> Value {
    let names = pointers
        .iter()
        .map(|pointer| pointer.strip_prefix('/').unwrap_or(pointer));
    let properties: Map<String, Value> = names.map(|name| (name.to_owned(), json!({}))).collect();
    json!({
        "type": "object",
        "description": "Names that an answer had. There may be more.",
        "properties": properties,
    })
}

/// `path` with its letters of other scripts and its spaces readable. Where an escape hides
/// anything else, such as a quote or a line break, all of `path` stays as it is: the title
/// ends up in the comments of generated code.
fn readable(path: &str) -> String {
    let fine = |c: char| c == ' ' || path.contains(c) || (!c.is_ascii() && c.is_alphanumeric());
    decode_uri_component(path)
        .filter(|text| text.chars().all(fine))
        .unwrap_or_else(|| path.to_owned())
}

/// The path, query and header flags of `endpoint` as parameters under `path`, and the
/// headers its calls had beside them.
fn parameters(path: &str, endpoint: &ApiEndpoint) -> Vec<Value> {
    let command = &endpoint.command;
    let mut parameters = Vec::new();
    // Every slot gets one. The command has no flag for a slot whose name reads as a
    // secret, so nothing is known of its type.
    let mut named = BTreeSet::new();
    for (name, own) in slots(path).zip(slots(&command.path)) {
        if named.insert(name) {
            let types = command.params.get(own).map(text_types);
            let schema = types.map_or_else(|| json!({}), |types| schema(&types));
            parameters.push(parameter("path", name, true, schema));
        }
    }
    for (place, flags) in [("query", &command.query), ("header", &command.headers)] {
        for (name, param) in flags {
            let schema = schema(&text_types(param));
            parameters.push(parameter(place, name, param.required, schema));
        }
    }
    if command.fixed_headers.contains_key(REQUESTED_WITH)
        && !command.headers.contains_key(REQUESTED_WITH)
    {
        // As an `enum`: a `const` makes openapi-python-client leave the endpoint out.
        let only = json!({ "type": "string", "enum": [XHR] });
        let mut mark = parameter("header", REQUESTED_WITH, false, only);
        mark["description"] = json!(format!("Pages send {XHR}, and some servers want it."));
        parameters.push(mark);
    }
    for name in &command.session_headers {
        let mut token = parameter("header", name, false, schema(&["string"]));
        token["description"] = json!("Pages sent a session token in it.");
        parameters.push(token);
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

/// The schema of a value that was seen with `types`. Nothing is known of the items of an
/// array, nor of the type of a field that was only ever null.
fn schema(types: &[&str]) -> Value {
    let mut schema = match types {
        ["null"] => return json!({ "description": "Pages sent no value but null." }),
        [one] => json!({ "type": one }),
        several => json!({ "type": several }),
    };
    if types.contains(&"array") {
        schema["items"] = json!({});
    }
    if types.contains(&"object") {
        any_fields(&mut schema);
    }
    schema
}

/// Says that the object of `schema` takes any field. The standard has that as its default,
/// but openapi-typescript reads a bare object as one that has to be empty. Without the
/// `default` Postman makes fields up.
fn any_fields(schema: &mut Value) {
    schema["additionalProperties"] = json!(true);
    schema["default"] = json!({});
}

/// The bodies of `endpoint`, each under the media type pages sent it as. One with flags
/// comes first, under the content type `rever api call` sends it with: some tools read the
/// first alone.
fn request_body(endpoint: &ApiEndpoint) -> Option<Value> {
    let command = &endpoint.command;
    let sent = command.body.as_ref();
    let json = sent.and_then(|body| body.json.as_ref());
    let form = sent.and_then(|body| body.form.as_ref());
    let mut content = Map::new();
    let fields = json
        .filter(|fields| !fields.is_empty())
        .map(|fields| object(fields, |name, param| json_types(endpoint, name, param)));
    let (mut flags, bare): (Vec<_>, Vec<_>) = command
        .sent_as()
        .into_iter()
        .partition(|(_, kinds)| fields.is_some() && kinds.has(CliParamKind::Object));
    let first = command.content_type(BodyKind::Json);
    flags.sort_by_key(|(media, _)| media != first);
    for (media, kinds) in flags {
        let schema = body_schema(&media, kinds, fields.clone());
        content.insert(media, json!({ "schema": schema }));
    }
    if let Some(fields) = form.filter(|fields| !fields.is_empty()) {
        let schema = object(fields, |_, param| text_types(param));
        content.insert(
            "application/x-www-form-urlencoded".to_owned(),
            json!({ "schema": schema }),
        );
    }
    if command.multipart {
        let schema = upload(&command.upload_fields);
        content.insert(
            "multipart/form-data".to_owned(),
            json!({ "schema": schema }),
        );
    }
    for (media, kinds) in bare {
        let schema = body_schema(&media, kinds, None);
        content.insert(media, json!({ "schema": schema }));
    }
    (!content.is_empty()).then(|| json!({ "content": content }))
}

/// The schema of a multipart form with the fields `names`, `true` for a file.
fn upload(names: &Record<bool>) -> Value {
    if names.is_empty() {
        let mut schema =
            json!({ "type": "object", "description": "The names of its fields are not known." });
        any_fields(&mut schema);
        return schema;
    }
    let properties: Map<String, Value> = names
        .iter()
        .map(|(name, file)| {
            let schema = if *file { bytes() } else { schema(&["string"]) };
            (name.clone(), schema)
        })
        .collect();
    json!({ "type": "object", "properties": properties })
}

/// The schema of a file. The standard has other words for it since 3.1, which Postman and
/// Bruno do not read.
fn bytes() -> Value {
    json!({ "type": "string", "format": "binary" })
}

/// The schema of a body that was sent as `media` with the JSON types `kinds`. `object` is
/// the one of an object, when its fields are known.
fn body_schema(media: &str, kinds: Kinds, object: Option<Value>) -> Value {
    let types: Vec<&str> = kinds
        .iter()
        .map(|kind| JsonType::of(kind).schema_type())
        .collect();
    let text = ["json", "xml"].iter().any(|end| media.ends_with(end));
    match object {
        _ if types.is_empty() && (text || media.starts_with("text/")) => schema(&["string"]),
        _ if types.is_empty() => bytes(),
        None => schema(&types),
        Some(object) if types.len() == 1 => object,
        Some(mut object) => {
            object["type"] = json!(types);
            if types.contains(&"array") {
                object["items"] = json!({});
            }
            object
        }
    }
}

/// The schema of an object of `fields`, each of the types `types` says.
fn object(
    fields: &Record<CliParam>,
    types: impl Fn(&str, &CliParam) -> Vec<&'static str>,
) -> Value {
    let properties: Map<String, Value> = fields
        .iter()
        .map(|(name, param)| (name.clone(), schema(&types(name, param))))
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
    } else if header.eq_ignore_ascii_case("authorization") {
        scheme["description"] = json!("The whole value, with its first word such as Bearer.");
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
                    "description": "The API calls Rever Browser saw pages make to https://a.test. This is what was observed and it is not complete: an endpoint or a field that no page used is not here. The sign-in has 2 headers: cookie, authorization. A tool that takes one of them needs the rest added by hand."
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
                        "responses": { "200": {
                            "description": "The last status that was seen is 200.",
                            "content": { "application/json": { "schema": {
                                "type": "object",
                                "description": "Names that an answer had. There may be more.",
                                "properties": { "id": {} }
                            } } }
                        } }
                    } },
                    "/orders": { "post": {
                        "operationId": "post-orders",
                        "tags": ["orders"],
                        "summary": "POST /orders",
                        "parameters": [
                            { "name": "x-tenant", "in": "header", "schema": { "type": "string" } },
                            {
                                "name": "x-requested-with", "in": "header",
                                "schema": { "type": "string", "enum": ["XMLHttpRequest"] },
                                "description": "Pages send XMLHttpRequest, and some servers want it."
                            },
                            {
                                "name": "x-csrf-token", "in": "header",
                                "schema": { "type": "string" },
                                "description": "Pages sent a session token in it."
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
                        "summary": "POST /search",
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
                    "authorization": {
                        "type": "apiKey", "in": "header", "name": "authorization",
                        "description": "The whole value, with its first word such as Bearer."
                    }
                } }
            })
        );
    }

    /// openapi-typescript reads a bare `"type": "object"` as one that has to be empty.
    #[test]
    fn an_object_of_which_no_field_is_known_takes_any_field() {
        let bundle = bundle_of(&[(
            "POST",
            "/graphql",
            json!({
                "body": { "json": {
                    "variables": flag("object"),
                    "filter": { "kind": "object", "required": false, "types": ["object", "null"] },
                } },
                "multipart": true
            }),
        )]);
        let content = operation_of(&bundle, "/graphql", "post")["requestBody"]["content"].clone();
        assert_eq!(
            content["application/json"]["schema"]["properties"],
            json!({
                "variables": { "type": "object", "additionalProperties": true, "default": {} },
                "filter": {
                    "type": ["object", "null"], "additionalProperties": true, "default": {}
                }
            })
        );
        assert_eq!(
            content["multipart/form-data"]["schema"],
            json!({
                "type": "object", "additionalProperties": true, "default": {},
                "description": "The names of its fields are not known."
            })
        );
    }

    #[test]
    fn a_body_is_under_the_media_type_it_was_sent_as() {
        let bundle = bundle_of(&[
            (
                "POST",
                "/mixed",
                json!({
                    "body": { "json": { "a": flag("string") } },
                    "bodyTypes": {
                        "application/octet-stream": [],
                        "application/vnd.api+json": ["object", "array"],
                        "text/plain": ["array"]
                    }
                }),
            ),
            (
                "POST",
                "/bare",
                json!({ "bodyTypes": {
                    "application/json": ["object"], "application/xml": [], "text/plain": []
                } }),
            ),
        ]);
        let content = |path: &str| {
            let body = operation_of(&bundle, path, "post")["requestBody"]["content"].clone();
            let content = body.as_object().expect("a body").clone();
            let schemas = content
                .into_iter()
                .map(|(media, it)| (media, it["schema"].clone()));
            schemas.collect::<Vec<(String, Value)>>()
        };
        let expected = |schemas: Value| {
            let schemas = schemas.as_object().expect("an object").clone();
            schemas.into_iter().collect::<Vec<(String, Value)>>()
        };
        assert_eq!(
            content("/mixed"),
            expected(json!({
                "application/vnd.api+json": {
                    "type": ["object", "array"],
                    "properties": { "a": { "type": "string" } },
                    "items": {}
                },
                "application/octet-stream": { "type": "string", "format": "binary" },
                "text/plain": { "type": "array", "items": {} }
            }))
        );
        assert_eq!(
            content("/bare"),
            expected(json!({
                "application/json": {
                    "type": "object", "additionalProperties": true, "default": {}
                },
                "application/xml": { "type": "string" },
                "text/plain": { "type": "string" }
            }))
        );
    }

    #[test]
    fn the_fields_of_an_upload_have_their_names_and_a_file_is_one() {
        let bundle = bundle_of(&[(
            "POST",
            "/files",
            json!({ "multipart": true, "uploadFields": { "title": false, "file": true } }),
        )]);
        assert_eq!(
            operation_of(&bundle, "/files", "post")["requestBody"]["content"],
            json!({ "multipart/form-data": { "schema": {
                "type": "object",
                "properties": {
                    "title": { "type": "string" },
                    "file": { "type": "string", "format": "binary" }
                }
            } } })
        );
    }

    #[test]
    fn the_names_an_answer_had_are_in_the_response() {
        // The compiler writes a name as a JSON pointer.
        let named = json!({ "responsePointers": ["/id", "/name"], "lastStatus": 0 });
        let bundle = bundle_of(&[("GET", "/items", named), ("GET", "/bare", json!({}))]);
        let response = |path: &str, key: &str| {
            operation_of(&bundle, path, "get")["responses"][key]["content"].clone()
        };
        assert_eq!(
            response("/items", "default")["application/json"]["schema"]["properties"],
            json!({ "id": {}, "name": {} })
        );
        assert_eq!(response("/bare", "200"), Value::Null);
    }

    /// Postman and Bruno have room for one sign-in and drop the rest without a word.
    #[test]
    fn only_a_sign_in_of_several_headers_says_that_a_tool_may_take_one() {
        let about = |env: Value| {
            let mut value: Value = serde_json::from_str(test_support::BUNDLE).expect("JSON");
            value["auth"]["env"] = env;
            let bundle = ApiBundle::from_json(&value.to_string()).expect("a bundle");
            openapi(&bundle)["info"]["description"].to_string()
        };
        let one = about(json!({ "cookie": "A" }));
        assert!(!one.contains("sign-in"), "{one}");
        let two = about(json!({ "cookie": "A", "x-auth-key": "B" }));
        assert!(
            two.contains("The sign-in has 2 headers: cookie, x-auth-key."),
            "{two}"
        );
    }

    #[test]
    fn an_operation_that_nobody_described_is_titled_by_its_path() {
        // Two letters of Hangul as an address writes them. Any other escape stays one.
        let word = "%EC%83%81%ED%92%88";
        let title = |path: &str| {
            let path = path.replace("WORD", word);
            let bundle = bundle_of(&[("GET", path.as_str(), json!({}))]);
            operation_of(&bundle, &path, "get")["summary"].clone()
        };
        assert_eq!(title("/api/WORD/{id0}"), "GET /api/\u{c0c1}\u{d488}/{id0}");
        assert_eq!(title("/api/my%20WORD"), "GET /api/my \u{c0c1}\u{d488}");
        for kept in ["/a%22%22%22", "/a%0Ab", "/a%E2%80%AEb", "/a%ff", "/100%"] {
            assert_eq!(title(kept), format!("GET {kept}"));
        }
    }

    /// OpenAPI 3.1 takes a list of types, and `null` is one.
    #[test]
    fn a_flag_that_was_seen_with_several_types_has_them_all() {
        let seen =
            |kind: &str, types: &[&str]| json!({ "kind": kind, "required": false, "types": types });
        let bundle = bundle_of(&[(
            "POST",
            "/items",
            json!({
                "query": { "page": seen("int", &["int", "string"]) },
                "body": {
                    "json": {
                        "parent": seen("int", &["int", "null"]),
                        "rows": seen("array", &["null", "array"]),
                        "filter": seen("string", &["null"]),
                        // Edited by hand: what the bundle states counts.
                        "zip": seen("int", &["int", "string"]),
                    },
                    "form": { "size": seen("int", &["string", "int"]) }
                },
                "jsonTypes": { "zip": "string" }
            }),
        )]);
        let operation = operation_of(&bundle, "/items", "post");
        assert_eq!(
            operation["parameters"][0]["schema"],
            json!({ "type": ["string", "integer"] })
        );
        let properties = |content: &str| {
            operation["requestBody"]["content"][content]["schema"]["properties"].clone()
        };
        assert_eq!(
            properties("application/json"),
            json!({
                "parent": { "type": ["number", "null"] },
                "rows": { "type": ["array", "null"], "items": {} },
                "filter": { "description": "Pages sent no value but null." },
                "zip": { "type": "string" }
            })
        );
        assert_eq!(
            properties("application/x-www-form-urlencoded"),
            json!({ "size": { "type": ["string", "integer"] } })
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
    fn a_bundle_without_a_sign_in_has_an_empty_security_list() {
        let document = openapi(&bundle_of(&[("GET", "/a", json!({}))]));
        assert_eq!(
            (document.get("security"), document.get("components")),
            (Some(&json!([])), None)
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
