//! One URL that answers many operations (GraphQL over HTTP): a query, a mutation, a batch
//! of them in one request, an operation that goes by its hash and a subscription as a
//! stream. Each operation is a route of its own and shares method and path with the others.

use std::sync::Mutex;

use serde_json::{Value, json};

use crate::{
    http::{Request, Response},
    site::{Route, Site, ask, origin_of},
};

/// Answers a request and names its operations with a comma between them.
pub fn respond<S: Site>(
    request: &Request,
    user: Option<Value>,
    state: &Mutex<S::State>,
) -> (Response, String) {
    let body = match request.method.as_str() {
        "GET" => from_query(request),
        _ => serde_json::from_slice(&request.body).unwrap_or(Value::Null),
    };
    let (batch, calls) = match body {
        Value::Array(calls) => (true, calls),
        call => (false, vec![call]),
    };
    let names = calls
        .iter()
        .map(|call| name(call).unwrap_or("?"))
        .collect::<Vec<_>>()
        .join(",");
    let mut answers = Vec::new();
    let mut headers = Vec::new();
    for call in &calls {
        let route = name(call).and_then(|name| {
            S::ROUTES.iter().find(|route| {
                route.operation == name
                    && route.method == request.method
                    && route.path == request.path
                    && route.origin == origin_of::<S>(request)
            })
        });
        let Some(route) = route else {
            answers.push(refusal("unknown_operation", ""));
            continue;
        };
        if let Some(problem) = unreadable(route, call) {
            answers.push(problem);
            continue;
        }
        let variables = match &call["variables"] {
            Value::Object(variables) => json!(variables),
            _ => json!({}),
        };
        let (answer, more) = ask::<S>(route, request, variables, user.clone(), state);
        headers.extend(more);
        answers.push(match answer {
            Ok(Ok(value)) if route.stream => return (Response::events(&value), names),
            Ok(Ok(value)) => json!({ "data": value }),
            Ok(Err(fail)) => refused(&fail.body),
            Err(response) => refused(&serde_json::from_slice(&response.body).unwrap_or_default()),
        });
    }
    let answer = match batch {
        true => Value::Array(answers),
        false => answers.pop().unwrap_or(Value::Null),
    };
    let mut response = Response::json(200, &answer);
    for (name, value) in headers {
        response = response.header(name, &value);
    }
    (response, names)
}

/// A call that came in the query: the parameters of the same names as the body fields.
fn from_query(request: &Request) -> Value {
    let read = |name: &str| request.param(name).unwrap_or("").to_owned();
    let object = |name: &str| serde_json::from_str(&read(name)).unwrap_or(Value::Null);
    json!({
        "operationName": read("operationName"),
        "query": read("query"),
        "variables": object("variables"),
        "extensions": object("extensions"),
    })
}

fn name(call: &Value) -> Option<&str> {
    call["operationName"]
        .as_str()
        .filter(|name| !name.is_empty())
}

/// The refusal of a call whose document the server cannot read. A persisted operation
/// comes with its hash and every other one with its text.
fn unreadable<S>(route: &Route<S>, call: &Value) -> Option<Value> {
    if !route.persisted.is_empty() {
        let hash = &call["extensions"]["persistedQuery"]["sha256Hash"];
        return (hash != route.persisted).then(|| refusal("persisted_query_not_found", ""));
    }
    let known = call["query"]
        .as_str()
        .is_some_and(|text| text.contains(route.operation));
    (!known).then(|| refusal("missing_query", ""))
}

/// The body of a refused REST call in the words of GraphQL.
fn refused(body: &Value) -> Value {
    let about = ["field", "param", "header", "id"]
        .iter()
        .find_map(|key| body[*key].as_str())
        .unwrap_or("");
    refusal(body["error"].as_str().unwrap_or("internal"), about)
}

fn refusal(code: &str, about: &str) -> Value {
    let message = format!("{} {about}", code.replace('_', " "));
    json!({
        "errors": [{
            "message": message.trim(),
            "extensions": { "code": code.to_uppercase() },
        }],
        "data": null,
    })
}
