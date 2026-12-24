//! `graphql_probe` — audit a captured GraphQL endpoint for the misconfigurations
//! a GraphQL API commonly ships with.
//!
//! Offline (always, sends nothing): read the captured response body and, when it
//! already carries an introspection schema, report that introspection is exposed
//! and recon the schema (dangerous mutations/queries, sensitive fields).
//!
//! Active confirm (a few tiny reads, each gated by the fence): when the capture
//! did not already prove it, send the introspection query; send one aliased
//! batch of `__typename` to see whether the server runs every aliased operation
//! in one request (no alias/batch limit); and send one moderately nested query
//! to see whether a depth limit is missing. Each send goes through
//! [`rever_tools_http::send`], so the capture-not-send fence (loopback / lab)
//! gates it exactly like the other active probes; this file adds no fence logic.
//!
//! Introspection query and schema extraction are reused from the
//! `graphql_introspect` tool (rever-tools-inspect) rather than re-implemented.
//!
//! GraphQL methodology adapted from Claude-BugHunter (CC-BY-4.0),
//! github.com/elementalsouls/Claude-BugHunter — our own Rust, their checklist:
//! introspection-in-prod, batching/alias abuse, missing depth limits, and
//! field-level authorization gaps.

use std::sync::PoisonError;
use std::time::Duration;

use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef};
use rever_tools_api::utils::{ToolResult, err, ok};
use rever_tools_http::{RequestSpec, build_request_spec, send};
use rever_tools_inspect::graphql::{INTROSPECTION_QUERY, IntrospectedType, introspection_types};
use serde_json::{Value, json};

use crate::args::{text, validate};
use crate::{pretty, schema};

const SEND_TIMEOUT: Duration = Duration::from_secs(15);

/// How many aliased operations the batch probe sends, and the alias count at or
/// above which "the server ran them all" counts as no alias/batch limit.
const BATCH_ALIASES: usize = 10;

/// One issue found for the endpoint. `id` is the finding tag and the issue half
/// of the `(endpoint, issue)` dedupe key.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Issue {
    id: &'static str,
    severity: &'static str,
    /// `"vuln"` for a security weakness, `"info"` for endpoint-category recon
    /// that is not itself a bug (a mapped attack surface).
    category: &'static str,
    /// `true` while the issue still needs proof (a token, a real exploit); only
    /// introspection reaches `false` here, when observed directly.
    candidate: bool,
    title: String,
    detail: String,
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        _ => 1,
    }
}

/// Field-name verbs that mark a dangerous or privileged operation worth noting
/// as attack surface (not a vulnerability on its own).
const DANGEROUS_VERBS: [&str; 16] = [
    "delete",
    "destroy",
    "drop",
    "remove",
    "truncate",
    "wipe",
    "admin",
    "impersonate",
    "sudo",
    "grant",
    "revoke",
    "promote",
    "disable",
    "internal",
    "debug",
    "reset",
];

/// Field names that should be protected: exposing them in the schema is a
/// field-level authorization candidate (proving it needs the token context).
const SENSITIVE_FIELDS: [&str; 16] = [
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "privatekey",
    "private_key",
    "ssn",
    "creditcard",
    "credit_card",
    "sessionid",
    "session_id",
    "otp",
    "mfa",
    "salt",
];

/// The last path segment set, lowercased: `https://x/api/graphql?x=1` → the
/// segments `["api", "graphql"]`.
fn path_segments(url: &str) -> Vec<String> {
    let path = url
        .split("://")
        .nth(1)
        .and_then(|rest| rest.split(['?', '#']).next())
        .and_then(|rest| rest.split_once('/').map(|(_, path)| path))
        .unwrap_or("");
    path.split('/')
        .filter(|segment| !segment.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

/// Whether the URL's path has a `graphql` segment (`/graphql`, `/api/graphql`,
/// `/graphql/v1`).
fn path_is_graphql(url: &str) -> bool {
    path_segments(url)
        .iter()
        .any(|segment| segment == "graphql")
}

/// Whether a request body is a GraphQL operation: a JSON object with a `query`
/// (or `operationName`) field, or a non-empty JSON array of such objects (a
/// batch), or a raw `application/graphql` body that opens an operation.
fn body_is_graphql(body: &str) -> bool {
    match serde_json::from_str::<Value>(body) {
        Ok(Value::Object(fields)) => {
            fields.get("query").is_some_and(Value::is_string)
                || fields.contains_key("operationName")
        }
        Ok(Value::Array(ops)) => ops
            .first()
            .and_then(|op| op.get("query"))
            .is_some_and(Value::is_string),
        _ => {
            let head = body.trim_start();
            head.starts_with("query")
                || head.starts_with("mutation")
                || head.starts_with("subscription")
                || head.starts_with('{')
        }
    }
}

/// Whether a captured request looks like a GraphQL endpoint. Narrow on purpose:
/// a `/graphql` path or a GraphQL operation body, nothing broader, so
/// `graphql_probe` attaches only to real GraphQL endpoints and the scan's
/// needs_model_probe invariant is untouched.
pub fn is_graphql_endpoint(url: &str, body: Option<&str>) -> bool {
    path_is_graphql(url) || body.is_some_and(body_is_graphql)
}

/// The introspection-exposed issue. `source` names where it was observed, for
/// the detail text.
fn introspection_issue(source: &str) -> Issue {
    Issue {
        id: "graphql_introspection",
        severity: "medium",
        category: "vuln",
        candidate: false,
        title: "GraphQL introspection is exposed".to_owned(),
        detail: format!(
            "Introspection returned the full `__schema` ({source}), so the entire type system, every query and mutation, and all field names are public. Leaving introspection on in production hands an attacker a complete map of the API surface. Disable introspection outside development."
        ),
    }
}

/// The recon and field-authz issues read from an introspected schema. One
/// endpoint-category info issue listing dangerous operations, and one
/// field-level authz candidate listing sensitive fields, each emitted only when
/// something matched. Deduped by listing distinct names in order.
fn schema_issues(types: &[IntrospectedType]) -> Vec<Issue> {
    let mut dangerous: Vec<String> = Vec::new();
    let mut sensitive: Vec<String> = Vec::new();
    for type_ in types {
        for field in &type_.fields {
            let lower = field.to_ascii_lowercase();
            let qualified = format!("{}.{}", type_.name, field);
            if DANGEROUS_VERBS.iter().any(|verb| lower.contains(verb))
                && !dangerous.contains(&qualified)
            {
                dangerous.push(qualified.clone());
            }
            if SENSITIVE_FIELDS.iter().any(|name| lower.contains(name))
                && !sensitive.contains(&qualified)
            {
                sensitive.push(qualified);
            }
        }
    }
    let mut issues = Vec::new();
    if !dangerous.is_empty() {
        issues.push(Issue {
            id: "graphql_dangerous_operations",
            severity: "low",
            category: "info",
            candidate: true,
            title: format!("Schema exposes {} privileged operations", dangerous.len()),
            detail: format!(
                "The schema declares operations whose names suggest privileged or destructive behaviour: {}. These are attack surface to test for missing authorization, not a bug by themselves. Replay each as a lower-privilege (or anonymous) caller and confirm the resolver enforces the same authz the equivalent REST call does.",
                dangerous.join(", ")
            ),
        });
    }
    if !sensitive.is_empty() {
        issues.push(Issue {
            id: "graphql_field_authz",
            severity: "medium",
            category: "vuln",
            candidate: true,
            title: format!("Schema exposes {} sensitive fields", sensitive.len()),
            detail: format!(
                "The schema exposes fields that should be protected: {}. A field a role should not read is a field-level authorization candidate. Proving it needs the token context: request each field as a caller that should be denied and check the resolver returns null or an error, not the value.",
                sensitive.join(", ")
            ),
        });
    }
    issues
}

/// The crafted aliased batch: `query { a0: __typename a1: __typename ... }`, and
/// the alias names it uses, so the response can be checked for how many ran.
fn alias_batch_query(count: usize) -> (String, Vec<String>) {
    let aliases: Vec<String> = (0..count).map(|index| format!("a{index}")).collect();
    let selections = aliases
        .iter()
        .map(|alias| format!("{alias}: __typename"))
        .collect::<Vec<_>>()
        .join(" ");
    (format!("query {{ {selections} }}"), aliases)
}

/// A moderately nested query over introspection meta-fields: deep enough that a
/// server with a depth limit rejects it, light enough that a server without one
/// answers cheaply (no heavy data query).
const NESTED_PROBE_QUERY: &str =
    "query { __schema { types { fields { type { ofType { ofType { ofType { name } } } } } } } }";

/// How many of the `aliases` the server resolved: the alias keys present under
/// `data` (for a normal response) or across the per-entry `data` of an array
/// (JSON-array batching). A server with no alias/batch limit resolves them all.
fn aliases_executed(response_body: &str, aliases: &[String]) -> usize {
    let Ok(json) = serde_json::from_str::<Value>(response_body) else {
        return 0;
    };
    let count_in = |data: Option<&Value>| -> usize {
        let Some(Value::Object(fields)) = data else {
            return 0;
        };
        aliases
            .iter()
            .filter(|alias| fields.contains_key(alias.as_str()))
            .count()
    };
    match &json {
        Value::Array(entries) => entries
            .iter()
            .map(|entry| count_in(entry.get("data")))
            .sum(),
        _ => count_in(json.get("data")),
    }
}

/// Whether a response to [`NESTED_PROBE_QUERY`] shows no depth limit: the nested
/// query ran (a `data` object came back) and no error names depth / complexity /
/// cost. A depth-limited server rejects the query with such an error instead.
fn depth_limit_missing(response_body: &str) -> bool {
    let Ok(json) = serde_json::from_str::<Value>(response_body) else {
        return false;
    };
    let ran = json
        .get("data")
        .is_some_and(|data| data.is_object() && !data.is_null());
    if !ran {
        return false;
    }
    let depth_error = json
        .get("errors")
        .and_then(Value::as_array)
        .is_some_and(|errors| {
            errors.iter().any(|error| {
                error
                    .get("message")
                    .and_then(Value::as_str)
                    .map(str::to_ascii_lowercase)
                    .is_some_and(|message| {
                        ["depth", "complex", "cost", "nest", "too deep"]
                            .iter()
                            .any(|needle| message.contains(needle))
                    })
            })
        });
    !depth_error
}

/// The batching/alias-abuse candidate, once the active send showed the server
/// ran every aliased operation.
fn batching_issue(executed: usize) -> Issue {
    Issue {
        id: "graphql_batching",
        severity: "medium",
        category: "vuln",
        // Ten `__typename` cost nothing: a limit above ten, or one by cost, lets them
        // through too.
        candidate: true,
        title: "Server runs every aliased operation in one request".to_owned(),
        detail: format!(
            "One request aliased {executed} operations and the server resolved all of them, so it has no alias or batch limit up to that number. Without one an attacker can pack many operations into a single request to amplify enumeration and defeat per-request rate limiting (for example aliasing a login or OTP-verify mutation to brute-force it). This is a candidate until such a mutation runs many times in one request. Cap the number of aliases/operations per request and apply rate limiting per operation, not per request."
        ),
    }
}

/// The missing-depth-limit DoS candidate.
fn depth_issue() -> Issue {
    Issue {
        id: "graphql_no_depth_limit",
        severity: "medium",
        category: "vuln",
        candidate: true,
        title: "No query depth limit detected".to_owned(),
        detail: "A moderately nested query was accepted without a depth or cost error, so the server appears to enforce no depth limit. A deeply nested or cyclic query can then be used to exhaust server resources (a denial of service). This is a candidate until a cost/complexity control is confirmed absent. Add a maximum query depth and a cost/complexity budget.".to_owned(),
    }
}

/// Keep the strongest issue per `id`: a proven issue beats a candidate, then
/// higher severity wins. Collapses the offline and active views of the same
/// finding (notably introspection seen both in capture and on the live send).
fn dedup_issues(issues: Vec<Issue>) -> Vec<Issue> {
    let mut best: Vec<Issue> = Vec::new();
    for issue in issues {
        match best.iter_mut().find(|kept| kept.id == issue.id) {
            Some(kept) => {
                let stronger = (!issue.candidate, severity_rank(issue.severity))
                    > (!kept.candidate, severity_rank(kept.severity));
                if stronger {
                    *kept = issue;
                }
            }
            None => best.push(issue),
        }
    }
    best.sort_by_key(|issue| std::cmp::Reverse(severity_rank(issue.severity)));
    best
}

/// Build `{vulnerable, endpoint, active, findings, findingsCount, note}` from
/// the collected issues.
fn report(url: &str, introspection: &str, active_summary: Vec<Value>, issues: Vec<Issue>) -> Value {
    let issues = dedup_issues(issues);
    let findings: Vec<Value> = issues
        .iter()
        .map(|issue| {
            json!({
                "tag": issue.id,
                "severity": issue.severity,
                "category": issue.category,
                "status": if issue.candidate { "candidate" } else { "validated" },
                "title": issue.title,
                "detail": issue.detail,
            })
        })
        .collect();
    json!({
        // Top-level boolean: the scan's `probe_fired` keys on it, so the machine
        // records this probe as fired only when it proved something.
        "vulnerable": issues.iter().any(|issue| !issue.candidate),
        "endpoint": { "url": url, "introspection": introspection },
        "active": active_summary,
        "findings": findings,
        "findingsCount": findings.len(),
        "note": if findings.is_empty() {
            "No GraphQL weakness found. Introspection was off or blocked and the active probes showed alias and depth limits in place."
        } else {
            "An `info` category is mapped attack surface, not a bug; a `candidate` still needs proof (a token for field authz, a mutation that runs many times for aliases, a confirmed cost control for depth) and leaves `vulnerable` false."
        },
    })
}

/// Set one request header, replacing any existing value case-insensitively.
fn set_header(spec: &mut RequestSpec, name: &str, value: &str) {
    spec.headers
        .retain(|key, _| !key.eq_ignore_ascii_case(name));
    spec.headers.insert(name.to_owned(), value.to_owned());
}

/// A POST of `query` to the endpoint, reusing the captured request's auth
/// headers (Cookie / Authorization carried in `base`).
fn query_spec(base: &RequestSpec, query: &str) -> RequestSpec {
    let mut spec = base.clone();
    spec.method = "POST".to_owned();
    set_header(&mut spec, "content-type", "application/json");
    spec.body = Some(json!({ "query": query }).to_string());
    spec
}

/// Whether a send actually left the machine (not refused, not fence-recorded).
fn was_sent(out: &rever_tools_http::SendOutcome) -> bool {
    out.status != 0 && out.status != 204 && out.error.is_none()
}

pub struct GraphqlProbe;

impl Tool for GraphqlProbe {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "graphql_probe",
            "Audit a captured GraphQL endpoint. OFFLINE it reads the captured response and, if it already carries an introspection schema, reports that introspection is exposed (medium) and recons the schema: operations whose names look privileged/destructive (deleteUser, adminX, internal*) as endpoint-category info, and fields that should be protected (password, token, secret) as a field-level authorization candidate. ACTIVE (default on) it sends a few tiny reads when the capture did not already prove them: the introspection query (reusing graphql_introspect); one request aliasing __typename many times, reporting a candidate when the server runs them all (no alias/batch limit, used to defeat rate limiting and brute-force aliased mutations); and one moderately nested query, reporting a candidate when it is accepted without a depth/cost error (missing depth limit, a DoS candidate). Every send goes through the capture-not-send fence like the other active probes, so off a loopback/lab target a state-changing request is recorded, not sent. Dedupes by (endpoint, issue) and returns a top-level `vulnerable` boolean, true only for exposed introspection. GraphQL methodology adapted from Claude-BugHunter (CC-BY-4.0).",
            schema(
                json!({
                    "requestId": { "type": "string", "description": "A captured request to a GraphQL endpoint (its URL and auth headers are reused)" },
                    "activeConfirm": { "type": "boolean", "description": "Send the tiny introspection/batch/depth probes (default true); false to analyze the captured response only" }
                }),
                &["requestId"],
            ),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            if let Err(refusal) = validate(&self.def(), &args) {
                return refusal;
            }
            let request_id = text(&args, "requestId").unwrap_or_default().to_owned();
            let active_confirm = args
                .get("activeConfirm")
                .and_then(Value::as_bool)
                .unwrap_or(true);

            // One lock: read the captured response body (offline analysis) and
            // build the base spec for the active sends. Drop it before any send.
            let (response_body, base) = {
                let store = ctx.traffic.lock().unwrap_or_else(PoisonError::into_inner);
                let response_body = store
                    .get(&request_id)
                    .and_then(|stored| stored.response_body.clone());
                match build_request_spec(&store, Some(&request_id), None) {
                    Ok(spec) => (response_body, spec),
                    Err(error) => return err(error),
                }
            };

            let mut issues = Vec::new();
            let mut active_summary = Vec::new();

            // Offline: introspection + recon from the captured response, if any.
            let captured_schema = response_body.as_deref().and_then(introspection_types);
            if let Some(types) = &captured_schema {
                issues.push(introspection_issue("seen in the captured response"));
                issues.extend(schema_issues(types));
            }
            let introspection_state = if captured_schema.is_some() {
                "exposed (captured)"
            } else {
                "not seen in capture"
            };
            let mut introspection_label = introspection_state.to_owned();

            if active_confirm {
                // Introspection: only send if the capture did not already prove it.
                if captured_schema.is_none() {
                    let spec = query_spec(&base, INTROSPECTION_QUERY);
                    let out = send(&spec, SEND_TIMEOUT).await;
                    let schema = was_sent(&out)
                        .then(|| introspection_types(&out.body))
                        .flatten();
                    if let Some(types) = &schema {
                        issues.push(introspection_issue("returned by the live endpoint"));
                        issues.extend(schema_issues(types));
                        introspection_label = "exposed (live)".to_owned();
                    }
                    active_summary.push(json!({
                        "probe": "introspection",
                        "sent": was_sent(&out),
                        "status": out.status,
                        "introspectionEnabled": schema.is_some(),
                        "note": out.error.clone().unwrap_or_else(|| "sent introspection query".to_owned()),
                    }));
                }

                // Alias batching: one request, count how many aliases ran.
                let (batch_query, aliases) = alias_batch_query(BATCH_ALIASES);
                let out = send(&query_spec(&base, &batch_query), SEND_TIMEOUT).await;
                let executed = if was_sent(&out) {
                    aliases_executed(&out.body, &aliases)
                } else {
                    0
                };
                if executed >= BATCH_ALIASES {
                    issues.push(batching_issue(executed));
                }
                active_summary.push(json!({
                    "probe": "aliasBatch",
                    "sent": was_sent(&out),
                    "status": out.status,
                    "aliasesSent": aliases.len(),
                    "aliasesExecuted": executed,
                    "note": out.error.clone().unwrap_or_else(|| "sent one aliased batch".to_owned()),
                }));

                // Depth: one moderately nested query.
                let out = send(&query_spec(&base, NESTED_PROBE_QUERY), SEND_TIMEOUT).await;
                let missing = was_sent(&out) && depth_limit_missing(&out.body);
                if missing {
                    issues.push(depth_issue());
                }
                active_summary.push(json!({
                    "probe": "depth",
                    "sent": was_sent(&out),
                    "status": out.status,
                    "depthLimitMissing": missing,
                    "note": out.error.clone().unwrap_or_else(|| "sent one nested query".to_owned()),
                }));
            }

            ok(pretty(&report(
                &base.url,
                &introspection_label,
                active_summary,
                issues,
            )))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn types(entries: &[(&str, &str, &[&str])]) -> Vec<IntrospectedType> {
        entries
            .iter()
            .map(|(kind, name, fields)| IntrospectedType {
                kind: (*kind).to_owned(),
                name: (*name).to_owned(),
                fields: fields.iter().map(|f| (*f).to_owned()).collect(),
            })
            .collect()
    }

    #[test]
    fn matcher_accepts_a_graphql_path() {
        assert!(is_graphql_endpoint("https://x.test/graphql", None));
        assert!(is_graphql_endpoint("https://x.test/api/graphql?x=1", None));
        assert!(is_graphql_endpoint("https://x.test/graphql/v1", None));
        assert!(is_graphql_endpoint("https://x.test/v2/GraphQL", None));
    }

    #[test]
    fn matcher_accepts_a_graphql_operation_body() {
        assert!(is_graphql_endpoint(
            "https://x.test/api",
            Some(r#"{"query":"{ me { id } }"}"#)
        ));
        assert!(is_graphql_endpoint(
            "https://x.test/api",
            Some(r#"{"operationName":"Me","variables":{}}"#)
        ));
        // A batch array of operations.
        assert!(is_graphql_endpoint(
            "https://x.test/api",
            Some(r#"[{"query":"{ a }"},{"query":"{ b }"}]"#)
        ));
        // A raw application/graphql body.
        assert!(is_graphql_endpoint(
            "https://x.test/api",
            Some("query { me }")
        ));
    }

    #[test]
    fn matcher_rejects_a_plain_rest_endpoint() {
        assert!(!is_graphql_endpoint("https://x.test/api/users?id=1", None));
        assert!(!is_graphql_endpoint(
            "https://x.test/api/login",
            Some(r#"{"username":"a","password":"b"}"#)
        ));
        // A path segment that merely contains "graphql" is not a graphql segment.
        assert!(!is_graphql_endpoint("https://x.test/graphql-docs", None));
        assert!(!is_graphql_endpoint(
            "https://x.test/api/items",
            Some("not json, not an op")
        ));
    }

    #[test]
    fn schema_issues_flag_dangerous_operations_as_info() {
        let schema = types(&[
            (
                "OBJECT",
                "Mutation",
                &["deleteUser", "login", "resetPassword"],
            ),
            ("OBJECT", "Query", &["adminStats", "me"]),
        ]);
        let issues = schema_issues(&schema);
        let recon = issues
            .iter()
            .find(|issue| issue.id == "graphql_dangerous_operations")
            .expect("recon issue");
        assert_eq!(recon.category, "info");
        assert!(recon.candidate);
        // deleteUser, resetPassword, adminStats matched; login and me did not.
        assert!(recon.detail.contains("Mutation.deleteUser"));
        assert!(recon.detail.contains("Mutation.resetPassword"));
        assert!(recon.detail.contains("Query.adminStats"));
        assert!(!recon.detail.contains("Query.me"));
    }

    #[test]
    fn schema_issues_flag_sensitive_fields_as_authz_candidate() {
        let schema = types(&[
            ("OBJECT", "User", &["id", "email", "passwordHash", "apiKey"]),
            ("OBJECT", "Query", &["me"]),
        ]);
        let issues = schema_issues(&schema);
        let authz = issues
            .iter()
            .find(|issue| issue.id == "graphql_field_authz")
            .expect("authz issue");
        assert_eq!(authz.category, "vuln");
        assert_eq!(authz.severity, "medium");
        assert!(
            authz.candidate,
            "field authz needs the token context to prove"
        );
        assert!(authz.detail.contains("User.passwordHash"));
        assert!(authz.detail.contains("User.apiKey"));
    }

    #[test]
    fn schema_issues_empty_when_nothing_matches() {
        let schema = types(&[("OBJECT", "User", &["id", "name", "email"])]);
        assert!(schema_issues(&schema).is_empty());
    }

    #[test]
    fn aliases_executed_counts_resolved_aliases_object_and_array() {
        let (_, aliases) = alias_batch_query(3);
        // A normal response: all three aliases resolved under data.
        let object = r#"{"data":{"a0":"Query","a1":"Query","a2":"Query"}}"#;
        assert_eq!(aliases_executed(object, &aliases), 3);
        // Only two resolved (one errored out).
        let partial = r#"{"data":{"a0":"Query","a2":"Query"}}"#;
        assert_eq!(aliases_executed(partial, &aliases), 2);
        // JSON-array batching: each entry carries its own data.
        let array = r#"[{"data":{"a0":"Query"}},{"data":{"a1":"Query"}},{"data":{"a2":"Query"}}]"#;
        assert_eq!(aliases_executed(array, &aliases), 3);
        // Not a GraphQL result.
        assert_eq!(aliases_executed("nope", &aliases), 0);
        assert_eq!(
            aliases_executed(r#"{"errors":[{"message":"x"}]}"#, &aliases),
            0
        );
    }

    #[test]
    fn depth_limit_missing_only_when_nested_query_ran_without_depth_error() {
        // Data came back, no error: the depth limit is missing.
        assert!(depth_limit_missing(r#"{"data":{"__schema":{"types":[]}}}"#));
        // A depth/cost error means the limit is present.
        assert!(!depth_limit_missing(
            r#"{"errors":[{"message":"Query exceeds maximum depth of 5"}]}"#
        ));
        assert!(!depth_limit_missing(
            r#"{"data":null,"errors":[{"message":"query complexity too high"}]}"#
        ));
        // No data at all: nothing proven.
        assert!(!depth_limit_missing(
            r#"{"errors":[{"message":"unauthorized"}]}"#
        ));
        assert!(!depth_limit_missing("not json"));
        // Data plus an unrelated error still counts as ran-without-depth-error.
        assert!(depth_limit_missing(
            r#"{"data":{"__schema":{}},"errors":[{"message":"field deprecated"}]}"#
        ));
    }

    #[test]
    fn dedup_keeps_the_proven_introspection_over_a_duplicate() {
        let captured = introspection_issue("seen in the captured response");
        let live = introspection_issue("returned by the live endpoint");
        let out = dedup_issues(vec![captured, live]);
        assert_eq!(out.len(), 1, "same id collapses to one");
        assert_eq!(out[0].id, "graphql_introspection");
    }

    #[test]
    fn report_sets_vulnerable_and_counts_findings() {
        let schema = types(&[("OBJECT", "User", &["passwordHash"])]);
        let mut issues = vec![introspection_issue("seen in the captured response")];
        issues.extend(schema_issues(&schema));
        issues.push(batching_issue(10));
        let out = report(
            "https://x.test/graphql",
            "exposed (captured)",
            Vec::new(),
            issues,
        );
        assert_eq!(out["vulnerable"], json!(true));
        let findings = out["findings"].as_array().unwrap();
        assert_eq!(out["findingsCount"], json!(findings.len()));
        assert_eq!(findings.len(), 3);
        // Sorted by severity: medium findings before the low recon would be, but
        // here all are medium except none low, so just check the count and flag.
        assert!(findings.iter().any(|f| f["tag"] == "graphql_batching"));
    }

    #[test]
    fn candidates_alone_are_no_hit() {
        let out = report(
            "https://x.test/graphql",
            "not seen in capture",
            Vec::new(),
            vec![batching_issue(10), depth_issue()],
        );
        assert_eq!(out["vulnerable"], json!(false));
        let rows = out["findings"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| row["status"] == "candidate"));
    }

    #[test]
    fn report_marks_not_vulnerable_when_nothing_found() {
        let out = report(
            "https://x.test/graphql",
            "not seen in capture",
            Vec::new(),
            Vec::new(),
        );
        assert_eq!(out["vulnerable"], json!(false));
        assert_eq!(out["findingsCount"], json!(0));
    }

    #[test]
    fn alias_batch_query_builds_distinct_typename_aliases() {
        let (query, aliases) = alias_batch_query(4);
        assert_eq!(aliases, ["a0", "a1", "a2", "a3"]);
        assert!(query.starts_with("query { a0: __typename"));
        assert_eq!(query.matches("__typename").count(), 4);
    }
}
