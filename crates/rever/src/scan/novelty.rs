//! What makes an API call new to an exploring scan, so a page shape is sampled and not
//! walked ([`super::SHAPE_REPEATS`]). Only names and structure go into a key, never
//! values.

use rever_analysis::endpoint_template::is_id;
use rever_scope::fence::is_loopback_host;
use rever_scope::scope::scope_key;
use serde_json::Value;

/// How deep the field names of a body are read: `data` and `data.jobs`.
const NAME_DEPTH: u8 = 2;
/// The largest body whose field names are read. A larger one is not parsed: the
/// app reads the calls under the capture's lock.
const NAME_BYTES: usize = 256 * 1024;

/// Whether a field or query name is a value: an id, a slug, a handle, an email, a
/// domain, a `Type:id` key or a long token. It reads as `:id`. A long name of plain
/// letters and underscores (`recommendedJobPostings`) is a field, not a token.
fn names_a_value(name: &str) -> bool {
    let plain = name.chars().all(|c| c.is_ascii_alphabetic() || c == '_');
    is_id(name)
        || name.len() > 20 && !plain
        || name.contains(['-', '@', '.', ':'])
        || name.contains(|c: char| c.is_ascii_digit())
}

/// The key that tells an answered call from the ones the scan saw: method, origin and
/// path with ids, item names and the calling page's own last segment folded, the
/// query's names, the GraphQL operation or JSON-RPC method, and the field names of the
/// request and the response. `None` for a call off the sites of `targets` (the target
/// as typed and where it landed): an ad, analytics or RUM host says nothing about the
/// site's pages.
pub(super) fn novelty_key(
    targets: &[&str],
    page: Option<&str>,
    method: &str,
    url: &str,
    body: Option<&str>,
    response: Option<&str>,
) -> Option<String> {
    let parsed = url::Url::parse(url).ok()?;
    let same_site = targets.iter().any(|target| {
        scope_key(url).is_some() && scope_key(url) == scope_key(target)
            || is_loopback_host(target) && is_loopback_host(url)
    });
    if !same_site {
        return None;
    }
    let own = page
        .and_then(|page| url::Url::parse(page).ok())
        .and_then(|page| {
            page.path_segments()?
                .rfind(|segment| !segment.is_empty())
                .map(str::to_owned)
        });
    let path: Vec<&str> = parsed
        .path()
        .split('/')
        .map(|segment| {
            let folded = !segment.is_empty()
                && (is_id(segment)
                    || super::names_an_item(segment)
                    || Some(segment) == own.as_deref());
            if folded { ":id" } else { segment }
        })
        .collect();
    let mut query: Vec<String> = parsed
        .query_pairs()
        .map(|(name, _)| {
            if names_a_value(&name) {
                ":id".to_owned()
            } else {
                name.into_owned()
            }
        })
        .collect();
    query.sort();
    query.dedup();
    let body = body.filter(|body| body.len() <= NAME_BYTES);
    let request = body.and_then(|body| serde_json::from_str::<Value>(body).ok());
    let operation = operation(&parsed, request.as_ref());
    let request_names = match &request {
        Some(value) => names(value),
        None => body.map(super::probes::body_params).unwrap_or_default(),
    };
    let response_names = response
        .filter(|body| body.len() <= NAME_BYTES)
        .and_then(|body| serde_json::from_str::<Value>(body).ok())
        .map(|value| names(&value))
        .unwrap_or_default();
    Some(format!(
        "{} {}{}?{} op={} req={} res={}",
        method.to_ascii_uppercase(),
        parsed.origin().ascii_serialization(),
        path.join("/"),
        query.join("&"),
        operation,
        request_names.join(","),
        response_names.join(",")
    ))
}

/// The GraphQL `operationName` (in the query or the body, each of a batch) or the
/// JSON-RPC `method` of a call. Empty without one.
pub(super) fn operation(url: &url::Url, body: Option<&Value>) -> String {
    let of = |value: &Value| {
        let field = |name: &str| value.get(name).and_then(Value::as_str);
        field("operationName")
            .or_else(|| value.get("jsonrpc").and(field("method")))
            .map(str::to_owned)
    };
    let mut names: Vec<String> = match body {
        Some(Value::Array(batch)) => batch.iter().filter_map(of).collect(),
        Some(value) => of(value).into_iter().collect(),
        None => Vec::new(),
    };
    names.extend(
        url.query_pairs()
            .filter(|(name, _)| name == "operationName")
            .map(|(_, value)| value.into_owned()),
    );
    names.join("+")
}

/// The field names of a JSON value to [`NAME_DEPTH`], sorted: an array stands for its
/// first item. A key that names a value ([`names_a_value`]) reads as `:id`.
fn names(value: &Value) -> Vec<String> {
    fn walk(value: &Value, depth: u8, prefix: &str, out: &mut Vec<String>) {
        match value {
            Value::Object(fields) => {
                for (key, inner) in fields {
                    let key = if names_a_value(key) { ":id" } else { key };
                    let name = format!("{prefix}{key}");
                    if depth > 1 {
                        walk(inner, depth - 1, &format!("{name}."), out);
                    }
                    out.push(name);
                }
            }
            Value::Array(items) => {
                if let Some(first) = items.first() {
                    walk(first, depth, prefix, out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(value, NAME_DEPTH, "", &mut out);
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SITE: &str = "https://www.shop.test/";

    fn key(page: &str, method: &str, url: &str, body: Option<&str>, response: &str) -> String {
        novelty_key(&[SITE], Some(page), method, url, body, Some(response)).unwrap()
    }

    /// The key of a GET of `url` from the site's root that answered `response`.
    fn key_of(url: &str, response: &str) -> String {
        key(SITE, "GET", url, None, response)
    }

    #[test]
    fn two_articles_calling_their_own_slug_share_a_key() {
        let response = r#"{"id":1,"title":"x","author":{"name":"y"}}"#;
        let call = |slug: &str| {
            key(
                &format!("https://blog.shop.test/article/{slug}"),
                "GET",
                &format!("https://api.shop.test/api/articles/{slug}?lang=en"),
                None,
                response,
            )
        };
        assert_eq!(call("how-to-build-x"), call("why"));
    }

    #[test]
    fn a_call_off_the_site_has_no_key() {
        let rum = |n: u32| {
            novelty_key(
                &[SITE],
                None,
                "POST",
                &format!("https://rum.datadoghq.test/api/v2/rum/{n}a"),
                None,
                None,
            )
        };
        assert_eq!((rum(1), rum(2)), (None, None));
    }

    #[test]
    fn graphql_operations_on_one_endpoint_are_told_apart() {
        let call = |op: &str, response: &str| {
            key(
                &format!("{SITE}my/x"),
                "POST",
                "https://www.shop.test/graphql",
                Some(&format!(
                    r#"{{"operationName":"{op}","query":"q","variables":{{"first":10}}}}"#
                )),
                response,
            )
        };
        let career = call("CareerStatus", r#"{"data":{"career":{"step":1}}}"#);
        let activity = call("ActivityLog", r#"{"data":{"activity":[{"at":1}]}}"#);
        assert_ne!(career, activity);
        assert_eq!(
            career,
            call("CareerStatus", r#"{"data":{"career":{"step":2}}}"#)
        );
    }

    #[test]
    fn json_rpc_methods_are_told_apart() {
        let call = |method: &str| {
            key(
                &format!("{SITE}my/x"),
                "POST",
                "https://www.shop.test/rpc",
                Some(&format!(
                    r#"{{"jsonrpc":"2.0","method":"{method}","params":[1]}}"#
                )),
                r#"{"result":1}"#,
            )
        };
        assert_ne!(call("jobs.list"), call("billing.get"));
    }

    #[test]
    fn hyphenated_screens_differ_by_what_their_calls_return() {
        let career = key(
            &format!("{SITE}my/career-status"),
            "GET",
            "https://www.shop.test/api/career-status",
            None,
            r#"{"steps":[{"name":"a"}]}"#,
        );
        let activity = key(
            &format!("{SITE}my/activity-log"),
            "GET",
            "https://www.shop.test/api/activity-log",
            None,
            r#"{"events":[{"at":1}]}"#,
        );
        assert_ne!(career, activity);
    }

    #[test]
    fn keys_and_query_names_that_are_values_fold() {
        let call = |key: &str| {
            key_of(
                &format!("https://www.shop.test/api/users?{key}=1"),
                &format!(r#"{{"users":{{"{key}":{{"name":"x"}}}}}}"#),
            )
        };
        for (first, second) in [
            ("u_123", "u_456"),
            ("ann@shop.test", "bob@shop.test"),
            ("shop.test", "blog.test"),
            ("Post:abc", "Post:xyz"),
            ("aGVsbG8gd29ybGQgdGhpcyBpcw", "dGhpcyBpcyBhbm90aGVyIGlk"),
        ] {
            assert_eq!(call(first), call(second), "{first}");
        }
        assert_ne!(call("users"), call("orders"));
    }

    #[test]
    fn long_plain_field_names_stay_apart_and_long_tokens_fold() {
        let root = |field: &str| {
            key_of(
                "https://www.shop.test/graphql",
                &format!(r#"{{"data":{{"{field}":[{{"id":1}}]}}}}"#),
            )
        };
        assert_ne!(
            root("subscriptionExpiresAt"),
            root("recommendedJobPostings")
        );
        assert_eq!(
            root("abcdefghijklmnopqrstuv+w"),
            root("zyxwvutsrqponmlkjihgfe/x")
        );
        assert_eq!(
            root("aGVsbG8gd29ybGQgdGhpcyBpcw"),
            root("dGhpcyBpcyBhbm90aGVyIGlk")
        );
    }

    #[test]
    fn a_call_on_the_site_the_target_landed_on_has_a_key() {
        let call = |targets: &[&str]| {
            novelty_key(
                targets,
                None,
                "GET",
                "https://api.shop-store.test/v1/cart",
                None,
                Some("{}"),
            )
        };
        assert_eq!(call(&[SITE]), None);
        assert!(call(&[SITE, "https://www.shop-store.test/home"]).is_some());
    }

    #[test]
    fn a_large_body_gives_no_field_names() {
        let big = format!(r#"{{"items":[{{"name":"{}"}}]}}"#, "x".repeat(NAME_BYTES));
        let url = "https://www.shop.test/api/items";
        assert_eq!(key_of(url, &big), key_of(url, "not json"));
    }

    #[test]
    fn values_never_reach_the_key() {
        let call = key(
            &format!("{SITE}my/x"),
            "POST",
            "https://www.shop.test/api/login?next=secret-page",
            Some(r#"{"email":"me@shop.test","password":"hunter2"}"#),
            r#"{"token":"abc"}"#,
        );
        assert!(
            !["me@shop.test", "hunter2", "abc", "secret-page"]
                .iter()
                .any(|value| call.contains(value)),
            "{call}"
        );
    }
}
