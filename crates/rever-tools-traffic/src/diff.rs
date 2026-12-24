//! `request_diff` and `find_api_base`.

use rever_analysis::request_diff::{
    API_BASE_TOP, Change, ChangeType, compute_api_base, diff_requests,
};
use rever_core::call_kind::http_address;
use rever_core::traffic::{ListFilter, MAX_ENTRIES, site_call};
use rever_tools_api::tool::{ToolContext, ToolDef};
use rever_tools_api::utils::ToolResult;
use serde_json::json;

use crate::args::{Args, limit_prop, prop, schema};
use crate::{held, ok_pretty, store};

tool!(
    RequestDiff,
    ToolDef::new(
        "request_diff",
        "Compare two captured requests (URL query params, headers, post body). Shows added/removed/changed keys.",
        schema(
            json!({
                "a": { "type": "string", "description": "First requestId" },
                "b": { "type": "string", "description": "Second requestId" }
            }),
            &["a", "b"],
        ),
    ),
    |ctx, args| request_diff(ctx, &args)
);

fn request_diff(ctx: &ToolContext, args: &Args) -> Result<ToolResult, String> {
    let a = args.required_str("a")?;
    let b = args.required_str("b")?;
    // Copied out: masking runs after the store is unlocked.
    let (req_a, req_b) = {
        let store = store(ctx);
        let Some(req_a) = store.get(a) else {
            return Err(format!("unknown requestId: {a}"));
        };
        let Some(req_b) = store.get(b) else {
            return Err(format!("unknown requestId: {b}"));
        };
        (
            held::for_caller(req_a).into_owned(),
            held::for_caller(req_b).into_owned(),
        )
    };
    let mut changes = diff_requests(&req_a, &req_b);
    // A caller outside the app sees that a credential header changed, not its values.
    if rever_tools_api::caller::is_external() {
        // Decoded names of both queries, as the `query.<name>` keys are.
        let mut names = rever_core::secret_scan::url_param_names(&req_a.url);
        names.extend(rever_core::secret_scan::url_param_names(&req_b.url));
        for change in &mut changes {
            let credential = change.key.strip_prefix("headers.").is_some_and(|name| {
                rever_core::secret_scan::is_credential_header(name)
                    || rever_core::secret_scan::is_secret_named_header(name)
            }) || change
                .key
                .strip_prefix("query.")
                .is_some_and(|name| rever_core::secret_scan::is_secret_param_among(name, &names));
            // `body.<path>`: a JSON body field; `body`: a body that is not JSON.
            let body_field = change
                .key
                .strip_prefix("body.")
                .map(|path| path.rsplit('.').next().unwrap_or(path));
            let values = [&mut change.from, &mut change.to].into_iter().flatten();
            if credential {
                for value in values {
                    if let Some(text) = value.as_str() {
                        *value = rever_core::secret_scan::mask(text).into();
                    }
                }
            } else if body_field
                .is_some_and(|name| rever_core::secret_scan::is_secret_param_among(name, &[]))
            {
                for value in values.filter(|value| !value.is_null()) {
                    *value = "****".into();
                }
            } else if body_field.is_some() || change.key == "body" {
                for value in values {
                    match value {
                        serde_json::Value::String(text) => {
                            *text = rever_core::secret_scan::mask_body_secrets(text).into_owned();
                        }
                        other => rever_core::secret_scan::mask_body_fields(other),
                    }
                }
            }
        }
    }
    let of =
        |kind: ChangeType| -> Vec<&Change> { changes.iter().filter(|c| c.kind == kind).collect() };
    ok_pretty(&json!({
        "a": { "requestId": a, "url": req_a.url, "method": req_a.method },
        "b": { "requestId": b, "url": req_b.url, "method": req_b.method },
        "changes": {
            "added": of(ChangeType::Added),
            "removed": of(ChangeType::Removed),
            "changed": of(ChangeType::Changed)
        }
    }))
}

tool!(
    FindApiBase,
    ToolDef::new(
        "find_api_base",
        "Analyze the captured API calls (fetch and XHR, form posts, file downloads, event streams, WebSockets) and find the most common host+path-prefix combinations — useful to identify the API base URL.",
        schema(
            json!({
                "host": prop("string", "Restrict to requests from this host substring"),
                "limit": limit_prop("Max calls to analyze, newest first (default 200)", 500)
            }),
            &[],
        ),
    ),
    |ctx, args| find_api_base(ctx, &args)
);

fn find_api_base(ctx: &ToolContext, args: &Args) -> Result<ToolResult, String> {
    let host = args.str("host")?;
    let limit = args.limit(500)?.unwrap_or(200);
    let store = store(ctx);
    let rows = store.list(&ListFilter {
        host: host.map(str::to_owned),
        limit: Some(MAX_ENTRIES),
        ..ListFilter::default()
    });
    // A socket counts to the site it was opened from.
    let urls: Vec<_> = rows
        .into_iter()
        .filter(|row| site_call(row).is_some())
        .take(limit)
        .map(|row| http_address(&row.url))
        .collect();
    let candidates = compute_api_base(&urls, API_BASE_TOP);
    ok_pretty(&json!({ "totalAnalyzed": urls.len(), "candidates": candidates }))
}

#[cfg(test)]
mod tests {
    use rever_tools_api::tool::ToolContext;

    use super::*;
    use crate::test_support::{call, call_json, put, request};

    #[tokio::test]
    async fn shows_diff_of_two_requests_as_added_removed_changed() {
        let ctx = ToolContext::for_tests();
        let mut first = request("1", "https://a.test/api?page=1&q=x", "POST", "XHR");
        first.request_post_data = Some(r#"{"name":"kim","age":1}"#.to_owned());
        put(&ctx, first, 100);
        let mut second = request("2", "https://a.test/api?page=2&sort=asc", "POST", "XHR");
        second.request_post_data = Some(r#"{"name":"lee","age":1}"#.to_owned());
        put(&ctx, second, 200);

        let text = call(&RequestDiff, &ctx, json!({ "a": "1", "b": "2" }))
            .await
            .unwrap();
        assert_eq!(
            text,
            r#"{
  "a": {
    "requestId": "1",
    "url": "https://a.test/api?page=1&q=x",
    "method": "POST"
  },
  "b": {
    "requestId": "2",
    "url": "https://a.test/api?page=2&sort=asc",
    "method": "POST"
  },
  "changes": {
    "added": [
      {
        "type": "added",
        "key": "query.sort",
        "to": "asc"
      }
    ],
    "removed": [
      {
        "type": "removed",
        "key": "query.q",
        "from": "x"
      }
    ],
    "changed": [
      {
        "type": "changed",
        "key": "query.page",
        "from": "1",
        "to": "2"
      },
      {
        "type": "changed",
        "key": "body.name",
        "from": "kim",
        "to": "lee"
      }
    ]
  }
}"#
        );
    }

    #[tokio::test]
    async fn masks_credential_headers_for_external_callers_only() {
        let ctx = ToolContext::for_tests();
        for (id, cookie) in [
            ("1", "sid=first-session-value"),
            ("2", "sid=second-session-value"),
        ] {
            let mut patch = request(id, "https://a.test/api", "GET", "XHR");
            patch.request_headers = Some(
                [("Cookie", cookie), ("Accept", id)]
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    .collect(),
            );
            put(&ctx, patch, 100);
        }
        let args = json!({ "a": "1", "b": "2" });
        let inside = call(&RequestDiff, &ctx, args.clone()).await.unwrap();
        assert!(inside.contains("sid=first-session-value"), "{inside}");
        let outside = rever_tools_api::caller::as_external(call(&RequestDiff, &ctx, args))
            .await
            .unwrap();
        assert!(!outside.contains("session-value"), "{outside}");
        assert!(
            outside.contains("headers.cookie") && outside.contains("headers.accept"),
            "{outside}"
        );
        assert!(outside.contains(r#""to": "2""#), "{outside}");
    }

    #[tokio::test]
    async fn same_request_has_no_diff() {
        let ctx = ToolContext::for_tests();
        put(&ctx, request("1", "https://a.test/api", "GET", "XHR"), 100);
        let out = call_json(&RequestDiff, &ctx, json!({ "a": "1", "b": "1" })).await;
        assert_eq!(
            out["changes"],
            json!({ "added": [], "removed": [], "changed": [] })
        );
    }

    #[tokio::test]
    async fn reports_unknown_request_checking_a_first() {
        let ctx = ToolContext::for_tests();
        put(&ctx, request("1", "https://a.test/api", "GET", "XHR"), 100);
        assert_eq!(
            call(&RequestDiff, &ctx, json!({ "a": "x", "b": "y" })).await,
            Err("unknown requestId: x".to_owned())
        );
        assert_eq!(
            call(&RequestDiff, &ctx, json!({ "a": "1", "b": "y" })).await,
            Err("unknown requestId: y".to_owned())
        );
        assert!(call(&RequestDiff, &ctx, json!({ "a": "1" })).await.is_err());
    }

    #[tokio::test]
    async fn finds_most_common_api_base_url_from_xhr_and_fetch_requests() {
        let ctx = ToolContext::for_tests();
        put(
            &ctx,
            request("1", "https://api.a.test/v1/users/1", "GET", "Fetch"),
            100,
        );
        put(
            &ctx,
            request("2", "https://api.a.test/v1/users/2", "GET", "XHR"),
            200,
        );
        put(
            &ctx,
            request("3", "https://api.a.test/v2/items", "GET", "XHR"),
            300,
        );
        put(
            &ctx,
            request("4", "https://b.test/v1/users", "GET", "Fetch"),
            400,
        );
        // Not an API call: left out.
        put(
            &ctx,
            request("5", "https://api.a.test/v1/users/app.js", "GET", "Script"),
            500,
        );

        let text = call(&FindApiBase, &ctx, json!({})).await.unwrap();
        assert_eq!(
            text,
            r#"{
  "totalAnalyzed": 4,
  "candidates": [
    {
      "base": "https://api.a.test/v1/users",
      "count": 2
    },
    {
      "base": "https://b.test/v1/users",
      "count": 1
    },
    {
      "base": "https://api.a.test/v2/items",
      "count": 1
    }
  ]
}"#
        );

        let by_host = call_json(&FindApiBase, &ctx, json!({ "host": "b.test" })).await;
        assert_eq!(by_host["totalAnalyzed"], 1);
        let limited = call_json(&FindApiBase, &ctx, json!({ "limit": 1 })).await;
        assert_eq!(limited["totalAnalyzed"], 1);
        assert!(
            call(&FindApiBase, &ctx, json!({ "limit": 501 }))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn api_base_counts_every_kind_of_call_and_no_static_file() {
        let ctx = ToolContext::for_tests();
        for (id, method, url, kind, mime) in [
            (
                "list",
                "GET",
                "https://a.test/v1/shop/items.json",
                "XHR",
                "",
            ),
            (
                "form",
                "POST",
                "https://a.test/v1/shop/order",
                "Document",
                "text/html",
            ),
            (
                "file",
                "GET",
                "https://a.test/v1/shop/bill",
                "Document",
                "text/csv",
            ),
            ("live", "GET", "wss://a.test/v1/shop/live", "WebSocket", ""),
            (
                "news",
                "GET",
                "https://a.test/v1/shop/news",
                "Other",
                "text/event-stream",
            ),
            // A page, its files and the browser's own question before a call.
            (
                "page",
                "GET",
                "https://a.test/v1/shop/page",
                "Document",
                "text/html",
            ),
            ("icon", "GET", "https://a.test/v1/shop/cart.svg", "XHR", ""),
            (
                "words",
                "GET",
                "https://a.test/assets/locales/ko.json",
                "XHR",
                "",
            ),
            ("asks", "OPTIONS", "https://a.test/v1/shop/order", "XHR", ""),
        ] {
            let mut patch = request(id, url, method, kind);
            (patch.status, patch.mime_type) = (Some(200), Some(mime.to_owned()));
            put(&ctx, patch, 100);
        }
        assert_eq!(
            call_json(&FindApiBase, &ctx, json!({})).await,
            json!({
                "totalAnalyzed": 5,
                "candidates": [{ "base": "https://a.test/v1/shop", "count": 5 }]
            })
        );
    }

    #[tokio::test]
    async fn masks_url_and_query_credential_changes_for_external_callers() {
        let ctx = ToolContext::for_tests();
        put(
            &ctx,
            request(
                "1",
                "https://a.test/api?page=1&token=s3cr3t-one",
                "GET",
                "XHR",
            ),
            100,
        );
        put(
            &ctx,
            request(
                "2",
                "https://a.test/api?page=2&token=s3cr3t-two",
                "GET",
                "XHR",
            ),
            100,
        );
        let args = json!({ "a": "1", "b": "2" });
        let inside = call(&RequestDiff, &ctx, args.clone()).await.unwrap();
        assert!(
            inside.contains("s3cr3t-one") && inside.contains("s3cr3t-two"),
            "{inside}"
        );
        let outside = rever_tools_api::caller::as_external(call(&RequestDiff, &ctx, args))
            .await
            .unwrap();
        assert!(!outside.contains("s3cr3t"), "{outside}");
        assert!(
            outside.contains("query.token") && outside.contains("query.page"),
            "{outside}"
        );
    }

    /// A changed header named like a key is masked for an outside caller too.
    #[tokio::test]
    async fn masks_a_changed_secret_named_header_for_external_callers() {
        let ctx = ToolContext::for_tests();
        for (id, key) in [("1", "fake-airbnb-key-one"), ("2", "fake-airbnb-key-two")] {
            let mut patch = request(id, "http://127.0.0.1:9/api", "GET", "XHR");
            patch.request_headers = Some(
                [("X-Airbnb-Api-Key".to_owned(), key.to_owned())]
                    .into_iter()
                    .collect(),
            );
            put(&ctx, patch, 100);
        }
        let args = json!({ "a": "1", "b": "2" });
        let inside = call(&RequestDiff, &ctx, args.clone()).await.unwrap();
        assert!(inside.contains("fake-airbnb-key-two"), "{inside}");
        let outside = rever_tools_api::caller::as_external(call(&RequestDiff, &ctx, args))
            .await
            .unwrap();
        assert!(!outside.contains("fake-airbnb-key"), "{outside}");
        assert!(
            outside.to_lowercase().contains("headers.x-airbnb-api-key"),
            "{outside}"
        );
    }

    #[tokio::test]
    async fn masks_a_changed_code_only_next_to_state_for_external_callers() {
        let ctx = ToolContext::for_tests();
        put(
            &ctx,
            request(
                "1",
                "https://a.test/cb?code=s3cr3t-c1&state=s",
                "GET",
                "Document",
            ),
            100,
        );
        put(
            &ctx,
            request(
                "2",
                "https://a.test/cb?code=s3cr3t-c2&state=s",
                "GET",
                "Document",
            ),
            100,
        );
        put(
            &ctx,
            request("3", "https://a.test/p?code=KR", "GET", "XHR"),
            100,
        );
        put(
            &ctx,
            request("4", "https://a.test/p?code=JP", "GET", "XHR"),
            100,
        );
        let diff = |a: &str, b: &str| {
            let args = json!({ "a": a, "b": b });
            rever_tools_api::caller::as_external(call(&RequestDiff, &ctx, args))
        };
        let oauth = diff("1", "2").await.unwrap();
        assert!(!oauth.contains("s3cr3t"), "{oauth}");
        let country = diff("3", "4").await.unwrap();
        assert!(
            country.contains("KR") && country.contains("JP"),
            "{country}"
        );
    }

    #[tokio::test]
    async fn reads_an_encoded_code_name_decoded() {
        let ctx = ToolContext::for_tests();
        put(
            &ctx,
            request(
                "1",
                "https://a.test/cb?c%6Fde=s3cr3t-c1&state=s",
                "GET",
                "Document",
            ),
            100,
        );
        put(
            &ctx,
            request(
                "2",
                "https://a.test/cb?c%6Fde=s3cr3t-c2&state=s",
                "GET",
                "Document",
            ),
            100,
        );
        let args = json!({ "a": "1", "b": "2" });
        let outside = rever_tools_api::caller::as_external(call(&RequestDiff, &ctx, args))
            .await
            .unwrap();
        assert!(outside.contains("query.code"), "{outside}");
        assert!(!outside.contains("s3cr3t"), "{outside}");
    }
}
