//! Requests a tab sent or got while the user held it after a hand-off (a sign in, a
//! one-time code): a caller outside the app sees what went where, never what was in
//! it. The app marks such an entry; this is the one place that hides it. Kept apart
//! from the name-based masking so each can change on its own.

use std::borrow::Cow;

use rever_core::traffic::StoredRequest;

/// What stands in for a hidden value.
pub(crate) const HIDDEN: &str = "(hidden: captured while the user had the tab)";

/// Whether the caller may not see what is in `entry`.
pub(crate) fn hidden(entry: &StoredRequest) -> bool {
    entry.user_held && rever_tools_api::caller::is_external()
}

/// `entry` as the caller may see it. A hidden one keeps its method, host, path,
/// status, content type and sizes; its query, headers, bodies and initiator go.
pub(crate) fn for_caller(entry: &StoredRequest) -> Cow<'_, StoredRequest> {
    if !hidden(entry) {
        return Cow::Borrowed(entry);
    }
    let hide = |value: &Option<String>| value.as_ref().map(|_| HIDDEN.to_owned());
    Cow::Owned(StoredRequest {
        url: without_query(&entry.url),
        request_headers: None,
        response_headers: None,
        request_post_data: hide(&entry.request_post_data),
        request_post_data_base64: None,
        response_body: hide(&entry.response_body),
        response_body_base64: entry.response_body.as_ref().map(|_| false),
        initiator_stack: None,
        initiator_url: entry.initiator_url.as_deref().map(without_query),
        ..entry.clone()
    })
}

/// A WebSocket frame's payload as the caller may see it.
pub(crate) fn payload<'a>(entry: &StoredRequest, payload: &'a str) -> &'a str {
    if hidden(entry) { HIDDEN } else { payload }
}

fn without_query(url: &str) -> String {
    url.split(['?', '#']).next().unwrap_or(url).to_owned()
}

#[cfg(test)]
mod tests {
    use rever_tools_api::caller::as_external;

    use super::*;

    fn entry(user_held: bool) -> StoredRequest {
        StoredRequest {
            url: "https://bank.test/login?next=/home&code=123456".into(),
            host: "bank.test".into(),
            method: "POST".into(),
            status: Some(200),
            mime_type: Some("application/json".into()),
            encoded_data_length: Some(42),
            request_post_data: Some("user=a&password=hunter2".into()),
            response_body: Some("{\"token\":\"s3cr3t\"}".into()),
            request_headers: Some(
                [("cookie".to_owned(), "sid=1".to_owned())]
                    .into_iter()
                    .collect(),
            ),
            user_held,
            ..StoredRequest::default()
        }
    }

    #[tokio::test]
    async fn an_outside_caller_sees_where_a_held_request_went_but_not_what_it_carried() {
        let held = entry(true);
        let shown = as_external(async { for_caller(&held).into_owned() }).await;
        assert_eq!(shown.url, "https://bank.test/login");
        assert_eq!(shown.request_post_data.as_deref(), Some(HIDDEN));
        assert_eq!(shown.response_body.as_deref(), Some(HIDDEN));
        assert_eq!(shown.request_headers, None);
        let kept = |entry: &StoredRequest| {
            (
                entry.method.clone(),
                entry.host.clone(),
                entry.status,
                entry.mime_type.clone(),
                entry.encoded_data_length,
            )
        };
        assert_eq!(kept(&shown), kept(&held));
        assert_eq!(
            as_external(async { payload(&held, "otp 123456") }).await,
            HIDDEN
        );
    }

    #[tokio::test]
    async fn the_app_and_unmarked_requests_are_shown_whole() {
        let held = entry(true);
        assert_eq!(*for_caller(&held), held);
        let free = entry(false);
        let shown = as_external(async { for_caller(&free).into_owned() }).await;
        assert_eq!(shown, free);
    }

    #[tokio::test]
    async fn the_traffic_tools_hide_a_held_request_from_outside_callers_only() {
        use rever_tools_api::tool::{Tool, ToolContext};
        use serde_json::json;

        use crate::test_support::{call, put, request};

        let ctx = ToolContext::for_tests();
        let url = "https://bank.test/login?code=123456";
        let mut patch = request("1", url, "POST", "XHR");
        patch.request_post_data = Some("password=hunter2".into());
        patch.user_held = Some(true);
        put(&ctx, patch, 0);
        put(
            &ctx,
            request("2", "https://bank.test/home?tab=1", "GET", "XHR"),
            1,
        );
        let diff = json!({ "a": "1", "b": "2" });
        let wait = json!({ "path": "/login", "since": 0, "timeoutMs": 1 });
        let tools: [(&dyn Tool, _); 6] = [
            (&crate::traffic::GetRequest, json!({ "requestId": "1" })),
            (&crate::wait::WaitForRequest, wait),
            (&crate::traffic::ListRequests, json!({})),
            (&crate::har::HarExport, json!({})),
            (&crate::diff::RequestDiff, diff),
            (&crate::secrets::ScanSecrets, json!({})),
        ];
        for (tool, args) in tools {
            let name = tool.def().name;
            let outside = as_external(call(tool, &ctx, args.clone())).await.unwrap();
            assert!(!outside.contains("123456"), "{name} {outside}");
            assert!(!outside.contains("hunter2"), "{name} {outside}");
            let inside = call(tool, &ctx, args).await.unwrap();
            if name != "scan_secrets" {
                assert!(inside.contains("123456"), "{name} {inside}");
            }
        }
    }
}
