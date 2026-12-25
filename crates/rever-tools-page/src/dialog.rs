//! The page's alert/confirm/prompt history
//! and the in-page override that records it.
//!
//! The history of native dialogs and the auto-dismiss switch are the engine's
//! (`Browser::dialog_history` and its neighbours); an engine without them has an
//! empty history and reports the two switches as unsupported.

use rever_tools_api::caller::is_external;
use rever_tools_api::tool::{ToolDef, ToolRegistry};
use serde_json::{Value, json};

use crate::{no_args, pretty, schema};

const INJECT_OVERRIDE: &str = r#"(() => {
  window.__revDialogOverride = undefined;
  window.__revDialogHistory = window.__revDialogHistory || [];
  function record(type, message, def) {
    const entry = { type, message: String(message ?? ''), ts: Date.now() };
    if (def !== undefined) entry.default = String(def);
    window.__revDialogHistory.push(entry);
    try { console.log('[rev-' + type + ']', message); } catch(e) {}
  }
  window.alert = function(msg) { record('alert', msg); };
  window.confirm = function(msg) { record('confirm', msg); return true; };
  window.prompt = function(msg, def) { record('prompt', msg, def); return def == null ? '' : String(def); };
  return 'ok';
})()"#;

pub fn register(registry: &mut ToolRegistry) {
    registry.register(DialogHistory);
    registry.register(DialogSetAutoDismiss);
    registry.register(DialogClearHistory);
    registry.register(DialogInjectOverride);
}

tool!(
    DialogHistory,
    ToolDef::new(
        "dialog_history",
        "List recent JavaScript dialog events (alert/confirm/prompt) that the page tried to open. Useful to see what message a challenge popped — the agent never sees the modal because rever-browser auto-dismisses, but the content is recorded here. Also queries the in-page history captured by the script override.",
        schema(
            json!({
                "limit": {
                    "description": "Default 50",
                    "type": "integer",
                    "exclusiveMinimum": 0,
                    "maximum": 200
                }
            }),
            &[]
        )
    ),
    |ctx, args| {
        let limit = args.0.get("limit").and_then(Value::as_u64).unwrap_or(50);
        // An engine without native dialog handling has no history and the default switch.
        let (auto_dismiss, mut native) = ctx
            .browser
            .dialog_history(limit as usize)
            .await
            .unwrap_or((true, Vec::new()));
        // What a page said while the user held its tab is theirs alone.
        if is_external() {
            native.retain(|dialog| !dialog.user_held);
        }
        // Page-side history (from the injected override). A page that cannot answer
        // has none: this never fails the call.
        let page_history = match ctx
            .browser
            .evaluate("JSON.stringify(window.__revDialogHistory || [])")
            .await
        {
            Ok(Value::String(history)) => serde_json::from_str(&history).ok(),
            _ => None,
        };
        Ok(pretty(&json!({
            "autoDismiss": auto_dismiss,
            "cdpHistory": native,
            "pageHistory": page_history.unwrap_or_else(|| json!([])),
        })))
    }
);

tool!(
    DialogSetAutoDismiss,
    ToolDef::new(
        "dialog_set_auto_dismiss",
        "Toggle whether native JS dialogs are auto-dismissed. Default true (recommended). Turn off if you want to see real alert/confirm/prompt modals.",
        schema(json!({ "enabled": { "type": "boolean" } }), &["enabled"])
    ),
    |ctx, args| {
        let enabled = args
            .0
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        ctx.browser.set_dialog_auto_dismiss(enabled).await?;
        Ok(format!("auto-dismiss = {enabled}"))
    }
);

tool!(
    DialogClearHistory,
    ToolDef::new(
        "dialog_clear_history",
        "Clear the CDP-side dialog history buffer.",
        no_args()
    ),
    |ctx, _args| {
        ctx.browser.clear_dialog_history().await?;
        Ok("cleared".to_owned())
    }
);

tool!(
    DialogInjectOverride,
    ToolDef::new(
        "dialog_inject_override",
        "Re-inject the alert/confirm/prompt override into the active page. Useful if a page replaced window.alert with its own implementation after load.",
        no_args()
    ),
    |ctx, _args| {
        ctx.browser.evaluate(INJECT_OVERRIDE).await?;
        Ok("re-injected dialog override on current page".to_owned())
    }
);

#[cfg(test)]
mod tests {
    use serde_json::json;

    use rever_tools_api::tool::unsupported;

    use super::*;
    use crate::test_support::{
        FakeBrowser, call, context, invalid, not_int, rejected, too_big, too_small,
    };

    #[tokio::test]
    async fn returns_dialog_history_recorded_by_page() {
        let history = r#"[{"type":"alert","message":"hi","ts":1}]"#;
        let (browser, ctx) = context(FakeBrowser::answering([Ok(json!(history))]));
        assert_eq!(
            call(&DialogHistory, &ctx, json!({ "limit": 200 })).await,
            Ok(concat!(
                "{\n",
                "  \"autoDismiss\": true,\n",
                "  \"cdpHistory\": [],\n",
                "  \"pageHistory\": [\n",
                "    {\n",
                "      \"type\": \"alert\",\n",
                "      \"message\": \"hi\",\n",
                "      \"ts\": 1\n",
                "    }\n",
                "  ]\n",
                "}"
            )
            .to_owned())
        );
        assert_eq!(
            browser.calls(),
            ["evaluate:JSON.stringify(window.__revDialogHistory || [])"]
        );
    }

    /// A page that opened one dialog while the user held its tab and one after.
    struct HeldDialog;

    impl rever_tools_api::tool::Browser for HeldDialog {
        fn dialog_history(
            &self,
            _: usize,
        ) -> rever_tools_api::tool::BoxFuture<
            '_,
            Result<(bool, Vec<rever_tools_api::tool::DialogRecord>), String>,
        > {
            let dialog = |message: &str, user_held| rever_tools_api::tool::DialogRecord {
                ts: 1,
                kind: "alert".to_owned(),
                message: message.to_owned(),
                url: String::new(),
                answer: None,
                tab: 1,
                user_held,
                for_caller: false,
            };
            Box::pin(async move {
                Ok((
                    true,
                    vec![dialog("code MARKER", true), dialog("saved", false)],
                ))
            })
        }
    }

    #[tokio::test]
    async fn an_outside_caller_never_sees_a_dialog_of_a_held_tab() {
        let dir = std::env::temp_dir().join(format!("rever-tools-page-{}", std::process::id()));
        let ctx = rever_tools_api::tool::ToolContext::new(
            std::sync::Arc::default(),
            std::sync::Arc::new(HeldDialog),
            dir,
        );
        let outside = rever_tools_api::caller::as_external(call(&DialogHistory, &ctx, json!({})))
            .await
            .unwrap();
        assert!(!outside.contains("MARKER"), "{outside}");
        assert!(outside.contains("saved"), "{outside}");
        let inside = call(&DialogHistory, &ctx, json!({})).await.unwrap();
        assert!(inside.contains("code MARKER"), "{inside}");
    }

    #[tokio::test]
    async fn answers_with_empty_list_when_page_history_unreadable() {
        let empty = "{\n  \"autoDismiss\": true,\n  \"cdpHistory\": [],\n  \"pageHistory\": []\n}";
        for answer in [
            Err("no page".to_owned()),
            Ok(Value::Null),
            Ok(json!("not json")),
        ] {
            let (_, ctx) = context(FakeBrowser::answering([answer]));
            assert_eq!(
                call(&DialogHistory, &ctx, json!({})).await,
                Ok(empty.to_owned())
            );
        }
    }

    #[tokio::test]
    async fn limit_accepts_only_integers_from_1_to_200() {
        let (browser, ctx) = context(FakeBrowser::default());
        for (limit, issue) in [
            (json!(0), too_small("limit")),
            (json!(-3), too_small("limit")),
            (json!(201), too_big("limit", 200)),
            (json!(1.5), not_int("limit")),
            // A fraction is reported alone, even when it is out of range too.
            (json!(-1.5), not_int("limit")),
        ] {
            assert_eq!(
                call(&DialogHistory, &ctx, json!({ "limit": limit })).await,
                rejected("dialog_history", json!([issue]))
            );
        }
        for (limit, received) in [(json!("5"), "string"), (json!(null), "null")] {
            assert_eq!(
                call(&DialogHistory, &ctx, json!({ "limit": limit })).await,
                invalid("dialog_history", "limit", "number", received)
            );
        }
        // A rejected call never reaches the page.
        assert!(browser.calls().is_empty());
        for limit in [json!(1), json!(200), json!(200.0)] {
            assert!(
                call(&DialogHistory, &ctx, json!({ "limit": limit }))
                    .await
                    .is_ok()
            );
        }
    }

    #[tokio::test]
    async fn limit_outside_safe_integer_range_reports_both_issues() {
        let (_, ctx) = context(FakeBrowser::default());
        let note = "Integers must be within the safe integer range.";
        assert_eq!(
            call(&DialogHistory, &ctx, json!({ "limit": 1e20 })).await,
            rejected(
                "dialog_history",
                json!([
                    {
                        "code": "too_big", "maximum": 9007199254740991_i64, "note": note,
                        "origin": "int", "inclusive": true, "path": ["limit"],
                        "message": "Too big: expected int to be <=9007199254740991"
                    },
                    too_big("limit", 200)
                ])
            )
        );
        assert_eq!(
            call(&DialogHistory, &ctx, json!({ "limit": -1e20 })).await,
            rejected(
                "dialog_history",
                json!([
                    {
                        "code": "too_small", "minimum": -9007199254740991_i64, "note": note,
                        "origin": "int", "inclusive": true, "path": ["limit"],
                        "message": "Too small: expected int to be >=-9007199254740991"
                    },
                    too_small("limit")
                ])
            )
        );
    }

    #[tokio::test]
    async fn auto_dismiss_toggle_validates_args_then_reports_unsupported() {
        let (_, ctx) = context(FakeBrowser::default());
        for (args, received) in [
            (json!({}), "undefined"),
            (json!({ "enabled": "yes" }), "string"),
            (json!({ "enabled": null }), "null"),
        ] {
            assert_eq!(
                call(&DialogSetAutoDismiss, &ctx, args).await,
                invalid("dialog_set_auto_dismiss", "enabled", "boolean", received)
            );
        }
        assert_eq!(
            call(&DialogSetAutoDismiss, &ctx, json!({ "enabled": false })).await,
            Err(unsupported("native dialog handling"))
        );
    }

    #[tokio::test]
    async fn clearing_native_history_reports_unsupported() {
        let (_, ctx) = context(FakeBrowser::default());
        assert_eq!(
            call(&DialogClearHistory, &ctx, json!({})).await,
            Err(unsupported("native dialog handling"))
        );
    }

    #[tokio::test]
    async fn reinjects_override_into_current_page() {
        let (browser, ctx) = context(FakeBrowser::answering([Ok(json!("ok"))]));
        assert_eq!(
            call(&DialogInjectOverride, &ctx, json!({})).await,
            Ok("re-injected dialog override on current page".to_owned())
        );
        let calls = browser.calls();
        assert_eq!(calls.len(), 1);
        for part in [
            "window.__revDialogOverride = undefined;",
            "window.alert = function(msg) { record('alert', msg); };",
            "window.confirm = function(msg) { record('confirm', msg); return true; };",
            "return def == null ? '' : String(def);",
        ] {
            assert!(calls[0].contains(part), "{part}");
        }
    }

    #[tokio::test]
    async fn returns_engine_error_as_is_when_injection_fails() {
        let (_, ctx) = context(FakeBrowser::answering([
            Err("the tab is closed".to_owned()),
        ]));
        assert_eq!(
            call(&DialogInjectOverride, &ctx, json!({})).await,
            Err("the tab is closed".to_owned())
        );
    }
}
