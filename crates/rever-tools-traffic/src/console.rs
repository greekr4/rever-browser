//! `console_eval`, `console_logs`,
//! `console_exceptions`, `console_clear` and `console_get_props`.
//!
//! The TypeScript evaluates through CDP and keeps the returned remote objects
//! in a handle table (`@hN` → objectId) for console_get_props. `Browser::evaluate`
//! returns the value itself, as JSON, and never an object id: console_eval
//! prints that value, no handle is ever issued, and so there is no handle
//! table to keep and console_get_props has nothing it could look up.

use rever_core::traffic::{ConsoleEntry, RuntimeException};
use rever_tools_api::caller::is_external;
use rever_tools_api::tool::{ToolContext, ToolDef, unsupported};
use rever_tools_api::utils::{Content, ToolResult, ok};
use serde_json::json;

use crate::args::{Args, int_prop, limit_prop, no_input, prop, schema};
use crate::js::json_stringify;
use crate::{ok_pretty, store};

tool!(
    ConsoleEval,
    ToolDef::new(
        "console_eval",
        "Evaluate a JavaScript expression in the active page. Supports await. Returns the result as JSON, by value: no remote-object handle is issued, so there is nothing to inspect afterwards.",
        schema(
            json!({
                "expression": { "type": "string", "description": "JavaScript expression to evaluate" },
                "contextId": int_prop("Optional execution context ID")
            }),
            &["expression"],
        ),
    ),
    |ctx, args| console_eval(ctx, &args).await
);

async fn console_eval(ctx: &ToolContext, args: &Args<'_>) -> Result<ToolResult, String> {
    let expression = args.required_str("expression")?;
    if args.any_int("contextId")?.is_some() {
        return Err(unsupported("evaluating in a chosen execution context"));
    }
    // A thrown exception arrives as the error, like exceptionDetails does.
    let value = ctx.browser.evaluate(expression).await?;
    // formatRemoteObject's by-value branch, JSON.stringify(value): the only
    // one a value without a remote object can take.
    Ok(ok(json_stringify(&value)))
}

tool!(
    ConsoleLogs,
    ToolDef::new(
        "console_logs",
        "Return captured console.log/warn/error messages from the active page.",
        schema(
            json!({
                "since": prop("number", "Only include logs after this epoch ms"),
                "limit": limit_prop("Max items (default 100)", 500)
            }),
            &[],
        ),
    ),
    |ctx, args| console_logs(ctx, &args)
);

fn console_logs(ctx: &ToolContext, args: &Args) -> Result<ToolResult, String> {
    let since = args.since()?;
    let limit = args.limit(500)?.unwrap_or(100);
    // Copied out: each `text` is masked for an outside caller after the store is
    // unlocked, a cut one here and then all by ok_pretty.
    // A line printed while the user held a tab is theirs alone.
    let outside = is_external();
    let (mut logs, hid): (Vec<ConsoleEntry>, bool) = {
        let store = store(ctx);
        // Over the whole buffer, not `since`: a note that came and went with `since`
        // would date the last hidden line.
        let hid = outside
            && store
                .console_since(None)
                .iter()
                .any(|entry| entry.user_held);
        let mut logs = store.console_since(since);
        logs.retain(|entry| !(outside && entry.user_held));
        let logs = logs
            .get(logs.len().saturating_sub(limit)..)
            .unwrap_or_default()
            .iter()
            .map(|entry| (*entry).clone())
            .collect();
        (logs, hid)
    };
    if outside {
        logs.iter_mut().for_each(ConsoleEntry::mask_cut_text);
    }
    ok_pretty(&logs).map(|result| with_held_note(result, hid))
}

/// Told to an outside caller when lines were left out, so an empty list does not
/// read as a clean console. No count: how much the page printed is the user's too.
const HELD_NOTE: &str = "Console lines are hidden while the user holds a tab.";

fn with_held_note(mut result: ToolResult, hid: bool) -> ToolResult {
    if hid {
        result.content.push(Content::Text {
            text: HELD_NOTE.to_owned(),
        });
    }
    result
}

tool!(
    ConsoleExceptions,
    ToolDef::new(
        "console_exceptions",
        "[NOT CAPTURED IN THIS BUILD] Nothing feeds the exception store yet, so this always returns an empty list. Use console_eval to reproduce the failure instead. Return captured JavaScript runtime exceptions from the active page.",
        schema(
            json!({ "limit": limit_prop("Max items (default 50)", 200) }),
            &[],
        ),
    ),
    |ctx, args| console_exceptions(ctx, &args)
);

fn console_exceptions(ctx: &ToolContext, args: &Args) -> Result<ToolResult, String> {
    let limit = args.limit(200)?.unwrap_or(50);
    // Copied out, as console_logs does.
    let outside = is_external();
    let (exceptions, hid): (Vec<RuntimeException>, bool) = {
        let store = store(ctx);
        let mut exceptions = store.exceptions();
        let all = exceptions.len();
        exceptions.retain(|exception| !(outside && exception.user_held));
        let hid = exceptions.len() < all;
        let exceptions = exceptions
            .get(exceptions.len().saturating_sub(limit)..)
            .unwrap_or_default()
            .iter()
            .map(|exception| (*exception).clone())
            .collect();
        (exceptions, hid)
    };
    ok_pretty(&exceptions).map(|result| with_held_note(result, hid))
}

tool!(
    ConsoleClear,
    ToolDef::new(
        "console_clear",
        "Clear the captured console log buffer.",
        no_input(),
    ),
    |ctx, _args| {
        store(ctx).clear_console();
        Ok(ok("console logs cleared and handles reset"))
    }
);

tool!(
    ConsoleGetProps,
    ToolDef::new(
        "console_get_props",
        "[NOT SUPPORTED IN THIS BUILD] console_eval returns values by value and never issues a handle, so there is nothing to look up. Inspect an object handle returned by console_eval, as CDP's Runtime.getProperties did.",
        schema(
            json!({
                "handle": { "type": "string", "description": "Handle from console_eval, e.g. \"@h1\"" },
                "ownProperties": prop("boolean", "Only own properties (default true)")
            }),
            &["handle"],
        ),
    ),
    |_ctx, args| console_get_props(&args)
);

fn console_get_props(args: &Args) -> Result<ToolResult, String> {
    args.required_str("handle")?;
    args.bool("ownProperties")?;
    // Runtime.getProperties on a remote object id.
    Err(unsupported("inspecting an object handle"))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rever_core::traffic::{ConsoleEntry, RuntimeException};
    use rever_tools_api::tool::ToolContext;
    use serde_json::Value;

    use super::*;
    use crate::lock;
    use crate::test_support::{FakeBrowser, call, call_json, ctx_with};

    fn eval_ctx(result: Result<Value, String>) -> (Arc<FakeBrowser>, ToolContext) {
        let browser = Arc::new(FakeBrowser {
            evaluate: Some(result),
            ..FakeBrowser::default()
        });
        (browser.clone(), ctx_with(browser))
    }

    #[tokio::test]
    async fn evaluates_expression_in_page_and_returns_value_as_json() {
        let (browser, ctx) = eval_ctx(Ok(json!({ "title": "한글", "n": [1, 2] })));
        assert_eq!(
            call(&ConsoleEval, &ctx, json!({ "expression": "info()" })).await,
            Ok(r#"{"title":"한글","n":[1,2]}"#.to_owned())
        );
        assert_eq!(browser.calls(), ["evaluate:info()"]);

        // JSON.stringify of a string keeps its quotes.
        let (_, ctx) = eval_ctx(Ok(json!("a\"b")));
        assert_eq!(
            call(&ConsoleEval, &ctx, json!({ "expression": "s" })).await,
            Ok(r#""a\"b""#.to_owned())
        );
        let (_, ctx) = eval_ctx(Ok(json!(42)));
        assert_eq!(
            call(&ConsoleEval, &ctx, json!({ "expression": "6*7" })).await,
            Ok("42".to_owned())
        );
        // Numbers print as JavaScript prints them, whatever number type the
        // engine handed over.
        for (value, expected) in [
            (json!(2.0), "2"),
            (json!(1e21), "1e+21"),
            (json!(1e16), "10000000000000000"),
            (json!(0.000001), "0.000001"),
            (json!([1.0, 0.5]), "[1,0.5]"),
        ] {
            let (_, ctx) = eval_ctx(Ok(value));
            assert_eq!(
                call(&ConsoleEval, &ctx, json!({ "expression": "n" })).await,
                Ok(expected.to_owned())
            );
        }
    }

    #[tokio::test]
    async fn exception_and_unsupported_engine_are_error_results() {
        let (_, ctx) = eval_ctx(Err("ReferenceError: nope is not defined".to_owned()));
        assert_eq!(
            call(&ConsoleEval, &ctx, json!({ "expression": "nope" })).await,
            Err("ReferenceError: nope is not defined".to_owned())
        );
        let ctx = ToolContext::for_tests();
        assert_eq!(
            call(&ConsoleEval, &ctx, json!({ "expression": "1" })).await,
            Err(unsupported("evaluate"))
        );
    }

    #[tokio::test]
    async fn console_eval_validates_args_and_does_not_support_context_id() {
        let (browser, ctx) = eval_ctx(Ok(json!(1)));
        assert!(call(&ConsoleEval, &ctx, json!({})).await.is_err());
        assert!(
            call(&ConsoleEval, &ctx, json!({ "expression": 1 }))
                .await
                .is_err()
        );
        assert!(
            call(
                &ConsoleEval,
                &ctx,
                json!({ "expression": "1", "contextId": 1.5 })
            )
            .await
            .is_err()
        );
        assert_eq!(
            call(
                &ConsoleEval,
                &ctx,
                json!({ "expression": "1", "contextId": 3 })
            )
            .await,
            Err(unsupported("evaluating in a chosen execution context"))
        );
        // Nothing was evaluated by a rejected call.
        assert!(browser.calls().is_empty());
    }

    fn log(ts: u64, text: &str) -> ConsoleEntry {
        ConsoleEntry {
            ts,
            kind: "log".to_owned(),
            text: text.to_owned(),
            ..ConsoleEntry::default()
        }
    }

    #[tokio::test]
    async fn returns_console_logs_oldest_first() {
        let ctx = ToolContext::for_tests();
        assert_eq!(
            call(&ConsoleLogs, &ctx, json!({})).await,
            Ok("[]".to_owned())
        );
        {
            let mut store = lock(&ctx.traffic);
            store.append_console(log(100, "first"));
            store.append_console(ConsoleEntry {
                ts: 200,
                kind: "error".to_owned(),
                text: "boom".to_owned(),
                args: Some(vec![json!({ "type": "string", "value": "boom" })]),
                stack_trace: None,
                user_held: false,
            });
        }
        assert_eq!(
            call(&ConsoleLogs, &ctx, json!({})).await.unwrap(),
            r#"[
  {
    "ts": 100,
    "type": "log",
    "text": "first"
  },
  {
    "ts": 200,
    "type": "error",
    "text": "boom",
    "args": [
      {
        "type": "string",
        "value": "boom"
      }
    ]
  }
]"#
        );
    }

    #[tokio::test]
    async fn an_outside_caller_never_gets_a_line_added_during_a_hold() {
        let ctx = ToolContext::for_tests();
        {
            let mut store = lock(&ctx.traffic);
            store.append_console(log(100, "shown"));
            store.set_console_held(true);
            store.append_console(log(200, "code MARKER"));
            store.append_exception(RuntimeException {
                text: "MARKER thrown".to_owned(),
                ..RuntimeException::default()
            });
            store.set_console_held(false);
        }
        let outside = rever_tools_api::caller::as_external;
        let logs = outside(call(&ConsoleLogs, &ctx, json!({}))).await.unwrap();
        assert!(logs.contains("shown") && !logs.contains("MARKER"), "{logs}");
        let thrown = outside(call(&ConsoleExceptions, &ctx, json!({})));
        let thrown = thrown.await.unwrap();
        assert!(!thrown.contains("MARKER"), "{thrown}");
        // The app's own agents see every line.
        let inside = call(&ConsoleLogs, &ctx, json!({})).await.unwrap();
        assert!(inside.contains("code MARKER"), "{inside}");
        // An empty or short list tells the outside caller why, without a count.
        let texts = |result: ToolResult| -> Vec<String> {
            result
                .content
                .into_iter()
                .map(|Content::Text { text }| text)
                .collect()
        };
        use rever_tools_api::tool::Tool;
        for tool in [&ConsoleLogs as &dyn Tool, &ConsoleExceptions] {
            let call = tool.call(&ctx, json!({}));
            let outside = texts(rever_tools_api::caller::as_external(call).await);
            assert_eq!(
                outside.last().map(String::as_str),
                Some(HELD_NOTE),
                "{outside:?}"
            );
            assert_eq!(outside.len(), 2, "{outside:?}");
            assert_eq!(texts(tool.call(&ctx, json!({})).await).len(), 1);
        }
        // `since` past the hidden line keeps the note, so it dates nothing.
        for since in [0, 150, 250] {
            let call = ConsoleLogs.call(&ctx, json!({ "since": since }));
            let outside = texts(rever_tools_api::caller::as_external(call).await);
            assert_eq!(outside.len(), 2, "since {since}: {outside:?}");
        }
    }

    #[tokio::test]
    async fn an_outside_caller_gets_no_secret_of_a_line_that_was_cut() {
        let ctx = ToolContext::for_tests();
        let long = "x".repeat(rever_core::traffic::MAX_CONSOLE_TEXT_BYTES);
        let line = json!({ "field": { "name": "password", "value": "MARKER" }, "long": long });
        lock(&ctx.traffic).append_console(log(1, &line.to_string()));
        let inside = call(&ConsoleLogs, &ctx, json!({})).await.unwrap();
        assert!(inside.contains("MARKER"));
        let outside = rever_tools_api::caller::as_external(call(&ConsoleLogs, &ctx, json!({})));
        let outside = outside.await.unwrap();
        assert!(!outside.contains("MARKER") && outside.contains("[cut, the whole line had "));
    }

    #[tokio::test]
    async fn selects_console_logs_by_since_and_limit() {
        let ctx = ToolContext::for_tests();
        {
            let mut store = lock(&ctx.traffic);
            for n in 0..150_u64 {
                store.append_console(log(n, &n.to_string()));
            }
        }
        let texts = |logs: Value| -> Vec<String> {
            logs.as_array()
                .into_iter()
                .flatten()
                .filter_map(|entry| entry["text"].as_str().map(str::to_owned))
                .collect()
        };
        // Default: the newest 100.
        let default = texts(call_json(&ConsoleLogs, &ctx, json!({})).await);
        assert_eq!(default.len(), 100);
        assert_eq!(default.first().map(String::as_str), Some("50"));
        let last = texts(call_json(&ConsoleLogs, &ctx, json!({ "limit": 2 })).await);
        assert_eq!(last, ["148", "149"]);
        let since = texts(call_json(&ConsoleLogs, &ctx, json!({ "since": 147 })).await);
        assert_eq!(since, ["147", "148", "149"]);
        assert!(
            call(&ConsoleLogs, &ctx, json!({ "limit": 501 }))
                .await
                .is_err()
        );
        assert!(
            call(&ConsoleLogs, &ctx, json!({ "limit": 0 }))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn returns_latest_limit_exceptions_oldest_first() {
        let ctx = ToolContext::for_tests();
        {
            let mut store = lock(&ctx.traffic);
            for n in 0..60_u64 {
                store.append_exception(RuntimeException {
                    ts: n,
                    text: format!("e{n}"),
                    ..RuntimeException::default()
                });
            }
        }
        let default = call_json(&ConsoleExceptions, &ctx, json!({})).await;
        assert_eq!(default.as_array().map(Vec::len), Some(50));
        assert_eq!(default[0], json!({ "ts": 10, "text": "e10" }));
        let one = call_json(&ConsoleExceptions, &ctx, json!({ "limit": 1 })).await;
        assert_eq!(one, json!([{ "ts": 59, "text": "e59" }]));
        assert!(
            call(&ConsoleExceptions, &ctx, json!({ "limit": 201 }))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn clear_empties_only_console_logs() {
        let ctx = ToolContext::for_tests();
        {
            let mut store = lock(&ctx.traffic);
            store.append_console(log(1, "x"));
            store.append_exception(RuntimeException::default());
        }
        assert_eq!(
            call(&ConsoleClear, &ctx, Value::Null).await,
            Ok("console logs cleared and handles reset".to_owned())
        );
        let store = lock(&ctx.traffic);
        assert_eq!(store.console_count(), 0);
        // clearConsole leaves the exceptions, as in the TypeScript.
        assert_eq!(store.exception_count(), 1);
    }

    #[tokio::test]
    async fn handle_lookup_validates_args_then_reports_unsupported() {
        let ctx = ToolContext::for_tests();
        assert_eq!(
            call(&ConsoleGetProps, &ctx, json!({ "handle": "@h1" })).await,
            Err(unsupported("inspecting an object handle"))
        );
        assert!(call(&ConsoleGetProps, &ctx, json!({})).await.is_err());
        assert_ne!(
            call(
                &ConsoleGetProps,
                &ctx,
                json!({ "handle": "@h1", "ownProperties": "no" })
            )
            .await,
            Err(unsupported("inspecting an object handle"))
        );
    }
}
