//! Evaluating in the page, and the overlay
//! calls that show the agent's actions on it.
//!
//! `Runtime.evaluate` over the debugger is `Browser::evaluate` here: the engine
//! awaits the value and turns a thrown exception into the `Err` text.

use std::sync::Arc;

use rever_tools_api::tool::Browser;
use serde_json::Value;

pub async fn eval_in_page(browser: &dyn Browser, expression: &str) -> Result<Value, String> {
    browser.evaluate(expression).await
}

/// The function `script` called with `args`. It can use `roots()` and `everywhere(what)`, which
/// reach into shadow roots and into frames of the page's own origin, and what
/// [`crate::no_way_back`] has.
pub fn everywhere(script: &str, args: &str) -> String {
    const EVERYWHERE: &str = include_str!("everywhere.js");
    let more = match script.contains("noWayBack") {
        true => crate::no_way_back::script(),
        false => String::new(),
    };
    format!("(() => {{\n{EVERYWHERE}\n{more}\nreturn ({script})({args})\n}})()")
}

pub fn js_literal(s: &str) -> String {
    Value::from(s).to_string()
}

/// Evaluate without waiting for it or letting it fail a tool.
///
/// The overlay is cosmetic. Awaiting it would queue behind whatever the page's
/// main thread is doing: typing three characters into a busy search box took 68
/// seconds that way, against 3 on an idle page. Without a tokio runtime to
/// spawn on, the call is dropped rather than awaited.
pub(crate) fn fire(browser: &Arc<dyn Browser>, expression: String) {
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        let browser = browser.clone();
        runtime.spawn(async move {
            let _ = browser.evaluate(&expression).await;
        });
    }
}

/// Fire a `window.__reverAi.<fn>(...)` overlay call into the page without
/// waiting for it or letting it fail a tool. Purely cosmetic, so a
/// not-yet-injected visualizer is silently ignored.
pub fn visualize(browser: &Arc<dyn Browser>, function: &str, args: &[Value]) {
    let arg_list: Vec<String> = args.iter().map(Value::to_string).collect();
    fire(
        browser,
        format!(
            "window.__reverAi && window.__reverAi.{function}({})",
            arg_list.join(",")
        ),
    );
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::test_support::{FakeBrowser, context, settle_overlay};

    #[test]
    fn js_literal_turns_string_into_javascript_literal() {
        assert_eq!(js_literal("a\"b\\c\n</x>한"), r#""a\"b\\c\n</x>한""#);
        assert_eq!(js_literal(""), "\"\"");
    }

    #[tokio::test]
    async fn returns_page_evaluated_value_and_error_as_is() {
        let (browser, ctx) = context(FakeBrowser::answering([
            Ok(json!({ "a": 1 })),
            Err("ReferenceError: x is not defined".to_owned()),
        ]));
        assert_eq!(
            eval_in_page(ctx.browser.as_ref(), "({a:1})").await,
            Ok(json!({ "a": 1 }))
        );
        assert_eq!(
            eval_in_page(ctx.browser.as_ref(), "x").await,
            Err("ReferenceError: x is not defined".to_owned())
        );
        assert_eq!(browser.calls(), ["evaluate:({a:1})", "evaluate:x"]);
    }

    #[tokio::test]
    async fn overlay_call_passes_args_as_json_without_waiting() {
        let (browser, ctx) = context(FakeBrowser::answering([Ok(json!(1))]));
        visualize(&ctx.browser, "extractHighlight", &[json!("a.b"), json!(3)]);
        visualize(&ctx.browser, "shutter", &[]);
        visualize(&ctx.browser, "evalHudDone", &[json!("x"), json!(false)]);
        // Nothing has run yet: the calls were only spawned.
        assert!(browser.overlay().is_empty());
        settle_overlay().await;
        assert_eq!(
            browser.overlay(),
            [
                "window.__reverAi && window.__reverAi.extractHighlight(\"a.b\",3)",
                "window.__reverAi && window.__reverAi.shutter()",
                "window.__reverAi && window.__reverAi.evalHudDone(\"x\",false)",
            ]
        );
        // And they took none of the answers meant for the tool.
        assert_eq!(browser.evaluations.lock().unwrap().len(), 1);
    }

    #[test]
    fn drops_overlay_call_without_runtime() {
        let (browser, ctx) = context(FakeBrowser::new());
        visualize(&ctx.browser, "shutter", &[]);
        assert!(browser.overlay().is_empty());
    }
}
