//! `inspect_listeners`: the event
//! listeners on an element and its ancestors, with where each handler lives.
//!
//! Reading listeners needs the Chrome DevTools Protocol (DOMDebugger
//! .getEventListeners on remote objects), which the `Browser` trait does not
//! offer and page JavaScript cannot do: after validating its arguments the tool
//! reports that as unsupported.

use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef, ToolRegistry, unsupported};
use rever_tools_api::utils::{ToolResult, err};
use serde_json::{Value, json};

use crate::args::Args;

pub struct InspectListeners;

impl Tool for InspectListeners {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "inspect_listeners",
            "[NOT SUPPORTED IN THIS BUILD] Reading listeners needs DOMDebugger.getEventListeners, which the engine does not expose, so this always answers that it is not supported. List the event listeners on an element — type, flags, `url:line:col` of the handler, and its source. Use it to go button → handler → request before clicking. ancestors=true (default) also walks parents up to document/window, where React/Vue-style frameworks register their delegated handlers. Pass the `resolveSource` object of a listener to resolve_source for the original (source-mapped) location. Never invokes a handler.",
            json!({
                "type": "object",
                "properties": {
                    "ref": { "type": "string", "description": "Element ref from browser_snapshot (e.g. \"r12\")" },
                    "selector": { "type": "string", "description": "Selector of the one element, as in the *_selector tools (r12, text=, role=, xpath= or css)" },
                    "ancestors": { "type": "boolean", "description": "Also list listeners on ancestors, document and window (default true)" },
                    "types": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Only these event types, e.g. [\"click\",\"submit\"] — cuts window-level noise"
                    },
                    "maxSourceChars": { "type": "integer", "exclusiveMinimum": 0, "maximum": 10000, "description": "Per-handler source cap (default 1500)" }
                }
            }),
        )
    }

    fn call<'a>(&'a self, _: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move { inspect_listeners(&args).unwrap_or_else(err) })
    }
}

fn inspect_listeners(args: &Value) -> Result<ToolResult, String> {
    let args = Args::new("inspect_listeners", args)?;
    let element_ref = args.opt_str("ref")?.filter(|r| !r.is_empty());
    let selector = args.opt_str("selector")?.filter(|s| !s.is_empty());
    // Checked like the TypeScript's schema does; with no listeners to read,
    // nothing uses the values yet (defaults: ancestors true, 1,500 characters).
    args.opt_bool("ancestors")?;
    args.opt_str_array("types")?;
    args.opt_int("maxSourceChars", 1, Some(10_000))?;
    if element_ref.is_some() == selector.is_some() {
        return Err("pass exactly one of ref or selector".into());
    }
    // The same rules as every selector tool, so an outside caller cannot use this
    // one to test what the others refuse. When listeners can be read, the element
    // must come from the page script's resolveSelector: exactly one match, never
    // the first of several.
    if let Some(selector) = selector {
        rever_snapshot::check_selector(selector)?;
    }
    Err(unsupported("DOMDebugger.getEventListeners"))
}

pub fn register(registry: &mut ToolRegistry) {
    registry.register(InspectListeners);
}

#[cfg(test)]
mod tests {
    use rever_tools_api::utils::Content;

    use super::*;

    async fn call(args: Value) -> (bool, String) {
        let ctx = ToolContext::for_tests();
        let result = InspectListeners.call(&ctx, args).await;
        let text = match result.content.first() {
            Some(Content::Text { text }) => text.clone(),
            None => String::new(),
        };
        (result.is_error, text)
    }

    #[tokio::test]
    async fn requires_exactly_one_of_ref_or_selector() {
        let expected = (true, "pass exactly one of ref or selector".to_owned());
        assert_eq!(call(json!({})).await, expected);
        assert_eq!(
            call(json!({ "ref": "r1", "selector": "#buy" })).await,
            expected
        );
        // An empty string counts as not given, as it is falsy in JavaScript.
        assert_eq!(call(json!({ "ref": "", "selector": "" })).await, expected);
    }

    #[tokio::test]
    async fn outside_selectors_keep_the_selector_rules() {
        let refused = rever_tools_api::caller::as_external(call(
            json!({ "selector": "input[type=password][value^=a]" }),
        ))
        .await;
        assert!(
            refused.0 && refused.1.starts_with("Refused: a css selector"),
            "{refused:?}"
        );
        let long = call(json!({ "selector": "a".repeat(501) })).await;
        assert_eq!(
            long,
            (
                true,
                "the selector is too long (501 characters, at most 500)".to_owned()
            )
        );
    }

    #[tokio::test]
    async fn reports_listener_lookup_unsupported_once_target_is_given() {
        let expected = (true, unsupported("DOMDebugger.getEventListeners"));
        assert_eq!(call(json!({ "ref": "r12" })).await, expected);
        assert_eq!(
            call(json!({ "selector": "#buy", "ref": "" })).await,
            expected
        );
        assert_eq!(
            call(json!({ "selector": "#buy", "ancestors": false, "types": ["click"], "maxSourceChars": 10000 }))
                .await,
            expected
        );
    }

    #[tokio::test]
    async fn validates_args_against_schema() {
        for args in [
            json!({ "ref": 12 }),
            json!({ "selector": ["#a"] }),
            json!({ "ref": "r1", "ancestors": "true" }),
            json!({ "ref": "r1", "types": "click" }),
            json!({ "ref": "r1", "types": ["click", 3] }),
            json!({ "ref": "r1", "maxSourceChars": 0 }),
            json!({ "ref": "r1", "maxSourceChars": 10001 }),
        ] {
            let (is_error, text) = call(args.clone()).await;
            assert!(is_error, "{args}");
            assert!(
                text.starts_with(
                    "Input validation error: Invalid arguments for tool inspect_listeners: "
                ),
                "{text}"
            );
        }
    }
}
