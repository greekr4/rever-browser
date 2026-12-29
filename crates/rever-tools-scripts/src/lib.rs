//! Tools for script and WASM analysis, execution traces, listeners and crypto tracing

use std::sync::MutexGuard;
use std::time::{SystemTime, UNIX_EPOCH};

use rever_core::traffic::{StoredRequest, TrafficStore};
use rever_tools_api::tool::{ToolContext, ToolRegistry};
use rever_tools_api::utils::{ToolResult, err, ok};
use serde::Serialize;
use serde::de::IgnoredAny;
use serde_json::Value;

mod args;
pub mod crypto_trace;
pub mod deob;
pub mod exec_trace;
mod js;
mod js_regex;
pub mod listeners;
pub mod scripts;
pub mod sourcemap;
pub mod wasm;
pub mod wasm_analysis;

/// Registers every tool of this crate, in the order the TypeScript server did.
pub fn register(registry: &mut ToolRegistry) {
    scripts::register(registry);
    deob::register(registry);
    sourcemap::register(registry);
    wasm::register(registry);
    exec_trace::register(registry);
    listeners::register(registry);
    crypto_trace::register(registry);
}

/// The traffic store. A panic elsewhere while it was locked does not make the
/// captured requests unreadable.
fn traffic(ctx: &ToolContext) -> MutexGuard<'_, TrafficStore> {
    ctx.traffic.lock().unwrap_or_else(|p| p.into_inner())
}

/// The text of a captured answer as the caller may read it. One outside the app gets of a row
/// that is no script what `get_request` shows of it: its secrets are hidden before a tool looks
/// for anything in it, so a place that one tool names is the same place in the next one.
fn for_caller(is_script: bool, text: String) -> String {
    if is_script || !rever_tools_api::caller::is_external() {
        return text;
    }
    rever_core::secret_scan::mask_body_secrets(&text).into_owned()
}

/// Whether a captured request got a script. A page can load any address with a script tag, so
/// JSON that came that way is none: what is secret in it is the user's and not the code's.
fn is_script(row: &StoredRequest) -> bool {
    row.resource_type == "Script" && !is_json(row)
}

/// Whether the answer of `row` is JSON, by its type or because it reads as JSON. JSONP is code.
fn is_json(row: &StoredRequest) -> bool {
    let kind = row.mime_type.as_deref().unwrap_or_default();
    let kind = kind.split(';').next().unwrap_or_default().trim();
    let body = row.response_body.as_deref().unwrap_or_default();
    let read = serde_json::from_str::<IgnoredAny>(body.trim_start_matches('\u{feff}'));
    // One that was cut ends too early.
    kind.to_ascii_lowercase().ends_with("json")
        || read.map_or_else(|error| error.is_eof(), |_| true)
}

/// `JSON.stringify(value, null, 2)`. A caller outside the app gets URL
/// credentials masked, as in a signed script URL.
fn pretty(value: &impl Serialize) -> serde_json::Result<String> {
    if rever_tools_api::caller::is_external() {
        serde_json::to_value(value).and_then(|mut value| {
            rever_core::secret_scan::mask_urls_in(&mut value);
            serde_json::to_string_pretty(&value)
        })
    } else {
        serde_json::to_string_pretty(value)
    }
}

/// `ok(JSON.stringify(value, null, 2))`, masked as [`pretty`] masks.
fn ok_pretty(value: &impl Serialize) -> ToolResult {
    match pretty(value) {
        Ok(text) => ok(text),
        Err(e) => err(e.to_string()),
    }
}

/// What an answer about a script says when [`rever_analysis::script_analysis::is_cut`].
const CUT: &str = "the store kept only the first 8 MiB of this script";

/// Say in an answer that its script was cut.
fn mark_cut(answer: &mut Value) {
    answer["truncated"] = true.into();
    answer["note"] = CUT.into();
}

/// An answer with a line after it that says what it leaves out: a list has no place for it.
fn with_note(mut result: ToolResult, note: Option<String>) -> ToolResult {
    result
        .content
        .extend(note.map(|text| rever_tools_api::utils::Content::Text { text }));
    result
}

/// `Date.now()`.
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use serde_json::Value;

    use super::*;

    #[test]
    fn registers_all_tools_in_same_order_as_ts_server() {
        let mut registry = ToolRegistry::default();
        register(&mut registry);
        let names: Vec<String> = registry.defs().into_iter().map(|def| def.name).collect();
        assert_eq!(
            names,
            [
                "list_scripts",
                "bundle_assets",
                "grep_script",
                "grep_scripts",
                "extract_context",
                "detect_bundler",
                "deobfuscate_script",
                "deob_detect",
                "deob_auto",
                "resolve_source",
                "list_sources",
                "get_original_source",
                "list_wasm",
                "wasm_decompile",
                "wasm_info",
                "grep_wasm",
                "wasm_xref",
                "exec_trace",
                "inspect_listeners",
                "crypto_trace_start",
                "crypto_trace_list",
                "crypto_trace_stop",
            ]
        );
    }

    #[test]
    fn schema_is_object_and_required_points_only_to_declared_properties() {
        let mut registry = ToolRegistry::default();
        register(&mut registry);
        for def in registry.defs() {
            assert!(!def.description.is_empty(), "{}", def.name);
            let schema = &def.input_schema;
            assert_eq!(schema["type"], "object", "{}", def.name);
            let properties = schema["properties"].as_object().unwrap();
            let declared: HashSet<&str> = properties.keys().map(String::as_str).collect();
            for (key, property) in properties {
                assert!(property["type"].is_string(), "{}.{key}", def.name);
            }
            let required = schema.get("required").and_then(Value::as_array);
            for key in required.into_iter().flatten() {
                assert!(
                    declared.contains(key.as_str().unwrap()),
                    "{}: {key}",
                    def.name
                );
            }
        }
    }

    #[tokio::test]
    async fn every_tool_returns_error_without_throwing_on_non_object_args() {
        let mut registry = ToolRegistry::default();
        register(&mut registry);
        let ctx = ToolContext::for_tests();
        for def in registry.defs() {
            let tool = registry.find(&def.name).unwrap();
            // Tools without an input schema ignore their arguments.
            let takes_arguments = def.input_schema["properties"]
                .as_object()
                .is_some_and(|p| !p.is_empty());
            let result = tool.call(&ctx, serde_json::json!([1, 2])).await;
            if takes_arguments {
                assert!(result.is_error, "{}", def.name);
            }
        }
    }

    #[tokio::test]
    async fn ok_pretty_masks_url_credentials_for_external_callers_only() {
        let text = |result: ToolResult| match result.content.first() {
            Some(rever_tools_api::utils::Content::Text { text }) => text.clone(),
            None => String::new(),
        };
        let scripts =
            serde_json::json!([{ "url": "https://cdn.test/app.js?X-Amz-Signature=s3cr3t" }]);
        assert!(text(ok_pretty(&scripts)).contains("X-Amz-Signature=s3cr3t"));
        let outside =
            rever_tools_api::caller::as_external(async { text(ok_pretty(&scripts)) }).await;
        assert!(
            outside.contains("https://cdn.test/app.js?X-Amz-Signature=****"),
            "{outside}"
        );
    }
}
