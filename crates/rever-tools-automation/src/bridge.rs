//! Workflows call the tools stored in the app registry.

use std::sync::{Arc, Mutex};

use rever_tools_api::tool::{Tool, ToolContext, ToolRegistry};
use rever_tools_api::utils::Content;
use serde_json::Value;

use crate::lock;

tokio::task_local! {
    static WORKFLOW_STEP: ();
    /// Set while a macro or a batch the agent runs is at its steps.
    pub(crate) static AGENT_RUN: ();
}

/// Screen macros by default. Only a step of a run the panel started has gone through the
/// panel. A macro inside a macro the agent runs is screened again when its turn comes: the
/// step gives it variables, and an earlier step may have changed it.
pub(crate) fn is_agent_run() -> bool {
    WORKFLOW_STEP.try_with(|_| ()).is_err() || in_agent_run()
}

/// Whether this call is a step of a macro or a batch the agent runs.
pub(crate) fn in_agent_run() -> bool {
    AGENT_RUN.try_with(|_| ()).is_ok()
}

/// The registry workflows run their steps through.
#[derive(Default)]
pub struct ToolRegistryHandle(Mutex<Option<Arc<ToolRegistry>>>);

impl ToolRegistryHandle {
    pub fn set(&self, registry: Arc<ToolRegistry>) {
        *lock(&self.0) = Some(registry);
    }

    pub fn get(&self) -> Option<Arc<ToolRegistry>> {
        lock(&self.0).clone()
    }
}

fn registry(ctx: &ToolContext) -> Result<Arc<ToolRegistry>, String> {
    ctx.state::<ToolRegistryHandle>()
        .get()
        .ok_or_else(|| "the tool registry is not connected to workflows yet".to_owned())
}

// Workflows cannot change the agent’s profile.
fn allowed_in_workflow(name: &str) -> bool {
    name != "tool_profile_set"
}

/// Names of the tools a workflow step may call.
pub fn list_tools(ctx: &ToolContext) -> Result<Vec<String>, String> {
    let names = registry(ctx)?.defs().into_iter().map(|def| def.name);
    Ok(names.filter(|name| allowed_in_workflow(name)).collect())
}

/// What a workflow keeps of a tool result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolOutcome {
    pub text: String,
    pub is_error: bool,
}

/// Calls one tool by name. `Err` is the call itself failing (no registry), which
/// the TypeScript saw as a rejected promise; a tool reporting an error is an
/// `Ok` outcome with `is_error` set.
pub async fn call_tool(ctx: &ToolContext, name: &str, input: Value) -> Result<ToolOutcome, String> {
    let tool: Option<Arc<dyn Tool>> = registry(ctx)?
        .find(name)
        .filter(|_| allowed_in_workflow(name));
    let Some(tool) = tool else {
        return Ok(ToolOutcome {
            text: format!("Tool {name} not found"),
            is_error: true,
        });
    };
    let result = WORKFLOW_STEP.scope((), tool.call(ctx, input)).await;
    let parts: Vec<String> = result
        .content
        .into_iter()
        .map(|Content::Text { text }| text)
        .collect();
    Ok(ToolOutcome {
        text: parts.join("\n"),
        is_error: result.is_error,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::test_support::{Echo, context, registry_with};

    #[tokio::test]
    async fn call_fails_when_registry_is_not_connected() {
        let ctx = context();
        let error = call_tool(&ctx, "echo", json!({})).await.unwrap_err();
        assert_eq!(error, "the tool registry is not connected to workflows yet");
        assert!(list_tools(&ctx).is_err());
    }

    #[tokio::test]
    async fn unknown_tool_gives_error_result() {
        let ctx = context();
        registry_with(&ctx, |registry| registry.register(Echo("echo")));
        let outcome = call_tool(&ctx, "nope", json!({})).await.unwrap();
        assert_eq!(outcome.text, "Tool nope not found");
        assert!(outcome.is_error);
    }

    #[tokio::test]
    async fn tool_profile_set_is_neither_listed_nor_callable() {
        let ctx = context();
        registry_with(&ctx, |registry| {
            registry.register(Echo("echo"));
            registry.register(Echo("tool_profile_set"));
        });
        assert_eq!(list_tools(&ctx).unwrap(), ["echo"]);
        let outcome = call_tool(&ctx, "tool_profile_set", json!({}))
            .await
            .unwrap();
        assert_eq!(outcome.text, "Tool tool_profile_set not found");
    }

    #[tokio::test]
    async fn returns_tool_result_text_and_error_flag() {
        let ctx = context();
        registry_with(&ctx, |registry| registry.register(Echo("echo")));
        let outcome = call_tool(&ctx, "echo", json!({ "a": 1 })).await.unwrap();
        assert_eq!(outcome.text, r#"echo:{"a":1}"#);
        assert!(!outcome.is_error);
        let outcome = call_tool(&ctx, "echo", json!({ "fail": true }))
            .await
            .unwrap();
        assert!(outcome.is_error);
    }
}
