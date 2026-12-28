//! Tools for Red Team scope, findings and scans

use rever_tools_api::tool::{ToolContext, ToolRegistry};
use serde::Serialize;
use serde_json::{Value, json};

mod args;

pub mod findings;
pub mod fix_hints;
pub mod kept;
pub mod proof;
pub mod robots;
pub mod scan;
pub mod scope;
pub mod weakness;

/// Registers every tool of this crate, in the order `server.ts` does.
pub fn register(registry: &mut ToolRegistry) {
    findings::register(registry);
    scan::register(registry);
    scope::register(registry);
}

/// `JSON.stringify(value, null, 2)`. A caller outside the app gets URL
/// credentials masked, as in the URL of a finding.
pub(crate) fn pretty(value: &impl Serialize) -> String {
    if rever_tools_api::caller::is_external() {
        let Ok(mut value) = serde_json::to_value(value) else {
            return String::new();
        };
        rever_core::secret_scan::mask_urls_in(&mut value);
        return serde_json::to_string_pretty(&value).unwrap_or_default();
    }
    serde_json::to_string_pretty(value).unwrap_or_default()
}

/// The schema the TypeScript SDK lists for a tool registered without `inputSchema`.
pub(crate) fn no_args() -> Value {
    json!({ "type": "object", "properties": {} })
}

/// The schema the TypeScript SDK derives from a zod shape.
pub(crate) fn schema(properties: Value, required: &[&str]) -> Value {
    let mut schema = json!({
        "$schema": "http://json-schema.org/draft-07/schema#",
        "type": "object",
        "properties": properties,
    });
    if !required.is_empty() {
        schema["required"] = json!(required);
    }
    schema
}

/// `getActiveTarget()?.wc.getURL()`: the URL of the tab the agent is driving,
/// or `None` when there is no such tab.
pub(crate) async fn active_url(ctx: &ToolContext) -> Option<String> {
    ctx.browser.page().await.ok().map(|page| page.url)
}

#[cfg(test)]
pub(crate) mod testing {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
    use std::time::Duration;

    use rever_scope::fence::clear_lab_hosts;
    use rever_scope::scope::end_scan_scope;
    use rever_tools_api::handoff::{Approval, ApprovalDetail};
    use rever_tools_api::tool::{
        BoxFuture, Browser, PageInfo, TabInfo, Tool, ToolContext, unsupported,
    };
    use rever_tools_api::utils::{Content, ToolResult};
    use serde_json::Value;

    /// A browser whose only tab is at the given URL; `None` is "no tab".
    pub struct Page(Mutex<Option<&'static str>>);

    impl Page {
        pub fn new(url: Option<&'static str>) -> Self {
            Self(Mutex::new(url))
        }

        pub fn go(&self, url: Option<&'static str>) {
            *self.0.lock().unwrap() = url;
        }
    }

    impl Browser for Page {
        fn page(&self) -> BoxFuture<'_, Result<PageInfo, String>> {
            Box::pin(async move {
                let url = self
                    .0
                    .lock()
                    .unwrap()
                    .ok_or_else(|| unsupported("page info"))?;
                Ok(PageInfo {
                    url: url.to_owned(),
                    title: String::new(),
                })
            })
        }
    }

    /// A scan at work: the owner's tab in front and the page its worker holds behind it. The
    /// owner allows what they are asked.
    pub struct TwoTabs {
        pub front: &'static str,
        pub held: &'static str,
    }

    impl Browser for TwoTabs {
        fn page(&self) -> BoxFuture<'_, Result<PageInfo, String>> {
            let url = self.front.to_owned();
            Box::pin(async move {
                Ok(PageInfo {
                    url,
                    title: String::new(),
                })
            })
        }

        fn tabs(&self) -> BoxFuture<'_, Result<Vec<TabInfo>, String>> {
            let tab = |url: &str, held: bool| TabInfo {
                url: url.to_owned(),
                active: !held,
                held,
                ..TabInfo::default()
            };
            let tabs = vec![tab(self.front, false), tab(self.held, true)];
            Box::pin(async move { Ok(tabs) })
        }

        fn request_user_approval(
            &self,
            _: u32,
            _: ApprovalDetail,
            _: Duration,
        ) -> BoxFuture<'_, Result<Approval, String>> {
            Box::pin(async { Ok(Approval::Allowed) })
        }
    }

    /// The scope and lab hosts are process-wide and cargo runs tests on parallel
    /// threads, so tests touching them run one at a time and reset on entry and exit.
    pub struct Isolated(#[allow(dead_code)] MutexGuard<'static, ()>);

    impl Drop for Isolated {
        fn drop(&mut self) {
            end_scan_scope::<&str>(&[]);
            clear_lab_hosts();
        }
    }

    pub fn isolated() -> Isolated {
        static SERIAL: Mutex<()> = Mutex::new(());
        let guard = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        end_scan_scope::<&str>(&[]);
        clear_lab_hosts();
        Isolated(guard)
    }

    /// A data folder of its own for one test, removed afterwards.
    pub struct TempDir(PathBuf);

    impl TempDir {
        pub fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("rever-redteam-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        pub fn path(&self) -> &Path {
            &self.0
        }

        pub fn ctx(&self, url: Option<&'static str>) -> ToolContext {
            self.ctx_on(Arc::new(Page::new(url)))
        }

        /// A context on a tab the test keeps a handle to, to navigate it later.
        pub fn ctx_on(&self, browser: Arc<dyn Browser>) -> ToolContext {
            ToolContext::new(Arc::default(), browser, self.0.clone())
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    pub fn text_of(result: &ToolResult) -> &str {
        match result.content.first() {
            Some(Content::Text { text }) => text,
            None => "",
        }
    }

    /// Calls a tool and returns (is_error, text).
    pub async fn call(
        tool: &(impl Tool + ?Sized),
        ctx: &ToolContext,
        args: Value,
    ) -> (bool, String) {
        let result = tool.call(ctx, args).await;
        (result.is_error, text_of(&result).to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_every_tool_in_server_order() {
        let mut registry = ToolRegistry::default();
        register(&mut registry);
        let names: Vec<String> = registry.defs().into_iter().map(|def| def.name).collect();
        assert_eq!(
            names,
            [
                "finding_add",
                "finding_list",
                "finding_export",
                "finding_remove",
                "finding_update",
                "redteam_start",
                "scope_status",
                "scope_set",
                "scope_add",
                "scope_clear",
                "lab_target",
            ]
        );
    }

    #[test]
    fn names_descriptions_and_schemas_match_typescript_registration() {
        // The fixture is what the TypeScript registered: the description as
        // written, the schema as the TypeScript SDK derives it from the zod shape.
        let mut registry = ToolRegistry::default();
        register(&mut registry);
        let defs: Vec<Value> = registry
            .defs()
            .into_iter()
            .map(|def| {
                json!({
                    "name": def.name,
                    "description": def.description,
                    "inputSchema": def.input_schema,
                })
            })
            .collect();
        assert_eq!(pretty(&defs), include_str!("../fixtures/tool_defs.json"));
    }

    #[test]
    fn every_input_schema_is_object_and_required_names_only_defined_props() {
        let mut registry = ToolRegistry::default();
        register(&mut registry);
        for def in registry.defs() {
            let schema = &def.input_schema;
            assert_eq!(schema["type"], "object", "{}", def.name);
            assert!(!def.description.is_empty(), "{}", def.name);
            let properties = schema["properties"].as_object();
            assert!(properties.is_some(), "{}", def.name);
            for name in schema["required"].as_array().into_iter().flatten() {
                let known = name
                    .as_str()
                    .is_some_and(|name| properties.is_some_and(|p| p.contains_key(name)));
                assert!(known, "{}: {name}", def.name);
            }
        }
    }
}
