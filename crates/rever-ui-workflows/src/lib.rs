//! Port of `src/renderer/src/workflows/index.ts` — the workflows subsystem: the panel and its macro, pipeline, CLI and template editors.
//!
//! The TypeScript barrel registers each workflow kind by importing its module;
//! [`default_registry`] does the same by calling each module's `kind()`. To remove a
//! kind, delete its folder and its line there — the core (panel/store) needs no other
//! changes.
//!
//! The host makes one [`WorkflowsStore`] entity over its storage, implements
//! [`WorkflowHost`], calls [`bind_keys`] once, and shows a [`WorkflowPanel`]. It
//! subscribes to [`UseInChat`] to put a template's prompt in the chat input, and answers
//! the macro and CLI tools with [`core::agent_bridge::handle_agent_request`].

pub mod cli;
pub mod core;
pub mod host;
mod js;
pub mod macros;
pub mod pipeline;
pub mod template;
pub mod text_area;
mod ui;

#[cfg(test)]
pub(crate) mod testing;

pub use crate::core::registry::{WorkflowKind, WorkflowRegistry};
pub use crate::core::store::WorkflowsStore;
pub use crate::core::types::Workflow;
pub use crate::core::workflow_panel::{UseInChat, WorkflowPanel};
pub use crate::host::WorkflowHost;

/// Every workflow kind, in the order the panel offers them.
pub fn default_registry() -> WorkflowRegistry {
    let mut registry = WorkflowRegistry::new();
    registry.register(template::kind());
    registry.register(macros::kind());
    registry.register(pipeline::kind());
    registry.register(cli::kind());
    registry
}

/// Editing keys of the multi-line fields. The single-line ones are bound by
/// `rever_ui_kit::text_input::bind_keys`.
pub fn bind_keys(cx: &mut gpui::App) {
    text_area::bind_keys(cx);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registers_four_kinds_in_template_macro_pipeline_cli_order() {
        let registry = default_registry();
        let ids: Vec<&str> = registry.list().iter().map(|kind| kind.id).collect();
        assert_eq!(ids, ["template", "macro", "pipeline", "cli"]);
        let labels: Vec<&str> = registry
            .list()
            .iter()
            .map(|kind| rever_ui_kit::i18n::Lang::En.t(kind.label))
            .collect();
        assert_eq!(labels, ["Template", "Macro", "Pipeline", "CLI"]);
    }

    #[test]
    fn registered_kind_creates_empty_workflow_of_its_kind() {
        let registry = default_registry();
        for kind in registry.list() {
            let workflow = (kind.create)();
            assert_eq!(workflow.kind, kind.id);
            assert_eq!(workflow.name, "");
            // A key without a text would be shown as it is.
            for key in [Some(kind.description), kind.action_label] {
                assert!(key.is_none_or(|key| rever_ui_kit::i18n::Lang::Ko.t(key) != key));
            }
        }
    }

    #[test]
    fn only_template_and_macro_have_direct_list_action() {
        let registry = default_registry();
        let with_action: Vec<&str> = registry
            .list()
            .iter()
            .filter(|kind| kind.action.is_some())
            .map(|kind| kind.id)
            .collect();
        assert_eq!(with_action, ["template", "macro"]);
    }
}
