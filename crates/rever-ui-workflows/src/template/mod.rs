//! Port of `src/renderer/src/workflows/template/index.ts` — M2, prompt templates.
//!
//! Reusable prompt snippets that seed the agent chat input. Fully self-contained:
//! delete this folder + its line in `crate::default_registry` to remove the kind entirely.

pub mod template_editor;

use rever_ui_kit::i18n::Lang;
use serde_json::Value;

use crate::core::registry::{WorkflowAction, WorkflowKind};
use crate::core::types::{Workflow, new_workflow_id, now_ms};
use crate::js::js_trim;
use template_editor::TemplateData;

fn create() -> Workflow {
    let now = now_ms();
    Workflow {
        id: new_workflow_id(),
        kind: "template".to_owned(),
        name: String::new(),
        description: None,
        data: TemplateData::default().to_value(),
        created_at: now,
        updated_at: now,
    }
}

/// "Use": the body goes to the chat input, unless it is blank.
fn action(workflow: &Workflow, _: Lang) -> Result<WorkflowAction, String> {
    let body = match workflow.data.get("body") {
        Some(Value::String(body)) => body.clone(),
        // The component calls `.trim()` on whatever is there.
        Some(Value::Null) | None => {
            return Err("Cannot read properties of undefined (reading 'trim')".to_owned());
        }
        Some(_) => return Err("body.trim is not a function".to_owned()),
    };
    Ok(if js_trim(&body).is_empty() {
        WorkflowAction::Done
    } else {
        WorkflowAction::ChatDraft(body)
    })
}

pub fn kind() -> WorkflowKind {
    WorkflowKind {
        id: "template",
        label: "workflow.kind.template",
        description: "workflow.kind.template.hint",
        create,
        editor: template_editor::open,
        action_label: Some("template.use"),
        action: Some(action),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn with_body(body: Value) -> Workflow {
        Workflow {
            data: json!({ "body": body }),
            ..create()
        }
    }

    #[test]
    fn creates_empty_template() {
        let workflow = create();
        assert!(workflow.id.starts_with('w'));
        assert_eq!(workflow.kind, "template");
        assert_eq!(workflow.name, "");
        assert_eq!(workflow.description, None);
        assert_eq!(workflow.data, json!({ "body": "" }));
        assert_eq!(workflow.created_at, workflow.updated_at);
        assert!(workflow.created_at > 1_600_000_000_000);
    }

    #[test]
    fn kind_name_and_action_label() {
        let kind = kind();
        assert_eq!(kind.id, "template");
        assert_eq!(kind.label, "workflow.kind.template");
        assert_eq!(kind.action_label, Some("template.use"));
        assert!(kind.action.is_some());
    }

    #[test]
    fn use_sends_body_to_chat_input() {
        let action = action(&with_body(json!("  Summarise the traffic.\n")), Lang::En);
        // 다듬지 않은 본문 그대로다.
        assert!(matches!(
            action,
            Ok(WorkflowAction::ChatDraft(body)) if body == "  Summarise the traffic.\n"
        ));
    }

    #[test]
    fn does_not_send_whitespace_only_body() {
        for body in ["", "   ", "\n\t", "\u{feff}"] {
            assert!(
                matches!(
                    action(&with_body(json!(body)), Lang::En),
                    Ok(WorkflowAction::Done)
                ),
                "{body:?}"
            );
        }
    }

    #[test]
    fn errors_when_body_is_not_text() {
        let missing = Workflow {
            data: json!({}),
            ..create()
        };
        assert!(action(&missing, Lang::En).is_err());
        assert!(action(&with_body(json!(5)), Lang::En).is_err());
    }
}
