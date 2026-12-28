//! Port of `src/renderer/src/workflows/macro/index.ts` — M1, macros (hand-authored, deterministic replay).
//!
//! A named sequence of tool calls that runs with no LLM in the loop. The
//! editor doubles as the runner (Run button + per-step results). Self-contained:
//! delete this folder + its line in `crate::default_registry` to remove the kind.
//! (The folder is `macros` because `macro` is a reserved word in Rust.)

pub mod macro_editor;

use rever_ui_kit::i18n::Lang;

use crate::core::registry::{WorkflowAction, WorkflowKind};
use crate::core::types::{Workflow, new_workflow_id, now_ms, read_list};
use crate::host::{StepStatus, WorkflowStepProgress};
use crate::ui::unread_run;
use macro_editor::{MacroData, MacroStep, resolve_steps};

fn create() -> Workflow {
    let now = now_ms();
    Workflow {
        id: new_workflow_id(),
        kind: "macro".to_owned(),
        name: String::new(),
        description: None,
        data: MacroData::default().to_value(),
        created_at: now,
        updated_at: now,
    }
}

/// The first failed step of a finished run, as the list row's error.
pub fn first_failure(results: &[WorkflowStepProgress], lang: Lang) -> Result<(), String> {
    match results
        .iter()
        .find(|result| result.status == StepStatus::Error)
    {
        Some(failed) => Err(lang
            .t("workflow.stepFailed")
            .replace("{n}", &(failed.index + 1).to_string())
            .replace("{tool}", &failed.tool)
            // The component interpolates the missing error as it is.
            .replace("{error}", failed.error.as_deref().unwrap_or("undefined"))),
        None => Ok(()),
    }
}

/// One-click replay from the list. Per-step results are only shown in the
/// editor, so this reports failures and otherwise stays quiet.
fn action(workflow: &Workflow, lang: Lang) -> Result<WorkflowAction, String> {
    let kept = read_list::<MacroStep>(&workflow.data, "steps").1;
    if !kept.unread().is_empty() {
        return Err(unread_run(&kept, lang));
    }
    let data = MacroData::from_value(&workflow.data);
    let steps = resolve_steps(&data.steps, &data.vars, lang)?;
    if steps.is_empty() {
        return Err(lang.t("macro.nothingToRun").to_owned());
    }
    Ok(WorkflowAction::RunSteps {
        steps,
        check: first_failure,
    })
}

pub fn kind() -> WorkflowKind {
    WorkflowKind {
        id: "macro",
        label: "workflow.kind.macro",
        description: "workflow.kind.macro.hint",
        create,
        editor: macro_editor::open,
        action_label: Some("macro.runAction"),
        action: Some(action),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn progress(index: usize, status: StepStatus, error: Option<&str>) -> WorkflowStepProgress {
        WorkflowStepProgress {
            index,
            tool: format!("tool_{index}"),
            status,
            output: None,
            error: error.map(str::to_owned),
            waiting_for: None,
        }
    }

    #[test]
    fn creates_empty_macro() {
        let workflow = create();
        assert!(workflow.id.starts_with('w'));
        assert_eq!(workflow.kind, "macro");
        assert_eq!(workflow.name, "");
        assert_eq!(workflow.data, json!({ "steps": [], "vars": "" }));
        assert_eq!(workflow.created_at, workflow.updated_at);
    }

    #[test]
    fn running_from_list_refuses_a_macro_with_a_step_that_cannot_be_read() {
        let steps = json!([
            { "id": "s1", "tool": "browser_click", "input": "{}" },
            { "id": "s2", "tool": 5 },
        ]);
        let workflow = Workflow {
            data: json!({ "steps": steps, "vars": "" }),
            ..create()
        };
        let refused = action(&workflow, Lang::En).err();
        assert_eq!(
            refused.as_deref(),
            Some("“s2” cannot be read, so nothing was run.")
        );
    }

    #[test]
    fn kind_name_and_action_label() {
        let kind = kind();
        assert_eq!(kind.id, "macro");
        assert_eq!(kind.label, "workflow.kind.macro");
        assert_eq!(kind.action_label, Some("macro.runAction"));
    }

    #[test]
    fn running_from_list_asks_to_run_resolved_steps() {
        let workflow = Workflow {
            data: json!({
                "steps": [{ "id": "s1", "tool": "browser_navigate", "input": "{ \"url\": \"{{u}}\" }" }],
                "vars": "{ \"u\": \"https://a.test\" }"
            }),
            ..create()
        };
        match action(&workflow, Lang::En) {
            Ok(WorkflowAction::RunSteps { steps, .. }) => {
                assert_eq!(steps.len(), 1);
                assert_eq!(steps[0].tool, "browser_navigate");
                assert_eq!(steps[0].input, json!({ "url": "https://a.test" }));
            }
            _ => panic!("expected a run"),
        }
    }

    #[test]
    fn errors_without_running_when_no_steps_or_unresolvable() {
        let refused = |workflow: &Workflow| {
            [Lang::En, Lang::Ko].map(|lang| action(workflow, lang).err().unwrap())
        };
        assert_eq!(
            refused(&create()),
            ["No steps to run", "실행할 단계가 없습니다."]
        );
        let broken = Workflow {
            data: json!({ "steps": [{ "id": "s1", "tool": "t", "input": "{ nope" }], "vars": "" }),
            ..create()
        };
        assert_eq!(
            refused(&broken),
            [
                "Step \"t\" input is not valid JSON",
                "\"t\" 단계의 입력이 올바른 JSON이 아닙니다."
            ]
        );
        let bad_vars = Workflow {
            data: json!({ "steps": [{ "id": "s1", "tool": "t", "input": "" }], "vars": "{" }),
            ..create()
        };
        assert_eq!(
            refused(&bad_vars),
            [
                "Variables are not valid JSON",
                "변수가 올바른 JSON이 아닙니다."
            ]
        );
    }

    #[test]
    fn reports_first_failed_step_in_one_line() {
        let results = [
            progress(0, StepStatus::Done, None),
            progress(1, StepStatus::Error, Some("element not found")),
            progress(2, StepStatus::Error, Some("later")),
        ];
        assert_eq!(
            first_failure(&results, Lang::En),
            Err("Step 2 (tool_1): element not found".to_owned())
        );
        assert_eq!(
            first_failure(&results, Lang::Ko),
            Err("2번째 단계 (tool_1): element not found".to_owned())
        );
    }

    #[test]
    fn stays_quiet_without_failed_steps() {
        assert_eq!(first_failure(&[], Lang::En), Ok(()));
        assert_eq!(
            first_failure(
                &[
                    progress(0, StepStatus::Done, None),
                    progress(1, StepStatus::Waiting, None)
                ],
                Lang::En
            ),
            Ok(())
        );
        // 오류 문구가 없는 실패도 실패다.
        assert_eq!(
            first_failure(&[progress(0, StepStatus::Error, None)], Lang::En),
            Err("Step 1 (tool_0): undefined".to_owned())
        );
    }
}
