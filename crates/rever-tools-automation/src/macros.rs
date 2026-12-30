//! The tools that list, edit and replay
//! the macros saved in the Workflows panel.

use rever_tool_profile::macro_guard::{CliEffect, CliEffectLookup, MacroStep, screen_macro_run};
use rever_tools_api::caller::{as_saved_steps, is_external, keeps_refs, sender, works_for_scan};
use rever_tools_api::tool::{ToolContext, ToolDef, ToolRegistry};
use rever_tools_api::utils::{budget_text, named_ref};
use serde_json::{Value, json};

use crate::args::text;
use crate::bridge::{AGENT_RUN, is_agent_run, list_tools};
use crate::store::ask;
use crate::workflow_executor::{
    AskEveryTime, RunOptions, RunStep, StepProgress, StepStatus, run_workflow,
};
use crate::{pretty, schema};

/// Whether the running call may be of an agent of the app that the switch of the chat is
/// about. A program outside is asked for by its own app, and a scan by its start.
fn works_in_the_chat() -> bool {
    !is_external() && !sender().is_some_and(|sender| works_for_scan(Some(&sender)))
}

fn step_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "tool": { "type": "string", "description": "tool name, e.g. \"browser_click\"" },
            "input": {
                "description": "Tool arguments. String values may contain {{var}} placeholders.",
                "type": "object",
                "propertyNames": { "type": "string" },
                "additionalProperties": {},
            },
            "waitFor": {
                "description": "CSS selector to wait for before this step runs",
                "type": "string",
            },
            "delay": {
                "description": "Extra pause (ms) before this step runs — useful for pacing a demo",
                "type": "number",
            },
            "waitTimeout": { "description": "Max ms to wait for waitFor", "type": "number" },
            "saveAs": {
                "description": "Store this step result in the run vars under this name",
                "type": "string",
            },
        },
        "required": ["tool"],
    })
}

/// Marks in a step's target that name a one-time code or card field. Single
/// words (`password`, `pin`, `otp`) go through `is_secret_param` instead.
const SECRET_FIELD_MARKS: [&str; 6] = [
    "one-time-code",
    "cc-number",
    "cc-csc",
    "cardnumber",
    "cvc",
    "cvv",
];

/// Whether a step target (a selector, a ref label, a field name) is a secret
/// field: `input[type=password]`, `#otp`, `[autocomplete=one-time-code]`.
fn is_secret_target(target: &str) -> bool {
    let lower = target.to_ascii_lowercase();
    SECRET_FIELD_MARKS.iter().any(|mark| lower.contains(mark))
        || lower
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(rever_core::secret_scan::is_secret_param)
}

/// A whole `{{var}}` placeholder: no value to hide.
fn is_placeholder(text: &str) -> bool {
    text.starts_with("{{") && text.ends_with("}}")
}

/// Masks, for a caller outside the app, the typed values of a saved macro that
/// are secrets: the text of a step whose target is a secret field, any input
/// whose key is a secret name, and `vars` entries with a secret name.
fn mask_secret_inputs(value: &mut Value) {
    use rever_core::secret_scan::is_secret_param;
    const TYPED: [&str; 2] = ["text", "value"];
    fn mask_named(value: &mut Value) {
        match value {
            Value::Object(map) => {
                for (key, child) in map.iter_mut() {
                    match child {
                        Value::String(text) if is_secret_param(key) && !is_placeholder(text) => {
                            "****".clone_into(text)
                        }
                        _ => mask_named(child),
                    }
                }
            }
            Value::Array(items) => items.iter_mut().for_each(mask_named),
            _ => {}
        }
    }
    let Some(found) = value.as_object_mut() else {
        return;
    };
    for step in found
        .get_mut("steps")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        let wait_for = step
            .get("waitFor")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let Some(input) = step.get_mut("input").and_then(Value::as_object_mut) else {
            continue;
        };
        let secret_field = is_secret_target(&wait_for)
            || input
                .iter()
                .filter(|(key, _)| !TYPED.contains(&key.as_str()))
                .filter_map(|(_, value)| value.as_str())
                .any(is_secret_target);
        for key in TYPED {
            if let Some(Value::String(text)) = input.get_mut(key)
                && secret_field
                && !is_placeholder(text)
            {
                "****".clone_into(text);
            }
        }
        for child in input.values_mut() {
            mask_named(child);
        }
    }
    // `vars` is JSON text: `{"password": "..."}`.
    if let Some(Value::String(vars)) = found.get_mut("vars")
        && let Ok(mut parsed) = serde_json::from_str::<Value>(vars)
    {
        mask_named(&mut parsed);
        *vars = parsed.to_string();
    }
}

fn macro_id() -> Value {
    json!({ "type": "string", "description": "Macro id from list_macros" })
}

/// Reject unknown tool names up front — a bad name only fails at replay time.
fn unknown_tools(ctx: &ToolContext, steps: Option<&Value>) -> Result<(), String> {
    let Some(steps) = steps.and_then(Value::as_array) else {
        return Ok(());
    };
    let known = list_tools(ctx)?;
    let mut bad: Vec<&str> = Vec::new();
    for name in steps.iter().filter_map(|step| text(step, "tool")) {
        if !known.iter().any(|tool| tool == name) && !bad.contains(&name) {
            bad.push(name);
        }
    }
    if bad.is_empty() {
        Ok(())
    } else {
        Err(format!("Unknown tool(s): {}", bad.join(", ")))
    }
}

/// The ref by which a step names an element. A batch has steps of its own.
fn ref_in(step: &Value) -> Option<&str> {
    let input = step.get("input")?;
    let given = |key| text(input, key).filter(|value| !value.is_empty());
    let drags = text(step, "tool") == Some("browser_drag");
    let ends = || given("from").or_else(|| given("to")).filter(|_| drags);
    let batch = || input.get("steps")?.as_array()?.iter().find_map(ref_in);
    given("ref")
        .or_else(ends)
        .or_else(|| named_ref(given("selector")?))
        .or_else(batch)
}

/// Refuse to save a step with a ref for an agent whose refs go on from page to page. A replay
/// counts them from r1 on each page, so its r14 would be another element or none.
fn saved_refs(steps: Option<&Value>) -> Result<(), String> {
    let steps = steps.and_then(Value::as_array).filter(|_| keeps_refs());
    for (index, step) in steps.into_iter().flatten().enumerate() {
        if let Some(r) = ref_in(step) {
            return Err(format!(
                "Step {} names an element by the ref \"{r}\", which holds for one snapshot only. Nothing was saved. Name it by a selector (browser_click_selector, browser_type_selector, browser_insert_text). Where a tool takes none, use browser_evaluate.",
                index + 1
            ));
        }
    }
    Ok(())
}

/// The arguments a tool passes on, as the object the TypeScript built from its
/// destructured arguments: an argument that was not given is left out.
fn pick(args: &Value, keys: &[&str]) -> Value {
    let given = keys
        .iter()
        .filter_map(|key| Some(((*key).to_owned(), args.get(key)?.clone())));
    Value::Object(given.collect())
}

fn run_steps(resolved: &Value) -> Result<Vec<RunStep>, String> {
    serde_json::from_value(resolved["steps"].clone()).map_err(|e| e.to_string())
}

fn guard_steps(steps: &[RunStep]) -> Vec<MacroStep> {
    steps
        .iter()
        .map(|step| MacroStep {
            tool: step.tool.clone(),
            input: Some(step.input.clone()),
        })
        .collect()
}

tool!(
    ListMacros,
    ToolDef::new(
        "list_macros",
        "List the macros saved in the Workflows panel (id, name, description, step count).",
        schema(json!({}), &[]),
    ),
    |ctx, _args| { Ok(pretty(&ask(ctx, "macro:list", json!({}))?)) }
);

tool!(
    GetMacro,
    ToolDef::new(
        "get_macro",
        "Read one saved macro in full, including every step and its variables.",
        schema(json!({ "id": macro_id() }), &["id"]),
    ),
    |ctx, args| {
        let mut found = ask(ctx, "macro:get", pick(args, &["id"]))?;
        if is_external() {
            mask_secret_inputs(&mut found);
        }
        Ok(pretty(&found))
    }
);

tool!(
    CreateMacro,
    ToolDef::new(
        "create_macro",
        "Save a new macro, which is what the user calls a workflow (it appears in the Workflows panel): a named sequence of tool calls replayed deterministically with no LLM in the loop. Use this to turn actions you just performed into a reusable macro — list the same tool calls, in order, with the arguments you used, but name each element by a selector (browser_click_selector, browser_type_selector). A ref like r12 holds for one snapshot only, so a step with one is refused.",
        schema(
            json!({
                "name": { "type": "string", "description": "Short name shown in the Workflows panel" },
                "description": { "description": "What this macro does", "type": "string" },
                "steps": {
                    "type": "array",
                    "items": step_schema(),
                    "description": "Tool calls in execution order",
                },
                "vars": {
                    "description": "JSON object (as text) supplying values for {{var}} placeholders",
                    "type": "string",
                },
            }),
            &["name", "steps"],
        ),
    ),
    |ctx, args| {
        unknown_tools(ctx, args.get("steps"))?;
        saved_refs(args.get("steps"))?;
        let payload = pick(args, &["name", "description", "steps", "vars"]);
        Ok(pretty(&ask(ctx, "macro:create", payload)?))
    }
);

tool!(
    UpdateMacro,
    ToolDef::new(
        "update_macro",
        "Overwrite fields of a saved macro. Passing `steps` replaces the whole list — call get_macro first, then send the edited sequence. To drop steps by position, prefer remove_macro_steps. A step names an element by a selector and not by a ref, as in create_macro.",
        schema(
            json!({
                "id": macro_id(),
                "name": { "type": "string" },
                "description": { "type": "string" },
                "steps": {
                    "description": "Replaces every existing step",
                    "type": "array",
                    "items": step_schema(),
                },
                "vars": {
                    "description": "JSON object (as text) for {{var}} placeholders",
                    "type": "string",
                },
            }),
            &["id"],
        ),
    ),
    |ctx, args| {
        unknown_tools(ctx, args.get("steps"))?;
        saved_refs(args.get("steps"))?;
        let payload = pick(args, &["id", "name", "description", "steps", "vars"]);
        Ok(pretty(&ask(ctx, "macro:update", payload)?))
    }
);

tool!(
    RemoveMacroSteps,
    ToolDef::new(
        "remove_macro_steps",
        "Delete steps from a saved macro by their zero-based position, keeping the rest. Use for \"drop this action from the macro\". Returns the macro as it now stands.",
        schema(
            json!({
                "id": macro_id(),
                "indexes": {
                    "type": "array",
                    "items": { "type": "integer", "minimum": 0, "maximum": 9_007_199_254_740_991_i64 },
                    "description": "Zero-based step positions to delete, as shown by get_macro",
                },
            }),
            &["id", "indexes"],
        ),
    ),
    |ctx, args| {
        Ok(pretty(&ask(
            ctx,
            "macro:remove-steps",
            pick(args, &["id", "indexes"]),
        )?))
    }
);

tool!(
    RunMacro,
    ToolDef::new(
        "run_macro",
        "Replay a saved macro on the active tab: its tool calls run in order and stop at the first failure. Returns each step's status and output. Use when the user asks to run a macro by name — call list_macros first to find its id.",
        schema(
            json!({
                "id": macro_id(),
                "vars": {
                    "description": "JSON object (as text) overriding the macro's saved {{var}} values for this run",
                    "type": "string",
                },
            }),
            &["id"],
        ),
    ),
    |ctx, args| {
        let id = text(args, "id").unwrap_or("");
        let resolved = ask(ctx, "macro:resolve", pick(args, &["id", "vars"]))?;
        let steps = run_steps(&resolved)?;
        let by_agent = is_agent_run();
        if by_agent {
            let mut resolve = |inner: &str| -> Result<Vec<MacroStep>, String> {
                let inner = ask(ctx, "macro:resolve", json!({ "id": inner }))?;
                Ok(guard_steps(&run_steps(&inner)?))
            };
            // A missing CLI must not let the nested call run: no answer counts
            // as not a read.
            let effect = |id: &str, command: &str, inputs: Option<&Value>| {
                let asked = json!({ "id": id, "command": command, "inputs": inputs });
                let effect = ask(ctx, "cli:effect", asked);
                serde_json::from_value::<CliEffect>(effect.ok()?).ok()
            };
            let effect: &CliEffectLookup = &effect;
            // A saved command goes out with the login of the tab. On "Ask every time" each one
            // has its own question, and the one about the macro does not name it.
            let asks = ctx.state::<AskEveryTime>().on() && works_in_the_chat();
            let reads = (!asks).then_some(effect);
            let stack = [id.to_owned()];
            screen_macro_run(&guard_steps(&steps), &mut resolve, &stack, reads)??;
        }
        let (mut quiet, opts) = (|_: StepProgress| {}, apart());
        let run = as_saved_steps(run_workflow(ctx, &steps, &mut quiet, &opts));
        let results = if by_agent {
            AGENT_RUN.scope((), run).await
        } else {
            run.await
        };
        let answer = json!({ "macro": resolved["name"], "steps": results });
        run_answer(answer, &results, steps.len())
    }
);

tool!(
    DeleteMacro,
    ToolDef::new(
        "delete_macro",
        "Delete a saved macro entirely.",
        schema(json!({ "id": macro_id() }), &["id"]),
    ),
    |ctx, args| { Ok(pretty(&ask(ctx, "macro:delete", pick(args, &["id"]))?)) }
);

tool!(
    RunSteps,
    ToolDef::new(
        "run_steps",
        "Run several tool calls in ONE call, in order, up to the first failure. Use it whenever you already know the next few actions (fill three fields and submit, open a page then read two things). Returns each step's status and output; the outputs share one answer, so a long one is cut. Every action renumbers the refs, so inside a batch address elements by CSS selector (browser_click_selector, browser_type_selector) or in browser_evaluate. A step's `saveAs` result is available to later steps as {{name}}. Steps that need the user's consent (intruder, a replay that does not name the method GET or HEAD, CLI writes) are refused here: call those tools directly.",
        schema(
            json!({
                "steps": {
                    "description": "The tool calls to run, in order (1 to 20)",
                    "type": "array",
                    "minItems": 1,
                    "maxItems": RUN_STEPS_MAX,
                    "items": step_schema(),
                },
            }),
            &["steps"],
        ),
    ),
    |ctx, args| {
        unknown_tools(ctx, args.get("steps"))?;
        let steps = run_steps(args)?;
        if steps.is_empty() || steps.len() > RUN_STEPS_MAX {
            return Err(format!("run_steps takes 1 to {RUN_STEPS_MAX} steps"));
        }
        if let Some(step) = steps
            .iter()
            .find(|step| matches!(step.tool.as_str(), "run_steps" | "run_macro"))
        {
            return Err(format!("run_steps cannot run {} as a step", step.tool));
        }
        // Screen every batch: the agent's consent
        // prompt looks at the outer tool only, so a risky step would slip past it.
        let mut resolve = |_: &str| -> Result<Vec<MacroStep>, String> { Ok(Vec::new()) };
        let effect = |id: &str, command: &str, inputs: Option<&Value>| {
            let asked = json!({ "id": id, "command": command, "inputs": inputs });
            let effect = ask(ctx, "cli:effect", asked);
            serde_json::from_value::<CliEffect>(effect.ok()?).ok()
        };
        screen_macro_run(&guard_steps(&steps), &mut resolve, &[], Some(&effect))?
            .map_err(|refusal| refusal.replacen("run_macro", "run_steps", 1))?;

        let (mut quiet, opts) = (|_: StepProgress| {}, apart());
        let run = run_workflow(ctx, &steps, &mut quiet, &opts);
        let results = AGENT_RUN.scope((), run).await;
        // The outputs share one answer: each step gets an equal part of the budget.
        let share = RUN_STEPS_BUDGET / results.len().max(1);
        let shown: Vec<Value> = results
            .iter()
            .map(|result| {
                let mut row = serde_json::to_value(result).unwrap_or_default();
                if let Some(output) = &result.output {
                    row["output"] = json!(cut_to(output, share));
                }
                row
            })
            .collect();
        run_answer(json!({ "steps": shown }), &results, steps.len())
    }
);

/// A tool call's run is its own: neither another session nor the Workflows panel cuts it
/// short, and it cuts none of theirs.
fn apart() -> RunOptions {
    RunOptions {
        detached: true,
        ..RunOptions::default()
    }
}

/// The answer to a run of `asked` steps: an error when one failed, and also when the run was
/// stopped before its last.
fn run_answer(mut answer: Value, results: &[StepProgress], asked: usize) -> Result<String, String> {
    if results.iter().any(|step| step.status == StepStatus::Error) {
        return Err(pretty(&answer));
    }
    let done = results.len();
    if done < asked {
        answer["stopped"] = json!(format!(
            "The run was stopped after step {done} of {asked}. The rest did not run."
        ));
        return Err(pretty(&answer));
    }
    Ok(pretty(&answer))
}

/// How many steps one `run_steps` call takes.
const RUN_STEPS_MAX: usize = 20;
/// Characters all step outputs of one call may take together (the tools' usual budget).
const RUN_STEPS_BUDGET: usize = 12_000;

/// `text`, or its first `max` characters and a note of how much was left out.
fn cut_to(text: &str, max: usize) -> String {
    let budget = budget_text(text, Some(max));
    if budget.truncated {
        format!(
            "{} …[cut: the first {max} of {} chars]",
            budget.head,
            text.chars().count()
        )
    } else {
        text.to_owned()
    }
}

/// The tool this build adds to the ones `macros.ts` registered.
pub fn register_extras(registry: &mut ToolRegistry) {
    registry.register(RunSteps);
}

pub fn register(registry: &mut ToolRegistry) {
    registry.register(ListMacros);
    registry.register(GetMacro);
    registry.register(CreateMacro);
    registry.register(UpdateMacro);
    registry.register(RemoveMacroSteps);
    registry.register(RunMacro);
    registry.register(DeleteMacro);
}

#[cfg(test)]
mod tests {
    use rever_tool_profile::macro_guard::macro_run_refusal;
    use rever_tools_api::caller::{AgentId, add_scan_session, as_external, as_own_agent, holder};

    use super::*;
    use crate::test_support::{
        Echo, FakeBrowser, TestContext, call, call_json, capture_shop, context, context_on,
        registry_with,
    };

    /// A context whose registry holds this crate's tools, an echo tool, and
    /// stand-ins named like the tools the macro guard knows. A page of the shop is in front.
    fn with_tools() -> TestContext {
        let ctx = context_on(FakeBrowser::new(Ok(Value::Null)));
        registry_with(&ctx, |registry| {
            crate::register(registry);
            crate::register_extras(registry);
            for name in ["echo", "browser_click", "intruder_run", "replay_request"] {
                registry.register(Echo(name));
            }
        });
        ctx
    }

    #[tokio::test]
    async fn run_steps_runs_steps_in_order_and_returns_each_result() {
        let ctx = with_tools();
        let steps = json!([
            { "tool": "echo", "input": { "n": 1 }, "saveAs": "first" },
            { "tool": "browser_click", "input": { "after": "{{first}}" } },
        ]);
        let out = call_json(&RunSteps, &ctx, json!({ "steps": steps })).await;
        assert_eq!(out["steps"][0]["status"], "done");
        assert_eq!(out["steps"][0]["output"], "echo:{\"n\":1}");
        // 앞 단계의 saveAs 값이 뒤 단계의 입력에 들어간다.
        assert_eq!(
            out["steps"][1]["output"],
            "browser_click:{\"after\":\"echo:{\\\"n\\\":1}\"}"
        );
    }

    #[tokio::test]
    async fn run_steps_stops_at_first_failure_and_answers_with_error() {
        let ctx = with_tools();
        let steps = json!([
            { "tool": "echo", "input": {} },
            { "tool": "echo", "input": { "fail": true } },
            { "tool": "echo", "input": { "never": true } },
        ]);
        let text = call(&RunSteps, &ctx, json!({ "steps": steps }))
            .await
            .unwrap_err();
        let out: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(out["steps"].as_array().unwrap().len(), 2);
        assert_eq!(out["steps"][1]["status"], "error");
    }

    #[tokio::test]
    async fn run_steps_does_not_run_steps_that_need_consent() {
        let ctx = with_tools();
        let steps = json!([{ "tool": "echo" }, { "tool": "intruder_run" }]);
        let refused = call(&RunSteps, &ctx, json!({ "steps": steps }))
            .await
            .unwrap_err();
        assert!(
            refused.starts_with("run_steps refused step 1 (intruder_run)"),
            "{refused}"
        );
    }

    #[tokio::test]
    async fn run_steps_cannot_nest_a_batch_inside_a_batch() {
        let ctx = with_tools();
        for inner in ["run_steps", "run_macro"] {
            let steps = json!([{ "tool": inner, "input": {} }]);
            let refused = call(&RunSteps, &ctx, json!({ "steps": steps }))
                .await
                .unwrap_err();
            assert_eq!(refused, format!("run_steps cannot run {inner} as a step"));
        }
    }

    #[tokio::test]
    async fn run_steps_limits_long_output_to_budget_divided_by_step_count() {
        let ctx = with_tools();
        let long = "x".repeat(20_000);
        let steps = json!([
            { "tool": "echo", "input": { "text": long } },
            { "tool": "echo", "input": { "text": long } },
        ]);
        let out = call_json(&RunSteps, &ctx, json!({ "steps": steps })).await;
        for step in out["steps"].as_array().unwrap() {
            let shown = step["output"].as_str().unwrap();
            assert!(shown.len() < 6_200, "{}", shown.len());
            assert!(shown.ends_with("chars]"), "{}", &shown[shown.len() - 40..]);
        }
    }

    async fn create(ctx: &ToolContext, name: &str, steps: Value) -> String {
        let made = call_json(&CreateMacro, ctx, json!({ "name": name, "steps": steps })).await;
        made["id"].as_str().unwrap().to_owned()
    }

    #[tokio::test]
    async fn creates_reads_updates_and_deletes_macro() {
        let ctx = with_tools();
        assert_eq!(
            call(&ListMacros, &ctx, Value::Null).await,
            Ok("[]".to_owned())
        );

        let text = call(
            &CreateMacro,
            &ctx,
            json!({ "name": "Greet", "steps": [{ "tool": "echo", "input": { "hi": 1 }, "delay": 5 }] }),
        )
        .await
        .unwrap();
        let made: Value = serde_json::from_str(&text).unwrap();
        let id = made["id"].as_str().unwrap();
        // The reply is JSON.stringify(detail, null, 2).
        assert_eq!(
            text,
            format!(
                "{{\n  \"id\": \"{id}\",\n  \"name\": \"Greet\",\n  \"description\": \"\",\n  \"stepCount\": 1,\n  \"updatedAt\": {},\n  \"steps\": [\n    {{\n      \"tool\": \"echo\",\n      \"input\": {{\n        \"hi\": 1\n      }},\n      \"delay\": 5\n    }}\n  ],\n  \"vars\": \"\"\n}}",
                made["updatedAt"]
            )
        );

        let listed = call_json(&ListMacros, &ctx, json!({})).await;
        assert_eq!(listed[0]["name"], "Greet");
        assert_eq!(
            call_json(&GetMacro, &ctx, json!({ "id": id })).await["steps"],
            made["steps"]
        );

        let updated = call_json(
            &UpdateMacro,
            &ctx,
            json!({ "id": id, "name": "Greet twice", "steps": [{ "tool": "echo" }, { "tool": "browser_click" }, { "tool": "echo" }] }),
        )
        .await;
        assert_eq!(updated["name"], "Greet twice");
        assert_eq!(updated["stepCount"], 3);

        let trimmed = call_json(&RemoveMacroSteps, &ctx, json!({ "id": id, "indexes": [1] })).await;
        assert_eq!(
            trimmed["steps"],
            json!([{ "tool": "echo", "input": {} }, { "tool": "echo", "input": {} }])
        );

        assert_eq!(
            call(&DeleteMacro, &ctx, json!({ "id": id })).await,
            Ok("{\n  \"deleted\": true\n}".to_owned())
        );
        assert_eq!(
            call(&GetMacro, &ctx, json!({ "id": id })).await,
            Err(format!("No macro with id \"{id}\""))
        );
    }

    #[tokio::test]
    async fn rejects_steps_with_unknown_tools_before_saving() {
        let ctx = with_tools();
        let steps =
            json!([{ "tool": "nope" }, { "tool": "echo" }, { "tool": "typo" }, { "tool": "nope" }]);
        assert_eq!(
            call(&CreateMacro, &ctx, json!({ "name": "m", "steps": steps })).await,
            Err("Unknown tool(s): nope, typo".to_owned())
        );
        // The agent pseudo-tool is not a tool the server lists either.
        assert_eq!(
            call(
                &CreateMacro,
                &ctx,
                json!({ "name": "m", "steps": [{ "tool": "__ai_prompt" }] })
            )
            .await,
            Err("Unknown tool(s): __ai_prompt".to_owned())
        );
        assert_eq!(
            call(&ListMacros, &ctx, json!({})).await,
            Ok("[]".to_owned())
        );

        let id = create(&ctx, "ok", json!([{ "tool": "echo" }])).await;
        assert_eq!(
            call(
                &UpdateMacro,
                &ctx,
                json!({ "id": id, "steps": [{ "tool": "gone" }] })
            )
            .await,
            Err("Unknown tool(s): gone".to_owned())
        );
        // Without steps there is nothing to check.
        assert!(
            call(&UpdateMacro, &ctx, json!({ "id": id, "name": "renamed" }))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn does_not_save_without_registry_to_check_steps() {
        let ctx = context();
        assert_eq!(
            call(
                &CreateMacro,
                &ctx,
                json!({ "name": "m", "steps": [{ "tool": "echo" }] })
            )
            .await,
            Err("the tool registry is not connected to workflows yet".to_owned())
        );
        // Reading needs no registry.
        assert_eq!(
            call(&ListMacros, &ctx, json!({})).await,
            Ok("[]".to_owned())
        );
    }

    #[tokio::test]
    async fn rejects_invalid_arguments_before_running() {
        let ctx = with_tools();
        let refusal = call(&GetMacro, &ctx, json!({ "id": 5 })).await.unwrap_err();
        assert!(
            refusal.starts_with("Input validation error: Invalid arguments for tool get_macro: [")
        );
        assert!(call(&RunMacro, &ctx, Value::Null).await.is_err());
    }

    #[tokio::test]
    async fn running_macro_returns_per_step_results() {
        let ctx = with_tools();
        let id = create(
            &ctx,
            "Greet",
            json!([{ "tool": "echo", "input": { "to": "{{who}}" } }, { "tool": "browser_click" }]),
        )
        .await;
        call_json(
            &UpdateMacro,
            &ctx,
            json!({ "id": id, "vars": "{\"who\":\"kim\"}" }),
        )
        .await;

        let text = call(&RunMacro, &ctx, json!({ "id": id })).await.unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&text).unwrap(),
            json!({
                "macro": "Greet",
                "steps": [
                    { "index": 0, "tool": "echo", "status": "done", "output": "echo:{\"to\":\"kim\"}" },
                    { "index": 1, "tool": "browser_click", "status": "done", "output": "browser_click:{}" }
                ]
            })
        );
        assert!(
            text.starts_with(
                "{\n  \"macro\": \"Greet\",\n  \"steps\": [\n    {\n      \"index\": 0,"
            )
        );

        // Variables for this run only.
        let run = call_json(
            &RunMacro,
            &ctx,
            json!({ "id": id, "vars": "{\"who\":\"lee\"}" }),
        )
        .await;
        assert_eq!(run["steps"][0]["output"], "echo:{\"to\":\"lee\"}");
    }

    #[tokio::test]
    async fn returns_same_body_as_error_when_a_step_fails() {
        let ctx = with_tools();
        let id = create(
            &ctx,
            "Breaks",
            json!([{ "tool": "echo", "input": { "fail": true } }, { "tool": "echo" }]),
        )
        .await;
        let body = call(&RunMacro, &ctx, json!({ "id": id }))
            .await
            .unwrap_err();
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap(),
            json!({
                "macro": "Breaks",
                "steps": [{ "index": 0, "tool": "echo", "status": "error", "error": "echo:{\"fail\":true}" }]
            })
        );
    }

    #[tokio::test]
    async fn returns_reason_as_error_for_macro_that_cannot_run() {
        let ctx = with_tools();
        assert_eq!(
            call(&RunMacro, &ctx, json!({ "id": "nope" })).await,
            Err("No macro with id \"nope\"".to_owned())
        );
        let id = create(&ctx, "Empty", json!([])).await;
        assert_eq!(
            call(&RunMacro, &ctx, json!({ "id": id })).await,
            Err("Macro \"Empty\" has no steps".to_owned())
        );
        let id = create(&ctx, "Vars", json!([{ "tool": "echo" }])).await;
        assert_eq!(
            call(&RunMacro, &ctx, json!({ "id": id, "vars": "{ nope" })).await,
            Err("Variables are not valid JSON".to_owned())
        );
    }

    #[tokio::test]
    async fn macro_called_by_agent_does_not_run_risky_steps() {
        let ctx = with_tools();
        let risky = create(
            &ctx,
            "Risky",
            json!([{ "tool": "echo" }, { "tool": "intruder_run" }]),
        )
        .await;
        assert_eq!(
            call(&RunMacro, &ctx, json!({ "id": risky })).await,
            Err(macro_run_refusal(1, "intruder_run"))
        );
        // A replay is fine as a GET and refused as anything else.
        let get = create(
            &ctx,
            "Get",
            json!([{ "tool": "replay_request", "input": { "overrides": { "method": "get" } } }]),
        )
        .await;
        assert!(call(&RunMacro, &ctx, json!({ "id": get })).await.is_ok());
        let post = create(
            &ctx,
            "Post",
            json!([{ "tool": "replay_request", "input": { "overrides": { "method": "POST" } } }]),
        )
        .await;
        assert_eq!(
            call(&RunMacro, &ctx, json!({ "id": post })).await,
            Err(macro_run_refusal(0, "replay_request"))
        );

        let outcome = crate::bridge::call_tool(&ctx, "run_macro", json!({ "id": risky }))
            .await
            .unwrap();
        assert!(!outcome.is_error);
        let full: Value = serde_json::from_str(&outcome.text).unwrap();
        assert_eq!(full["steps"][1]["output"], "intruder_run:{}");
    }

    #[tokio::test]
    async fn nested_macro_is_checked_down_to_inner_steps() {
        let ctx = with_tools();
        let inner = create(&ctx, "Inner", json!([{ "tool": "intruder_run" }])).await;
        let outer = create(
            &ctx,
            "Outer",
            json!([{ "tool": "echo" }, { "tool": "run_macro", "input": { "id": inner } }]),
        )
        .await;
        assert_eq!(
            call(&RunMacro, &ctx, json!({ "id": outer })).await,
            Err(macro_run_refusal(1, "intruder_run"))
        );
        // A macro that runs itself is refused rather than followed forever.
        let looping = create(&ctx, "Loop", json!([{ "tool": "echo" }])).await;
        call_json(
            &UpdateMacro,
            &ctx,
            json!({ "id": looping, "steps": [{ "tool": "run_macro", "input": { "id": looping } }] }),
        )
        .await;
        assert_eq!(
            call(&RunMacro, &ctx, json!({ "id": looping })).await,
            Err(macro_run_refusal(0, "run_macro"))
        );
        // A nested macro that cannot be resolved stops the run with its reason.
        let dangling = create(
            &ctx,
            "Dangling",
            json!([{ "tool": "run_macro", "input": { "id": "gone" } }]),
        )
        .await;
        assert_eq!(
            call(&RunMacro, &ctx, json!({ "id": dangling })).await,
            Err("No macro with id \"gone\"".to_owned())
        );
    }

    #[tokio::test]
    async fn nested_macro_is_checked_again_as_it_will_run() {
        let ctx = with_tools();
        let (get, head, post) = (r#"{"m":"GET"}"#, r#"{"m":"HEAD"}"#, r#"{"m":"POST"}"#);
        let replay =
            json!({ "tool": "replay_request", "input": { "overrides": { "method": "{{m}}" } } });
        let inner = call_json(
            &CreateMacro,
            &ctx,
            json!({ "name": "Inner", "steps": [replay], "vars": get }),
        )
        .await;
        let id = &inner["id"];
        for (steps, refused) in [
            (
                json!([{ "tool": "run_macro", "input": { "id": id, "vars": head } }]),
                false,
            ),
            (
                json!([{ "tool": "run_macro", "input": { "id": id, "vars": post } }]),
                true,
            ),
            (
                json!([
                    { "tool": "update_macro", "input": { "id": id, "vars": post } },
                    { "tool": "run_macro", "input": { "id": id } },
                ]),
                true,
            ),
        ] {
            let outer = create(&ctx, "Outer", steps.clone()).await;
            let result = call(&RunMacro, &ctx, json!({ "id": outer })).await;
            assert_eq!(result.is_err(), refused, "{steps}");
            if let Err(text) = result {
                assert!(
                    text.contains(&macro_run_refusal(0, "replay_request")),
                    "{text}"
                );
            }
        }
    }

    tool!(
        WhoseRefs,
        ToolDef::new("whose_refs", "", schema(json!({}), &[])),
        |_ctx, _args| { Ok(format!("{:?}", holder().map(|who| who.as_str().to_owned()))) }
    );

    /// The refs in a saved step were counted when it was written down. Those of `run_steps` are
    /// from the last answer that the agent got.
    #[tokio::test]
    async fn a_saved_step_uses_no_ref_of_the_agent_that_runs_it() {
        let ctx = with_tools();
        registry_with(&ctx, |registry| {
            crate::register(registry);
            registry.register(WhoseRefs);
        });
        let steps = json!([{ "tool": "whose_refs", "input": {} }]);
        let id = create(&ctx, "Whose", steps.clone()).await;
        let chat = || AgentId::own("pid:4242:7");
        let saved = call(&RunMacro, &ctx, json!({ "id": id }));
        let saved = as_own_agent(chat(), saved).await.unwrap();
        assert!(saved.contains("\"None\""), "{saved}");
        let own = call(&RunSteps, &ctx, json!({ "steps": steps }));
        let own = as_own_agent(chat(), own).await.unwrap();
        assert!(own.contains("pid:4242:7"), "{own}");
    }

    /// Its refs go on from page to page, and a replay counts them from r1.
    #[tokio::test]
    async fn the_agent_of_the_chat_saves_no_step_that_names_a_ref() {
        let ctx = with_tools();
        registry_with(&ctx, |registry| {
            crate::register(registry);
            crate::register_extras(registry);
            for name in ["browser_click", "browser_click_selector", "browser_drag"] {
                registry.register(Echo(name));
            }
        });
        let step = |tool: &str, input: Value| json!([{ "tool": tool, "input": input }]);
        let click = step("browser_click", json!({ "ref": "r14" }));
        let steps = [
            (click.clone(), Some("r14")),
            (
                step("browser_click", json!({ "ref": "{{found}}" })),
                Some("{{found}}"),
            ),
            (
                step("browser_click_selector", json!({ "selector": " @r3" })),
                Some("r3"),
            ),
            (
                step("browser_drag", json!({ "from": "", "to": "r2" })),
                Some("r2"),
            ),
            (step("run_steps", json!({ "steps": click })), Some("r14")),
            (
                step("browser_click_selector", json!({ "selector": "#r3" })),
                None,
            ),
            (
                step("browser_click", json!({ "from": "r5", "ref": "" })),
                None,
            ),
        ];
        let id = create(&ctx, "Old", click.clone()).await;
        let chat = || AgentId::own("pid:4242:7");
        for (steps, named) in &steps {
            let create = json!({ "name": "New", "steps": steps });
            let update = json!({ "id": id, "steps": steps });
            for said in [
                as_own_agent(chat(), call(&CreateMacro, &ctx, create.clone())).await,
                as_own_agent(chat(), call(&UpdateMacro, &ctx, update.clone())).await,
            ] {
                match named {
                    None => assert!(said.is_ok(), "{steps}: {said:?}"),
                    Some(r) => {
                        let error = said.unwrap_err();
                        assert!(error.contains(&format!("the ref \"{r}\"")), "{error}");
                        assert!(error.contains("by a selector"), "{error}");
                    }
                }
            }
            // The app itself counts from r1 as the replay does.
            assert!(call(&CreateMacro, &ctx, create).await.is_ok(), "{steps}");
            assert!(call(&UpdateMacro, &ctx, update).await.is_ok(), "{steps}");
        }
        // One that is saved already still runs.
        let old = create(&ctx, "Old", click).await;
        let ran = as_own_agent(chat(), call(&RunMacro, &ctx, json!({ "id": old }))).await;
        assert!(ran.unwrap().contains("\"done\""));
    }

    #[tokio::test]
    async fn macro_runs_saved_cli_command_only_when_it_is_a_read() {
        let ctx = with_tools();
        capture_shop(&ctx);
        let names = json!({ "r1": "search", "r2": "create" });
        let cli = call_json(
            &crate::cli::CliCompile,
            &ctx,
            json!({ "requestIds": ["r1", "r2"], "names": names }),
        )
        .await;
        let cli = cli["id"].as_str().unwrap();
        crate::test_support::FakeSender::body(&ctx, 200, "{}");

        let step = |command: &str| json!([{ "tool": "cli_run", "input": { "id": cli, "command": command } }]);
        let read = create(&ctx, "Read", step("search")).await;
        let run = call_json(&RunMacro, &ctx, json!({ "id": read })).await;
        assert_eq!(run["steps"][0]["status"], "done");
        // The user said yes to the macro and not to a request with their login.
        ctx.state::<AskEveryTime>().set(true);
        let run = || call(&RunMacro, &ctx, json!({ "id": read }));
        let refused = Err(macro_run_refusal(0, "cli_run"));
        // A caller without a name is held to it as well.
        assert_eq!(run().await, refused);
        let chat = AgentId::own("pid:4242:7");
        assert_eq!(as_own_agent(chat, run()).await, refused);
        // The switch of the chat is not about an agent outside, nor about a scan.
        assert!(as_external(run()).await.unwrap().contains("\"done\""));
        add_scan_session(4243, Some(7));
        let worker = AgentId::own("pid:4243:7");
        let ran = as_own_agent(worker, run()).await.unwrap();
        assert!(ran.contains("\"done\""), "{ran}");
        ctx.state::<AskEveryTime>().set(false);

        for (name, steps) in [
            ("Write", step("create")),
            ("Missing", step("nope")),
            (
                "NoCli",
                json!([{ "tool": "cli_run", "input": { "id": "gone", "command": "search" } }]),
            ),
        ] {
            let id = create(&ctx, name, steps).await;
            assert_eq!(
                call(&RunMacro, &ctx, json!({ "id": id })).await,
                Err(macro_run_refusal(0, "cli_run")),
                "{name}"
            );
        }
        let writes = create(
            &ctx,
            "Writes",
            json!([{ "tool": "cli_writes", "input": { "id": cli, "enabled": true } }]),
        )
        .await;
        assert_eq!(
            call(&RunMacro, &ctx, json!({ "id": writes })).await,
            Err(macro_run_refusal(0, "cli_writes"))
        );
    }

    /// The user said yes to the macro, which does not name what its steps change.
    #[tokio::test]
    async fn a_macro_of_an_agent_runs_no_saved_read_that_changes_something() {
        let ctx = with_tools();
        capture_shop(&ctx);
        let made = json!({ "requestIds": ["r1"], "names": { "r1": "search" } });
        let cli = call_json(&crate::cli::CliCompile, &ctx, made).await;
        let cli = cli["id"].as_str().unwrap();
        // With writes on only the check before the run holds it back.
        ask(&ctx, "cli:set-writes", json!({ "id": cli, "writes": true })).unwrap();
        let sender = crate::test_support::FakeSender::body(&ctx, 200, "{}");
        for (word, refused) in [("shoes", false), ("deleteuser", true)] {
            let input = json!({ "id": cli, "command": "search", "inputs": { "q": word } });
            let steps = json!([{ "tool": "cli_run", "input": input }]);
            let id = create(&ctx, word, steps.clone()).await;
            let macro_run = call(&RunMacro, &ctx, json!({ "id": id })).await;
            let batch = call(&RunSteps, &ctx, json!({ "steps": steps })).await;
            for ran in [macro_run, batch] {
                assert_eq!(ran.is_err(), refused, "{word}: {ran:?}");
            }
            let sent = crate::lock(&sender.sent).drain(..).count();
            assert_eq!(sent, if refused { 0 } else { 2 }, "{word}");
        }
    }

    /// The check before the run cannot see what an earlier step gives.
    #[tokio::test]
    async fn an_agent_sends_no_change_that_an_earlier_step_filled_in() {
        let ctx = with_tools();
        capture_shop(&ctx);
        let made = json!({ "requestIds": ["r1"], "names": { "r1": "search" } });
        let cli = call_json(&crate::cli::CliCompile, &ctx, made).await;
        let cli = cli["id"].as_str().unwrap();
        ask(&ctx, "cli:set-writes", json!({ "id": cli, "writes": true })).unwrap();
        let sender = crate::test_support::FakeSender::body(&ctx, 200, "{}");
        for (word, refused) in [("shoes", false), ("deleteuser", true)] {
            // The name of the value is no part of it.
            let input = json!({ "id": cli, "command": "search", "inputs": { "q": "{{login}}" } });
            let steps = json!([
                { "tool": "echo", "input": { "word": word }, "saveAs": "login" },
                { "tool": "cli_run", "input": input },
            ]);
            let id = create(&ctx, word, steps.clone()).await;
            let macro_run = call(&RunMacro, &ctx, json!({ "id": id })).await;
            let batch = call(&RunSteps, &ctx, json!({ "steps": steps })).await;
            for ran in [macro_run, batch] {
                assert_eq!(ran.is_err(), refused, "{word}: {ran:?}");
                let text = ran.unwrap_or_else(|text| text);
                assert_eq!(text.contains("--q holds"), refused, "{text}");
                assert!(!text.contains("Allow writes"), "{text}");
            }
            let sent = crate::lock(&sender.sent).drain(..).count();
            assert_eq!(sent, if refused { 0 } else { 2 }, "{word}");
            // The user starts it in the panel, where the switch for writes decides.
            let steps = run_steps(&json!({ "steps": steps })).unwrap();
            let done = run_workflow(&ctx, &steps, &mut |_| {}, &RunOptions::default()).await;
            assert_eq!(done[1].status, StepStatus::Done, "{:?}", done[1]);
            assert_eq!(crate::lock(&sender.sent).drain(..).count(), 1, "{word}");
        }
    }

    #[tokio::test]
    async fn the_steps_after_a_nested_macro_run_too() {
        let ctx = with_tools();
        let inner = create(
            &ctx,
            "Inner",
            json!([{ "tool": "echo", "input": { "inner": 1 } }]),
        )
        .await;
        let outer = create(
            &ctx,
            "Outer",
            json!([{ "tool": "run_macro", "input": { "id": inner } }, { "tool": "echo", "input": { "after": 1 } }]),
        )
        .await;
        let run = call_json(&RunMacro, &ctx, json!({ "id": outer })).await;
        let steps = run["steps"].as_array().unwrap();
        assert_eq!(steps.len(), 2);
        assert_eq!(steps[0]["status"], "done");
        assert_eq!(steps[1]["output"], "echo:{\"after\":1}");
        let nested: Value = serde_json::from_str(steps[0]["output"].as_str().unwrap()).unwrap();
        assert_eq!(nested["macro"], "Inner");
        assert_eq!(nested["steps"][0]["output"], "echo:{\"inner\":1}");
    }

    /// A macro whose first step waits long enough for something else to happen.
    async fn slow_macro(ctx: &ToolContext, name: &str, delay: u64) -> String {
        let steps = json!([
            { "tool": "echo", "input": { "of": name }, "delay": delay },
            { "tool": "echo", "input": { "last": name } },
        ]);
        create(ctx, name, steps).await
    }

    fn step(tool: &str, input: Value) -> RunStep {
        serde_json::from_value(json!({ "tool": tool, "input": input })).unwrap()
    }

    #[tokio::test]
    async fn two_macros_of_two_agents_both_run_to_their_end() {
        let ctx = with_tools();
        let one = slow_macro(&ctx, "One", 150).await;
        let two = slow_macro(&ctx, "Two", 150).await;
        let (one, two) = tokio::join!(
            call_json(&RunMacro, &ctx, json!({ "id": one })),
            call_json(&RunMacro, &ctx, json!({ "id": two })),
        );
        for run in [&one, &two] {
            assert_eq!(run["steps"].as_array().unwrap().len(), 2, "{run}");
        }
    }

    #[tokio::test]
    async fn a_run_of_the_panel_and_its_stop_leave_an_agents_macro_alone() {
        let ctx = with_tools();
        let id = slow_macro(&ctx, "Agent", 150).await;
        let panel = async {
            let steps = [step("echo", json!({}))];
            let done = run_workflow(&ctx, &steps, &mut |_| {}, &RunOptions::default()).await;
            crate::workflow_executor::cancel_workflow(&ctx);
            done.len()
        };
        let (run, panel) = tokio::join!(call_json(&RunMacro, &ctx, json!({ "id": id })), panel);
        assert_eq!(run["steps"].as_array().unwrap().len(), 2, "{run}");
        assert_eq!(panel, 1);
    }

    #[tokio::test]
    async fn stop_ends_a_macro_that_a_panel_run_started_and_it_says_so() {
        let ctx = with_tools();
        let id = slow_macro(&ctx, "Inner", 60_000).await;
        let steps = [
            step("run_macro", json!({ "id": id })),
            step("echo", json!({ "after": 1 })),
        ];
        let mut quiet = |_: StepProgress| {};
        let opts = RunOptions::default();
        let run = run_workflow(&ctx, &steps, &mut quiet, &opts);
        let stop = async {
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            crate::workflow_executor::cancel_workflow(&ctx);
        };
        let (done, ()) = tokio::join!(run, stop);
        assert_eq!(done.len(), 1, "{done:?}");
        assert_eq!(done[0].status, StepStatus::Error);
        let said = done[0].error.as_deref().unwrap();
        assert!(
            said.contains("The run was stopped after step 0 of 2."),
            "{said}"
        );
    }

    /// `get_macro` hides a typed password, an OTP and a secret var from an
    /// outside caller, and keeps a search term and placeholders.
    #[tokio::test]
    async fn get_macro_masks_secret_inputs_for_external_callers() {
        let ctx = with_tools();
        let steps = json!([
            { "tool": "echo", "input": { "selector": "input[type=password]", "text": "hunter2-pw" } },
            { "tool": "echo", "input": { "ref": "r3", "text": "4821-otp" }, "waitFor": "#otp" },
            { "tool": "echo", "input": { "selector": "#search", "text": "shoes" } },
            { "tool": "echo", "input": { "selector": "#password", "text": "{{password}}" } },
            { "tool": "echo", "input": { "fields": { "password": "hunter3-pw", "email": "a@b.test" } } },
        ]);
        let made = call_json(
            &CreateMacro,
            &ctx,
            json!({ "name": "Sign in", "steps": steps, "vars": "{\"password\":\"hunter4-pw\",\"q\":\"x\"}" }),
        )
        .await;
        let args = json!({ "id": made["id"] });
        let inside = call(&GetMacro, &ctx, args.clone()).await.unwrap();
        let outside = as_external(call(&GetMacro, &ctx, args)).await.unwrap();
        for secret in ["hunter2-pw", "4821-otp", "hunter3-pw", "hunter4-pw"] {
            assert!(inside.contains(secret), "{secret} {inside}");
            assert!(!outside.contains(secret), "{secret} {outside}");
        }
        for kept in ["shoes", "{{password}}", "a@b.test", "input[type=password]"] {
            assert!(outside.contains(kept), "{kept} {outside}");
        }
    }
}
