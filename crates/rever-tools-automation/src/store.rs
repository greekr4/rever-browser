//! Saved workflows, and the operations the macro and CLI tools run on them.
//!
//! In the TypeScript the list lives in a renderer zustand store (persisted as
//! `rev:workflows`) and the tools, which run in the main process, ask the
//! renderer for each operation: `askRenderer(op, payload)`, answered by
//! `handleAgentRequest` in src/renderer/src/workflows/core/agent-bridge.ts.
//! Here there is no renderer to ask. [`ask`] answers the same operations with
//! the same payloads and results, on a file in the app's data folder that holds
//! what zustand persisted: `{"state":{"workflows":[…]},"version":0}`.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::{LazyLock, Mutex};

use regex::{Captures, Regex};
use rever_cli_spec::cli_spec::{CliCommand, CliData, parse_extract, saved_effect, step_effect};
use rever_core::kept_file;
use rever_core::kept_list::{KeptList, set_fields};
use rever_tools_api::tool::ToolContext;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::cli::string_record;
use crate::js::{
    JS_SPACE, array_index, js_string, js_string_at, js_trim, js_truthy, json_stringify, new_id,
    now_ms,
};
use crate::lock;

/// The file under `ToolContext::data_dir`.
pub const WORKFLOWS_FILE: &str = "workflows.json";
const MAX_WORKFLOWS: usize = 200;

/// A saved workflow. `data` is whatever its kind keeps: steps and variables for
/// a macro, the compiled commands for a CLI.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Workflow {
    pub id: String,
    pub kind: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub data: Value,
    pub created_at: u64,
    pub updated_at: u64,
    // Whatever else an entry carries survives a rewrite of the file.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Default, Serialize, Deserialize)]
struct Persisted<T> {
    state: PersistedState<T>,
    #[serde(default)]
    version: u64,
}

#[derive(Default, Serialize, Deserialize)]
struct PersistedState<T> {
    workflows: Vec<T>,
}

/// Serialises the read-change-write of the file between tool calls.
#[derive(Default)]
pub struct WorkflowStore(Mutex<()>);

/// A file that exists but cannot be read is an error rather than an empty list:
/// the next save would otherwise replace every saved workflow. An entry of the list that
/// cannot be read is no such file: it stays in there beside the others.
pub fn load(path: &Path) -> Result<Vec<Workflow>, String> {
    read(path).map(|(workflows, _)| workflows)
}

fn read(path: &Path) -> Result<(Vec<Workflow>, KeptList), String> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Default::default()),
        Err(e) => return Err(format!("cannot read {WORKFLOWS_FILE}: {e}")),
    };
    let persisted: Persisted<Value> = serde_json::from_str(&text)
        .map_err(|e| format!("{WORKFLOWS_FILE} is not a saved workflow list: {e}"))?;
    match persisted.version {
        0 => Ok(KeptList::read(persisted.state.workflows)),
        // The panel lists nothing of it, and `save` writes version 0.
        version => Err(format!(
            "{WORKFLOWS_FILE} is not a saved workflow list: it has the version {version}"
        )),
    }
}

/// Start the file with the list the panel kept elsewhere before it shared this one, when
/// there is no file yet. Without that the first workflow of an agent makes a file that
/// hides the earlier ones. An entry that cannot be read comes along as it is.
pub fn adopt(path: &Path, earlier: &str) -> Result<(), String> {
    if path.exists() {
        return Ok(());
    }
    // As the panel reads it: nothing of another version.
    let earlier: Value = serde_json::from_str(earlier).unwrap_or_default();
    if earlier["version"].as_f64().unwrap_or(0.0) != 0.0 {
        return Ok(());
    }
    let listed = earlier["state"]["workflows"].as_array();
    let workflows = listed.cloned().unwrap_or_default();
    if workflows.is_empty() {
        return Ok(());
    }
    save(path, workflows)
}

fn save<T: Serialize>(path: &Path, workflows: Vec<T>) -> Result<(), String> {
    let persisted = Persisted {
        state: PersistedState { workflows },
        version: 0,
    };
    // `load` read the file, or there is none.
    let write = || kept_file::save(path, &serde_json::to_vec(&persisted)?, false);
    write()
        .map(drop)
        .map_err(|e: std::io::Error| format!("cannot write {WORKFLOWS_FILE}: {e}"))
}

/// `askRenderer(op, payload)` for the `macro:*` and `cli:*` operations.
pub fn ask(ctx: &ToolContext, op: &str, payload: Value) -> Result<Value, String> {
    let store = ctx.state::<WorkflowStore>();
    let _serial = lock(&store.0);
    let path = ctx.data_dir.join(WORKFLOWS_FILE);
    let (workflows, kept) = read(&path)?;
    let mut list = List {
        workflows,
        kept,
        changed: false,
    };
    let answer = handle_agent_request(&mut list, op, &payload)?;
    if list.changed {
        let all = list.kept.write(&list.workflows);
        save(&path, all.map_err(|e| e.to_string())?)?;
    }
    Ok(answer)
}

struct List {
    workflows: Vec<Workflow>,
    /// The entries of the file that are no workflow this version can read.
    kept: KeptList,
    changed: bool,
}

impl List {
    /// Insert or replace by id, keeping the list newest-first. A new one is refused when
    /// the list is full: nobody asked to lose the oldest. `workflow` gets the time it was
    /// saved at, so that an answer made of it says what the list says.
    fn upsert(&mut self, workflow: &mut Workflow) -> Result<(), String> {
        let before = self.workflows.len();
        self.workflows.retain(|other| other.id != workflow.id);
        if self.workflows.len() == before && before >= MAX_WORKFLOWS {
            return Err(format!(
                "Not saved: there are {before} saved workflows already, and {MAX_WORKFLOWS} is the most. Delete a macro nobody needs with delete_macro, or ask the user to delete some in the Workflows panel."
            ));
        }
        workflow.updated_at = now_ms();
        self.workflows.insert(0, workflow.clone());
        self.changed = true;
        Ok(())
    }

    fn remove(&mut self, id: &str) {
        self.workflows.retain(|other| other.id != id);
        self.changed = true;
    }

    fn find(&self, kind: &str, id: &str) -> Option<&Workflow> {
        self.workflows
            .iter()
            .find(|workflow| workflow.kind == kind && workflow.id == id)
    }

    fn find_macro(&self, id: &str) -> Result<Workflow, String> {
        self.find("macro", id)
            .cloned()
            .ok_or_else(|| format!("No macro with id \"{id}\""))
    }

    fn find_cli(&self, id: &str) -> Result<Workflow, String> {
        self.find("cli", id)
            .cloned()
            .ok_or_else(|| format!("No CLI with id \"{id}\""))
    }
}

fn steps_of(data: &Value) -> &[Value] {
    data.get("steps")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn text_of<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

/// The step shape the agent sends becomes the stored one: the input as JSON text.
fn to_macro_steps(steps: &Value) -> Vec<Value> {
    let steps = steps.as_array().map_or(&[][..], Vec::as_slice);
    steps
        .iter()
        .map(|step| {
            let input = step.get("input").filter(|input| !input.is_null());
            let mut stored = Map::new();
            stored.insert("id".to_owned(), json!(new_id('s', 4)));
            stored.insert(
                "tool".to_owned(),
                step.get("tool").cloned().unwrap_or_default(),
            );
            stored.insert(
                "input".to_owned(),
                json!(json_stringify(input.unwrap_or(&json!({})), true)),
            );
            if let Some(wait_for) = step.get("waitFor").filter(|value| js_truthy(value)) {
                stored.insert("waitFor".to_owned(), wait_for.clone());
            }
            if let Some(delay) = step.get("delay").filter(|value| !value.is_null()) {
                stored.insert("delay".to_owned(), delay.clone());
            }
            // saveAs is advertised on the tool and used by the executor to pass a
            // step's result to later {{name}} refs; without storing it a saved
            // macro loses that chaining on replay.
            if let Some(save_as) = step.get("saveAs").filter(|value| js_truthy(value)) {
                stored.insert("saveAs".to_owned(), save_as.clone());
            }
            Value::Object(stored)
        })
        .collect()
}

/// The stored step shape becomes the one the agent reads: the input parsed.
fn to_agent_steps(steps: &[Value]) -> Vec<Value> {
    steps
        .iter()
        .map(|step| {
            let tool = step.get("tool").cloned().unwrap_or_default();
            let text = text_of(step, "input");
            let input = if js_trim(text).is_empty() {
                Ok(json!({}))
            } else {
                serde_json::from_str::<Value>(text)
            };
            let Ok(input) = input else {
                // Keep the raw text visible to the agent so it can fix a broken step.
                return json!({ "tool": tool, "input": { "__unparsed": text } });
            };
            let mut shown = Map::new();
            shown.insert("tool".to_owned(), tool);
            shown.insert("input".to_owned(), input);
            if let Some(wait_for) = step.get("waitFor").filter(|value| js_truthy(value)) {
                shown.insert("waitFor".to_owned(), wait_for.clone());
            }
            if let Some(delay) = step.get("delay").filter(|value| !value.is_null()) {
                shown.insert("delay".to_owned(), delay.clone());
            }
            if let Some(save_as) = step.get("saveAs").filter(|value| js_truthy(value)) {
                shown.insert("saveAs".to_owned(), save_as.clone());
            }
            Value::Object(shown)
        })
        .collect()
}

fn summary(workflow: &Workflow) -> Map<String, Value> {
    let mut out = Map::new();
    out.insert("id".to_owned(), json!(workflow.id));
    out.insert("name".to_owned(), json!(workflow.name));
    out.insert(
        "description".to_owned(),
        json!(workflow.description.as_deref().unwrap_or("")),
    );
    out.insert(
        "stepCount".to_owned(),
        json!(steps_of(&workflow.data).len()),
    );
    out.insert("updatedAt".to_owned(), json!(workflow.updated_at));
    out
}

fn detail(workflow: &Workflow) -> Value {
    let mut out = summary(workflow);
    out.insert(
        "steps".to_owned(),
        Value::Array(to_agent_steps(steps_of(&workflow.data))),
    );
    if let Some(vars) = workflow.data.get("vars") {
        out.insert("vars".to_owned(), vars.clone());
    }
    Value::Object(out)
}

static PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| {
    // `\w` is ASCII-only in JavaScript.
    Regex::new(&format!(
        r"\{{\{{{JS_SPACE}*([A-Za-z0-9_.-]+){JS_SPACE}*\}}\}}"
    ))
    .expect("built-in pattern compiles")
});

/// `vars[key]` for the value `JSON.parse` gave: only own properties, which is
/// all a parsed object has besides what it inherits.
// shortcut: inherited names ({{constructor}}, {{toString}}) and the characters of
// a string given as the whole variables text are not looked up; they stay as
// written. Upgrade if a macro is ever found relying on them.
fn var_of(vars: &Value, key: &str) -> Option<Value> {
    let found = match vars {
        Value::Object(map) => map.get(key).cloned(),
        Value::Array(items) if key == "length" => Some(json!(items.len())),
        Value::Array(items) => array_index(key).and_then(|index| items.get(index).cloned()),
        _ => None,
    };
    found.filter(|value| !value.is_null())
}

/// `resolveSteps` of the macro editor: substitute `{{var}}`, then parse each
/// step's input into a runnable form.
fn resolve_steps(steps: &[Value], vars_text: &str) -> Result<Vec<Value>, String> {
    let vars = if js_trim(vars_text).is_empty() {
        json!({})
    } else {
        serde_json::from_str(vars_text).map_err(|_| "Variables are not valid JSON")?
    };
    let mut out = Vec::new();
    for step in steps {
        let tool = text_of(step, "tool");
        if tool.is_empty() {
            return Err("A step has no tool selected".to_owned());
        }
        // Placeholders with no matching variable are left in place: they may refer
        // to a value an earlier step captures at run time via saveAs, which only
        // the executor can resolve.
        let substituted = PLACEHOLDER.replace_all(text_of(step, "input"), |found: &Captures| {
            let whole = found.get(0).map_or("", |m| m.as_str());
            match var_of(&vars, found.get(1).map_or("", |m| m.as_str())) {
                None => whole.to_owned(),
                // Escape so an injected value can't break out of the JSON string.
                Some(value) => {
                    let quoted = Value::from(js_string(&value)).to_string();
                    quoted
                        .get(1..quoted.len().saturating_sub(1))
                        .unwrap_or("")
                        .to_owned()
                }
            }
        });
        let input = if js_trim(&substituted).is_empty() {
            json!({})
        } else {
            serde_json::from_str::<Value>(&substituted)
                .map_err(|_| format!("Step \"{tool}\" input is not valid JSON"))?
        };
        let mut resolved = Map::new();
        resolved.insert("tool".to_owned(), json!(tool));
        resolved.insert("input".to_owned(), input);
        let trimmed = |key: &str| Some(js_trim(text_of(step, key))).filter(|text| !text.is_empty());
        if let Some(wait_for) = trimmed("waitFor") {
            resolved.insert("waitFor".to_owned(), json!(wait_for));
        }
        let delay = step
            .get("delay")
            .filter(|delay| delay.as_f64().is_some_and(|ms| ms > 0.0));
        if let Some(delay) = delay {
            resolved.insert("delay".to_owned(), delay.clone());
        }
        if let Some(save_as) = trimmed("saveAs") {
            resolved.insert("saveAs".to_owned(), json!(save_as));
        }
        out.push(Value::Object(resolved));
    }
    Ok(out)
}

/// The saved payload as a CLI, and the commands that do not have the saved shape: the
/// TypeScript carried them along untyped, and [`saved_value`] puts them back. A broken
/// `extract` alone is dropped while loading, as `attachExtract` did.
fn as_cli(data: &Value) -> (CliData, KeptList) {
    let (commands, kept) = KeptList::read_field::<CliCommand>(data.get("commands"));
    let cli = CliData {
        site: text_of(data, "site").to_owned(),
        title: text_of(data, "title").to_owned(),
        base_url: text_of(data, "baseUrl").to_owned(),
        commands,
        writes: data.get("writes") == Some(&Value::Bool(true)),
    };
    (cli, kept)
}

/// `cli` as the payload to save, with the commands of `kept` in it.
fn saved_value(cli: &CliData, kept: &KeptList) -> Result<Value, String> {
    let mut value = cli_value(cli)?;
    value["commands"] = kept.write(&cli.commands).map_err(|e| e.to_string())?.into();
    Ok(value)
}

fn cli_value(data: &CliData) -> Result<Value, String> {
    serde_json::to_value(data).map_err(|e| e.to_string())
}

fn cli_summary(workflow: &Workflow) -> Result<Value, String> {
    let (data, kept) = as_cli(&workflow.data);
    let commands: Vec<Value> = data
        .commands
        .iter()
        .map(|command| {
            let mut out = Map::new();
            out.insert("name".to_owned(), json!(command.name));
            out.insert("method".to_owned(), json!(command.method));
            out.insert("path".to_owned(), json!(command.path));
            if let Some(origin) = &command.origin {
                out.insert("origin".to_owned(), json!(origin));
            }
            out.insert("effect".to_owned(), json!(saved_effect(command)));
            if let Some(extract) = &command.extract {
                let names: Vec<&str> = extract.fields.iter().map(|f| f.name.as_str()).collect();
                out.insert("extract".to_owned(), json!(names.join(", ")));
            }
            Value::Object(out)
        })
        .collect();
    let mut summary = json!({
        "id": workflow.id,
        "name": workflow.name,
        "site": data.site,
        "baseUrl": data.base_url,
        "writes": data.writes,
        "commands": commands,
    });
    say_unread(&mut summary, &kept);
    Ok(summary)
}

/// Names the commands of a CLI that cannot be read, or its agent would think they are gone.
fn say_unread(answer: &mut Value, kept: &KeptList) {
    let names = kept.unread();
    if !names.is_empty() {
        answer["unreadable"] = json!({
            "commands": names,
            "note": "This version cannot read them, so they cannot run. They stay saved as they are."
        });
    }
}

fn handle_agent_request(list: &mut List, op: &str, p: &Value) -> Result<Value, String> {
    let id = js_string_at(p, "id");
    // `x != null`: present and not null.
    let given = |key: &str| p.get(key).filter(|value| !value.is_null());
    match op {
        "macro:list" => {
            let macros = list.workflows.iter().filter(|w| w.kind == "macro");
            Ok(macros.map(|w| Value::Object(summary(w))).collect())
        }

        "macro:get" => Ok(detail(&list.find_macro(&id)?)),

        "macro:create" => {
            let now = now_ms();
            let truthy = |key: &str| p.get(key).filter(|value| js_truthy(value));
            let mut workflow = Workflow {
                id: new_id('w', 6),
                kind: "macro".to_owned(),
                name: given("name").map_or_else(|| "Untitled macro".to_owned(), js_string),
                description: truthy("description").map(js_string),
                data: json!({
                    "steps": to_macro_steps(p.get("steps").unwrap_or(&Value::Null)),
                    "vars": truthy("vars").map(js_string).unwrap_or_default(),
                }),
                created_at: now,
                updated_at: now,
                extra: Map::new(),
            };
            list.upsert(&mut workflow)?;
            Ok(detail(&workflow))
        }

        "macro:update" => {
            let mut next = list.find_macro(&id)?;
            if let Some(name) = given("name") {
                next.name = js_string(name);
            }
            if let Some(description) = given("description") {
                next.description = Some(js_string(description));
            }
            let mut data = Map::new();
            // Below, all that this version knows is set again.
            if let Value::Object(saved) = &next.data {
                data.clone_from(saved);
            }
            let steps = match given("steps") {
                Some(steps) => to_macro_steps(steps),
                None => steps_of(&next.data).to_vec(),
            };
            data.insert("steps".to_owned(), Value::Array(steps));
            let vars = given("vars").map(|vars| json!(js_string(vars)));
            if let Some(vars) = vars.or_else(|| next.data.get("vars").cloned()) {
                data.insert("vars".to_owned(), vars);
            }
            next.data = Value::Object(data);
            list.upsert(&mut next)?;
            Ok(detail(&next))
        }

        "macro:remove-steps" => {
            let mut next = list.find_macro(&id)?;
            // As numbers, so 1.0 names the same position as 1.
            let indexes: Vec<f64> = given("indexes")
                .and_then(Value::as_array)
                .map(|indexes| indexes.iter().filter_map(Value::as_f64).collect())
                .unwrap_or_default();
            let kept: Vec<Value> = steps_of(&next.data)
                .iter()
                .enumerate()
                .filter(|(index, _)| !indexes.contains(&(*index as f64)))
                .map(|(_, step)| step.clone())
                .collect();
            match &mut next.data {
                Value::Object(data) => {
                    data.insert("steps".to_owned(), Value::Array(kept));
                }
                other => *other = json!({ "steps": kept }),
            }
            list.upsert(&mut next)?;
            Ok(detail(&next))
        }

        // run_macro asks here rather than resolving on its own, so {{var}}
        // substitution has exactly one implementation.
        "macro:resolve" => {
            let workflow = list.find_macro(&id)?;
            let vars = match given("vars") {
                Some(vars) => js_string(vars),
                None => text_of(&workflow.data, "vars").to_owned(),
            };
            let steps = resolve_steps(steps_of(&workflow.data), &vars)?;
            if steps.is_empty() {
                return Err(format!("Macro \"{}\" has no steps", workflow.name));
            }
            Ok(json!({ "name": workflow.name, "steps": steps }))
        }

        "macro:delete" => {
            list.find_macro(&id)?;
            list.remove(&id);
            Ok(json!({ "deleted": true }))
        }

        "cli:list" => {
            let clis = list.workflows.iter().filter(|w| w.kind == "cli");
            clis.map(cli_summary).collect()
        }

        "cli:get" => {
            let workflow = list.find_cli(&id)?;
            let (data, kept) = as_cli(&workflow.data);
            let data = cli_value(&data)?;
            let mut answer = json!({ "id": workflow.id, "name": workflow.name, "data": data });
            say_unread(&mut answer, &kept);
            Ok(answer)
        }

        "cli:save" => {
            let (mut incoming, broken) = as_cli(p.get("data").unwrap_or(&Value::Null));
            if let Some(name) = broken.unread().first() {
                return Err(format!("the CLI command {name} is not readable"));
            }
            if incoming.commands.is_empty() {
                return Err("CLI has no commands".to_owned());
            }
            let now = now_ms();
            let id = match p.get("id").and_then(Value::as_str) {
                Some(id) if !id.is_empty() => id.to_owned(),
                _ => new_id('w', 6),
            };
            let existing = list.find("cli", &id);
            let name = match (given("name"), existing) {
                (Some(name), _) => js_string(name),
                (None, Some(existing)) => existing.name.clone(),
                (None, None) => incoming.site.clone(),
            };
            let created_at = existing.map_or(now, |existing| existing.created_at);
            // The commands are new, but for those that nobody could look at.
            let (mut data, extra) = existing
                .map(|existing| (existing.data.clone(), existing.extra.clone()))
                .unwrap_or_default();
            let kept = as_cli(&data).1;
            // A CLI is always saved with writes off; cli_writes turns them on.
            incoming.writes = false;
            set_fields(&mut data, saved_value(&incoming, &kept)?);
            let mut workflow = Workflow {
                id,
                kind: "cli".to_owned(),
                name,
                description: None,
                data,
                created_at,
                updated_at: now,
                extra,
            };
            list.upsert(&mut workflow)?;
            cli_summary(&workflow)
        }

        "cli:set-writes" => {
            let mut next = list.find_cli(&id)?;
            let (mut data, kept) = as_cli(&next.data);
            data.writes = p.get("writes") == Some(&Value::Bool(true));
            set_fields(&mut next.data, saved_value(&data, &kept)?);
            list.upsert(&mut next)?;
            cli_summary(&next)
        }

        "cli:set-extract" => {
            let mut next = list.find_cli(&id)?;
            let (mut data, kept) = as_cli(&next.data);
            let name = given("command").map(js_string).unwrap_or_default();
            let extract = parse_extract(p.get("extract").unwrap_or(&Value::Null))?
                .ok_or("extract is required")?;
            let command = data.commands.iter_mut().find(|item| item.name == name);
            let command = command.ok_or_else(|| format!("unknown command: {name}"))?;
            command.extract = Some(extract);
            set_fields(&mut next.data, saved_value(&data, &kept)?);
            list.upsert(&mut next)?;
            cli_summary(&next)
        }

        "cli:effect" => {
            let (data, _) = as_cli(&list.find_cli(&id)?.data);
            let name = js_string_at(p, "command");
            let command = data.commands.iter().find(|item| item.name == name);
            let inputs = string_record(p.get("inputs")).unwrap_or_default();
            Ok(command.map_or(json!("unknown"), |command| {
                json!(step_effect(command, &inputs))
            }))
        }

        _ => Err(format!("Unknown bridge op \"{op}\"")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{capture_shop, context};

    fn saved(ctx: &ToolContext) -> Value {
        let text = fs::read_to_string(ctx.data_dir.join(WORKFLOWS_FILE)).unwrap();
        serde_json::from_str(&text).unwrap()
    }

    /// Writes the file the way the Workflows panel would have left it.
    fn seed(ctx: &ToolContext, workflows: Value) {
        fs::create_dir_all(&ctx.data_dir).unwrap();
        let file = json!({ "state": { "workflows": workflows }, "version": 0 });
        fs::write(ctx.data_dir.join(WORKFLOWS_FILE), file.to_string()).unwrap();
    }

    fn panel_macro(id: &str, steps: Value, vars: &str) -> Value {
        json!({
            "id": id, "kind": "macro", "name": format!("Macro {id}"),
            "data": { "steps": steps, "vars": vars },
            "createdAt": 1000, "updatedAt": 2000
        })
    }

    fn create(ctx: &ToolContext, payload: Value) -> Value {
        ask(ctx, "macro:create", payload).unwrap()
    }

    #[test]
    fn empty_list_without_file_and_save_writes_zustand_envelope() {
        let ctx = context();
        assert_eq!(ask(&ctx, "macro:list", json!({})), Ok(json!([])));
        assert_eq!(ask(&ctx, "cli:list", json!({})), Ok(json!([])));
        // Reading does not create the file.
        assert!(!ctx.data_dir.join(WORKFLOWS_FILE).exists());

        let made = create(&ctx, json!({ "name": "m", "steps": [{ "tool": "t" }] }));
        let file = saved(&ctx);
        assert_eq!(file["version"], 0);
        let entry = &file["state"]["workflows"][0];
        assert_eq!(entry["id"], made["id"]);
        assert_eq!(entry["kind"], "macro");
        assert_eq!(entry["data"]["vars"], "");
        assert_eq!(entry["data"]["steps"][0]["input"], "{}");
        assert!(entry.get("description").is_none());
        assert!(entry["createdAt"].is_u64() && entry["updatedAt"].is_u64());
        assert!(!ctx.data_dir.join("workflows.json.tmp").exists());
    }

    #[test]
    fn errors_on_unreadable_file_without_overwriting_it() {
        let ctx = context();
        fs::create_dir_all(&ctx.data_dir).unwrap();
        let path = ctx.data_dir.join(WORKFLOWS_FILE);
        for broken in [
            "{ not json",
            "[]",
            r#"{"state":{"workflows":"none"}}"#,
            r#"{"state":{"workflows":[]},"version":1}"#,
        ] {
            fs::write(&path, broken).unwrap();
            let error = ask(&ctx, "macro:create", json!({ "name": "m", "steps": [] })).unwrap_err();
            assert!(
                error.starts_with("workflows.json is not a saved workflow list: "),
                "{error}"
            );
            assert!(ask(&ctx, "macro:list", json!({})).is_err());
            assert_eq!(fs::read_to_string(&path).unwrap(), broken);
        }
    }

    #[test]
    fn creating_macro_saves_input_as_json_text_and_returns_detail() {
        let ctx = context();
        let made = create(
            &ctx,
            json!({
                "name": "Login",
                "description": "Signs in",
                "steps": [
                    { "tool": "browser_click", "input": { "ref": "r1", "n": 2.0 }, "waitFor": "#go", "delay": 250 },
                    // saveAs is kept (the executor uses it to chain {{name}} refs);
                    // waitTimeout is in the schema but still dropped (unsupported for
                    // saved macros, as in the TypeScript bridge). An empty waitFor is
                    // dropped like any blank field.
                    { "tool": "browser_type", "waitFor": "", "waitTimeout": 5, "saveAs": "x" }
                ],
                "vars": "{\"user\":\"kim\"}"
            }),
        );
        // Key order as the TypeScript object has it.
        let keys: Vec<&String> = made.as_object().unwrap().keys().collect();
        assert_eq!(
            keys,
            [
                "id",
                "name",
                "description",
                "stepCount",
                "updatedAt",
                "steps",
                "vars"
            ]
        );
        assert_eq!(made["name"], "Login");
        assert_eq!(made["description"], "Signs in");
        assert_eq!(made["stepCount"], 2);
        assert_eq!(made["vars"], "{\"user\":\"kim\"}");
        assert_eq!(
            made["steps"],
            json!([
                { "tool": "browser_click", "input": { "ref": "r1", "n": 2 }, "waitFor": "#go", "delay": 250 },
                { "tool": "browser_type", "input": {}, "saveAs": "x" }
            ])
        );
        assert!(made["id"].as_str().unwrap().starts_with('w'));

        let stored = &saved(&ctx)["state"]["workflows"][0]["data"]["steps"];
        // JSON.stringify(input, null, 2), where 2.0 prints as 2.
        assert_eq!(stored[0]["input"], "{\n  \"ref\": \"r1\",\n  \"n\": 2\n}");
        assert!(stored[0]["id"].as_str().unwrap().starts_with('s'));
        assert_ne!(stored[0]["id"], stored[1]["id"]);
        let keys: Vec<&String> = stored[1].as_object().unwrap().keys().collect();
        assert_eq!(keys, ["id", "tool", "input", "saveAs"]);
        assert_eq!(stored[1]["saveAs"], "x");

        // Defaults: no name, no description, no vars.
        let bare = create(&ctx, json!({ "steps": [] }));
        assert_eq!(bare["name"], "Untitled macro");
        assert_eq!(bare["description"], "");
        assert_eq!(bare["vars"], "");
    }

    #[test]
    fn list_is_newest_first_and_summarizes_only_macros() {
        let ctx = context();
        seed(
            &ctx,
            json!([
                { "id": "p1", "kind": "pipeline", "name": "Pipe", "data": { "nodes": [] }, "createdAt": 1, "updatedAt": 2, "pinned": true },
                panel_macro("m1", json!([{ "id": "s1", "tool": "t", "input": "" }]), "")
            ]),
        );
        let made = create(&ctx, json!({ "name": "new", "steps": [] }));
        let list = ask(&ctx, "macro:list", json!({})).unwrap();
        assert_eq!(
            list,
            json!([
                { "id": made["id"], "name": "new", "description": "", "stepCount": 0, "updatedAt": made["updatedAt"] },
                { "id": "m1", "name": "Macro m1", "description": "", "stepCount": 1, "updatedAt": 2000 }
            ])
        );
        // Other kinds, and fields this crate does not know, survive the rewrite.
        let file = saved(&ctx);
        let kept = &file["state"]["workflows"][1];
        assert_eq!(kept["id"], "p1");
        assert_eq!(kept["pinned"], true);
        assert_eq!(kept["data"], json!({ "nodes": [] }));
        // A macro id does not find a workflow of another kind.
        assert_eq!(
            ask(&ctx, "macro:get", json!({ "id": "p1" })),
            Err("No macro with id \"p1\"".to_owned())
        );
    }

    #[test]
    fn a_new_workflow_over_200_is_refused_and_none_is_lost() {
        let ctx = context();
        let many: Vec<Value> = (0..MAX_WORKFLOWS)
            .map(|n| panel_macro(&format!("m{n}"), json!([]), ""))
            .collect();
        seed(&ctx, json!(many));
        let more = json!({ "name": "one more", "steps": [] });
        let refused = ask(&ctx, "macro:create", more.clone()).unwrap_err();
        assert!(refused.starts_with("Not saved: "), "{refused}");
        let names = |ctx: &ToolContext| -> Vec<Value> {
            let file = saved(ctx);
            let list = file["state"]["workflows"].as_array().unwrap();
            list.iter().map(|workflow| workflow["id"].clone()).collect()
        };
        assert_eq!(names(&ctx).len(), 200);
        assert_eq!(names(&ctx)[199], "m199");
        // One of the 200 can still be changed, and a free place can be used.
        ask(&ctx, "macro:update", json!({ "id": "m199", "name": "new" })).unwrap();
        assert_eq!((names(&ctx).len(), &names(&ctx)[0]), (200, &json!("m199")));
        ask(&ctx, "macro:delete", json!({ "id": "m0" })).unwrap();
        ask(&ctx, "macro:create", more).unwrap();
        assert_eq!(names(&ctx).len(), 200);
    }

    #[test]
    fn detail_shows_broken_input_as_is() {
        let ctx = context();
        seed(
            &ctx,
            json!([panel_macro(
                "m1",
                json!([
                    { "id": "s1", "tool": "a", "input": "{ broken", "waitFor": "#x", "delay": 5 },
                    { "id": "s2", "tool": "b", "input": "  ", "delay": 0 },
                    { "id": "s3", "tool": "c", "input": "[1, 2]", "saveAs": "r" }
                ]),
                "{}"
            )]),
        );
        let detail = ask(&ctx, "macro:get", json!({ "id": "m1" })).unwrap();
        assert_eq!(
            detail["steps"],
            json!([
                // Keep the raw text visible; the waits are not shown for such a step.
                { "tool": "a", "input": { "__unparsed": "{ broken" } },
                { "tool": "b", "input": {}, "delay": 0 },
                { "tool": "c", "input": [1, 2], "saveAs": "r" }
            ])
        );
        assert_eq!(detail["updatedAt"], 2000);
    }

    #[test]
    fn update_changes_only_given_fields_and_replaces_steps_whole() {
        let ctx = context();
        let made = create(
            &ctx,
            json!({ "name": "old", "description": "d", "steps": [{ "tool": "a" }, { "tool": "b" }], "vars": "{}" }),
        );
        let id = made["id"].clone();
        let renamed = ask(&ctx, "macro:update", json!({ "id": id, "name": "new" })).unwrap();
        assert_eq!(renamed["name"], "new");
        // The answer has the time of the saved one.
        assert_eq!(
            ask(&ctx, "macro:get", json!({ "id": id })),
            Ok(renamed.clone())
        );
        assert_eq!(renamed["description"], "d");
        assert_eq!(renamed["stepCount"], 2);
        assert_eq!(renamed["vars"], "{}");

        let replaced = ask(
            &ctx,
            "macro:update",
            json!({ "id": id, "steps": [{ "tool": "c", "input": { "k": "{{v}}" } }], "vars": "{\"v\":1}", "description": "" }),
        )
        .unwrap();
        assert_eq!(
            replaced["steps"],
            json!([{ "tool": "c", "input": { "k": "{{v}}" } }])
        );
        assert_eq!(replaced["vars"], "{\"v\":1}");
        // An empty description is still a description given.
        assert_eq!(replaced["description"], "");
        assert_eq!(
            ask(&ctx, "macro:list", json!({}))
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            ask(&ctx, "macro:update", json!({ "id": "nope", "name": "x" })),
            Err("No macro with id \"nope\"".to_owned())
        );
    }

    #[test]
    fn removes_steps_by_index_and_deletes_macro() {
        let ctx = context();
        let made = create(
            &ctx,
            json!({ "name": "m", "steps": [{ "tool": "a" }, { "tool": "b" }, { "tool": "c" }, { "tool": "d" }] }),
        );
        let id = made["id"].clone();
        let left = ask(
            &ctx,
            "macro:remove-steps",
            json!({ "id": id, "indexes": [0, 2.0, 9] }),
        )
        .unwrap();
        let tools: Vec<&str> = left["steps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["tool"].as_str().unwrap())
            .collect();
        assert_eq!(tools, ["b", "d"]);
        assert_eq!(left["stepCount"], 2);
        // The variables text is untouched by a step removal.
        assert_eq!(saved(&ctx)["state"]["workflows"][0]["data"]["vars"], "");

        assert_eq!(
            ask(&ctx, "macro:delete", json!({ "id": id })),
            Ok(json!({ "deleted": true }))
        );
        assert_eq!(ask(&ctx, "macro:list", json!({})), Ok(json!([])));
        assert_eq!(
            ask(&ctx, "macro:delete", json!({ "id": id })),
            Err(format!("No macro with id \"{}\"", id.as_str().unwrap()))
        );
        assert_eq!(
            ask(&ctx, "macro:delete", json!({})),
            Err("No macro with id \"undefined\"".to_owned())
        );
    }

    #[test]
    fn created_macro_keeps_save_as_through_resolve_for_chaining() {
        // Regression: a macro saved by the agent used to drop each step's saveAs,
        // so {{name}} refs in later steps could never resolve on replay.
        let ctx = context();
        let made = create(
            &ctx,
            json!({
                "name": "chain",
                "steps": [
                    { "tool": "browser_evaluate", "input": { "expression": "1" }, "saveAs": "first" },
                    { "tool": "browser_evaluate", "input": { "expression": "\"got {{first}}\"" } }
                ]
            }),
        );
        // get_macro shows saveAs back.
        assert_eq!(made["steps"][0]["saveAs"], "first");
        // resolve carries it, so the executor can fill {{first}} from the result.
        let resolved = ask(&ctx, "macro:resolve", json!({ "id": made["id"] })).unwrap();
        assert_eq!(resolved["steps"][0]["saveAs"], "first");
        assert_eq!(
            resolved["steps"][1]["input"],
            json!({ "expression": "\"got {{first}}\"" })
        );
    }

    #[test]
    fn steps_for_running_fill_variables_and_parse_input() {
        let ctx = context();
        seed(
            &ctx,
            json!([panel_macro(
                "m1",
                json!([
                    { "id": "s1", "tool": "type", "input": "{ \"text\": \"{{ user }} says {{quote}}\", \"n\": {{count}}, \"later\": \"{{saved}}\", \"none\": \"{{nil}}\" }",
                      "waitFor": "  #box  ", "delay": 300, "saveAs": " out " },
                    { "id": "s2", "tool": "click", "input": "", "waitFor": "   ", "delay": 0, "saveAs": "" }
                ]),
                "{ \"user\": \"kim\", \"quote\": \"\\\"hi\\\"\\n\", \"count\": 3, \"nil\": null }"
            )]),
        );
        let resolved = ask(&ctx, "macro:resolve", json!({ "id": "m1" })).unwrap();
        assert_eq!(
            resolved,
            json!({
                "name": "Macro m1",
                "steps": [
                    {
                        "tool": "type",
                        // A value cannot break out of its JSON string; a name with
                        // no value stays for the executor to fill.
                        "input": { "text": "kim says \"hi\"\n", "n": 3, "later": "{{saved}}", "none": "{{nil}}" },
                        "waitFor": "#box",
                        "delay": 300,
                        "saveAs": "out"
                    },
                    { "tool": "click", "input": {} }
                ]
            })
        );

        // Variables passed for this run replace the saved ones altogether.
        let overridden = ask(
            &ctx,
            "macro:resolve",
            json!({ "id": "m1", "vars": "{\"user\":[1,null,\"a\"],\"quote\":{},\"count\":7.0}" }),
        )
        .unwrap();
        assert_eq!(
            overridden["steps"][0]["input"],
            json!({ "text": "1,,a says [object Object]", "n": 7, "later": "{{saved}}", "none": "{{nil}}" })
        );
    }

    #[test]
    fn array_vars_are_read_by_index_and_length() {
        // Expected values are what resolveSteps returns under bun.
        let ctx = context();
        let input = r#"{"a":"{{0}}","b":"{{00}}","c":"{{length}}","d":"{{1}}","e":"{{2}}"}"#;
        seed(
            &ctx,
            json!([panel_macro(
                "m1",
                json!([{ "id": "s1", "tool": "t", "input": input }]),
                "[1,2]"
            )]),
        );
        let resolve = |vars: &str| {
            let resolved = ask(&ctx, "macro:resolve", json!({ "id": "m1", "vars": vars }));
            resolved.unwrap()["steps"][0]["input"].clone()
        };
        assert_eq!(
            ask(&ctx, "macro:resolve", json!({ "id": "m1" })).unwrap()["steps"][0]["input"],
            json!({ "a": "1", "b": "{{00}}", "c": "2", "d": "2", "e": "{{2}}" })
        );
        // An object's keys are looked up as written.
        assert_eq!(
            resolve(r#"{"0":"z","00":"y","length":3}"#),
            json!({ "a": "z", "b": "y", "c": "3", "d": "{{1}}", "e": "{{2}}" })
        );
        // A number or a boolean has no variables.
        let untouched =
            json!({ "a": "{{0}}", "b": "{{00}}", "c": "{{length}}", "d": "{{1}}", "e": "{{2}}" });
        assert_eq!(resolve("5"), untouched);
        assert_eq!(resolve("true"), untouched);
    }

    #[test]
    fn whole_input_placeholder_passes_non_object_input_as_is() {
        // resolveSteps under bun: {"input":5} and {"input":null}.
        let ctx = context();
        seed(
            &ctx,
            json!([panel_macro(
                "m1",
                json!([
                    { "id": "s1", "tool": "t", "input": "{{x}}" },
                    { "id": "s2", "tool": "t", "input": "null" }
                ]),
                "{\"x\":5}"
            )]),
        );
        let resolved = ask(&ctx, "macro:resolve", json!({ "id": "m1" })).unwrap();
        assert_eq!(resolved["steps"][0]["input"], json!(5));
        assert_eq!(resolved["steps"][1]["input"], Value::Null);
    }

    #[test]
    fn reports_why_a_macro_cannot_run() {
        let ctx = context();
        seed(
            &ctx,
            json!([
                panel_macro("empty", json!([]), ""),
                panel_macro(
                    "notool",
                    json!([{ "id": "s", "tool": "", "input": "{}" }]),
                    ""
                ),
                panel_macro(
                    "badjson",
                    json!([{ "id": "s", "tool": "click", "input": "{ nope" }]),
                    ""
                ),
                panel_macro(
                    "badvars",
                    json!([{ "id": "s", "tool": "click", "input": "{}" }]),
                    "{ nope"
                )
            ]),
        );
        let resolve = |id: &str| ask(&ctx, "macro:resolve", json!({ "id": id })).unwrap_err();
        assert_eq!(resolve("empty"), "Macro \"Macro empty\" has no steps");
        assert_eq!(resolve("notool"), "A step has no tool selected");
        assert_eq!(resolve("badjson"), "Step \"click\" input is not valid JSON");
        assert_eq!(resolve("badvars"), "Variables are not valid JSON");
        assert_eq!(resolve("gone"), "No macro with id \"gone\"");
        // Blank variables for this run are no variables, not an error.
        assert!(
            ask(
                &ctx,
                "macro:resolve",
                json!({ "id": "badvars", "vars": " " })
            )
            .is_ok()
        );
        assert_eq!(
            ask(&ctx, "nope:op", json!({})),
            Err("Unknown bridge op \"nope:op\"".to_owned())
        );
    }

    fn shop_cli(ctx: &ToolContext) -> Value {
        capture_shop(ctx);
        let ids: Vec<String> = ["r1", "r2"].map(str::to_owned).to_vec();
        let names = [("r1", "search"), ("r2", "create")];
        let opts = rever_cli_spec::cli_spec::CompileOptions {
            names: Some(
                names
                    .iter()
                    .map(|(id, name)| ((*id).to_owned(), (*name).to_owned()))
                    .collect(),
            ),
            ..Default::default()
        };
        let mut data = crate::cli_exec::compile_captured(ctx, &ids, &opts).unwrap();
        // Whatever the caller says, a CLI is saved with writes off.
        data.writes = true;
        ask(ctx, "cli:save", json!({ "name": "Shop", "data": data })).unwrap()
    }

    #[test]
    fn saving_cli_returns_summary_with_writes_off() {
        let ctx = context();
        let summary = shop_cli(&ctx);
        let id = summary["id"].clone();
        assert_eq!(
            summary,
            json!({
                "id": id,
                "name": "Shop",
                "site": "shop-test",
                "baseUrl": "https://shop.test",
                "writes": false,
                "commands": [
                    { "name": "search", "method": "GET", "path": "/api/items", "effect": "read" },
                    { "name": "create", "method": "POST", "path": "/api/items", "effect": "write" }
                ]
            })
        );
        assert_eq!(ask(&ctx, "cli:list", json!({})), Ok(json!([summary])));
        let entry = &saved(&ctx)["state"]["workflows"][0];
        assert_eq!(entry["kind"], "cli");
        assert_eq!(entry["data"]["writes"], false);
        let keys: Vec<&String> = entry["data"].as_object().unwrap().keys().collect();
        assert_eq!(keys, ["site", "title", "baseUrl", "commands", "writes"]);
        // Macro tools do not see it.
        assert_eq!(ask(&ctx, "macro:list", json!({})), Ok(json!([])));

        let got = ask(&ctx, "cli:get", json!({ "id": id })).unwrap();
        assert_eq!(got["name"], "Shop");
        assert_eq!(got["data"], entry["data"]);
        assert_eq!(
            ask(&ctx, "cli:get", json!({ "id": "nope" })),
            Err("No CLI with id \"nope\"".to_owned())
        );
        let empty = json!({ "site": "s", "title": "t", "baseUrl": "https://s.test", "commands": [], "writes": false });
        assert_eq!(
            ask(&ctx, "cli:save", json!({ "name": "x", "data": empty })),
            Err("CLI has no commands".to_owned())
        );
    }

    #[test]
    fn resaving_same_id_keeps_creation_time_and_name() {
        let ctx = context();
        let first = shop_cli(&ctx);
        let id = first["id"].clone();
        let before = saved(&ctx)["state"]["workflows"][0].clone();
        ask(&ctx, "cli:set-writes", json!({ "id": id, "writes": true })).unwrap();
        let again = ask(
            &ctx,
            "cli:save",
            json!({ "id": id, "data": before["data"] }),
        )
        .unwrap();
        assert_eq!(again["name"], "Shop");
        assert_eq!(again["writes"], false);
        let after = saved(&ctx);
        assert_eq!(after["state"]["workflows"].as_array().unwrap().len(), 1);
        assert_eq!(
            after["state"]["workflows"][0]["createdAt"],
            before["createdAt"]
        );
    }

    #[test]
    fn applies_writes_switch_and_extract_to_saved_cli() {
        let ctx = context();
        let id = shop_cli(&ctx)["id"].clone();
        let on = ask(&ctx, "cli:set-writes", json!({ "id": id, "writes": true })).unwrap();
        assert_eq!(on["writes"], true);
        // Only `true` turns writes on.
        let off = ask(&ctx, "cli:set-writes", json!({ "id": id, "writes": "yes" })).unwrap();
        assert_eq!(off["writes"], false);

        let extract = json!({ "selector": " li ", "fields": [{ "name": "title" }, { "name": "link", "attr": "href" }] });
        let set = ask(
            &ctx,
            "cli:set-extract",
            json!({ "id": id, "command": "search", "extract": extract }),
        )
        .unwrap();
        assert_eq!(set["commands"][0]["extract"], "title, link");
        assert!(set["commands"][1].get("extract").is_none());
        assert_eq!(
            saved(&ctx)["state"]["workflows"][0]["data"]["commands"][0]["extract"],
            json!({ "selector": "li", "limit": 5, "fields": [{ "name": "title" }, { "name": "link", "attr": "href" }] })
        );

        let set_extract = |command: &str, extract: Value| {
            ask(
                &ctx,
                "cli:set-extract",
                json!({ "id": id, "command": command, "extract": extract }),
            )
            .unwrap_err()
        };
        assert_eq!(set_extract("search", Value::Null), "extract is required");
        assert_eq!(
            set_extract("search", json!({ "selector": "", "fields": [] })),
            "extract.selector is required"
        );
        assert_eq!(
            set_extract("nope", extract.clone()),
            "unknown command: nope"
        );
    }

    /// What an earlier step fills in is not there yet, and the name of it is no value.
    const PLACEHOLDERS: [(&str, &str); 5] = [
        ("{{login}}", "read"),
        ("{{ update.id }}", "read"),
        ("7-{{deleteResult}}", "read"),
        ("delete{{ending}}", "write"),
        ("{ save }", "write"),
    ];

    /// A saved list of an older Rever calls the command a read.
    #[test]
    fn the_summary_calls_a_command_what_its_run_does() {
        let ctx = context();
        let command = json!({
            "name": "delete-user", "desc": "", "method": "GET", "path": "/deleteuser",
            "effect": "read", "evidenceRequestIds": [], "params": {}, "query": {},
            "sessionHeaders": [], "responsePointers": [],
        });
        let data = json!({
            "site": "shop-test", "title": "Shop", "baseUrl": "https://shop.test",
            "commands": [command], "writes": false,
        });
        let saved = ask(&ctx, "cli:save", json!({ "data": data })).unwrap();
        assert_eq!(saved["commands"][0]["effect"], "write");
    }

    #[test]
    fn reports_command_effect_and_unknown_for_unknown_command() {
        let ctx = context();
        let id = shop_cli(&ctx)["id"].clone();
        let effect =
            |command: &str| ask(&ctx, "cli:effect", json!({ "id": id, "command": command }));
        assert_eq!(effect("search"), Ok(json!("read")));
        assert_eq!(effect("create"), Ok(json!("write")));
        assert_eq!(effect("nope"), Ok(json!("unknown")));
        let given =
            json!({ "id": id, "command": "search", "inputs": { "q": "deleteuser", "n": 7 } });
        assert_eq!(ask(&ctx, "cli:effect", given), Ok(json!("write")));
        for (value, effect) in PLACEHOLDERS {
            let given = json!({ "id": id, "command": "search", "inputs": { "q": value } });
            assert_eq!(ask(&ctx, "cli:effect", given), Ok(json!(effect)), "{value}");
        }
        assert!(
            ask(
                &ctx,
                "cli:effect",
                json!({ "id": "nope", "command": "search" })
            )
            .is_err()
        );
    }

    /// One such entry was an error for every macro and CLI of the list.
    #[test]
    fn an_entry_that_is_no_workflow_stays_and_does_not_hide_the_others() {
        let ctx = context();
        let newer = json!({ "id": 7, "kind": "graph", "name": "Night run", "nodes": {} });
        let steps = json!([{ "id": "s1", "tool": "t", "input": "{}" }]);
        let mut mine = panel_macro("a", steps, "");
        mine["data"]["speed"] = json!("slow");
        seed(&ctx, json!([newer, mine, 5]));
        let listed = ask(&ctx, "macro:list", json!({})).unwrap();
        assert_eq!(listed.as_array().map(Vec::len), Some(1));

        ask(&ctx, "macro:update", json!({ "id": "a", "name": "B" })).unwrap();
        create(&ctx, json!({ "name": "m", "steps": [] }));
        let mut list = saved(&ctx)["state"]["workflows"].take();
        let list = list.as_array_mut().unwrap();
        assert_eq!((list[0].take(), list[2].take()), (newer, json!(5)));
        assert_eq!(
            (&list[1]["name"], &list[3]["name"]),
            (&json!("m"), &json!("B"))
        );
        assert_eq!(list[3]["data"]["speed"], "slow");
        assert_eq!(list[3]["data"]["steps"][0]["id"], "s1");
    }

    #[test]
    fn the_list_of_an_earlier_version_comes_along_with_what_cannot_be_read() {
        let ctx = context();
        fs::create_dir_all(&ctx.data_dir).unwrap();
        let path = ctx.data_dir.join(WORKFLOWS_FILE);
        let newer = json!({ "id": 7, "kind": "graph", "name": "Night run" });
        let list = json!([newer, panel_macro("a", json!([]), "")]);
        let earlier = json!({ "state": { "workflows": list }, "version": 0 });
        adopt(&path, &earlier.to_string()).unwrap();
        assert_eq!(saved(&ctx)["state"]["workflows"], list);
        // The file is there now, and the earlier list is not asked again.
        adopt(&path, r#"{"state":{"workflows":[1]}}"#).unwrap();
        assert_eq!(saved(&ctx)["state"]["workflows"], list);
    }

    #[test]
    fn a_command_that_cannot_be_read_is_named_and_stays_through_every_change() {
        let ctx = context();
        let id = shop_cli(&ctx)["id"].clone();
        let path = ctx.data_dir.join(WORKFLOWS_FILE);
        let half = json!({ "name": "half", "steps": [1] });
        let mut file = saved(&ctx);
        let data = &mut file["state"]["workflows"][0]["data"];
        data["commands"]
            .as_array_mut()
            .unwrap()
            .insert(0, half.clone());
        data["limits"] = json!({ "daily": 4 });
        let whole = data["commands"][1]["name"].clone();
        fs::write(&path, file.to_string()).unwrap();

        let stored = || saved(&ctx)["state"]["workflows"][0]["data"].take();
        let named = |answer: &Value| assert_eq!(answer["unreadable"]["commands"], json!(["half"]));
        named(&ask(&ctx, "cli:get", json!({ "id": id })).unwrap());
        named(&ask(&ctx, "cli:list", json!({})).unwrap()[0]);
        let on = json!({ "id": id, "writes": true });
        named(&ask(&ctx, "cli:set-writes", on).unwrap());
        assert_eq!(stored()["writes"], true);
        let extract = json!({ "selector": "h1", "fields": [{ "name": "t", "selector": "a" }] });
        let extract = json!({ "id": id, "command": whole, "extract": extract });
        named(&ask(&ctx, "cli:set-extract", extract).unwrap());
        assert_eq!(stored()["commands"][0], half);
        assert_eq!(stored()["limits"], json!({ "daily": 4 }));

        // The agent saves the CLI again with commands of its own.
        let data = ask(&ctx, "cli:get", json!({ "id": id })).unwrap()["data"].take();
        named(&ask(&ctx, "cli:save", json!({ "id": id, "data": data })).unwrap());
        assert_eq!(stored()["commands"][0], half);
        assert_eq!(stored()["limits"], json!({ "daily": 4 }));
        // One that it sends is its mistake.
        let sent = json!({ "data": { "site": "s", "commands": [half] } });
        let error = ask(&ctx, "cli:save", sent).unwrap_err();
        assert_eq!(error, "the CLI command half is not readable");
    }
}
