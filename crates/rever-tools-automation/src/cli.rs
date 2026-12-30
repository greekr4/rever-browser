//! The tools that record, compile, describe
//! and run a site CLI built from captured requests.

use rever_cli_spec::cli_spec::{
    CliData, CliExtract, CompileOptions, DEFAULT_COMMANDS, Record, WRITES_DISABLED,
    cli_run_example, describe_cli, export_curl, parse_extract, run_gate,
};
use rever_tools_api::tool::{ToolContext, ToolDef, ToolRegistry};
use serde_json::{Map, Value, json};

use crate::args::text;
use crate::bridge::in_agent_run;
use crate::cli_exec::{ArmAction, CliRun, arm_cli, compile_captured_counted, execute_cli};
use crate::js::js_trim;
use crate::store::ask;
use crate::{pretty, schema};

const RAW_HTML_NOTE: &str = "Response was cut off before the end of the page. Pass extract once — selector, fields ({ name, selector?, attr? }), optional limit — and later runs return those fields instead of the page.";

fn extract_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "selector": { "type": "string", "description": "CSS selector that matches each row" },
            "limit": {
                "description": "Rows to return. Default 5, maximum 20",
                "type": "integer",
                "minimum": 1,
                "maximum": 20,
            },
            "fields": {
                "minItems": 1,
                "maxItems": 6,
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string", "description": "Field name, such as title or link" },
                        "selector": {
                            "description": "CSS selector relative to the row. Omit to use the row itself",
                            "type": "string",
                        },
                        "attr": {
                            "description": "Attribute to read, such as href. Omit to read the text",
                            "type": "string",
                        },
                    },
                    "required": ["name"],
                },
            },
        },
        "required": ["selector", "fields"],
        "description": "Fields to read from an HTML response. Saved on the command.",
    })
}

fn cli_id() -> Value {
    json!({ "type": "string", "description": "CLI id from cli_list or cli_compile" })
}

fn take_extract(raw: &Value) -> Result<CliExtract, String> {
    parse_extract(raw)?.ok_or_else(|| "extract must be an object".to_owned())
}

/// A `z.record(z.string(), z.string())` argument.
pub(crate) fn string_record(value: Option<&Value>) -> Option<Record<String>> {
    let entries = value?.as_object()?.iter();
    Some(
        entries
            .filter_map(|(key, value)| Some((key.clone(), value.as_str()?.to_owned())))
            .collect(),
    )
}

/// The saved CLI behind `cli:get`.
fn saved_cli(ctx: &ToolContext, id: &str) -> Result<CliData, String> {
    let row = ask(ctx, "cli:get", json!({ "id": id }))?;
    serde_json::from_value(row["data"].clone()).map_err(|e| e.to_string())
}

/// A captured path as the caller may see it: a token in it (`/reset/<token>`,
/// a JWT segment) masked for a caller outside the app.
fn shown_path(path: &mut String) {
    if rever_tools_api::caller::is_external() {
        *path = rever_core::secret_scan::mask_url_secrets(path).into_owned();
    }
}

/// [`saved_cli`] for a reply to read: paths shown as [`shown_path`] shows them.
/// `cli_run` keeps the saved paths, which it sends.
fn shown_cli(ctx: &ToolContext, id: &str) -> Result<CliData, String> {
    let mut data = saved_cli(ctx, id)?;
    data.commands
        .iter_mut()
        .for_each(|command| shown_path(&mut command.path));
    Ok(data)
}

tool!(
    CliArmTool,
    ToolDef::new(
        "cli_arm",
        "Start, stop, or list a recording window of the API calls on the active tab: fetch and XHR, form posts, file downloads and event streams. The list is request ids only and does not save a workflow. Static files are left out. Pass the ids you mean to keep to cli_compile.",
        schema(
            json!({
                "action": {
                    "type": "string",
                    "enum": ["start", "stop", "list"],
                    "description": "start begins a window, stop ends it, list returns the calls inside it",
                },
            }),
            &["action"],
        ),
    ),
    |ctx, args| {
        let action = match text(args, "action") {
            Some("start") => ArmAction::Start,
            Some("stop") => ArmAction::Stop,
            _ => ArmAction::List,
        };
        Ok(pretty(&arm_cli(ctx, action).await))
    }
);

tool!(
    CliCompile,
    ToolDef::new(
        "cli_compile",
        "Turn explicit captured request ids into one site CLI in the Workflows panel. Only those ids are included. Writes stay off. Pass extract to teach every new command which HTML fields to return. Returns the workflow id and command names, never header or body values.",
        schema(
            json!({
                "requestIds": {
                    "minItems": 1,
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "requestId values from list_requests or cli_arm",
                },
                "name": { "description": "Name shown in the Workflows panel", "type": "string" },
                "site": { "description": "Site slug. Defaults to the host", "type": "string" },
                "title": { "type": "string" },
                "baseUrl": { "description": "Origin to keep. Other origins are dropped. Without it each command goes to the origin of its own call", "type": "string" },
                "names": {
                    "description": "Command name per requestId, named for what it does, e.g. { \"123.4\": \"search\" }. Omit for names derived from the path",
                    "type": "object",
                    "propertyNames": { "type": "string" },
                    "additionalProperties": { "type": "string" },
                },
                "extract": extract_schema(),
            }),
            &["requestIds"],
        ),
    ),
    |ctx, args| {
        let ids = args.get("requestIds").and_then(Value::as_array);
        let ids: Vec<String> = ids
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        let owned = |key: &str| text(args, key).map(str::to_owned);
        let opts = CompileOptions {
            site: owned("site"),
            title: owned("title"),
            base_url: owned("baseUrl"),
            limit: None,
            names: string_record(args.get("names")),
        };
        let (mut data, left_out) = compile_captured_counted(ctx, &ids, &opts)?;
        if data.commands.is_empty() {
            return Err("no commands from those request ids".to_owned());
        }
        if let Some(extract) = args.get("extract") {
            let extract = take_extract(extract)?;
            for command in &mut data.commands {
                command.extract = Some(extract.clone());
            }
        }
        let name = match (text(args, "name").map(js_trim), data.commands.as_slice()) {
            (Some(name), _) if !name.is_empty() => name.to_owned(),
            (_, [only]) => only.name.clone(),
            _ => data.site.clone(),
        };
        let mut saved = ask(ctx, "cli:save", json!({ "name": name, "data": data }))?;
        if !left_out.is_empty() {
            saved["note"] = json!(format!(
                "{} endpoint(s) of those request ids are not in this CLI. One CLI holds {DEFAULT_COMMANDS}, and those with a JSON answer come first. Pass leftOutRequestIds to cli_compile for another CLI with the rest.",
                left_out.len()
            ));
            saved["leftOutRequestIds"] = json!(left_out.concat());
        }
        Ok(pretty(&saved))
    }
);

tool!(
    CliList,
    ToolDef::new(
        "cli_list",
        "List saved site CLIs: id, site, command names, effects, and whether writes are on. No header values or secrets.",
        schema(json!({}), &[]),
    ),
    |ctx, _args| {
        let mut listed = ask(ctx, "cli:list", json!({}))?;
        let commands = listed
            .as_array_mut()
            .into_iter()
            .flatten()
            .filter_map(|cli| cli.get_mut("commands").and_then(Value::as_array_mut));
        for command in commands.flatten() {
            if let Some(Value::String(path)) = command.get_mut("path") {
                shown_path(path);
            }
        }
        Ok(pretty(&listed))
    }
);

tool!(
    CliDescribe,
    ToolDef::new(
        "cli_describe",
        "Describe one saved CLI, or one of its commands: method, path, effect, flags, session header names, saved extract, and evidence request ids. The reply ends with the cli_run object (id, command, inputs). Inputs are blank here. The Workflows panel fills them from the captured request. Cookie values are never included.",
        schema(
            json!({
                "id": cli_id(),
                "command": { "description": "One command name. Omit to describe every command", "type": "string" },
            }),
            &["id"],
        ),
    ),
    |ctx, args| {
        let id = text(args, "id").unwrap_or("");
        let command = text(args, "command").filter(|command| !command.is_empty());
        let data = shown_cli(ctx, id)?;
        let described = describe_cli(&data, command);
        let commands = data
            .commands
            .iter()
            .filter(|item| command.is_none_or(|name| item.name == name));
        let calls: Vec<String> = commands
            .map(|item| cli_run_example(id, item, &Record::new()))
            .collect();
        if calls.is_empty() {
            return Ok(described);
        }
        Ok(format!("{described}\ncli_run:\n{}\n", calls.join("\n")))
    }
);

tool!(
    CliRunTool,
    ToolDef::new(
        "cli_run",
        "Run one saved CLI command inside an open tab of its site, with the login there. With no such tab nothing is sent: open the site with browser_tabs first. Cookies stay in the tab. A read command sends immediately, unless its address or an input names a change, such as delete or save: then it is held like a write. Write and unknown commands send only when writes are on for that CLI. A failure after a write was sent returns action_outcome_unknown and is not retried. Pass extract once to teach the command which fields to read from an HTML page. Later runs use the saved extract and return those fields instead of the page. Without extract, an HTML page comes back as a short preview.",
        schema(
            json!({
                "id": cli_id(),
                "command": { "type": "string", "description": "Command name from cli_describe" },
                "inputs": {
                    "description": "Flag values keyed by flag name. Required path flags must be present",
                    "type": "object",
                    "propertyNames": { "type": "string" },
                    "additionalProperties": { "type": "string" },
                },
                "extract": extract_schema(),
            }),
            &["id", "command"],
        ),
    ),
    |ctx, args| {
        let id = text(args, "id").unwrap_or("");
        let command = text(args, "command").unwrap_or("");
        let data = saved_cli(ctx, id)?;
        let found = data.commands.iter().find(|item| item.name == command);
        let mut found = found
            .ok_or_else(|| format!("unknown command: {command}"))?
            .clone();
        let inputs = string_record(args.get("inputs")).unwrap_or_default();
        // The check before the run did not see what an earlier step filled in. It lets only reads
        // through, also when writes are on.
        if in_agent_run()
            && let Some(held) = run_gate(&found, &inputs, false)
        {
            let held = held.replacen(WRITES_DISABLED, "a macro or a batch only reads", 1);
            return Err(format!("{held}. To send it, call cli_run directly."));
        }
        if let Some(extract) = args.get("extract") {
            let extract = take_extract(extract)?;
            let payload = json!({ "id": id, "command": command, "extract": extract });
            ask(ctx, "cli:set-extract", payload)?;
            found.extract = Some(extract);
        }
        let run = CliRun {
            base_url: &data.base_url,
            writes: data.writes,
            command: &found,
            inputs: &inputs,
        };
        let result = execute_cli(ctx, run).await;
        if !result.ok {
            return Err(result.error.unwrap_or_else(|| "cli run failed".to_owned()));
        }
        let mut out = Map::new();
        if let Some(status) = result.status {
            out.insert("status".to_owned(), Value::Number(status));
        }
        if let Some(items) = result.items {
            let matched = result.matched.unwrap_or_else(|| items.len().into());
            out.insert("matched".to_owned(), Value::Number(matched));
            out.insert("items".to_owned(), json!(items));
        } else {
            out.insert("body".to_owned(), json!(result.body.unwrap_or_default()));
        }
        let cut = result.body_cut.then(|| RAW_HTML_NOTE.to_owned());
        let notes = result.note.into_iter().chain(cut);
        let notes: Vec<String> = notes.filter(|note| !note.is_empty()).collect();
        if !notes.is_empty() {
            out.insert("note".to_owned(), json!(notes.join(" ")));
        }
        Ok(pretty(&out))
    }
);

tool!(
    CliWrites,
    ToolDef::new(
        "cli_writes",
        "Turn writes on or off for one saved CLI. Ask the user once before turning writes on. This only flips the saved flag. It does not send a request.",
        schema(
            json!({
                "id": cli_id(),
                "enabled": { "type": "boolean", "description": "true allows write and unknown commands to send" },
            }),
            &["id", "enabled"],
        ),
    ),
    |ctx, args| {
        let payload = json!({ "id": args["id"], "writes": args["enabled"] });
        Ok(pretty(&ask(ctx, "cli:set-writes", payload)?))
    }
);

tool!(
    CliExport,
    ToolDef::new(
        "cli_export",
        "Return a curl script for a saved CLI. Flags are placeholders. Captured secrets and cookie values are not included.",
        schema(json!({ "id": cli_id() }), &["id"]),
    ),
    |ctx, args| {
        Ok(export_curl(&shown_cli(
            ctx,
            text(args, "id").unwrap_or(""),
        )?))
    }
);

pub fn register(registry: &mut ToolRegistry) {
    registry.register(CliArmTool);
    registry.register(CliCompile);
    registry.register(CliList);
    registry.register(CliDescribe);
    registry.register(CliRunTool);
    registry.register(CliWrites);
    registry.register(CliExport);
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rever_cli_spec::cli_spec::OUTCOME_UNKNOWN;

    use super::*;
    use crate::cli_exec::{HOW_TO_SEND, SendResponse};
    use crate::lock;
    use crate::test_support::{
        FakeBrowser, FakeSender, Led, TestContext, call, call_json, capture, capture_shop, context,
        context_on, shop_tab,
    };

    /// Compiles the shop's four captured calls and returns the CLI's id.
    async fn compiled(ctx: &ToolContext) -> String {
        capture_shop(ctx);
        let names = json!({ "r1": "search", "r2": "create", "r3": "item", "r4": "page" });
        let args =
            json!({ "requestIds": ["r1", "r2", "r3", "r4"], "name": "  Shop  ", "names": names });
        let saved = call_json(&CliCompile, ctx, args).await;
        saved["id"].as_str().unwrap().to_owned()
    }

    async fn shop() -> (TestContext, String) {
        let ctx = shop_tab();
        let id = compiled(&ctx).await;
        (ctx, id)
    }

    #[tokio::test]
    async fn opens_and_closes_recording_window_returning_request_ids() {
        let ctx = context();
        assert_eq!(
            call(&CliArmTool, &ctx, json!({ "action": "list" })).await,
            Ok("{\n  \"recording\": false,\n  \"startedAt\": null,\n  \"stoppedAt\": null,\n  \"requests\": []\n}".to_owned())
        );
        let started = call_json(&CliArmTool, &ctx, json!({ "action": "start" })).await;
        assert_eq!(started["recording"], true);
        assert!(started["startedAt"].is_u64());
        let stopped = call_json(&CliArmTool, &ctx, json!({ "action": "stop" })).await;
        assert_eq!(stopped["recording"], false);
        assert!(stopped["stoppedAt"].is_u64());
        assert!(
            call(&CliArmTool, &ctx, json!({ "action": "pause" }))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn builds_and_saves_cli_from_chosen_requests() {
        let (ctx, id) = shop().await;
        let listed = call_json(&CliList, &ctx, Value::Null).await;
        assert_eq!(
            listed,
            json!([{
                "id": id,
                // The given name, trimmed.
                "name": "Shop",
                "site": "shop-test",
                "baseUrl": "https://shop.test",
                "writes": false,
                "commands": [
                    { "name": "search", "method": "GET", "path": "/api/items", "effect": "read" },
                    { "name": "create", "method": "POST", "path": "/api/items", "effect": "write" },
                    { "name": "item", "method": "GET", "path": "/api/items/{id0}", "effect": "read" },
                    { "name": "page", "method": "GET", "path": "/list", "effect": "read" }
                ]
            }])
        );
    }

    #[tokio::test]
    async fn without_name_one_command_uses_its_name_and_several_use_site_name() {
        let ctx = context();
        capture_shop(&ctx);
        let one = call_json(
            &CliCompile,
            &ctx,
            json!({ "requestIds": ["r1"], "names": { "r1": "search" }, "name": "  " }),
        )
        .await;
        assert_eq!(one["name"], "search");
        let two = call_json(
            &CliCompile,
            &ctx,
            json!({ "requestIds": ["r1", "r2"], "site": "My Shop" }),
        )
        .await;
        assert_eq!(two["name"], two["site"]);
        assert_eq!(two["commands"].as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn a_compile_past_twenty_commands_says_which_requests_it_left_out() {
        let ctx = context();
        let ids: Vec<String> = (0..23).map(|n| format!("n{n}")).collect();
        for id in &ids {
            capture(
                &ctx,
                id,
                "GET",
                &format!("https://shop.test/row-{id}"),
                |_| {},
            );
        }
        // The same endpoint with a flag that no other call of it has.
        capture(
            &ctx,
            "more",
            "GET",
            "https://shop.test/row-n21?page=2",
            |_| {},
        );
        let ids: Vec<&str> = ids.iter().map(String::as_str).chain(["more"]).collect();
        let saved = call_json(&CliCompile, &ctx, json!({ "requestIds": ids })).await;
        assert_eq!(saved["commands"].as_array().unwrap().len(), 20);
        assert_eq!(
            saved["leftOutRequestIds"],
            json!(["n20", "n21", "more", "n22"])
        );
        let note = saved["note"].as_str().unwrap();
        assert!(note.starts_with("3 endpoint(s) of those request ids are not in this CLI."));
        // They make a CLI of their own, which leaves nothing out.
        let rest = json!({ "requestIds": saved["leftOutRequestIds"] });
        let rest = call_json(&CliCompile, &ctx, rest).await;
        assert_eq!(rest["commands"].as_array().unwrap().len(), 3);
        assert!(rest.get("note").is_none() && rest.get("leftOutRequestIds").is_none());
    }

    #[tokio::test]
    async fn does_not_save_when_nothing_to_compile_or_extract_is_invalid() {
        let ctx = context();
        capture_shop(&ctx);
        assert_eq!(
            call(&CliCompile, &ctx, json!({ "requestIds": ["gone"] })).await,
            Err("no commands from those request ids".to_owned())
        );
        assert_eq!(
            call(
                &CliCompile,
                &ctx,
                json!({ "requestIds": ["r1"], "baseUrl": "not a url" })
            )
            .await,
            Err("Invalid URL".to_owned())
        );
        // Passes the schema, fails the extract's own rules.
        let extract = json!({ "selector": "li", "fields": [{ "name": "1bad" }] });
        assert_eq!(
            call(
                &CliCompile,
                &ctx,
                json!({ "requestIds": ["r1"], "extract": extract })
            )
            .await,
            Err("extract field name must be a short identifier".to_owned())
        );
        assert!(
            call(&CliCompile, &ctx, json!({ "requestIds": [] }))
                .await
                .is_err()
        );
        assert_eq!(call(&CliList, &ctx, json!({})).await, Ok("[]".to_owned()));
    }

    #[tokio::test]
    async fn extract_given_at_compile_is_saved_on_every_command() {
        let ctx = context();
        capture_shop(&ctx);
        let extract = json!({ "selector": "li", "limit": 3, "fields": [{ "name": "title", "junk": 1 }], "junk": 2 });
        let saved = call_json(
            &CliCompile,
            &ctx,
            json!({ "requestIds": ["r1", "r4"], "extract": extract }),
        )
        .await;
        let commands = saved["commands"].as_array().unwrap();
        assert_eq!(commands.len(), 2);
        assert!(commands.iter().all(|command| command["extract"] == "title"));
    }

    #[tokio::test]
    async fn describe_returns_commands_and_cli_run_examples() {
        let (ctx, id) = shop().await;
        let data = saved_cli(&ctx, &id).unwrap();
        let all = call(&CliDescribe, &ctx, json!({ "id": id })).await.unwrap();
        let examples: Vec<String> = data
            .commands
            .iter()
            .map(|command| cli_run_example(&id, command, &Record::new()))
            .collect();
        assert_eq!(
            all,
            format!(
                "{}\ncli_run:\n{}\n",
                describe_cli(&data, None),
                examples.join("\n")
            )
        );
        assert!(all.starts_with("shop-test  https://shop.test\nwrites: off\n\nsearch\n  GET /api/items\n  effect: read\n"));
        assert!(all.contains(&format!("cli_run:\n{{\n  \"id\": \"{id}\",\n  \"command\": \"search\",\n  \"inputs\": {{\n    \"q\": \"\"\n  }}\n}}")));
        // An empty command name is no command name.
        assert_eq!(
            call(&CliDescribe, &ctx, json!({ "id": id, "command": "" })).await,
            Ok(all)
        );

        let one = call(&CliDescribe, &ctx, json!({ "id": id, "command": "item" }))
            .await
            .unwrap();
        let item = data
            .commands
            .iter()
            .find(|command| command.name == "item")
            .unwrap();
        assert_eq!(
            one,
            format!(
                "{}\ncli_run:\n{}\n",
                describe_cli(&data, Some("item")),
                cli_run_example(&id, item, &Record::new())
            )
        );
        // An unknown command gets the description's own answer and no example.
        let unknown = call(&CliDescribe, &ctx, json!({ "id": id, "command": "nope" }))
            .await
            .unwrap();
        assert_eq!(unknown, describe_cli(&data, Some("nope")));
        assert!(
            unknown
                .ends_with("Unknown action: nope\nAvailable actions: search, create, item, page")
        );
        assert_eq!(
            call(&CliDescribe, &ctx, json!({ "id": "nope" })).await,
            Err("No CLI with id \"nope\"".to_owned())
        );
    }

    #[tokio::test]
    async fn runs_read_command_and_returns_status_and_body() {
        let (ctx, id) = shop().await;
        let sender = FakeSender::body(&ctx, 200, r#"{"items":[]}"#);
        let args = json!({ "id": id, "command": "search", "inputs": { "q": "boots" } });
        assert_eq!(
            call(&CliRunTool, &ctx, args).await,
            Ok("{\n  \"status\": 200,\n  \"body\": \"{\\\"items\\\":[]}\"\n}".to_owned())
        );
        assert_eq!(
            lock(&sender.sent)[0].url,
            "https://shop.test/api/items?q=boots"
        );

        // No inputs at all is fine for a command without required flags.
        assert!(
            call(&CliRunTool, &ctx, json!({ "id": id, "command": "search" }))
                .await
                .is_ok()
        );
        assert_eq!(
            call(&CliRunTool, &ctx, json!({ "id": id, "command": "item" })).await,
            Err("missing id0".to_owned())
        );
        assert_eq!(
            call(&CliRunTool, &ctx, json!({ "id": id, "command": "nope" })).await,
            Err("unknown command: nope".to_owned())
        );
        assert_eq!(
            call(
                &CliRunTool,
                &ctx,
                json!({ "id": "nope", "command": "search" })
            )
            .await,
            Err("No CLI with id \"nope\"".to_owned())
        );
    }

    #[tokio::test]
    async fn cut_html_gets_note_pointing_to_extract() {
        let (ctx, id) = shop().await;
        let page = format!("<html><body>{}</body></html>", "x".repeat(5_000));
        FakeSender::body(&ctx, 200, &page);
        let result = call_json(&CliRunTool, &ctx, json!({ "id": id, "command": "page" })).await;
        let keys: Vec<&String> = result.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["status", "body", "note"]);
        assert_eq!(result["note"], RAW_HTML_NOTE);
        assert_eq!(result["body"].as_str().map(str::len), Some(1_500));
    }

    #[tokio::test]
    async fn a_redirect_that_was_not_followed_is_named_in_the_note() {
        let (first, next) = ("https://shop.test/moved", "https://shop.test/logout");
        let held = true;
        let ctx = context_on(Arc::new(Led { first, next, held }));
        capture(&ctx, "moved", "GET", first, |_| {});
        let saved = json!({ "requestIds": ["moved"], "names": { "moved": "moved" } });
        let saved = call_json(&CliCompile, &ctx, saved).await;
        let run = json!({ "id": saved["id"], "command": "moved" });
        let note = "The site redirects to https://shop.test/logout, and that was not followed.";
        assert_eq!(
            call_json(&CliRunTool, &ctx, run).await,
            json!({ "body": "", "note": note })
        );
    }

    #[tokio::test]
    async fn write_command_needs_switch_on_and_failure_reports_unknown_outcome() {
        let (ctx, id) = shop().await;
        let sender = FakeSender::body(&ctx, 201, r#"{"id":7}"#);
        let args = json!({ "id": id, "command": "create", "inputs": { "title": "Boot" } });
        assert_eq!(
            call(&CliRunTool, &ctx, args.clone()).await,
            Err(format!("{WRITES_DISABLED}. {HOW_TO_SEND}"))
        );
        assert!(lock(&sender.sent).is_empty());

        let on = call_json(&CliWrites, &ctx, json!({ "id": id, "enabled": true })).await;
        assert_eq!(on["writes"], true);
        assert_eq!(on["id"], id.as_str());
        let sent = call_json(&CliRunTool, &ctx, args.clone()).await;
        assert_eq!(sent, json!({ "status": 201, "body": "{\"id\":7}" }));

        let failed = SendResponse {
            error: Some("Failed to fetch".to_owned()),
            ..SendResponse::default()
        };
        FakeSender::answering(&ctx, Ok(failed));
        assert_eq!(
            call(&CliRunTool, &ctx, args.clone()).await,
            Err(OUTCOME_UNKNOWN.to_owned())
        );

        let off = call_json(&CliWrites, &ctx, json!({ "id": id, "enabled": false })).await;
        assert_eq!(off["writes"], false);
        assert_eq!(
            call(&CliRunTool, &ctx, args).await,
            Err(format!("{WRITES_DISABLED}. {HOW_TO_SEND}"))
        );
        assert_eq!(
            call(&CliWrites, &ctx, json!({ "id": "nope", "enabled": true })).await,
            Err("No CLI with id \"nope\"".to_owned())
        );
    }

    #[tokio::test]
    async fn extract_given_once_is_saved_and_later_runs_return_fields() {
        let page = json!({ "status": 200, "matched": 9, "items": [{ "title": "A", "link": "/a" }, { "title": "B", "link": "/b" }] });
        let browser = FakeBrowser::new(Ok(page));
        let ctx = context_on(browser.clone());
        let id = compiled(&ctx).await;
        let sender = FakeSender::body(&ctx, 200, "never");
        let extract = json!({ "selector": "li", "limit": 1, "fields": [{ "name": "title" }, { "name": "link", "attr": "href" }] });
        let first = call(
            &CliRunTool,
            &ctx,
            json!({ "id": id, "command": "page", "extract": extract }),
        )
        .await;
        assert_eq!(
            first,
            Ok("{\n  \"status\": 200,\n  \"matched\": 9,\n  \"items\": [\n    {\n      \"title\": \"A\",\n      \"link\": \"/a\"\n    }\n  ]\n}".to_owned())
        );
        // Saved on the command: the next run needs no extract.
        let listed = call_json(&CliList, &ctx, json!({})).await;
        assert_eq!(listed[0]["commands"][3]["extract"], "title, link");
        let again = call_json(&CliRunTool, &ctx, json!({ "id": id, "command": "page" })).await;
        assert_eq!(again["items"], json!([{ "title": "A", "link": "/a" }]));
        assert_eq!(lock(&browser.evaluated).len(), 2);
        assert!(lock(&sender.sent).is_empty());

        // An extract that breaks the rules is refused before anything is saved or sent.
        let bad = json!({ "selector": "li", "fields": [{ "name": "a" }, { "name": "a" }] });
        assert_eq!(
            call(
                &CliRunTool,
                &ctx,
                json!({ "id": id, "command": "search", "extract": bad })
            )
            .await,
            Err("duplicate extract field: a".to_owned())
        );
        assert!(
            call_json(&CliList, &ctx, json!({})).await[0]["commands"][0]
                .get("extract")
                .is_none()
        );
    }

    #[tokio::test]
    async fn passes_extract_result_note_through_as_is() {
        let page =
            json!({ "status": 200, "matched": 0, "items": [], "note": "selector matched nothing" });
        let ctx = context_on(FakeBrowser::new(Ok(page)));
        let id = compiled(&ctx).await;
        let extract = json!({ "selector": "li", "fields": [{ "name": "title" }] });
        let result = call(
            &CliRunTool,
            &ctx,
            json!({ "id": id, "command": "page", "extract": extract }),
        )
        .await;
        assert_eq!(
            result,
            Ok("{\n  \"status\": 200,\n  \"matched\": 0,\n  \"items\": [],\n  \"note\": \"selector matched nothing\"\n}".to_owned())
        );
    }

    #[tokio::test]
    async fn exports_as_curl_script() {
        let (ctx, id) = shop().await;
        let script = call(&CliExport, &ctx, json!({ "id": id })).await.unwrap();
        assert_eq!(script, export_curl(&saved_cli(&ctx, &id).unwrap()));
        assert!(script.starts_with("# shop-test https://shop.test\n# writes: off\n"));
        assert!(
            script.contains(
                r#"curl -sS -A "$UA" -X GET "$BASE/api/items/$(url_encode "$flag_id0")""#
            )
        );
        // Captured values never leave: not the search term, not the token.
        assert!(!script.contains("shoes") && !script.contains("tok1") && !script.contains("tok2"));
        assert_eq!(
            call(&CliExport, &ctx, json!({ "id": "nope" })).await,
            Err("No CLI with id \"nope\"".to_owned())
        );
    }

    /// `cli_list`, `cli_describe` and `cli_export` show a token in a saved path
    /// masked to an outside caller; `cli_run` still sends the saved path.
    #[tokio::test]
    async fn path_tokens_are_masked_for_external_callers() {
        let ctx = context();
        let url = "https://shop.test/api/reset-password/k3j9x2m8q7w1e5r6t4y0";
        crate::test_support::capture(&ctx, "r9", "GET", url, |_| {});
        let args = json!({ "requestIds": ["r9"], "name": "Reset", "names": { "r9": "reset" } });
        let id = call_json(&CliCompile, &ctx, args).await["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let calls = [
            (&CliList as &dyn rever_tools_api::tool::Tool, json!({})),
            (&CliDescribe, json!({ "id": id })),
            (&CliExport, json!({ "id": id })),
        ];
        for (tool, args) in calls {
            let inside = call(tool, &ctx, args.clone()).await.unwrap();
            assert!(inside.contains("k3j9x2m8q7w1e5r6t4y0"), "{inside}");
            let outside = rever_tools_api::caller::as_external(call(tool, &ctx, args))
                .await
                .unwrap();
            assert!(!outside.contains("k3j9x2m8q7w1e5r6t4y0"), "{outside}");
            assert!(outside.contains("/api/reset-password/****"), "{outside}");
        }
    }
}
