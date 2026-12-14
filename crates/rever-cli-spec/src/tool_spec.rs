//! What an API export takes from a compiled command: the name of its tool and the
//! schema of the tool's arguments. Pure functions over [`CliCommand`], for the MCP
//! server and for the report of an API scan.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::cli_spec::{CliCommand, CliParamKind, Record, form_fields, json_fields};

/// The longest tool name. The MCP spec of 2026-07-28 allows 128 characters. The
/// older SDKs take 64, so 64 it is.
const TOOL_NAME_MAX: usize = 64;

/// The tool name of each command, in the order given. It is the command's own name,
/// which the compiler makes of lowercase letters, digits and hyphens, cut to 64
/// characters. A name already given to an earlier command gets `-x` in place of its
/// last two characters, the mark the compiler gives a clashing command name. A
/// second clash gets `-x2`, a third `-x3`, and so on, so no name grows past the 64.
pub fn tool_names<'a>(commands: impl IntoIterator<Item = &'a CliCommand>) -> Vec<String> {
    let mut given = BTreeSet::new();
    commands
        .into_iter()
        .map(|command| {
            let base = head(&command.name, TOOL_NAME_MAX);
            let mut name = base.clone();
            let mut clashes = 0;
            while !given.insert(name.clone()) {
                clashes += 1;
                let suffix = if clashes == 1 {
                    "-x".to_owned()
                } else {
                    format!("-x{clashes}")
                };
                name = format!(
                    "{}{suffix}",
                    head(&base, TOOL_NAME_MAX - suffix.chars().count())
                );
            }
            name
        })
        .collect()
}

/// The first `max` characters of `text`.
fn head(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

/// The MCP `inputSchema` of a command: one property per flag, in the order the flags
/// are described, and no other argument. A path, query or form flag is a `string`
/// whatever its kind, since it goes into the URL or the form body as text. A JSON
/// flag is `integer`, `boolean` or `string` as its kind says. `required` lists the
/// flags the request builder demands: every path flag, and a query or body flag that
/// is saved as required. A compiled command has only its path flags there.
pub fn input_schema(command: &CliCommand) -> Value {
    // The builder sends the JSON body of a command that has both, so its form flags cannot be set.
    let json = json_fields(command).filter(|fields| !fields.is_empty());
    let body = json.or_else(|| form_fields(command).filter(|fields| !fields.is_empty()));
    // Some MCP clients refuse an array schema without `items`.
    let property = |kind: Option<CliParamKind>| match kind {
        Some(CliParamKind::Array) => json!({ "type": "array", "items": {} }),
        kind => json!({ "type": kind.map_or("string", schema_type) }),
    };
    let mut properties: Record<Value> = command
        .params
        .iter()
        .chain(&command.headers)
        .chain(&command.query)
        .map(|(name, _)| (name.clone(), property(None)))
        .collect();
    properties.extend(
        body.into_iter()
            .flatten()
            .map(|(name, param)| (name.clone(), property(json.is_some().then_some(param.kind)))),
    );
    let mut required: Vec<String> = command.params.keys().cloned().collect();
    for (name, param) in command
        .headers
        .iter()
        .chain(&command.query)
        .chain(body.into_iter().flatten())
    {
        if param.required && !required.contains(name) {
            required.push(name.clone());
        }
    }
    let mut schema = serde_json::Map::new();
    schema.insert("type".to_owned(), json!("object"));
    schema.insert(
        "properties".to_owned(),
        Value::Object(properties.into_iter().collect()),
    );
    // JSON Schema takes no empty `required`, so a command without a path flag leaves it out.
    if !required.is_empty() {
        schema.insert("required".to_owned(), json!(required));
    }
    schema.insert("additionalProperties".to_owned(), json!(false));
    Value::Object(schema)
}

fn schema_type(kind: CliParamKind) -> &'static str {
    match kind {
        CliParamKind::String => "string",
        CliParamKind::Int => "integer",
        CliParamKind::Bool => "boolean",
        CliParamKind::Object => "object",
        CliParamKind::Array => "array",
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use rstest::rstest;
    use serde_json::json;

    use super::*;
    use crate::cli_spec::{CapturedCall, CliBody, CliParam, CompileOptions, compile_cli};

    fn call(method: &str, url: &str) -> CapturedCall {
        CapturedCall {
            request_id: "r1".to_owned(),
            method: method.to_owned(),
            url: url.to_owned(),
            ..CapturedCall::default()
        }
    }

    /// What the compiler makes of the calls, in the order it lists them.
    fn compiled(calls: &[CapturedCall]) -> Vec<CliCommand> {
        compile_cli(calls, &CompileOptions::default())
            .expect("compiles")
            .commands
    }

    fn flags<const N: usize>(fields: [(&str, CliParamKind, bool); N]) -> Record<CliParam> {
        fields
            .into_iter()
            .map(|(name, kind, required)| (name.to_owned(), CliParam { kind, required }))
            .collect()
    }

    #[test]
    fn tool_name_is_the_command_name_made_of_method_and_path() {
        let commands = compiled(&[call("GET", "https://shop.example/api/cart")]);
        assert_eq!(tool_names(&commands), ["get-api-cart"]);
    }

    #[test]
    fn tool_name_is_cut_at_64_characters() {
        let tail = "z".repeat(70);
        let commands = compiled(&[call("GET", &format!("https://shop.example/api/{tail}"))]);
        assert_eq!(
            tool_names(&commands),
            [format!("get-api-{}", "z".repeat(56))]
        );
    }

    #[test]
    fn tool_names_that_meet_after_the_cut_get_x_in_place_of_their_last_two_characters() {
        let tail = format!("https://shop.example/api/{}/", "z".repeat(70));
        let commands = compiled(&[
            call("GET", &format!("{tail}x")),
            call("GET", &format!("{tail}y")),
            call("GET", &format!("{tail}w")),
        ]);
        assert_eq!(
            tool_names(&commands),
            [
                format!("get-api-{}", "z".repeat(56)),
                format!("get-api-{}-x", "z".repeat(54)),
                format!("get-api-{}-x2", "z".repeat(53)),
            ]
        );
    }

    #[test]
    fn commands_with_the_same_name_get_x_then_a_count() {
        let template = CliCommand {
            name: "list".to_owned(),
            ..compiled(&[call("GET", "https://shop.example/api/list")]).remove(0)
        };
        let commands = [template.clone(), template.clone(), template];
        assert_eq!(tool_names(&commands), ["list", "list-x", "list-x2"]);
    }

    proptest! {
        #[test]
        fn tool_names_stay_apart_and_within_64_characters(
            names in prop::collection::vec("[abx-]{0,80}", 0..60),
        ) {
            let template = CliCommand {
                name: String::new(),
                ..compiled(&[call("GET", "https://shop.example/api")]).remove(0)
            };
            let commands: Vec<CliCommand> = names
                .into_iter()
                .map(|name| CliCommand {
                    name,
                    ..template.clone()
                })
                .collect();
            let tools = tool_names(&commands);
            prop_assert_eq!(tools.len(), commands.len());
            let apart: BTreeSet<&str> = tools.iter().map(String::as_str).collect();
            prop_assert_eq!(apart.len(), tools.len());
            for (command, tool) in commands.iter().zip(&tools) {
                prop_assert!(tool.chars().count() <= 64);
                // A name is the head of the command's name, with a clash mark at the end.
                let stem = tool.trim_end_matches(|c: char| c == '-' || c == 'x' || c.is_ascii_digit());
                prop_assert!(command.name.starts_with(stem));
            }
        }
    }

    #[test]
    fn input_schema_has_a_string_per_path_and_query_flag_and_the_path_flag_required() {
        let commands = compiled(&[call("GET", "https://api.shop.test/api/product/7?sig=abc")]);
        assert_eq!(
            input_schema(&commands[0]),
            json!({
                "type": "object",
                "properties": { "id0": { "type": "string" }, "sig": { "type": "string" } },
                "required": ["id0"],
                "additionalProperties": false
            })
        );
    }

    #[test]
    fn input_schema_has_a_string_per_header_flag() {
        let commands = compiled(&[CapturedCall {
            request_headers: Some(
                [("Idempotency-Key".to_owned(), "k-1".to_owned())]
                    .into_iter()
                    .collect(),
            ),
            ..call("POST", "https://shop.example/api/checkout")
        }]);
        assert_eq!(
            input_schema(&commands[0]),
            json!({
                "type": "object",
                "properties": { "idempotency-key": { "type": "string" } },
                "additionalProperties": false
            })
        );
    }

    #[test]
    fn input_schema_has_no_required_key_without_a_path_flag() {
        let commands = compiled(&[call("GET", "https://shop.example/api/carts")]);
        assert_eq!(input_schema(&commands[0]).get("required"), None);
    }

    #[rstest]
    #[case::string(json!("Hat"), "string")]
    #[case::integer(json!(2), "integer")]
    #[case::boolean(json!(true), "boolean")]
    // The kind is the captured JSON type, so a quoted number or bool stays a string.
    #[case::quoted_number(json!("7"), "string")]
    #[case::quoted_bool(json!("true"), "string")]
    fn json_flag_takes_the_type_of_its_kind(#[case] value: Value, #[case] expected: &str) {
        let captured = CapturedCall {
            request_post_data: Some(json!({ "f": value }).to_string()),
            ..call("POST", "https://shop.example/api/items")
        };
        let command = compiled(std::slice::from_ref(&captured)).remove(0);
        assert_eq!(
            input_schema(&command)["properties"]["f"]["type"],
            json!(expected)
        );
    }

    #[test]
    fn query_and_form_flags_take_a_string_whatever_their_kind() {
        let captured = CapturedCall {
            request_post_data: Some("a=1&ok=true".to_owned()),
            ..call("POST", "https://shop.example/api/login?page=2")
        };
        let command = compiled(std::slice::from_ref(&captured)).remove(0);
        assert_eq!(
            serde_json::to_string(&input_schema(&command)).expect("serializes"),
            r#"{"type":"object","properties":{"page":{"type":"string"},"a":{"type":"string"},"ok":{"type":"string"}},"additionalProperties":false}"#
        );
    }

    #[test]
    fn a_flag_that_is_also_a_json_field_takes_its_json_kind() {
        let command = CliCommand {
            params: flags([("id0", CliParamKind::String, true)]),
            body: Some(CliBody {
                json: Some(flags([("id0", CliParamKind::Int, false)])),
                form: None,
            }),
            ..compiled(&[call("POST", "https://shop.example/api/items?id0=7")]).remove(0)
        };
        assert_eq!(
            input_schema(&command),
            json!({
                "type": "object",
                "properties": { "id0": { "type": "integer" } },
                "required": ["id0"],
                "additionalProperties": false
            })
        );
    }

    #[test]
    fn a_query_flag_saved_as_required_is_required_once() {
        let command = CliCommand {
            query: flags([("page", CliParamKind::Int, true)]),
            ..compiled(&[call("GET", "https://shop.example/api/orders/7")]).remove(0)
        };
        assert_eq!(input_schema(&command)["required"], json!(["id0", "page"]));
    }

    #[test]
    fn form_flags_are_left_out_when_the_command_also_has_json_fields() {
        // The builder sends the JSON body of such a command, so only its flags can be set.
        let captured = CapturedCall {
            request_post_data: Some(r#"{"title":"Hat"}"#.to_owned()),
            ..call("POST", "https://shop.example/api/items")
        };
        let base = compiled(std::slice::from_ref(&captured)).remove(0);
        let command = CliCommand {
            body: Some(CliBody {
                form: Some(flags([("ok", CliParamKind::Bool, false)])),
                ..base.body.clone().expect("json body")
            }),
            ..base
        };
        assert_eq!(
            input_schema(&command)["properties"],
            json!({ "title": { "type": "string" } })
        );
    }
}
