//! Port of `src/renderer/src/workflows/pipeline/resolve.ts` — the editor's node graph compiled into the runnable tree.

use std::sync::LazyLock;

use regex::{Captures, Regex};
use rever_ui_kit::i18n::Lang;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::types::{PipeCond, PipeNode};
use crate::js::{js_string, js_trim};

/// Runnable form (mirrors preload/main ResolvedPipeNode): tool inputs parsed to
/// objects with `{{var}}` substituted.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ResolvedPipeNode {
    Tool {
        id: String,
        tool: String,
        input: Value,
    },
    If {
        id: String,
        cond: PipeCond,
        then: Vec<ResolvedPipeNode>,
        #[serde(rename = "else")]
        otherwise: Vec<ResolvedPipeNode>,
    },
}

/// `/\{\{\s*([\w.-]+)\s*\}\}/g`. Spelled out because the regex crate's `\s` and `\w`
/// are Unicode-wide, while JavaScript's `\w` is ASCII and its `\s` is its own set.
pub(crate) static PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| {
    const WS: &str =
        r"[\t-\r \x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}]*";
    // The pattern is a constant; it cannot fail to compile.
    #[allow(clippy::expect_used)]
    Regex::new(&format!(r"\{{\{{{WS}([A-Za-z0-9_.-]+){WS}\}}\}}")).expect("placeholder pattern")
});

/// `JSON.parse(varsText)` when there is any text, else an empty object.
pub(crate) fn parse_vars(vars_text: &str, lang: Lang) -> Result<Value, String> {
    if js_trim(vars_text).is_empty() {
        return Ok(Value::Object(Default::default()));
    }
    serde_json::from_str(vars_text).map_err(|_| lang.t("workflow.varsNotJson").to_owned())
}

/// Why a step of `tool` does not run: its input is no JSON.
pub(crate) fn not_json(tool: &str, lang: Lang) -> String {
    lang.t("workflow.inputNotJson").replace("{tool}", tool)
}

/// `vars[key]`: `Ok(None)` is `undefined`, `Err` the TypeError of reading a property
/// of `null`. Own properties only — an object's inherited ones (`toString`,
/// `constructor`) are not looked up.
pub(crate) fn lookup<'a>(vars: &'a Value, key: &str) -> Result<Option<LookedUp<'a>>, String> {
    Ok(match vars {
        Value::Null => {
            return Err(format!("Cannot read properties of null (reading '{key}')"));
        }
        Value::Object(map) => map.get(key).map(LookedUp::Value),
        Value::Array(items) if key == "length" => Some(LookedUp::Text(items.len().to_string())),
        Value::Array(items) => index_key(key)
            .and_then(|index| items.get(index))
            .map(LookedUp::Value),
        Value::String(text) if key == "length" => {
            Some(LookedUp::Text(text.encode_utf16().count().to_string()))
        }
        Value::String(text) => index_key(key)
            .and_then(|index| text.encode_utf16().nth(index))
            .map(|unit| LookedUp::Text(String::from_utf16_lossy(&[unit]))),
        Value::Bool(_) | Value::Number(_) => None,
    })
}

pub(crate) enum LookedUp<'a> {
    Value(&'a Value),
    Text(String),
}

impl LookedUp<'_> {
    /// `v == null ? None : String(v)`.
    pub(crate) fn text(self) -> Option<String> {
        match self {
            LookedUp::Value(Value::Null) => None,
            LookedUp::Value(value) => Some(js_string(Some(value))),
            LookedUp::Text(text) => Some(text),
        }
    }
}

/// A canonical array index: "0", "12", not "01" or "+1".
fn index_key(key: &str) -> Option<usize> {
    let canonical =
        key == "0" || (!key.starts_with('0') && key.bytes().all(|b| b.is_ascii_digit()));
    canonical.then(|| key.parse().ok()).flatten()
}

fn substitute(text: &str, vars: &Value) -> Result<String, String> {
    let mut failure = None;
    let out = PLACEHOLDER.replace_all(text, |found: &Captures| {
        let key = found.get(1).map_or("", |key| key.as_str());
        match lookup(vars, key) {
            Ok(value) => value.and_then(LookedUp::text).unwrap_or_default(),
            Err(error) => {
                failure.get_or_insert(error);
                String::new()
            }
        }
    });
    match failure {
        Some(error) => Err(error),
        None => Ok(out.into_owned()),
    }
}

fn resolve_list(
    nodes: &[PipeNode],
    vars: &Value,
    lang: Lang,
) -> Result<Vec<ResolvedPipeNode>, String> {
    nodes
        .iter()
        .map(|node| match node {
            PipeNode::Tool { id, tool, input } => {
                if tool.is_empty() {
                    return Err(lang.t("workflow.noTool").to_owned());
                }
                let substituted = substitute(input, vars)?;
                let input = if js_trim(&substituted).is_empty() {
                    Value::Object(Default::default())
                } else {
                    serde_json::from_str(&substituted).map_err(|_| not_json(tool, lang))?
                };
                Ok(ResolvedPipeNode::Tool {
                    id: id.clone(),
                    tool: tool.clone(),
                    input,
                })
            }
            PipeNode::If {
                id,
                cond,
                then,
                otherwise,
            } => Ok(ResolvedPipeNode::If {
                id: id.clone(),
                cond: cond.clone(),
                then: resolve_list(then, vars, lang)?,
                otherwise: resolve_list(otherwise, vars, lang)?,
            }),
        })
        .collect()
}

pub fn resolve_pipeline(
    nodes: &[PipeNode],
    vars_text: &str,
    lang: Lang,
) -> Result<Vec<ResolvedPipeNode>, String> {
    let vars = parse_vars(vars_text, lang)?;
    resolve_list(nodes, &vars, lang)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::types::{CondOn, CondOp};
    use serde_json::json;

    fn resolve_pipeline(nodes: &[PipeNode], vars: &str) -> Result<Vec<ResolvedPipeNode>, String> {
        super::resolve_pipeline(nodes, vars, Lang::En)
    }

    fn tool(id: &str, tool: &str, input: &str) -> PipeNode {
        PipeNode::Tool {
            id: id.into(),
            tool: tool.into(),
            input: input.into(),
        }
    }

    fn resolved(id: &str, tool: &str, input: Value) -> ResolvedPipeNode {
        ResolvedPipeNode::Tool {
            id: id.into(),
            tool: tool.into(),
            input,
        }
    }

    #[test]
    fn parses_tool_input_as_json() {
        let nodes = [tool(
            "n1",
            "browser_navigate",
            r#"{ "url": "https://a.test" }"#,
        )];
        assert_eq!(
            resolve_pipeline(&nodes, ""),
            Ok(vec![resolved(
                "n1",
                "browser_navigate",
                json!({ "url": "https://a.test" })
            )])
        );
    }

    #[test]
    fn empty_input_is_empty_object() {
        for input in ["", "   ", "\n\t", "\u{feff}"] {
            assert_eq!(
                resolve_pipeline(&[tool("n1", "t", input)], ""),
                Ok(vec![resolved("n1", "t", json!({}))]),
                "{input:?}"
            );
        }
    }

    #[test]
    fn interpolates_variables_into_input() {
        let nodes = [tool(
            "n1",
            "t",
            r#"{ "url": "https://{{host}}/{{ path.to-x }}?n={{n}}&ok={{ok}}" }"#,
        )];
        let vars = r#"{ "host": "example.com", "path.to-x": "a", "n": 3, "ok": true }"#;
        assert_eq!(
            resolve_pipeline(&nodes, vars),
            Ok(vec![resolved(
                "n1",
                "t",
                json!({ "url": "https://example.com/a?n=3&ok=true" })
            )])
        );
    }

    #[test]
    fn missing_and_null_variables_become_empty_string() {
        let nodes = [tool(
            "n1",
            "t",
            r#"{ "a": "[{{missing}}]", "b": "[{{nothing}}]" }"#,
        )];
        assert_eq!(
            resolve_pipeline(&nodes, r#"{ "nothing": null }"#),
            Ok(vec![resolved("n1", "t", json!({ "a": "[]", "b": "[]" }))])
        );
    }

    #[test]
    fn values_are_inserted_as_is_without_escaping() {
        // 매크로와 달리 따옴표가 든 값은 JSON을 깨뜨린다.
        let nodes = [tool("n1", "t", r#"{ "q": "{{q}}" }"#)];
        assert_eq!(
            resolve_pipeline(&nodes, r#"{ "q": "a\"b" }"#),
            Err("Step \"t\" input is not valid JSON".to_owned())
        );
        // 따옴표 없이 쓰면 숫자나 객체 자리에도 들어간다.
        let nodes = [tool("n1", "t", r#"{ "n": {{n}}, "list": [{{list}}] }"#)];
        assert_eq!(
            resolve_pipeline(&nodes, r#"{ "n": 1.50, "list": [1, 2] }"#),
            Ok(vec![resolved(
                "n1",
                "t",
                json!({ "n": 1.5, "list": [1, 2] })
            )])
        );
    }

    #[test]
    fn placeholder_names_allow_only_ascii_chars_dots_and_dashes() {
        let nodes = [tool(
            "n1",
            "t",
            r#"{ "a": "{{한글}}", "b": "{{a b}}", "c": "{{}}" }"#,
        )];
        assert_eq!(
            resolve_pipeline(&nodes, r#"{ "한글": "x" }"#),
            Ok(vec![resolved(
                "n1",
                "t",
                json!({ "a": "{{한글}}", "b": "{{a b}}", "c": "{{}}" })
            )])
        );
    }

    #[test]
    fn whitespace_inside_placeholder_is_javascript_whitespace() {
        let nodes = [tool("n1", "t", "{ \"a\": \"{{\u{feff}\u{a0} x \t}}\" }")];
        assert_eq!(
            resolve_pipeline(&nodes, r#"{ "x": "ok" }"#),
            Ok(vec![resolved("n1", "t", json!({ "a": "ok" }))])
        );
        // U+0085는 자바스크립트 공백이 아니다.
        let nodes = [tool("n1", "t", "{ \"a\": \"{{\u{85}x}}\" }")];
        assert_eq!(
            resolve_pipeline(&nodes, r#"{ "x": "ok" }"#),
            Ok(vec![resolved("n1", "t", json!({ "a": "{{\u{85}x}}" }))])
        );
    }

    #[test]
    fn errors_when_variables_are_not_json() {
        assert_eq!(
            resolve_pipeline(&[tool("n1", "t", "{}")], "{ host: 1 }"),
            Err("Variables are not valid JSON".to_owned())
        );
        // 공백뿐인 변수는 변수가 없는 것이다.
        assert!(resolve_pipeline(&[tool("n1", "t", "{}")], "  \n").is_ok());
    }

    #[test]
    fn step_without_selected_tool_is_error() {
        assert_eq!(
            resolve_pipeline(&[tool("n1", "", "{}")], ""),
            Err("A step has no tool selected".to_owned())
        );
    }

    #[test]
    fn non_json_input_errors_with_tool_name() {
        assert_eq!(
            resolve_pipeline(&[tool("n1", "browser_click", "{ ref: 1 }")], ""),
            Err("Step \"browser_click\" input is not valid JSON".to_owned())
        );
    }

    #[test]
    fn if_node_resolves_both_branches_and_keeps_condition_as_is() {
        let cond = PipeCond {
            on: CondOn::Output,
            op: CondOp::Contains,
            value: "{{host}}".into(),
        };
        let nodes = [PipeNode::If {
            id: "n1".into(),
            cond: cond.clone(),
            then: vec![tool("n2", "a", r#"{ "h": "{{host}}" }"#)],
            otherwise: vec![PipeNode::If {
                id: "n3".into(),
                cond: PipeCond::default(),
                then: vec![],
                otherwise: vec![tool("n4", "b", "")],
            }],
        }];
        assert_eq!(
            resolve_pipeline(&nodes, r#"{ "host": "x" }"#),
            Ok(vec![ResolvedPipeNode::If {
                id: "n1".into(),
                cond,
                then: vec![resolved("n2", "a", json!({ "h": "x" }))],
                otherwise: vec![ResolvedPipeNode::If {
                    id: "n3".into(),
                    cond: PipeCond::default(),
                    then: vec![],
                    otherwise: vec![resolved("n4", "b", json!({}))],
                }],
            }])
        );
    }

    #[test]
    fn error_inside_branch_is_whole_pipeline_error() {
        let nodes = [PipeNode::If {
            id: "n1".into(),
            cond: PipeCond::default(),
            then: vec![],
            otherwise: vec![tool("n2", "", "")],
        }];
        assert_eq!(
            resolve_pipeline(&nodes, ""),
            Err("A step has no tool selected".to_owned())
        );
    }

    #[test]
    fn empty_pipeline_gives_empty_list() {
        assert_eq!(resolve_pipeline(&[], ""), Ok(vec![]));
    }

    #[test]
    fn non_object_variables_are_read_like_javascript() {
        let nodes = [tool(
            "n1",
            "t",
            r#"{ "a": "{{0}}", "b": "{{length}}", "c": "{{x}}" }"#,
        )];
        assert_eq!(
            resolve_pipeline(&nodes, r#"["p", "q"]"#),
            Ok(vec![resolved(
                "n1",
                "t",
                json!({ "a": "p", "b": "2", "c": "" })
            )])
        );
        assert_eq!(
            resolve_pipeline(&nodes, r#""hi""#),
            Ok(vec![resolved(
                "n1",
                "t",
                json!({ "a": "h", "b": "2", "c": "" })
            )])
        );
        assert_eq!(
            resolve_pipeline(&nodes, "5"),
            Ok(vec![resolved(
                "n1",
                "t",
                json!({ "a": "", "b": "", "c": "" })
            )])
        );
    }

    #[test]
    fn null_variables_error_when_reading_placeholder() {
        assert_eq!(
            resolve_pipeline(&[tool("n1", "t", r#"{ "a": "{{x}}" }"#)], "null"),
            Err("Cannot read properties of null (reading 'x')".to_owned())
        );
        // 자리표시자가 없으면 읽을 일도 없다.
        assert!(resolve_pipeline(&[tool("n1", "t", "{}")], "null").is_ok());
    }

    // Expected values below were read from the TypeScript run under bun.
    #[test]
    fn number_and_array_variables_insert_as_javascript_strings() {
        let nodes = [tool("n1", "t", r#"{"a":"{{x}}"}"#)];
        assert_eq!(
            resolve_pipeline(&nodes, r#"{"x":[1,[2,null],{"a":1},true]}"#),
            Ok(vec![resolved(
                "n1",
                "t",
                json!({ "a": "1,2,,[object Object],true" })
            )])
        );
        let nodes = [tool(
            "n1",
            "t",
            r#"{"a":"{{a}} {{b}} {{c}} {{d}} {{e}} {{f}}"}"#,
        )];
        let vars = r#"{"a":1e21,"b":1e-7,"c":-0,"d":0.30000000000000004,"e":123456789012345678901234567890,"f":100.0}"#;
        assert_eq!(
            resolve_pipeline(&nodes, vars),
            Ok(vec![resolved(
                "n1",
                "t",
                json!({ "a": "1e+21 1e-7 0 0.30000000000000004 1.2345678901234568e+29 100" })
            )])
        );
        // false와 0과 빈 문자열은 null이 아니다.
        let nodes = [tool("n1", "t", r#"{"a":"[{{f}}|{{z}}|{{e}}]"}"#)];
        assert_eq!(
            resolve_pipeline(&nodes, r#"{"f":false,"z":0,"e":""}"#),
            Ok(vec![resolved("n1", "t", json!({ "a": "[false|0|]" }))])
        );
    }

    #[test]
    fn dollar_signs_in_values_are_not_replacement_patterns() {
        let nodes = [tool("n1", "t", r#"{"a":"{{x}}"}"#)];
        assert_eq!(
            resolve_pipeline(&nodes, r#"{"x":"$& $1 $$"}"#),
            Ok(vec![resolved("n1", "t", json!({ "a": "$& $1 $$" }))])
        );
    }

    #[test]
    fn names_may_be_only_dots_and_dashes_and_nested_braces_replace_inner_only() {
        let nodes = [tool(
            "n1",
            "t",
            r#"{"a":"{{a-}}|{{.}}|{{-}}|{{a.b}}|{{ _ }}"}"#,
        )];
        assert_eq!(
            resolve_pipeline(&nodes, r#"{"a-":1,".":2,"-":3,"a.b":4,"_":5}"#),
            Ok(vec![resolved("n1", "t", json!({ "a": "1|2|3|4|5" }))])
        );
        let nodes = [tool("n1", "t", r#"{"a":"{{{x}}}"}"#)];
        assert_eq!(
            resolve_pipeline(&nodes, r#"{"x":"ok"}"#),
            Ok(vec![resolved("n1", "t", json!({ "a": "{ok}" }))])
        );
        // 자리표시자 안의 줄바꿈도 공백이다.
        let nodes = [tool("n1", "t", "{\"a\":\"{{\n x \n}}\"}")];
        assert_eq!(
            resolve_pipeline(&nodes, r#"{"x":"ok"}"#),
            Ok(vec![resolved("n1", "t", json!({ "a": "ok" }))])
        );
    }

    #[test]
    fn array_variables_read_only_canonical_indexes() {
        let nodes = [tool("n1", "t", r#"{"a":"{{1}}|{{01}}|{{length}}|{{-1}}"}"#)];
        assert_eq!(
            resolve_pipeline(&nodes, r#"["p","q"]"#),
            Ok(vec![resolved("n1", "t", json!({ "a": "q||2|" }))])
        );
        assert_eq!(
            resolve_pipeline(&[tool("n1", "t", r#"{"a":"{{x}}"}"#)], "true"),
            Ok(vec![resolved("n1", "t", json!({ "a": "" }))])
        );
    }

    #[test]
    fn duplicate_key_keeps_later_value_at_first_position() {
        let resolved_nodes =
            resolve_pipeline(&[tool("n1", "t", r#"{"a":1,"b":2,"a":3}"#)], "").unwrap();
        assert_eq!(
            serde_json::to_string(&resolved_nodes).unwrap(),
            r#"[{"type":"tool","id":"n1","tool":"t","input":{"a":3,"b":2}}]"#
        );
    }

    #[test]
    fn resolved_nodes_serialize_with_type_and_else_names() {
        let nodes = vec![ResolvedPipeNode::If {
            id: "n1".into(),
            cond: PipeCond::default(),
            then: vec![resolved("n2", "t", json!({ "a": 1 }))],
            otherwise: vec![],
        }];
        assert_eq!(
            serde_json::to_value(&nodes).unwrap(),
            json!([{
                "type": "if",
                "id": "n1",
                "cond": { "on": "output", "op": "contains", "value": "" },
                "then": [{ "type": "tool", "id": "n2", "tool": "t", "input": { "a": 1 } }],
                "else": []
            }])
        );
    }
}
