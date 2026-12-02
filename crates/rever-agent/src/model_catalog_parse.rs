//! Port of `src/main/model-catalog-parse.ts` — pure parsing for the live model catalog.
//! The lists come from the agents' own CLIs, so they follow CLI updates the way
//! Orca's do — the probes and the cache live with the catalog itself.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogEntry {
    pub model_id: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort_levels: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supports_fast_mode: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentCatalog {
    pub models: Vec<CatalogEntry>,
    pub fetched_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogFile {
    /// Always 1.
    pub version: u8,
    pub agents: BTreeMap<String, AgentCatalog>,
}

fn str_field<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key)?.as_str()
}

fn array_field<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
}

fn is_true(v: &Value, key: &str) -> bool {
    v.get(key) == Some(&Value::Bool(true))
}

/// Claude Code `initialize` control_response → catalog rows.
pub fn claude_models_from_init(init: &Value) -> Vec<CatalogEntry> {
    array_field(init, "models")
        .iter()
        .filter_map(|m| {
            let value = str_field(m, "value")?;
            Some(CatalogEntry {
                model_id: value.to_owned(),
                name: str_field(m, "displayName").unwrap_or(value).to_owned(),
                description: str_field(m, "description").map(str::to_owned),
                effort_levels: Some(
                    array_field(m, "supportedEffortLevels")
                        .iter()
                        .filter_map(|level| level.as_str().map(str::to_owned))
                        .collect(),
                ),
                supports_fast_mode: Some(is_true(m, "supportsFastMode")),
            })
        })
        .collect()
}

/// codex-acp `session/new` result → catalog rows, the account default first.
///
/// `codex app-server model/list` lists the whole model catalog, including models a
/// ChatGPT account cannot run (they only fail at turn time with
/// `model_not_in_accessible_catalog`). The ACP session instead reports exactly the
/// models the authenticated account can use, so that is what the picker shows.
pub fn codex_models_from_session(result: &Value) -> Vec<CatalogEntry> {
    let state = crate::acp_models::model_state_from_session(result);
    let mut rows: Vec<CatalogEntry> = state
        .available_models
        .into_iter()
        .map(|m| CatalogEntry {
            model_id: m.model_id,
            name: m.name,
            description: m.description,
            effort_levels: None,
            supports_fast_mode: None,
        })
        .collect();
    // The account default heads the list, like model/list put `isDefault` first.
    if let Some(current) = state.current_model_id
        && let Some(index) = rows.iter().position(|row| row.model_id == current)
    {
        rows[..=index].rotate_right(1);
    }
    rows
}

/// Reject a cache file whose shape we don't recognise instead of trusting it.
pub fn parse_catalog_file(raw: &str) -> CatalogFile {
    let mut agents = BTreeMap::new();
    if let Ok(v) = serde_json::from_str::<Value>(raw)
        && v.get("version").and_then(Value::as_f64) == Some(1.0)
    {
        let entries: Vec<(String, &Value)> = match v.get("agents") {
            Some(Value::Object(map)) => map.iter().map(|(id, c)| (id.clone(), c)).collect(),
            // `typeof [] === 'object'`: the TypeScript takes an array too, keyed by index.
            Some(Value::Array(items)) => items
                .iter()
                .enumerate()
                .map(|(index, c)| (index.to_string(), c))
                .collect(),
            _ => Vec::new(),
        };
        for (id, c) in entries {
            if let Some(models) = c.get("models").and_then(Value::as_array)
                && let Some(fetched_at) = str_field(c, "fetchedAt")
            {
                agents.insert(
                    id,
                    AgentCatalog {
                        models: models
                            .iter()
                            .filter_map(|m| CatalogEntry::deserialize(m).ok())
                            .collect(),
                        fetched_at: fetched_at.to_owned(),
                    },
                );
            }
        }
    }
    CatalogFile { version: 1, agents }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    // ── claudeModelsFromInit ──

    #[test]
    fn copies_initialize_models_with_name_description_effort_and_fast_mode() {
        let init = json!({
            "models": [
                { "value": "default", "displayName": "Default (recommended)", "description": "Fable 5.1", "supportedEffortLevels": ["low", "high"] },
                { "value": "opus", "displayName": "Opus 5.5", "supportsFastMode": true },
                { "displayName": "no value — dropped" }
            ]
        });
        assert_eq!(
            serde_json::to_value(claude_models_from_init(&init)).unwrap(),
            json!([
                { "modelId": "default", "name": "Default (recommended)", "description": "Fable 5.1", "effortLevels": ["low", "high"], "supportsFastMode": false },
                { "modelId": "opus", "name": "Opus 5.5", "description": null, "effortLevels": [], "supportsFastMode": true }
            ])
        );
    }

    #[test]
    fn empty_array_without_model_list() {
        assert_eq!(claude_models_from_init(&json!({})), []);
    }

    // ── codexModelsFromSession ──

    // The account default heads the list, and a model the ChatGPT account cannot run
    // (gpt-6-luna here) never appears: the session reports only accessible models.
    #[test]
    fn session_models_are_the_accessible_set_with_the_default_first() {
        let res = json!({
            "sessionId": "s1",
            "configOptions": [{
                "id": "model",
                "name": "Model",
                "category": "model",
                "type": "select",
                "currentValue": "gpt-5.6-terra",
                "options": [
                    { "value": "gpt-5.4", "name": "gpt-5.4", "description": "Everyday coding." },
                    { "value": "gpt-5.6-terra", "name": "gpt-5.6-terra", "description": null },
                    { "value": "gpt-5.2", "name": "gpt-5.2", "description": null }
                ]
            }]
        });
        let models = codex_models_from_session(&res);
        let ids: Vec<&str> = models.iter().map(|m| m.model_id.as_str()).collect();
        assert_eq!(ids, ["gpt-5.6-terra", "gpt-5.4", "gpt-5.2"]);
        assert!(!ids.contains(&"gpt-6-luna"));
        assert_eq!(
            serde_json::to_value(&models[1]).unwrap(),
            json!({ "modelId": "gpt-5.4", "name": "gpt-5.4", "description": "Everyday coding." })
        );
    }

    // Older agents expose the list under `models`; a result with neither is empty, which
    // the probe treats as a failed refresh that keeps the previous catalog.
    #[test]
    fn session_models_read_the_legacy_models_field_and_tolerate_an_empty_result() {
        let res = json!({
            "models": {
                "availableModels": [
                    { "modelId": "gpt-5", "name": "GPT-5" },
                    { "modelId": "gpt-5-codex", "name": "GPT-5 Codex" }
                ],
                "currentModelId": "gpt-5-codex"
            }
        });
        let ids: Vec<String> = codex_models_from_session(&res)
            .into_iter()
            .map(|m| m.model_id)
            .collect();
        assert_eq!(ids, ["gpt-5-codex", "gpt-5"]);
        assert!(codex_models_from_session(&json!({ "sessionId": "s" })).is_empty());
    }

    // ── parseCatalogFile ──

    #[test]
    fn accepts_only_known_format_and_leaves_rest_as_empty_cache() {
        let ok = json!({
            "version": 1,
            "agents": {
                "codex": { "models": [{ "modelId": "x", "name": "X" }], "fetchedAt": "2026-11-06T00:00:00Z" },
                "bad": { "models": "nope" }
            }
        });
        let parsed = parse_catalog_file(&ok.to_string());
        assert_eq!(parsed.agents.keys().collect::<Vec<_>>(), ["codex"]);
        assert!(parse_catalog_file(r#"{"version":2}"#).agents.is_empty());
        assert!(parse_catalog_file("not json").agents.is_empty());
    }

    // Not in the TypeScript tests: `Object.entries` walks an array by index.
    #[test]
    fn accepts_agents_array_with_indexes_as_keys() {
        let parsed = parse_catalog_file(
            r#"{"version":1.0,"agents":[{"models":[{"modelId":"x","name":"X"}],"fetchedAt":"t"},{"models":[]},null]}"#,
        );
        assert_eq!(parsed.agents.keys().collect::<Vec<_>>(), ["0"]);
        assert_eq!(parsed.agents["0"].models[0].model_id, "x");
        assert!(
            parse_catalog_file(r#"{"version":1,"agents":"x"}"#)
                .agents
                .is_empty()
        );
        assert!(
            parse_catalog_file(r#"{"version":"1","agents":{}}"#)
                .agents
                .is_empty()
        );
    }
}
