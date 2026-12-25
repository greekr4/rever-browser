//! Port of `src/renderer/src/workflows/core/types.ts` — a saved workflow and its id.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::time::{SystemTime, UNIX_EPOCH};

use rever_core::kept_list::{KeptList, set_fields};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A saved workflow. The core stays deliberately ignorant of each kind's shape:
/// `kind` is a plain string and `data` is opaque, so a workflow module can be
/// added or deleted without the core (store/panel) ever referencing its types.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Workflow {
    pub id: String,
    pub kind: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Kind-specific payload. Each module reads this as its own type.
    pub data: Value,
    /// Milliseconds since the Unix epoch (`Date.now()`).
    pub created_at: u64,
    pub updated_at: u64,
}

/// The entries of the list `key` in the `data` of a workflow that have their kind's shape,
/// and the others for [`write_list`].
pub(crate) fn read_list<T: DeserializeOwned + Serialize>(
    data: &Value,
    key: &str,
) -> (Vec<T>, KeptList) {
    KeptList::read_field(data.get(key))
}

/// Sets the `fields` an editor changed in the `data` of a workflow. In the list `key` the
/// entries of `kept` stay beside `items`, and so do the fields of `data` that this version
/// does not know.
pub(crate) fn write_list<T: Serialize>(
    data: &mut Value,
    mut fields: Value,
    key: &str,
    items: &[T],
    kept: &KeptList,
) {
    if let Ok(list) = kept.write(items) {
        fields[key] = Value::Array(list);
    }
    set_fields(data, fields);
}

/// `Date.now()`.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

/// `Number#toString(36)` for a whole number.
fn base36(mut number: u64) -> String {
    let mut digits = Vec::new();
    loop {
        // number % 36 is always a valid base-36 digit.
        digits.extend(char::from_digit((number % 36) as u32, 36));
        number /= 36;
        if number == 0 {
            break;
        }
    }
    digits.iter().rev().collect()
}

/// `${prefix}${Date.now().toString(36)}${Math.random().toString(36).slice(2, 2 + digits)}`.
pub(crate) fn new_id(prefix: char, now_ms: u64, digits: u32) -> String {
    // A fresh RandomState is keyed from the OS: std's randomness without a `rand` dependency.
    let random = RandomState::new().build_hasher().finish() % 36u64.pow(digits);
    format!(
        "{prefix}{}{:0>width$}",
        base36(now_ms),
        base36(random),
        width = digits as usize
    )
}

pub fn new_workflow_id() -> String {
    new_id('w', now_ms(), 6)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn workflow_id_is_w_plus_time_plus_six_random_chars() {
        // (1700000000000).toString(36) === "loyw3v28"
        let id = new_id('w', 1_700_000_000_000, 6);
        assert!(id.starts_with("wloyw3v28"), "{id}");
        assert_eq!(id.len(), 1 + 8 + 6);
        assert!(
            id.chars()
                .all(|c| c.is_ascii_digit() || c.is_ascii_lowercase())
        );
        assert!(new_workflow_id().starts_with('w'));
    }

    #[test]
    fn ids_made_in_a_row_differ() {
        let ids: std::collections::HashSet<String> = (0..50).map(|_| new_id('w', 1, 6)).collect();
        assert!(ids.len() > 45);
    }

    #[test]
    fn storage_format_is_camel_case_and_omits_missing_description() {
        let workflow = Workflow {
            id: "w1".into(),
            kind: "template".into(),
            name: "Hello".into(),
            description: None,
            data: json!({ "body": "x" }),
            created_at: 5,
            updated_at: 7,
        };
        assert_eq!(
            serde_json::to_string(&workflow).unwrap(),
            r#"{"id":"w1","kind":"template","name":"Hello","data":{"body":"x"},"createdAt":5,"updatedAt":7}"#
        );
        let with_description = Workflow {
            description: Some("d".into()),
            ..workflow.clone()
        };
        assert_eq!(
            serde_json::to_value(&with_description).unwrap()["description"],
            json!("d")
        );
        assert_eq!(
            serde_json::from_value::<Workflow>(serde_json::to_value(&workflow).unwrap()).unwrap(),
            workflow
        );
    }

    #[test]
    fn missing_fields_read_as_defaults() {
        let workflow: Workflow = serde_json::from_value(json!({ "id": "w1" })).unwrap();
        assert_eq!(workflow.id, "w1");
        assert_eq!(workflow.kind, "");
        assert_eq!(workflow.data, Value::Null);
        assert_eq!(workflow.created_at, 0);
    }
}
