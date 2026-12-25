//! Where the stores keep their state between runs.
//!
//! The Electron app persists both stores with zustand's `persist` middleware on
//! `localStorage`. This module has the same contract in two parts: a string key-value
//! [`Storage`] the host provides, and the envelope zustand wraps a store's state in
//! (`{"state": …, "version": 0}`), so data written by one app is readable by the other.

use std::collections::HashMap;

use rever_core::kept_list::KeptList;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

/// A string key-value store, the part of `localStorage` the stores use.
pub trait Storage {
    fn get(&self, key: &str) -> Option<String>;
    fn set(&mut self, key: &str, value: &str);
}

/// Keeps everything in memory: for tests, previews, and until the shared storage exists.
#[derive(Default, Debug, Clone)]
pub struct MemoryStorage {
    values: HashMap<String, String>,
}

impl Storage for MemoryStorage {
    fn get(&self, key: &str) -> Option<String> {
        self.values.get(key).cloned()
    }

    fn set(&mut self, key: &str, value: &str) {
        self.values.insert(key.to_string(), value.to_string());
    }
}

/// zustand's default `version` for a persisted store; neither store sets its own.
const VERSION: u64 = 0;

/// The persisted `state` object under `key`, as zustand's hydration would accept it:
/// unreadable JSON is ignored, and so is a value whose numeric `version` is not ours
/// (there is no `migrate`). A value without a numeric version is taken as it is.
pub(crate) fn load_state(storage: &dyn Storage, key: &str) -> Option<Value> {
    let mut stored: Value = serde_json::from_str(&storage.get(key)?).ok()?;
    if let Some(version) = stored.get("version").filter(|version| version.is_number())
        && version.as_f64() != Some(VERSION as f64)
    {
        return None;
    }
    stored.get_mut("state").map(Value::take)
}

/// The list at `state[field]`. Hydration must not lose the whole list to one damaged
/// item, so an item that does not decode is skipped; anything but a list is empty. What was
/// skipped goes back into the list with [`save_list`].
pub(crate) fn decode_list<T: DeserializeOwned + Serialize>(
    state: Option<Value>,
    field: &str,
) -> (Vec<T>, KeptList) {
    KeptList::read_field(state.as_ref().and_then(|state| state.get(field)))
}

/// Saves `items` and what `kept` has beside them as the list `field` of the state.
pub(crate) fn save_list<T: Serialize>(
    storage: &mut dyn Storage,
    key: &str,
    field: &str,
    items: &[T],
    kept: &KeptList,
) {
    // Saving nothing is better than saving that there is nothing.
    match kept.write(items) {
        Ok(list) => save_state(storage, key, json!({ field: list })),
        Err(error) => eprintln!("rever: {key} was not saved: {error}"),
    }
}

pub(crate) fn save_state(storage: &mut dyn Storage, key: &str, state: Value) {
    storage.set(
        key,
        &json!({ "state": state, "version": VERSION }).to_string(),
    );
}

/// Keeps a value of `key` that [`load_state`] cannot read under another name beside it, as
/// the stores of `rever-ui-state` do: the next save takes its place.
pub(crate) fn keep_unread(storage: &mut dyn Storage, key: &str) {
    let raw = storage.get(key).unwrap_or_default();
    if matches!(raw.trim(), "" | "null") {
        return;
    }
    for name in (1..).map(|number| format!("{key}.unread-{number}")) {
        match storage.get(&name) {
            Some(kept) if kept == raw => return,
            Some(_) => {}
            None => {
                eprintln!("rever: {key} could not be read. It is kept as {name}");
                return storage.set(&name, &raw);
            }
        }
    }
}

/// A storage a test can still read after a store has taken ownership of it.
#[cfg(test)]
#[derive(Clone, Default)]
pub(crate) struct SharedStorage(pub std::rc::Rc<std::cell::RefCell<MemoryStorage>>);

#[cfg(test)]
impl Storage for SharedStorage {
    fn get(&self, key: &str) -> Option<String> {
        self.0.borrow().get(key)
    }

    fn set(&mut self, key: &str, value: &str) {
        self.0.borrow_mut().set(key, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn storage_with(key: &str, value: &str) -> MemoryStorage {
        let mut storage = MemoryStorage::default();
        storage.set(key, value);
        storage
    }

    #[test]
    fn memory_storage_returns_stored_value_by_key() {
        let mut storage = MemoryStorage::default();
        assert_eq!(storage.get("k"), None);
        storage.set("k", "v1");
        storage.set("k", "v2");
        assert_eq!(storage.get("k"), Some("v2".to_string()));
    }

    #[test]
    fn wraps_in_state_and_version_0_when_saving() {
        let mut storage = MemoryStorage::default();
        save_state(&mut storage, "k", json!({ "entries": [] }));
        assert_eq!(
            storage.get("k").as_deref(),
            Some(r#"{"state":{"entries":[]},"version":0}"#)
        );
    }

    #[test]
    fn reads_saved_state_as_is() {
        let storage = storage_with("k", r#"{"state":{"a":1},"version":0}"#);
        assert_eq!(load_state(&storage, "k"), Some(json!({ "a": 1 })));
    }

    #[test]
    fn does_not_read_missing_key_or_broken_json() {
        assert_eq!(load_state(&MemoryStorage::default(), "k"), None);
        assert_eq!(load_state(&storage_with("k", "{not json"), "k"), None);
        assert_eq!(load_state(&storage_with("k", "null"), "k"), None);
        assert_eq!(load_state(&storage_with("k", ""), "k"), None);
    }

    #[test]
    fn skips_only_broken_items_in_list() {
        let state = json!({ "items": [1, "x", 2, null, 3] });
        assert_eq!(decode_list::<u32>(Some(state), "items").0, [1, 2, 3]);
    }

    #[test]
    fn empty_list_when_not_a_list_or_missing() {
        let states = [
            None,
            Some(json!("text")),
            Some(json!({ "items": null })),
            Some(json!({ "items": "x" })),
            Some(json!({ "other": [1] })),
        ];
        for state in states {
            assert!(decode_list::<u32>(state, "items").0.is_empty());
        }
    }

    #[test]
    fn does_not_read_other_numeric_version() {
        let storage = storage_with("k", r#"{"state":{"a":1},"version":1}"#);
        assert_eq!(load_state(&storage, "k"), None);
    }

    #[test]
    fn reads_when_version_is_missing_or_not_a_number() {
        let storage = storage_with("k", r#"{"state":{"a":1}}"#);
        assert_eq!(load_state(&storage, "k"), Some(json!({ "a": 1 })));
        let storage = storage_with("k", r#"{"state":{"a":1},"version":"1"}"#);
        assert_eq!(load_state(&storage, "k"), Some(json!({ "a": 1 })));
    }
}
