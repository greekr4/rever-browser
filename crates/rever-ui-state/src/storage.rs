//! The key-value storage the stores persist to, standing in for the browser's
//! `localStorage`, plus the envelope zustand's `persist` middleware wraps a
//! store's state in.

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};

use rever_core::kept_file;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

/// String values by key, like `localStorage`. Methods take `&self` so a store
/// can be handed a shared `&dyn Storage` for both loading and saving.
pub trait Storage {
    fn get(&self, key: &str) -> Option<String>;
    /// Fails when the value could not be stored (`setItem` throwing); the
    /// previous value is then still in place.
    fn set(&self, key: &str, value: &str) -> io::Result<()>;
    fn remove(&self, key: &str) -> io::Result<()>;
    /// The name that a save gave to the old file because it could not be read. Told once.
    fn take_set_aside(&self) -> Option<String> {
        None
    }
}

// A panic while the lock was held must not make every later read panic too.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Storage that lives only in memory, for tests.
#[derive(Debug, Default)]
pub struct MemoryStorage {
    entries: Mutex<BTreeMap<String, String>>,
}

impl MemoryStorage {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Storage for MemoryStorage {
    fn get(&self, key: &str) -> Option<String> {
        lock(&self.entries).get(key).cloned()
    }

    fn set(&self, key: &str, value: &str) -> io::Result<()> {
        lock(&self.entries).insert(key.to_owned(), value.to_owned());
        Ok(())
    }

    fn remove(&self, key: &str) -> io::Result<()> {
        lock(&self.entries).remove(key);
        Ok(())
    }
}

/// Storage kept in one JSON file: an object mapping each key to its string
/// value. Every change replaces the whole file ([`kept_file::save`]).
// shortcut: one process owns the file (no locking, no re-read), upgrade if a
// second process ever writes it.
#[derive(Debug)]
pub struct FileStorage {
    path: PathBuf,
    content: Mutex<Content>,
}

#[derive(Debug)]
struct Content {
    entries: BTreeMap<String, String>,
    /// The file is there and could not be read: the first save gives it another name.
    unreadable: bool,
    /// That name, until somebody asked for it.
    set_aside: Option<String>,
}

impl FileStorage {
    /// Opens the file, starting empty when it does not exist yet or is not a JSON
    /// object of strings. Opening changes nothing on the disk.
    pub fn open(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let read = kept_file::read_json(&path)
            .inspect_err(|error| eprintln!("rever: {}: {error}", path.display()));
        let content = Mutex::new(Content {
            unreadable: read.is_err(),
            entries: read.ok().flatten().unwrap_or_default(),
            set_aside: None,
        });
        Self { path, content }
    }

    fn write(&self, content: &mut Content) -> io::Result<()> {
        let bytes = serde_json::to_vec(&content.entries)?;
        if let Some(aside) = kept_file::save(&self.path, &bytes, content.unreadable)? {
            content.set_aside = Some(aside);
        }
        content.unreadable = false;
        Ok(())
    }
}

impl Storage for FileStorage {
    fn get(&self, key: &str) -> Option<String> {
        lock(&self.content).entries.get(key).cloned()
    }

    fn set(&self, key: &str, value: &str) -> io::Result<()> {
        let mut content = lock(&self.content);
        let previous = content.entries.insert(key.to_owned(), value.to_owned());
        let written = self.write(&mut content);
        if written.is_err() {
            // Keep memory and file in agreement: the value was not stored.
            match previous {
                Some(old) => content.entries.insert(key.to_owned(), old),
                None => content.entries.remove(key),
            };
        }
        written
    }

    fn remove(&self, key: &str) -> io::Result<()> {
        let mut content = lock(&self.content);
        let Some(previous) = content.entries.remove(key) else {
            return Ok(());
        };
        let written = self.write(&mut content);
        if written.is_err() {
            content.entries.insert(key.to_owned(), previous);
        }
        written
    }

    fn take_set_aside(&self) -> Option<String> {
        lock(&self.content).set_aside.take()
    }
}

#[derive(Serialize)]
struct Envelope<'a, T> {
    state: &'a T,
    version: u32,
}

/// Writes a store's state the way zustand's `persist` does:
/// `{"state": …, "version": 0}` under the store's name.
pub(crate) fn save_persisted<T: Serialize>(
    storage: &dyn Storage,
    name: &str,
    state: &T,
) -> io::Result<()> {
    let text = serde_json::to_string(&Envelope { state, version: 0 })?;
    storage.set(name, &text)
}

/// Reads back what `persist` would merge over a store's defaults: the fields
/// of the stored `state` object. Anything unreadable gives no fields, and so
/// does a numeric version other than 0 — none of the stores define a
/// `migrate`, and without one zustand discards the stored state.
pub(crate) fn load_persisted(storage: &dyn Storage, name: &str) -> Map<String, Value> {
    let Some(raw) = storage.get(name) else {
        return Map::new();
    };
    let Ok(Value::Object(mut envelope)) = serde_json::from_str::<Value>(&raw) else {
        return Map::new();
    };
    if let Some(Value::Number(version)) = envelope.get("version")
        && version.as_f64() != Some(0.0)
    {
        return Map::new();
    }
    match envelope.remove("state") {
        Some(Value::Object(state)) => state,
        _ => Map::new(),
    }
}

/// One persisted field, or `None` (keep the default) when it is missing or
/// does not have the expected type.
pub(crate) fn field<T: DeserializeOwned>(state: &Map<String, Value>, key: &str) -> Option<T> {
    state.get(key).and_then(|value| T::deserialize(value).ok())
}

/// A persisted array field. Entries that do not have the expected shape are
/// dropped instead of discarding the whole list with them.
pub(crate) fn list_field<T: DeserializeOwned>(
    state: &Map<String, Value>,
    key: &str,
) -> Option<Vec<T>> {
    let items = state.get(key)?.as_array()?;
    Some(
        items
            .iter()
            .filter_map(|item| T::deserialize(item).ok())
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    // A fresh directory per test under the system temp dir; no tempfile crate.
    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rever-ui-state-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn memory_storage_sets_gets_and_removes_values_per_key() {
        let storage = MemoryStorage::new();
        assert_eq!(storage.get("a"), None);
        storage.set("a", "1").unwrap();
        storage.set("a", "2").unwrap();
        assert_eq!(storage.get("a").as_deref(), Some("2"));
        storage.remove("a").unwrap();
        assert_eq!(storage.get("a"), None);
    }

    #[test]
    fn file_storage_keeps_all_keys_in_one_json_file_and_restores_on_reopen() {
        let dir = temp_dir("roundtrip");
        let path = dir.join("nested").join("storage.json");
        let storage = FileStorage::open(&path);
        storage.set("rev:notify", "off").unwrap();
        storage.set("rev:tabs", "{\"tabs\":[]}").unwrap();

        let on_disk: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            on_disk,
            serde_json::json!({ "rev:notify": "off", "rev:tabs": "{\"tabs\":[]}" })
        );
        let reopened = FileStorage::open(&path);
        assert_eq!(reopened.get("rev:notify").as_deref(), Some("off"));
        reopened.remove("rev:notify").unwrap();
        assert_eq!(FileStorage::open(&path).get("rev:notify"), None);
        assert_eq!(reopened.take_set_aside(), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_broken_file_gets_another_name_before_the_first_save() {
        let dir = temp_dir("corrupt");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("storage.json");
        for broken in ["not json", "[1,2]", "{\"a\":1}", "{\"rev:tabs\":\"[1"] {
            fs::write(&path, broken).unwrap();
            let storage = FileStorage::open(&path);
            // Neither opening nor a removal of nothing touches it.
            assert_eq!(storage.get("a"), None);
            storage.remove("a").unwrap();
            assert_eq!(fs::read_to_string(&path).unwrap(), broken);
            assert_eq!(storage.take_set_aside(), None);

            storage.set("b", "2").unwrap();
            let aside = storage.take_set_aside().unwrap();
            assert!(aside.starts_with("storage.json.broken-"), "{aside}");
            assert_eq!(fs::read_to_string(dir.join(&aside)).unwrap(), broken);
            // The new file is written as always from now on.
            storage.set("c", "3").unwrap();
            assert_eq!(storage.take_set_aside(), None);
            let reopened = FileStorage::open(&path);
            assert_eq!(reopened.get("b").as_deref(), Some("2"));
            assert_eq!(reopened.get("c").as_deref(), Some("3"));
        }
        // One of each broken file and the good one.
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 5);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_storage_keeps_previous_values_when_write_fails() {
        let dir = temp_dir("write-fail");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("storage.json");
        let storage = FileStorage::open(&path);
        storage.set("a", "1").unwrap();
        // Nothing can be written where the folder was.
        fs::remove_dir_all(&dir).unwrap();
        fs::write(&dir, "").unwrap();
        assert!(storage.set("a", "2").is_err());
        assert!(storage.set("b", "3").is_err());
        assert!(storage.remove("a").is_err());
        assert_eq!(storage.get("a").as_deref(), Some("1"));
        assert_eq!(storage.get("b"), None);
        fs::remove_file(&dir).unwrap();
    }

    #[test]
    fn persist_envelope_is_saved_as_state_and_version_0() {
        let storage = MemoryStorage::new();
        save_persisted(&storage, "k", &serde_json::json!({ "collapsed": true })).unwrap();
        assert_eq!(
            storage.get("k").as_deref(),
            Some(r#"{"state":{"collapsed":true},"version":0}"#)
        );
        assert_eq!(
            field::<bool>(&load_persisted(&storage, "k"), "collapsed"),
            Some(true)
        );
    }

    #[test]
    fn persist_read_discards_broken_values_and_other_versions() {
        let storage = MemoryStorage::new();
        for raw in [
            "not json",
            "null",
            "5",
            r#"{"state":"text","version":0}"#,
            // No migrate function: a different version is discarded.
            r#"{"state":{"collapsed":true},"version":1}"#,
        ] {
            storage.set("k", raw).unwrap();
            assert!(load_persisted(&storage, "k").is_empty(), "{raw}");
        }
        // Only a *numeric* version is compared; a missing one still loads.
        // So does a version that is not a number, and -0 equals 0.
        for raw in [
            r#"{"state":{"collapsed":true}}"#,
            r#"{"state":{"collapsed":true},"version":"1"}"#,
            r#"{"state":{"collapsed":true},"version":null}"#,
            r#"{"state":{"collapsed":true},"version":-0.0}"#,
        ] {
            storage.set("k", raw).unwrap();
            assert_eq!(load_persisted(&storage, "k").len(), 1, "{raw}");
        }
    }

    #[test]
    fn mistyped_field_is_none_and_list_keeps_only_matching_items() {
        let storage = MemoryStorage::new();
        storage
            .set(
                "k",
                r#"{"state":{"collapsed":"yes","items":[1,"x",2]},"version":0}"#,
            )
            .unwrap();
        let state = load_persisted(&storage, "k");
        assert_eq!(field::<bool>(&state, "collapsed"), None);
        assert_eq!(field::<bool>(&state, "missing"), None);
        assert_eq!(list_field::<u32>(&state, "items"), Some(vec![1, 2]));
        assert_eq!(list_field::<u32>(&state, "collapsed"), None);
    }
}
