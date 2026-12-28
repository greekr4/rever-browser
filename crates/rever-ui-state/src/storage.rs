//! The key-value storage the stores persist to, standing in for the browser's
//! `localStorage`, plus the envelope zustand's `persist` middleware wraps a
//! store's state in.

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};

use rever_core::kept_file;
use rever_core::kept_list::KeptList;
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
    /// [`set`](Self::set) for a value that changes all the time. [`get`](Self::get) has it
    /// at once. It is stored with the next value that is set or removed, or by
    /// [`write_waiting`](Self::write_waiting), whichever comes first.
    fn set_later(&self, key: &str, value: &str) {
        let _ = self.set(key, value);
    }
    /// Whether a value is not stored yet. Whoever calls [`set_later`](Self::set_later) sees to
    /// it that `write_waiting` is called soon, and when the app ends.
    fn waits(&self) -> bool {
        false
    }
    fn write_waiting(&self) -> io::Result<()> {
        Ok(())
    }
    /// The name that a save gave to the old file because it could not be read. Told once.
    fn take_set_aside(&self) -> Option<String> {
        None
    }
    /// Whether the file was there and could not be read when it was opened. Nobody knows
    /// what it held, also after a save gave the old file another name.
    fn opened_unreadable(&self) -> bool {
        false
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
    opened_unreadable: bool,
    content: Mutex<Content>,
}

#[derive(Debug)]
struct Content {
    entries: BTreeMap<String, String>,
    /// The entries have a value the file does not have ([`Storage::set_later`]).
    waits: bool,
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
        let opened_unreadable = read.is_err();
        let content = Mutex::new(Content {
            unreadable: opened_unreadable,
            entries: read.ok().flatten().unwrap_or_default(),
            waits: false,
            set_aside: None,
        });
        Self {
            path,
            opened_unreadable,
            content,
        }
    }

    fn write(&self, content: &mut Content) -> io::Result<()> {
        let bytes = serde_json::to_vec(&content.entries)?;
        if let Some(aside) = kept_file::save(&self.path, &bytes, content.unreadable)? {
            content.set_aside = Some(aside);
        }
        content.unreadable = false;
        content.waits = false;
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

    fn set_later(&self, key: &str, value: &str) {
        let mut content = lock(&self.content);
        if content.entries.get(key).is_none_or(|old| old != value) {
            content.entries.insert(key.to_owned(), value.to_owned());
            content.waits = true;
        }
    }

    fn waits(&self) -> bool {
        lock(&self.content).waits
    }

    // What could not be written still waits.
    fn write_waiting(&self) -> io::Result<()> {
        let mut content = lock(&self.content);
        if content.waits {
            self.write(&mut content)
        } else {
            Ok(())
        }
    }

    fn take_set_aside(&self) -> Option<String> {
        lock(&self.content).set_aside.take()
    }

    fn opened_unreadable(&self) -> bool {
        self.opened_unreadable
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
/// `migrate`, and without one zustand discards the stored state. Here it is kept
/// ([`keep_unread`]), since the next save takes its place.
pub(crate) fn load_persisted(storage: &dyn Storage, name: &str) -> Map<String, Value> {
    let Some(raw) = storage.get(name) else {
        return Map::new();
    };
    persisted_state(&raw).unwrap_or_else(|| {
        keep_unread(storage, name, &raw);
        Map::new()
    })
}

fn persisted_state(raw: &str) -> Option<Map<String, Value>> {
    let Ok(Value::Object(mut envelope)) = serde_json::from_str::<Value>(raw) else {
        return None;
    };
    if let Some(Value::Number(version)) = envelope.get("version")
        && version.as_f64() != Some(0.0)
    {
        return None;
    }
    match envelope.remove("state") {
        Some(Value::Object(state)) => Some(state),
        _ => None,
    }
}

/// The names [`keep_unread`] gives the values it keeps of `key`.
fn kept_names(key: &str) -> impl Iterator<Item = String> {
    (1..).map(move |number| format!("{key}.unread-{number}"))
}

/// Keeps `raw`, the value of `key`, under another name beside it: this version cannot read
/// it, and the next save of `key` takes its place. A newer version may have written it.
pub fn keep_unread(storage: &dyn Storage, key: &str, raw: &str) {
    if matches!(raw.trim(), "" | "null") {
        return;
    }
    // Never over an earlier one, and the same one once.
    let name = kept_names(key).find(|name| storage.get(name).is_none_or(|kept| kept == raw));
    let Some(name) = name.filter(|name| storage.get(name).is_none()) else {
        return;
    };
    match storage.set(&name, raw) {
        Ok(()) => eprintln!("rever: {key} could not be read. It is kept as {name}"),
        Err(error) => eprintln!("rever: {key} could not be read, nor kept: {error}"),
    }
}

/// Removes what [`keep_unread`] kept of `key`: the user cleared it.
pub(crate) fn forget_unread(storage: &dyn Storage, key: &str) -> io::Result<()> {
    for name in kept_names(key).take_while(|name| storage.get(name).is_some()) {
        storage.remove(&name)?;
    }
    Ok(())
}

/// One persisted field, or `None` (keep the default) when it is missing or
/// does not have the expected type.
pub(crate) fn field<T: DeserializeOwned>(state: &Map<String, Value>, key: &str) -> Option<T> {
    state.get(key).and_then(|value| T::deserialize(value).ok())
}

/// A persisted array field, and its entries that do not have the expected shape: the store
/// saves them with the others.
pub(crate) fn list_field<T: DeserializeOwned + Serialize>(
    state: &Map<String, Value>,
    key: &str,
) -> (Vec<T>, KeptList) {
    KeptList::read_field(state.get(key))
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
            assert!(storage.opened_unreadable() && !reopened.opened_unreadable());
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
    fn a_value_that_waits_goes_to_the_disk_with_the_next_write() {
        let dir = temp_dir("waits");
        let path = dir.join("storage.json");
        let storage = FileStorage::open(&path);
        let on_disk = |key: &str| FileStorage::open(&path).get(key);
        storage.write_waiting().unwrap();
        assert!(!path.exists());

        for title in ["0:01", "0:02", "0:03"] {
            storage.set_later("rev:tabs", title);
        }
        assert_eq!(storage.get("rev:tabs").as_deref(), Some("0:03"));
        assert!(storage.waits() && !path.exists());
        storage.write_waiting().unwrap();
        assert_eq!(on_disk("rev:tabs").as_deref(), Some("0:03"));
        assert!(!storage.waits());
        // The same value again waits for nothing.
        storage.set_later("rev:tabs", "0:03");
        assert!(!storage.waits());

        // A setting is written at once, and what waited goes along, as with a removal.
        storage.set_later("rev:tabs", "0:04");
        storage.set("rev:size", "2").unwrap();
        assert_eq!(on_disk("rev:tabs").as_deref(), Some("0:04"));
        storage.set_later("rev:tabs", "0:05");
        storage.remove("rev:size").unwrap();
        assert_eq!(on_disk("rev:tabs").as_deref(), Some("0:05"));
        assert!(!storage.waits());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn what_could_not_be_written_still_waits() {
        let dir = temp_dir("waits-on");
        let path = dir.join("storage.json");
        fs::write(&dir, "").unwrap();
        let storage = FileStorage::open(&path);
        storage.set_later("rev:tabs", "[1]");
        assert!(storage.write_waiting().is_err());
        assert!(storage.set("rev:size", "2").is_err());
        assert!(storage.waits());
        assert_eq!(storage.get("rev:tabs").as_deref(), Some("[1]"));
        fs::remove_file(&dir).unwrap();
        storage.write_waiting().unwrap();
        let on_disk = FileStorage::open(&path);
        assert_eq!(on_disk.get("rev:tabs").as_deref(), Some("[1]"));
        assert_eq!(on_disk.get("rev:size"), None);
        let _ = fs::remove_dir_all(&dir);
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
        assert_eq!(list_field::<u32>(&state, "items").0, [1, 2]);
        assert!(list_field::<u32>(&state, "collapsed").0.is_empty());
    }

    #[test]
    fn a_value_that_cannot_be_read_is_kept_beside_the_next_one() {
        let storage = MemoryStorage::new();
        let newer = r#"{"state":{"folders":[1]},"version":1}"#;
        // Every start finds the same one, until something is saved.
        for _ in 0..2 {
            storage.set("k", newer).unwrap();
            assert!(load_persisted(&storage, "k").is_empty());
        }
        storage.set("k", "{broken").unwrap();
        assert!(load_persisted(&storage, "k").is_empty());
        save_persisted(&storage, "k", &[1]).unwrap();
        assert_eq!(storage.get("k.unread-1").as_deref(), Some(newer));
        assert_eq!(storage.get("k.unread-2").as_deref(), Some("{broken"));
        assert_eq!(storage.get("k.unread-3"), None);
        // Nothing to keep.
        for raw in ["", "null", r#"{"state":{},"version":0}"#] {
            storage.set("empty", raw).unwrap();
            load_persisted(&storage, "empty");
            assert_eq!(storage.get("empty.unread-1"), None, "{raw}");
        }

        forget_unread(&storage, "k").unwrap();
        assert_eq!(
            storage.get("k.unread-1").or(storage.get("k.unread-2")),
            None
        );
        assert!(storage.get("k").is_some());
    }
}
