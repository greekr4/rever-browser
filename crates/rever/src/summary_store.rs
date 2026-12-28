//! Endpoint summaries kept between API scans, so a site scanned again does not pay
//! for the summaries it already has.
//!
//! One JSON file in the app's data folder, [`FILE`], written by the app only. An entry
//! is used again only when its host, method, path template, language, the hash of the
//! endpoint's line (what the model would read) and the prompt's version all match an
//! endpoint of the report. The entry keeps only what the report shows: the endpoint's
//! key and its two scrubbed sentences. Never the line, a value, a header or a cookie.
//!
//! The store never fails a scan: a missing, unreadable or corrupt file reads as empty,
//! and a write that cannot be made is dropped. A write goes to a temp file renamed over
//! the file, under a lock file, so two windows that end a scan at once do not corrupt
//! it or drop each other's entries.

use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use rever_scan_report::Summary;
use rever_ui_kit::i18n::Lang;
use serde::{Deserialize, Serialize};

use crate::scan_report::scrub;
use crate::scan_summary::{Item, Key, Summaries, sentence};

/// The file's name in the app's data folder.
pub(crate) const FILE: &str = "api-summaries.json";
/// Entries the file keeps. Past it the oldest go first.
const MAX_ENTRIES: usize = 5_000;
/// Bytes the file may take. Past it the oldest entries go first. A larger file is
/// not read: it reads as empty.
const MAX_BYTES: usize = 2 * 1024 * 1024;
/// How long a write waits for the lock before it gives up.
const LOCK_WAIT: Duration = Duration::from_secs(2);
/// A lock file older than this was left by a write that died: it is taken over.
const LOCK_STALE: Duration = Duration::from_secs(10);

/// One endpoint's summary as the file keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Entry {
    host: String,
    method: String,
    path: String,
    /// `en` or `ko`.
    lang: String,
    /// [`hash`] of the endpoint's line: a changed shape or field gives a new summary.
    line: String,
    /// [`crate::scan_summary::prompt_version`] the summary was written with.
    prompt: String,
    purpose: String,
    detail: String,
    /// When the summary was made, in ms since the epoch.
    made_ms: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Book {
    entries: Vec<Entry>,
}

/// The store in one data folder.
#[derive(Clone, Debug)]
pub(crate) struct Store {
    path: PathBuf,
}

impl Store {
    pub(crate) fn new(dir: &Path) -> Self {
        Self {
            path: dir.join(FILE),
        }
    }

    /// Split `items` into those still to summarize and the stored summaries of the
    /// others: an item has one when an entry of its key, `lang`, line and `prompt` is
    /// in the file. Only the keys of `items` are read, so a host out of the scan's
    /// scope never gets a summary from here.
    pub(crate) fn reuse(
        &self,
        items: Vec<Item>,
        lang: Lang,
        prompt: &str,
    ) -> (Vec<Item>, Summaries) {
        let book = self.read();
        let lang = code(lang);
        let stored: HashMap<(&str, &str, &str), &Entry> = book
            .entries
            .iter()
            .filter(|entry| entry.lang == lang && entry.prompt == prompt)
            .map(|entry| ((&*entry.host, &*entry.method, &*entry.path), entry))
            .collect();
        let mut reused = Summaries::new();
        let left = items
            .into_iter()
            .filter(|item| {
                let (host, method, path) = &item.key;
                // The cut and clean-up a model answer gets: the file may be edited by hand.
                let Some(summary) = stored
                    .get(&(&**host, &**method, &**path))
                    .filter(|entry| entry.line == hash(&item.line))
                    .map(|entry| Summary {
                        purpose: sentence(&entry.purpose),
                        detail: sentence(&entry.detail),
                    })
                    .filter(|summary| !summary.purpose.is_empty())
                else {
                    return true;
                };
                reused.insert(item.key.clone(), summary);
                false
            })
            .collect();
        (left, reused)
    }

    /// Keep the summaries of `items` that `summaries` has, scrubbed, as made at
    /// `now_ms`. An entry of the same key and language is replaced, an entry of
    /// another prompt version is dropped, and the oldest go past the caps.
    pub(crate) fn save(
        &self,
        items: &[Item],
        summaries: &Summaries,
        lang: Lang,
        prompt: &str,
        now_ms: u64,
    ) -> std::io::Result<()> {
        let lang = code(lang);
        let fresh: Vec<Entry> = items
            .iter()
            .filter_map(|item| {
                let summary = summaries.get(&item.key)?;
                let (host, method, path) = item.key.clone();
                Some(Entry {
                    host,
                    method,
                    path,
                    lang: lang.to_owned(),
                    line: hash(&item.line),
                    prompt: prompt.to_owned(),
                    purpose: scrub(&summary.purpose),
                    detail: scrub(&summary.detail),
                    made_ms: now_ms,
                })
            })
            .collect();
        if fresh.is_empty() {
            return Ok(());
        }
        let _lock = Lock::take(&self.path)?;
        self.sweep();
        let replaced: HashSet<Key> = fresh.iter().map(Entry::key).collect();
        let mut entries = fresh;
        entries.extend(self.read().entries.into_iter().filter(|old| {
            old.prompt == prompt && !(old.lang == lang && replaced.contains(&old.key()))
        }));
        // Newest first; the sort is stable, so the new ones stay ahead of old ones
        // made at the same time.
        entries.sort_by_key(|entry| std::cmp::Reverse(entry.made_ms));
        let mut kept = Vec::new();
        // `{"entries":[` and `]}`, then each entry and its comma.
        let mut bytes = 14;
        for entry in entries.into_iter().take(MAX_ENTRIES) {
            let size = serde_json::to_string(&entry).map_or(usize::MAX, |text| text.len()) + 1;
            if bytes + size > MAX_BYTES {
                break;
            }
            bytes += size;
            kept.push(entry);
        }
        self.write(&Book { entries: kept })
    }

    /// Empty the store, as clearing all history does. It goes through the lock and the
    /// temp file a save uses, so a save at the same moment cannot bring old entries
    /// back half written. No file, or no folder, is nothing to clear.
    pub(crate) fn clear(&self) -> std::io::Result<()> {
        if !self.path.exists() {
            return Ok(());
        }
        let _lock = Lock::take(&self.path)?;
        self.sweep();
        if !self.path.exists() {
            return Ok(());
        }
        self.write(&Book::default())
    }

    /// Replace the file with `book`: a temp file renamed over it. Called under the lock.
    fn write(&self, book: &Book) -> std::io::Result<()> {
        let text = serde_json::to_vec(book).map_err(std::io::Error::other)?;
        let temp = self.path.with_extension(format!(
            "json.{}.{:?}.tmp",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::write(&temp, text)
            .and_then(|()| std::fs::rename(&temp, &self.path))
            .inspect_err(|_| {
                let _ = std::fs::remove_file(&temp);
            })
    }

    /// The file, or an empty book when it is missing, too large or not one. An entry
    /// that is not one (a field missing or of another type) is skipped alone.
    fn read(&self) -> Book {
        #[derive(Deserialize)]
        struct Raw {
            entries: Vec<serde_json::Value>,
        }
        let raw = std::fs::metadata(&self.path)
            .ok()
            .filter(|meta| meta.len() <= MAX_BYTES as u64)
            .and_then(|_| std::fs::read(&self.path).ok())
            .and_then(|bytes| serde_json::from_slice::<Raw>(&bytes).ok());
        Book {
            entries: raw
                .into_iter()
                .flat_map(|raw| raw.entries)
                .filter_map(|entry| serde_json::from_value(entry).ok())
                .collect(),
        }
    }

    /// Remove the temp files of this store that a write which died left behind. Called
    /// under the lock; a temp file younger than [`LOCK_STALE`] may be another write's.
    fn sweep(&self) {
        let (Some(dir), Some(name)) = (
            self.path.parent(),
            self.path.file_name().and_then(|name| name.to_str()),
        ) else {
            return;
        };
        let Ok(list) = std::fs::read_dir(dir) else {
            return;
        };
        let prefix = format!("{name}.");
        for file in list.flatten() {
            let ours = file
                .file_name()
                .to_str()
                .is_some_and(|file| file.starts_with(&prefix) && file.ends_with(".tmp"));
            if ours && stale(file.metadata()) {
                let _ = std::fs::remove_file(file.path());
            }
        }
    }
}

impl Entry {
    fn key(&self) -> Key {
        (self.host.clone(), self.method.clone(), self.path.clone())
    }
}

/// Whether a file was last written more than [`LOCK_STALE`] ago.
fn stale(meta: std::io::Result<std::fs::Metadata>) -> bool {
    meta.and_then(|meta| meta.modified())
        .ok()
        .and_then(|at| SystemTime::now().duration_since(at).ok())
        .is_some_and(|age| age > LOCK_STALE)
}

fn code(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "en",
        Lang::Ko => "ko",
    }
}

/// The lock file beside the store, held while a write reads and replaces the file.
struct Lock(PathBuf);

impl Lock {
    fn take(store: &Path) -> std::io::Result<Self> {
        let path = store.with_extension("json.lock");
        let start = std::time::Instant::now();
        loop {
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(_) => return Ok(Self(path)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    if stale(std::fs::metadata(&path)) {
                        let _ = std::fs::remove_file(&path);
                        continue;
                    }
                    if start.elapsed() > LOCK_WAIT {
                        return Err(error);
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => return Err(error),
            }
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// FNV-1a over `text`, as 16 hex digits: the same in every build, unlike the
/// standard library's hasher.
pub(crate) fn hash(text: &str) -> String {
    let hash = text.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    format!("{hash:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan_summary::key;
    use serde_json::Value;

    /// A data folder of its own under the temp folder, removed when dropped.
    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("rever-summary-store-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn item(host: &str, path: &str, line: &str) -> Item {
        Item {
            key: key(host, "GET", path),
            line: line.to_owned(),
            earlier: false,
            names: Default::default(),
        }
    }

    fn said(items: &[Item], word: &str) -> Summaries {
        items
            .iter()
            .map(|item| {
                (
                    item.key.clone(),
                    Summary {
                        purpose: format!("{word} {}.", item.key.2),
                        detail: "Takes nothing.".to_owned(),
                    },
                )
            })
            .collect()
    }

    const HOST: &str = "shop.example.test";

    #[test]
    fn a_saved_summary_is_reused_for_the_same_line() {
        let dir = Dir::new("same");
        let store = Store::new(&dir.0);
        let items = vec![
            item(HOST, "/api/cart", "GET /api/cart | status: 200"),
            item(HOST, "/api/me", "GET /api/me | status: 200"),
        ];
        store
            .save(&items, &said(&items, "Lists"), Lang::En, "v1", 5)
            .unwrap();
        let (left, reused) = store.reuse(items.clone(), Lang::En, "v1");
        assert!(left.is_empty(), "{left:?}");
        assert_eq!(reused, said(&items, "Lists"));
    }

    #[test]
    fn a_changed_line_is_summarized_again() {
        let dir = Dir::new("changed");
        let store = Store::new(&dir.0);
        let items = vec![
            item(HOST, "/api/cart", "GET /api/cart | status: 200"),
            item(HOST, "/api/me", "GET /api/me | status: 200"),
        ];
        store
            .save(&items, &said(&items, "Lists"), Lang::En, "v1", 5)
            .unwrap();
        let mut now = items.clone();
        now[1].line = "GET /api/me | query: page | status: 200".to_owned();
        let (left, reused) = store.reuse(now.clone(), Lang::En, "v1");
        assert_eq!(left, [now[1].clone()]);
        assert_eq!(reused.keys().collect::<Vec<_>>(), [&items[0].key]);
    }

    #[test]
    fn another_language_or_prompt_version_reuses_nothing() {
        let dir = Dir::new("stale");
        let store = Store::new(&dir.0);
        let items = vec![item(HOST, "/api/cart", "GET /api/cart")];
        store
            .save(&items, &said(&items, "Lists"), Lang::En, "v1", 5)
            .unwrap();
        assert_eq!(store.reuse(items.clone(), Lang::Ko, "v1").0, items);
        assert_eq!(store.reuse(items.clone(), Lang::En, "v2").0, items);
    }

    #[test]
    fn a_new_prompt_version_drops_the_old_entries() {
        let dir = Dir::new("drop");
        let store = Store::new(&dir.0);
        let old = vec![item(HOST, "/api/old", "GET /api/old")];
        let new = vec![item(HOST, "/api/new", "GET /api/new")];
        store
            .save(&old, &said(&old, "Old"), Lang::En, "v1", 5)
            .unwrap();
        store
            .save(&new, &said(&new, "New"), Lang::En, "v2", 6)
            .unwrap();
        let text = std::fs::read_to_string(dir.0.join(FILE)).unwrap();
        assert!(!text.contains("/api/old"), "{text}");
        assert!(text.contains("/api/new"), "{text}");
    }

    #[test]
    fn a_stored_summary_of_a_host_out_of_scope_is_not_used() {
        let dir = Dir::new("scope");
        let store = Store::new(&dir.0);
        let other = vec![item("cdn.other.test", "/api/cart", "GET /api/cart")];
        store
            .save(&other, &said(&other, "Lists"), Lang::En, "v1", 5)
            .unwrap();
        let mine = vec![item(HOST, "/api/cart", "GET /api/cart")];
        let (left, reused) = store.reuse(mine.clone(), Lang::En, "v1");
        assert_eq!(left, mine);
        assert!(reused.is_empty(), "{reused:?}");
    }

    #[test]
    fn a_summary_not_asked_for_is_not_stored() {
        let dir = Dir::new("asked");
        let store = Store::new(&dir.0);
        let items = vec![item(HOST, "/api/cart", "GET /api/cart")];
        let mut summaries = said(&items, "Lists");
        summaries.extend(said(&[item("cdn.other.test", "/x", "GET /x")], "Other"));
        store.save(&items, &summaries, Lang::En, "v1", 5).unwrap();
        let text = std::fs::read_to_string(dir.0.join(FILE)).unwrap();
        assert!(!text.contains("cdn.other.test"), "{text}");
    }

    #[test]
    fn the_file_holds_the_scrubbed_sentence_and_never_the_line() {
        let dir = Dir::new("only");
        let store = Store::new(&dir.0);
        let items = vec![item(
            HOST,
            "/api/cart",
            "GET /api/cart | header: x-made-up-line-marker | response: {token: string}",
        )];
        let summaries = [(
            items[0].key.clone(),
            Summary {
                purpose: "Lists the cart of /api/cart?api_key=made-up-k1.".to_owned(),
                detail: "Returns the items.".to_owned(),
            },
        )]
        .into_iter()
        .collect();
        store.save(&items, &summaries, Lang::En, "v1", 5).unwrap();
        let text = std::fs::read_to_string(dir.0.join(FILE)).unwrap();
        assert!(!text.contains("made-up-line-marker"), "{text}");
        assert!(!text.contains("made-up-k1"), "{text}");
        let book: Value = serde_json::from_str(&text).unwrap();
        let entry = &book["entries"][0];
        let mut fields: Vec<&str> = entry
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        fields.sort_unstable();
        assert_eq!(
            fields,
            [
                "detail", "host", "lang", "line", "made_ms", "method", "path", "prompt", "purpose"
            ]
        );
        assert_eq!(entry["line"], hash(&items[0].line));
        assert_eq!(entry["line"].as_str().unwrap().len(), 16);
    }

    #[test]
    fn a_corrupt_or_missing_file_reads_as_empty_and_is_replaced() {
        let dir = Dir::new("corrupt");
        let store = Store::new(&dir.0);
        let items = vec![item(HOST, "/api/cart", "GET /api/cart")];
        assert_eq!(store.reuse(items.clone(), Lang::En, "v1").0, items);
        std::fs::write(dir.0.join(FILE), "{\"entries\": [ {broken").unwrap();
        assert_eq!(store.reuse(items.clone(), Lang::En, "v1").0, items);
        store
            .save(&items, &said(&items, "Lists"), Lang::En, "v1", 5)
            .unwrap();
        assert!(store.reuse(items, Lang::En, "v1").0.is_empty());
    }

    #[test]
    fn a_missing_folder_fails_the_write_and_nothing_else() {
        let dir = Dir::new("nofolder");
        let store = Store::new(&dir.0.join("gone"));
        let items = vec![item(HOST, "/api/cart", "GET /api/cart")];
        assert!(
            store
                .save(&items, &said(&items, "Lists"), Lang::En, "v1", 5)
                .is_err()
        );
        assert_eq!(store.reuse(items.clone(), Lang::En, "v1").0, items);
    }

    #[test]
    fn past_the_entry_cap_the_oldest_go_first() {
        let dir = Dir::new("cap");
        let store = Store::new(&dir.0);
        let first = vec![item(HOST, "/api/first", "GET /api/first")];
        store
            .save(&first, &said(&first, "First"), Lang::En, "v1", 1)
            .unwrap();
        let many: Vec<Item> = (0..MAX_ENTRIES)
            .map(|at| item(HOST, &format!("/api/n{at}"), &format!("GET /api/n{at}")))
            .collect();
        store
            .save(&many, &said(&many, "Lists"), Lang::En, "v1", 2)
            .unwrap();
        let text = std::fs::read_to_string(dir.0.join(FILE)).unwrap();
        let book: Book = serde_json::from_str(&text).unwrap();
        assert_eq!(book.entries.len(), MAX_ENTRIES);
        assert!(!text.contains("/api/first"));
        assert!(text.len() <= MAX_BYTES);
    }

    #[test]
    fn past_the_byte_cap_the_oldest_go_first() {
        let dir = Dir::new("bytes");
        let store = Store::new(&dir.0);
        let long = "x".repeat(250);
        let make = |from: usize, to: usize| -> Vec<Item> {
            (from..to)
                .map(|at| item(HOST, &format!("/api/{long}/{at}"), "GET"))
                .collect()
        };
        let old = make(0, 2_000);
        store
            .save(&old, &said(&old, "Old"), Lang::En, "v1", 1)
            .unwrap();
        let new = make(2_000, 4_000);
        store
            .save(&new, &said(&new, "New"), Lang::En, "v1", 2)
            .unwrap();
        let text = std::fs::read_to_string(dir.0.join(FILE)).unwrap();
        assert!(text.len() <= MAX_BYTES, "{}", text.len());
        let book: Book = serde_json::from_str(&text).unwrap();
        assert!(book.entries.iter().any(|entry| entry.made_ms == 2));
        let newest = book
            .entries
            .iter()
            .filter(|entry| entry.made_ms == 2)
            .count();
        assert_eq!(newest, 2_000, "the newest entries all fit");
    }

    #[test]
    fn two_writers_at_once_keep_both_their_entries() {
        let dir = Dir::new("two");
        let store = Store::new(&dir.0);
        let threads: Vec<_> = (0..4)
            .map(|writer| {
                let store = store.clone();
                std::thread::spawn(move || {
                    for round in 0..10 {
                        let items = vec![item(HOST, &format!("/api/w{writer}/r{round}"), "GET")];
                        store
                            .save(&items, &said(&items, "Lists"), Lang::En, "v1", round)
                            .unwrap();
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        let text = std::fs::read_to_string(dir.0.join(FILE)).unwrap();
        let book: Book = serde_json::from_str(&text).unwrap();
        assert_eq!(book.entries.len(), 40);
        let left: Vec<_> = std::fs::read_dir(&dir.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(
            left,
            [std::ffi::OsString::from(FILE)],
            "no temp or lock file is left"
        );
    }

    #[test]
    fn a_stale_lock_is_taken_over() {
        let dir = Dir::new("stale-lock");
        let store = Store::new(&dir.0);
        let lock = dir.0.join(format!("{FILE}.lock"));
        std::fs::write(&lock, "").unwrap();
        let old = SystemTime::now() - LOCK_STALE - Duration::from_secs(5);
        std::fs::File::options()
            .write(true)
            .open(&lock)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let items = vec![item(HOST, "/api/cart", "GET /api/cart")];
        store
            .save(&items, &said(&items, "Lists"), Lang::En, "v1", 5)
            .unwrap();
        assert!(store.reuse(items, Lang::En, "v1").0.is_empty());
    }

    #[test]
    fn the_hash_is_fnv_1a() {
        assert_eq!(hash(""), "cbf29ce484222325");
        assert_eq!(hash("a"), "af63dc4c8601ec8c");
    }

    /// Write `entries` as the store's file, by hand.
    fn write_book(dir: &Path, entries: Value) {
        let book = serde_json::json!({ "entries": entries });
        std::fs::write(dir.join(FILE), book.to_string()).unwrap();
    }

    fn entry_json(path: &str, line: &str, purpose: &str) -> Value {
        serde_json::json!({
            "host": HOST, "method": "GET", "path": path, "lang": "en",
            "line": hash(line), "prompt": "v1", "purpose": purpose,
            "detail": "Takes nothing.", "made_ms": 5,
        })
    }

    #[test]
    fn the_port_is_part_of_the_key() {
        let dir = Dir::new("port");
        let store = Store::new(&dir.0);
        let one = vec![item("shop.example.test:8080", "/api/cart", "GET /api/cart")];
        store
            .save(&one, &said(&one, "Lists"), Lang::En, "v1", 5)
            .unwrap();
        let other = vec![item("shop.example.test:8081", "/api/cart", "GET /api/cart")];
        assert_eq!(store.reuse(other.clone(), Lang::En, "v1").0, other);
        assert!(store.reuse(one, Lang::En, "v1").0.is_empty());
    }

    #[test]
    fn an_entry_with_a_missing_field_is_skipped_and_the_others_are_read() {
        let dir = Dir::new("missing-field");
        let mut broken = entry_json("/api/me", "GET /api/me", "Reads the user.");
        broken.as_object_mut().unwrap().remove("made_ms");
        write_book(
            &dir.0,
            serde_json::json!([
                broken,
                entry_json("/api/cart", "GET /api/cart", "Lists it.")
            ]),
        );
        let items = vec![
            item(HOST, "/api/me", "GET /api/me"),
            item(HOST, "/api/cart", "GET /api/cart"),
        ];
        let (left, reused) = Store::new(&dir.0).reuse(items.clone(), Lang::En, "v1");
        assert_eq!(left, [items[0].clone()]);
        assert_eq!(reused[&items[1].key].purpose, "Lists it.");
    }

    #[test]
    fn an_extra_field_is_ignored_and_not_written_back() {
        let dir = Dir::new("extra-field");
        let mut extra = entry_json("/api/cart", "GET /api/cart", "Lists it.");
        extra["made_up_extra"] = Value::from("made-up-extra-value");
        write_book(&dir.0, serde_json::json!([extra]));
        let store = Store::new(&dir.0);
        let cart = vec![item(HOST, "/api/cart", "GET /api/cart")];
        assert!(store.reuse(cart, Lang::En, "v1").0.is_empty());
        let me = vec![item(HOST, "/api/me", "GET /api/me")];
        store
            .save(&me, &said(&me, "Reads"), Lang::En, "v1", 6)
            .unwrap();
        let text = std::fs::read_to_string(dir.0.join(FILE)).unwrap();
        assert!(!text.contains("made_up_extra"), "{text}");
        assert!(
            text.contains("/api/cart") && text.contains("/api/me"),
            "{text}"
        );
    }

    #[test]
    fn a_huge_or_hostile_stored_purpose_is_cut_to_one_line() {
        let dir = Dir::new("hostile");
        let purpose = format!("Reads\n\u{7}<script>x</script> {}", "a".repeat(5_000));
        write_book(
            &dir.0,
            serde_json::json!([entry_json("/api/cart", "GET /api/cart", &purpose)]),
        );
        let items = vec![item(HOST, "/api/cart", "GET /api/cart")];
        let (_, reused) = Store::new(&dir.0).reuse(items.clone(), Lang::En, "v1");
        let got = &reused[&items[0].key].purpose;
        assert_eq!(got.chars().count(), 300);
        assert!(got.starts_with("Reads <script>x</script> aaa"), "{got}");
        assert!(!got.chars().any(char::is_control), "{got}");
    }

    #[test]
    fn a_stored_purpose_that_is_only_blank_is_not_reused() {
        let dir = Dir::new("blank");
        write_book(
            &dir.0,
            serde_json::json!([entry_json("/api/cart", "GET /api/cart", " \n ")]),
        );
        let items = vec![item(HOST, "/api/cart", "GET /api/cart")];
        assert_eq!(
            Store::new(&dir.0).reuse(items.clone(), Lang::En, "v1").0,
            items
        );
    }

    #[test]
    fn a_save_removes_temp_files_a_crash_left() {
        let dir = Dir::new("temp-left");
        let old = dir.0.join(format!("{FILE}.123.ThreadId(4).tmp"));
        let fresh = dir.0.join(format!("{FILE}.124.ThreadId(5).tmp"));
        let other = dir.0.join("other.json.1.tmp");
        for path in [&old, &fresh, &other] {
            std::fs::write(path, "{").unwrap();
        }
        let past = SystemTime::now() - LOCK_STALE - Duration::from_secs(5);
        for path in [&old, &other] {
            std::fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(past)
                .unwrap();
        }
        let store = Store::new(&dir.0);
        let items = vec![item(HOST, "/api/cart", "GET /api/cart")];
        store
            .save(&items, &said(&items, "Lists"), Lang::En, "v1", 5)
            .unwrap();
        assert!(!old.exists(), "an old temp file of the store goes");
        assert!(fresh.exists(), "a temp file of a write still running stays");
        assert!(other.exists(), "a file of another store stays");
    }

    #[test]
    fn clearing_empties_the_store() {
        let dir = Dir::new("clear");
        let store = Store::new(&dir.0);
        let items = vec![item(HOST, "/api/cart", "GET /api/cart")];
        store
            .save(&items, &said(&items, "Lists"), Lang::En, "v1", 5)
            .unwrap();
        store.clear().unwrap();
        assert_eq!(store.reuse(items.clone(), Lang::En, "v1").0, items);
        let text = std::fs::read_to_string(dir.0.join(FILE)).unwrap();
        assert!(!text.contains("/api/cart"), "{text}");
        let left: Vec<_> = std::fs::read_dir(&dir.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(
            left,
            [std::ffi::OsString::from(FILE)],
            "no temp or lock file is left"
        );
    }

    #[test]
    fn clearing_without_a_file_or_a_folder_is_fine() {
        let dir = Dir::new("clear-none");
        Store::new(&dir.0).clear().unwrap();
        assert!(!dir.0.join(FILE).exists(), "no file is made for nothing");
        Store::new(&dir.0.join("gone")).clear().unwrap();
    }

    #[test]
    fn a_save_after_a_clear_starts_from_empty() {
        let dir = Dir::new("clear-save");
        let store = Store::new(&dir.0);
        let old = vec![item(HOST, "/api/old", "GET /api/old")];
        store
            .save(&old, &said(&old, "Old"), Lang::En, "v1", 5)
            .unwrap();
        store.clear().unwrap();
        let new = vec![item(HOST, "/api/new", "GET /api/new")];
        store
            .save(&new, &said(&new, "New"), Lang::En, "v1", 6)
            .unwrap();
        let book: Book =
            serde_json::from_str(&std::fs::read_to_string(dir.0.join(FILE)).unwrap()).unwrap();
        assert_eq!(book.entries.len(), 1);
        assert_eq!(book.entries[0].path, "/api/new");
    }
}
