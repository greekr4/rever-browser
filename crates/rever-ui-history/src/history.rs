//! Port of `src/renderer/src/stores/history.ts`: the pages each tab has visited.
//!
//! The zustand store becomes [`HistoryStore`]; its `persist` middleware becomes a write
//! to the [`Storage`] it was built with, under the same key and in the same JSON shape.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::time::{SystemTime, UNIX_EPOCH};

use rever_core::kept_list::KeptList;
use serde::{Deserialize, Serialize};

use crate::storage::{Storage, decode_list, load_state, save_list};

/// The `name` of the persisted store.
pub const STORAGE_KEY: &str = "rev:history";
pub const MAX_ENTRIES: usize = 1000;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HistoryEntry {
    pub id: String,
    pub tab_id: String,
    pub url: String,
    pub title: String,
    /// Milliseconds since the Unix epoch (`Date.now()`).
    pub visited_at: u64,
}

/// What a caller knows about a visit: `Omit<HistoryEntry, 'id' | 'visitedAt'>`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NewHistoryEntry {
    pub tab_id: String,
    pub url: String,
    pub title: String,
}

pub struct HistoryStore {
    entries: Vec<HistoryEntry>,
    /// The saved ones that cannot be read. They go when the history is cleared.
    kept: KeptList,
    storage: Box<dyn Storage>,
    /// Counts the changes, for a view that keeps what it made of the entries.
    revision: u64,
    /// The entries changed since they were written.
    waits: bool,
}

impl HistoryStore {
    /// Starts from what `storage` holds, as zustand's hydration does. A list longer than
    /// [`MAX_ENTRIES`] is kept whole until the next [`push`](Self::push) trims it.
    pub fn new(storage: Box<dyn Storage>) -> Self {
        let (entries, kept) = decode_list(load_state(storage.as_ref(), STORAGE_KEY), "entries");
        Self {
            entries,
            kept,
            storage,
            revision: 0,
            waits: false,
        }
    }

    /// Another number after each change of [`entries`](Self::entries).
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Whether a visit or a title is not written yet. The owner of the store calls
    /// [`write_waiting`](Self::write_waiting) then: soon, and when the app ends.
    pub fn waits(&self) -> bool {
        self.waits
    }

    /// Writes what waits.
    pub fn write_waiting(&mut self) {
        if self.waits {
            self.persist();
        }
    }

    /// Oldest first.
    pub fn entries(&self) -> &[HistoryEntry] {
        &self.entries
    }

    /// Lists a visit. It is written with [`write_waiting`](Self::write_waiting).
    pub fn push(&mut self, entry: NewHistoryEntry) {
        self.push_at(entry, now_ms());
    }

    /// [`push`](Self::push) with the clock passed in. A visit without a title takes the
    /// last one its tab had for the address: going back to a page that was kept does not
    /// report a title when it is the same as that of the page left.
    pub fn push_at(&mut self, entry: NewHistoryEntry, now_ms: u64) {
        // Every new tab opens it: that is no page the user visited.
        if entry.url == "about:blank" {
            return;
        }
        let repeat = self
            .entries
            .last()
            .is_some_and(|last| last.tab_id == entry.tab_id && last.url == entry.url);
        if !repeat {
            let title = if entry.title.is_empty() {
                let mut visits = self.entries.iter().rev();
                visits
                    .find(|old| old.tab_id == entry.tab_id && old.url == entry.url)
                    .map(|old| old.title.clone())
                    .unwrap_or_default()
            } else {
                entry.title
            };
            self.entries.push(HistoryEntry {
                id: new_id('h', now_ms),
                tab_id: entry.tab_id,
                url: entry.url,
                title,
                visited_at: now_ms,
            });
            let excess = self.entries.len().saturating_sub(MAX_ENTRIES);
            self.entries.drain(..excess);
            self.changed();
        }
    }

    /// Sets the title of the most recent visit of `url` in `tab_id`. It is written with
    /// [`write_waiting`](Self::write_waiting): a page can set its title every second.
    pub fn update_title(&mut self, tab_id: &str, url: &str, title: &str) {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .rev()
            .find(|entry| entry.tab_id == tab_id && entry.url == url)
            && entry.title != title
        {
            entry.title = title.to_string();
            self.changed();
        }
    }

    /// Forgets everything, on the disk too and at once.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.kept = KeptList::default();
        self.changed();
        self.persist();
    }

    fn changed(&mut self) {
        self.revision += 1;
        self.waits = true;
    }

    fn persist(&mut self) {
        self.waits = false;
        let (storage, entries) = (self.storage.as_mut(), &self.entries);
        save_list(storage, STORAGE_KEY, "entries", entries, &self.kept);
    }
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

/// `Number#toString(36)` for a whole number.
fn base36(mut number: u64) -> String {
    const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut digits = Vec::new();
    loop {
        digits.push(DIGITS[(number % 36) as usize]);
        number /= 36;
        if number == 0 {
            break;
        }
    }
    digits.reverse();
    String::from_utf8(digits).unwrap_or_default()
}

/// `newId()`: the prefix, the time in base 36, then six random base-36 digits.
pub(crate) fn new_id(prefix: char, now_ms: u64) -> String {
    // A fresh RandomState is keyed from the OS: std's randomness without a `rand` dependency.
    let random = RandomState::new().build_hasher().finish() % 36u64.pow(6);
    format!("{prefix}{}{:0>6}", base36(now_ms), base36(random))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{MemoryStorage, SharedStorage};
    use serde_json::json;
    use std::collections::HashSet;

    fn visit(tab_id: &str, url: &str, title: &str) -> NewHistoryEntry {
        NewHistoryEntry {
            tab_id: tab_id.into(),
            url: url.into(),
            title: title.into(),
        }
    }

    fn empty_store() -> HistoryStore {
        HistoryStore::new(Box::new(MemoryStorage::default()))
    }

    fn store_from(json: &str) -> HistoryStore {
        let mut storage = MemoryStorage::default();
        storage.set(STORAGE_KEY, json);
        HistoryStore::new(Box::new(storage))
    }

    #[test]
    fn starts_with_no_history() {
        assert!(empty_store().entries().is_empty());
    }

    #[test]
    fn push_appends_visit_with_id_and_visit_time() {
        let mut store = empty_store();
        store.push_at(visit("t1", "https://a.test/", "A"), 1_700_000_000_000);
        store.push_at(visit("t1", "https://b.test/", "B"), 1_700_000_000_500);
        let entries = store.entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].tab_id, "t1");
        assert_eq!(entries[0].url, "https://a.test/");
        assert_eq!(entries[0].title, "A");
        assert_eq!(entries[0].visited_at, 1_700_000_000_000);
        assert_eq!(entries[1].url, "https://b.test/");
        assert_ne!(entries[0].id, entries[1].id);
    }

    #[test]
    fn push_uses_current_time_as_visit_time() {
        let before = now_ms();
        let mut store = empty_store();
        store.push(visit("t1", "https://a.test/", "A"));
        let visited_at = store.entries()[0].visited_at;
        assert!(before <= visited_at && visited_at <= now_ms());
    }

    #[test]
    fn skips_visit_with_same_tab_and_url_as_last_entry() {
        let mut store = empty_store();
        store.push_at(visit("t1", "https://a.test/", "A"), 1);
        // 제목이 달라도 탭과 URL이 같으면 같은 방문이다.
        store.push_at(visit("t1", "https://a.test/", "다른 제목"), 2);
        assert_eq!(store.entries().len(), 1);
        assert_eq!(store.entries()[0].title, "A");
        assert_eq!(store.entries()[0].visited_at, 1);
    }

    #[test]
    fn adds_visit_when_tab_or_url_differs() {
        let mut store = empty_store();
        store.push_at(visit("t1", "https://a.test/", "A"), 1);
        store.push_at(visit("t2", "https://a.test/", "A"), 2);
        store.push_at(visit("t2", "https://b.test/", "B"), 3);
        assert_eq!(store.entries().len(), 3);
    }

    #[test]
    fn adds_same_visit_again_when_not_last_entry() {
        let mut store = empty_store();
        store.push_at(visit("t1", "https://a.test/", "A"), 1);
        store.push_at(visit("t1", "https://b.test/", "B"), 2);
        store.push_at(visit("t1", "https://a.test/", "A"), 3);
        assert_eq!(store.entries().len(), 3);
    }

    #[test]
    fn visit_without_title_takes_last_title_its_tab_had_for_the_address() {
        let mut store = empty_store();
        store.push_at(visit("t1", "https://a.test/", "Shop"), 1);
        store.push_at(visit("t1", "https://a.test/item", ""), 2);
        store.push_at(visit("t1", "https://a.test/", ""), 3);
        let titles: Vec<_> = store.entries().iter().map(|entry| &entry.title).collect();
        assert_eq!(titles, ["Shop", "", "Shop"]);
        store.update_title("t1", "https://a.test/", "New");
        assert_eq!(store.entries()[2].title, "New");
        store.push_at(visit("t2", "https://a.test/", ""), 4);
        assert_eq!(store.entries()[3].title, "");
    }

    #[test]
    fn blank_new_tab_is_not_a_visit() {
        let mut store = empty_store();
        store.push_at(visit("t1", "about:blank", ""), 1);
        assert!(store.entries().is_empty());
    }

    #[test]
    fn drops_oldest_first_past_1000_entries() {
        let mut store = empty_store();
        for index in 0..(MAX_ENTRIES as u64 + 5) {
            store.push_at(visit("t1", &format!("https://a.test/{index}"), ""), index);
        }
        assert_eq!(store.entries().len(), MAX_ENTRIES);
        assert_eq!(store.entries()[0].url, "https://a.test/5");
        assert_eq!(
            store.entries()[MAX_ENTRIES - 1].url,
            format!("https://a.test/{}", MAX_ENTRIES + 4)
        );
    }

    #[test]
    fn title_update_changes_only_latest_entry_matching_tab_and_url() {
        let mut store = empty_store();
        store.push_at(visit("t1", "https://a.test/", "old 1"), 1);
        store.push_at(visit("t1", "https://b.test/", "B"), 2);
        store.push_at(visit("t1", "https://a.test/", "old 2"), 3);
        store.push_at(visit("t2", "https://a.test/", "other tab"), 4);
        store.update_title("t1", "https://a.test/", "new");
        let titles: Vec<&str> = store.entries().iter().map(|e| e.title.as_str()).collect();
        assert_eq!(titles, ["old 1", "B", "new", "other tab"]);
    }

    #[test]
    fn title_update_changes_nothing_without_matching_entry() {
        let mut store = empty_store();
        store.push_at(visit("t1", "https://a.test/", "A"), 1);
        let before = store.entries().to_vec();
        store.update_title("t9", "https://a.test/", "new");
        store.update_title("t1", "https://zzz.test/", "new");
        store.update_title("t1", "https://a.test/", "A");
        assert_eq!(store.entries(), before);
    }

    #[test]
    fn clear_removes_all_history() {
        let mut store = empty_store();
        store.push_at(visit("t1", "https://a.test/", "A"), 1);
        store.clear();
        assert!(store.entries().is_empty());
    }

    #[test]
    fn saves_what_waits_with_zustand_key_and_shape() {
        let shared = SharedStorage::default();
        let mut store = HistoryStore::new(Box::new(shared.clone()));
        store.push_at(visit("t1", "https://a.test/", "A"), 1_700_000_000_000);
        assert!(store.waits() && shared.get("rev:history").is_none());
        store.write_waiting();
        assert!(!store.waits());
        let stored: serde_json::Value =
            serde_json::from_str(&shared.get("rev:history").unwrap()).unwrap();
        let id = store.entries()[0].id.clone();
        assert_eq!(
            stored,
            json!({
                "state": { "entries": [{
                    "id": id,
                    "tabId": "t1",
                    "url": "https://a.test/",
                    "title": "A",
                    "visitedAt": 1_700_000_000_000u64
                }] },
                "version": 0
            })
        );

        store.update_title("t1", "https://a.test/", "제목");
        store.write_waiting();
        assert!(
            shared
                .get(STORAGE_KEY)
                .unwrap()
                .contains(r#""title":"제목""#)
        );

        // What the user clears is gone at once, and nothing that waited brings it back.
        store.push_at(visit("t1", "https://b.test/", "B"), 1_700_000_000_001);
        store.clear();
        store.write_waiting();
        assert_eq!(
            shared.get(STORAGE_KEY).as_deref(),
            Some(r#"{"state":{"entries":[]},"version":0}"#)
        );
    }

    /// A page that counts in its title.
    #[test]
    fn a_title_that_changes_all_the_time_is_written_when_its_turn_comes() {
        struct Counted(std::rc::Rc<std::cell::Cell<usize>>);
        impl Storage for Counted {
            fn get(&self, _: &str) -> Option<String> {
                None
            }
            fn set(&mut self, _: &str, _: &str) {
                self.0.set(self.0.get() + 1);
            }
        }
        let writes = std::rc::Rc::default();
        let mut store = HistoryStore::new(Box::new(Counted(std::rc::Rc::clone(&writes))));
        store.push_at(visit("t1", "https://a.test/", ""), 1);
        for second in 0..100 {
            store.update_title("t1", "https://a.test/", &format!("0:{second:02}"));
        }
        assert_eq!(writes.get(), 0);
        store.write_waiting();
        store.write_waiting();
        assert_eq!(writes.get(), 1);
        assert_eq!(store.revision(), 101);
    }

    #[test]
    fn writes_nothing_for_actions_that_change_nothing() {
        let mut shared = SharedStorage::default();
        let mut store = HistoryStore::new(Box::new(shared.clone()));
        store.update_title("t1", "https://a.test/", "A");
        store.write_waiting();
        assert_eq!(shared.get(STORAGE_KEY), None);
        store.push_at(visit("t1", "https://a.test/", "A"), 10);
        store.write_waiting();
        let saved = shared.get(STORAGE_KEY);
        assert!(saved.is_some());
        // The same visit again and the same title again change nothing.
        shared.set(STORAGE_KEY, "untouched");
        store.push_at(visit("t1", "https://a.test/", "A"), 20);
        store.update_title("t1", "https://a.test/", "A");
        store.write_waiting();
        assert_eq!(shared.get(STORAGE_KEY).as_deref(), Some("untouched"));
    }

    #[test]
    fn restarts_from_saved_history() {
        let shared = SharedStorage::default();
        let mut first = HistoryStore::new(Box::new(shared.clone()));
        first.push_at(visit("t1", "https://a.test/", "A"), 10);
        first.push_at(visit("t2", "https://b.test/", "B"), 20);
        first.write_waiting();
        let second = HistoryStore::new(Box::new(shared));
        assert_eq!(second.entries(), first.entries());
    }

    #[test]
    fn reads_json_written_by_electron_app() {
        let store = store_from(
            r#"{"state":{"entries":[{"tabId":"tab-1","url":"https://a.test/","title":"A","id":"hlx1abc123","visitedAt":1700000000000}]},"version":0}"#,
        );
        assert_eq!(
            store.entries(),
            [HistoryEntry {
                id: "hlx1abc123".into(),
                tab_id: "tab-1".into(),
                url: "https://a.test/".into(),
                title: "A".into(),
                visited_at: 1_700_000_000_000,
            }]
        );
    }

    #[test]
    fn broken_saved_value_starts_with_empty_history() {
        assert!(store_from("{oops").entries().is_empty());
        assert!(store_from("null").entries().is_empty());
        assert!(store_from(r#"{"state":{}}"#).entries().is_empty());
        assert!(
            store_from(r#"{"state":{"entries":"nope"},"version":0}"#)
                .entries()
                .is_empty()
        );
    }

    #[test]
    fn ignores_saved_value_with_other_version() {
        let store = store_from(
            r#"{"state":{"entries":[{"id":"h1","tabId":"t","url":"u","title":"","visitedAt":1}]},"version":2}"#,
        );
        assert!(store.entries().is_empty());
    }

    #[test]
    fn skips_broken_entries_and_leaves_missing_fields_empty() {
        let store = store_from(
            r#"{"state":{"entries":[42,{"id":"h1","url":"https://a.test/"},{"id":"h2","title":null},"x"]},"version":0}"#,
        );
        assert_eq!(
            store.entries(),
            [HistoryEntry {
                id: "h1".into(),
                url: "https://a.test/".into(),
                ..Default::default()
            }]
        );
    }

    #[test]
    fn a_visit_that_cannot_be_read_stays_until_the_history_is_cleared() {
        let shared = SharedStorage::default();
        let newer = json!({ "id": 5, "url": { "host": "a.test" } });
        let list = json!({ "state": { "entries": [newer] }, "version": 0 });
        shared.clone().set(STORAGE_KEY, &list.to_string());
        let mut store = HistoryStore::new(Box::new(shared.clone()));
        store.push_at(visit("t", "https://b.test/", "B"), 5);
        store.write_waiting();
        assert!(
            shared
                .get(STORAGE_KEY)
                .unwrap()
                .contains(&newer.to_string())
        );
        store.clear();
        assert_eq!(
            shared.get(STORAGE_KEY).as_deref(),
            Some(r#"{"state":{"entries":[]},"version":0}"#)
        );
    }

    #[test]
    fn saved_value_over_1000_entries_is_cut_on_next_push() {
        let entries: Vec<_> = (0..MAX_ENTRIES + 3)
            .map(|index| json!({ "id": format!("h{index}"), "tabId": "t", "url": format!("u{index}"), "title": "", "visitedAt": index }))
            .collect();
        let mut store =
            store_from(&json!({ "state": { "entries": entries }, "version": 0 }).to_string());
        assert_eq!(store.entries().len(), MAX_ENTRIES + 3);
        store.push_at(visit("t", "new", ""), 5000);
        assert_eq!(store.entries().len(), MAX_ENTRIES);
        assert_eq!(store.entries()[0].id, "h4");
    }

    #[test]
    fn writes_numbers_in_base36() {
        assert_eq!(base36(0), "0");
        assert_eq!(base36(35), "z");
        assert_eq!(base36(36), "10");
        // (1700000000000).toString(36)
        assert_eq!(base36(1_700_000_000_000), "loyw3v28");
        assert_eq!(base36(u64::MAX), "3w5e11264sgsf");
    }

    #[test]
    fn id_is_prefix_time_and_six_random_chars() {
        let id = new_id('h', 1_700_000_000_000);
        assert!(id.starts_with("hloyw3v28"));
        let suffix = &id["hloyw3v28".len()..];
        assert_eq!(suffix.len(), 6);
        assert!(
            suffix
                .chars()
                .all(|c| c.is_ascii_digit() || c.is_ascii_lowercase())
        );
    }

    #[test]
    fn ids_made_at_same_time_still_differ() {
        let ids: HashSet<String> = (0..200).map(|_| new_id('h', 1)).collect();
        assert_eq!(ids.len(), 200);
    }
}
