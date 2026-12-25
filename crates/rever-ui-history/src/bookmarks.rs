//! Port of `src/renderer/src/stores/bookmarks.ts`: the pages pinned to the bookmark bar.
//!
//! The zustand store becomes [`BookmarksStore`]; its `persist` middleware becomes a write
//! to the [`Storage`] it was built with, under the same key and in the same JSON shape.

use rever_core::kept_list::KeptList;
use serde::{Deserialize, Serialize};

use crate::history::{new_id, now_ms};
use crate::storage::{Storage, decode_list, keep_unread, load_state, save_list};

/// The `name` of the persisted store.
pub const STORAGE_KEY: &str = "rev:bookmarks";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Bookmark {
    pub id: String,
    pub url: String,
    pub title: String,
    /// Milliseconds since the Unix epoch (`Date.now()`).
    pub added_at: u64,
}

pub struct BookmarksStore {
    bookmarks: Vec<Bookmark>,
    /// The saved ones that cannot be read.
    kept: KeptList,
    storage: Box<dyn Storage>,
}

impl BookmarksStore {
    /// Starts from what `storage` holds, as zustand's hydration does.
    pub fn new(mut storage: Box<dyn Storage>) -> Self {
        let state = load_state(storage.as_ref(), STORAGE_KEY);
        if state.is_none() {
            keep_unread(storage.as_mut(), STORAGE_KEY);
        }
        let (bookmarks, kept) = decode_list(state, "bookmarks");
        Self {
            bookmarks,
            kept,
            storage,
        }
    }

    /// In the order they were added.
    pub fn bookmarks(&self) -> &[Bookmark] {
        &self.bookmarks
    }

    /// The names of the saved bookmarks that cannot be read. They stay saved.
    pub fn unread(&self) -> Vec<String> {
        self.kept.unread()
    }

    /// Adds `url` unless it is bookmarked already. An empty title becomes the URL.
    pub fn add(&mut self, url: &str, title: &str) {
        self.add_at(url, title, now_ms());
    }

    /// [`add`](Self::add) with the clock passed in.
    pub fn add_at(&mut self, url: &str, title: &str, now_ms: u64) {
        if !self.bookmarks.iter().any(|bookmark| bookmark.url == url) {
            self.bookmarks.push(Bookmark {
                id: new_id('b', now_ms),
                url: url.to_string(),
                title: if title.is_empty() { url } else { title }.to_string(),
                added_at: now_ms,
            });
        }
        self.persist();
    }

    pub fn remove(&mut self, id: &str) {
        self.bookmarks.retain(|bookmark| bookmark.id != id);
        self.persist();
    }

    pub fn remove_by_url(&mut self, url: &str) {
        self.bookmarks.retain(|bookmark| bookmark.url != url);
        self.persist();
    }

    // zustand's persist writes after every `set`, including one that changes nothing,
    // so every action ends here.
    fn persist(&mut self) {
        let (storage, bookmarks) = (self.storage.as_mut(), &self.bookmarks);
        save_list(storage, STORAGE_KEY, "bookmarks", bookmarks, &self.kept);
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::storage::{MemoryStorage, SharedStorage};

    fn empty_store() -> BookmarksStore {
        BookmarksStore::new(Box::new(MemoryStorage::default()))
    }

    fn store_from(json: &str) -> BookmarksStore {
        let mut storage = MemoryStorage::default();
        storage.set(STORAGE_KEY, json);
        BookmarksStore::new(Box::new(storage))
    }

    fn urls(store: &BookmarksStore) -> Vec<&str> {
        store.bookmarks().iter().map(|b| b.url.as_str()).collect()
    }

    #[test]
    fn starts_with_no_bookmarks() {
        assert!(empty_store().bookmarks().is_empty());
    }

    #[test]
    fn add_appends_bookmark_with_id_and_added_time() {
        let mut store = empty_store();
        store.add_at("https://a.test/", "A", 1_700_000_000_000);
        store.add_at("https://b.test/", "B", 1_700_000_000_001);
        let bookmarks = store.bookmarks();
        assert_eq!(urls(&store), ["https://a.test/", "https://b.test/"]);
        assert_eq!(bookmarks[0].title, "A");
        assert_eq!(bookmarks[0].added_at, 1_700_000_000_000);
        assert!(bookmarks[0].id.starts_with("bloyw3v28"));
        assert_eq!(bookmarks[0].id.len(), "bloyw3v28".len() + 6);
        assert_ne!(bookmarks[0].id, bookmarks[1].id);
    }

    #[test]
    fn add_uses_current_time_as_added_time() {
        let before = now_ms();
        let mut store = empty_store();
        store.add("https://a.test/", "A");
        let added_at = store.bookmarks()[0].added_at;
        assert!(before <= added_at && added_at <= now_ms());
    }

    #[test]
    fn does_not_add_existing_url_again() {
        let mut store = empty_store();
        store.add_at("https://a.test/", "A", 1);
        store.add_at("https://b.test/", "B", 2);
        store.add_at("https://a.test/", "다른 제목", 3);
        assert_eq!(urls(&store), ["https://a.test/", "https://b.test/"]);
        assert_eq!(store.bookmarks()[0].title, "A");
        assert_eq!(store.bookmarks()[0].added_at, 1);
    }

    #[test]
    fn uses_url_as_title_when_title_is_empty() {
        let mut store = empty_store();
        store.add_at("https://a.test/", "", 1);
        assert_eq!(store.bookmarks()[0].title, "https://a.test/");
    }

    #[test]
    fn removes_by_id() {
        let mut store = empty_store();
        store.add_at("https://a.test/", "A", 1);
        store.add_at("https://b.test/", "B", 2);
        let id = store.bookmarks()[0].id.clone();
        store.remove(&id);
        assert_eq!(urls(&store), ["https://b.test/"]);
        store.remove("no-such-id");
        assert_eq!(urls(&store), ["https://b.test/"]);
    }

    #[test]
    fn removes_by_url() {
        let mut store = empty_store();
        store.add_at("https://a.test/", "A", 1);
        store.add_at("https://b.test/", "B", 2);
        store.remove_by_url("https://b.test/");
        assert_eq!(urls(&store), ["https://a.test/"]);
        store.remove_by_url("https://zzz.test/");
        assert_eq!(urls(&store), ["https://a.test/"]);
    }

    #[test]
    fn saves_with_zustand_key_and_shape_on_every_change() {
        let shared = SharedStorage::default();
        let mut store = BookmarksStore::new(Box::new(shared.clone()));
        store.add_at("https://a.test/", "A", 1_700_000_000_000);
        let id = store.bookmarks()[0].id.clone();
        let stored: serde_json::Value =
            serde_json::from_str(&shared.get("rev:bookmarks").unwrap()).unwrap();
        assert_eq!(
            stored,
            json!({
                "state": { "bookmarks": [{
                    "id": id,
                    "url": "https://a.test/",
                    "title": "A",
                    "addedAt": 1_700_000_000_000u64
                }] },
                "version": 0
            })
        );

        store.remove(&id);
        assert_eq!(
            shared.get(STORAGE_KEY).as_deref(),
            Some(r#"{"state":{"bookmarks":[]},"version":0}"#)
        );
    }

    #[test]
    fn saves_even_on_actions_that_change_nothing() {
        // zustand persist는 set이 불릴 때마다 쓴다.
        let shared = SharedStorage::default();
        let mut store = BookmarksStore::new(Box::new(shared.clone()));
        assert_eq!(shared.get(STORAGE_KEY), None);
        store.remove_by_url("https://a.test/");
        assert_eq!(
            shared.get(STORAGE_KEY).as_deref(),
            Some(r#"{"state":{"bookmarks":[]},"version":0}"#)
        );
    }

    #[test]
    fn restarts_from_saved_bookmarks() {
        let shared = SharedStorage::default();
        let mut first = BookmarksStore::new(Box::new(shared.clone()));
        first.add_at("https://a.test/", "A", 10);
        first.add_at("https://b.test/", "B", 20);
        let second = BookmarksStore::new(Box::new(shared));
        assert_eq!(second.bookmarks(), first.bookmarks());
    }

    #[test]
    fn reads_json_written_by_electron_app() {
        let store = store_from(
            r#"{"state":{"bookmarks":[{"id":"blx1abc123","url":"https://a.test/","title":"A","addedAt":1700000000000}]},"version":0}"#,
        );
        assert_eq!(
            store.bookmarks(),
            [Bookmark {
                id: "blx1abc123".into(),
                url: "https://a.test/".into(),
                title: "A".into(),
                added_at: 1_700_000_000_000,
            }]
        );
    }

    #[test]
    fn broken_saved_value_starts_with_empty_list() {
        assert!(store_from("{oops").bookmarks().is_empty());
        assert!(store_from(r#"{"state":{}}"#).bookmarks().is_empty());
        assert!(
            store_from(r#"{"state":{"bookmarks":[{"id":"b1","url":"u","title":"t","addedAt":1}]},"version":3}"#)
                .bookmarks()
                .is_empty()
        );
    }

    #[test]
    fn skips_only_broken_entries() {
        let store = store_from(
            r#"{"state":{"bookmarks":[null,{"id":"b1","url":"https://a.test/","title":"A","addedAt":1},{"id":7}]},"version":0}"#,
        );
        assert_eq!(urls(&store), ["https://a.test/"]);
    }

    #[test]
    fn a_bookmark_that_cannot_be_read_stays_through_every_change() {
        let shared = SharedStorage::default();
        let folder =
            json!({ "id": 7, "title": "Work", "children": [{ "url": "https://w.test/" }] });
        let mut starred =
            json!({ "id": "b1", "url": "https://a.test/", "title": "A", "addedAt": 1 });
        starred["starred"] = json!(true);
        let list = json!({ "state": { "bookmarks": [folder, starred] }, "version": 0 });
        shared.clone().set(STORAGE_KEY, &list.to_string());
        let mut store = BookmarksStore::new(Box::new(shared.clone()));
        assert_eq!(urls(&store), ["https://a.test/"]);
        assert_eq!(store.unread(), ["Work"]);
        store.add_at("https://b.test/", "B", 5);
        store.remove_by_url("https://b.test/");
        assert_eq!(shared.get(STORAGE_KEY), Some(list.to_string()));
        store.remove("b1");
        let left = json!({ "state": { "bookmarks": [folder] }, "version": 0 });
        assert_eq!(shared.get(STORAGE_KEY), Some(left.to_string()));
    }

    #[test]
    fn a_list_of_a_newer_version_is_kept_beside_the_next_one() {
        let shared = SharedStorage::default();
        let newer = r#"{"state":{"tree":[1]},"version":1}"#;
        shared.clone().set(STORAGE_KEY, newer);
        for _ in 0..2 {
            let store = BookmarksStore::new(Box::new(shared.clone()));
            assert!(store.bookmarks().is_empty());
        }
        BookmarksStore::new(Box::new(shared.clone())).add_at("https://a.test/", "A", 1);
        assert!(shared.get(STORAGE_KEY).unwrap().contains("https://a.test/"));
        assert_eq!(shared.get("rev:bookmarks.unread-1").as_deref(), Some(newer));
        assert_eq!(shared.get("rev:bookmarks.unread-2"), None);
    }
}
