//! Port of `src/renderer/src/workflows/core/store.ts` — the saved workflows, newest first.
//!
//! The zustand store becomes [`WorkflowsStore`]; its `persist` middleware becomes a write
//! to the [`Storage`] it was built with, under the same key and in the same JSON shape
//! (`{"state":{"workflows":[…]},"version":0}`).

use std::io;
use std::rc::Rc;

use rever_core::kept_list::KeptList;
use rever_ui_state::Storage;
use serde_json::{Value, json};

use super::types::{Workflow, now_ms};

/// The `name` of the persisted store.
pub const STORAGE_KEY: &str = "rev:workflows";
pub const MAX_WORKFLOWS: usize = 200;

pub struct WorkflowsStore {
    workflows: Vec<Workflow>,
    /// The entries that are no workflow this version can read.
    kept: KeptList,
    storage: Rc<dyn Storage>,
}

impl WorkflowsStore {
    /// Starts from what `storage` holds, as zustand's hydration does: unreadable JSON
    /// and a numeric version other than 0 (there is no `migrate`) give an empty list.
    /// An entry that is not a workflow stays in the storage ([`Self::unread`]).
    pub fn new(storage: Rc<dyn Storage>) -> Self {
        let (workflows, kept) = load(storage.as_ref());
        Self {
            workflows,
            kept,
            storage,
        }
    }

    /// Read the list again: something else (the agent's macro tools) wrote the storage.
    pub fn reload(&mut self) {
        (self.workflows, self.kept) = load(self.storage.as_ref());
    }

    /// The names of the saved entries that cannot be read. They are saved with the others.
    pub fn unread(&self) -> Vec<String> {
        self.kept.unread()
    }

    /// Newest first.
    pub fn workflows(&self) -> &[Workflow] {
        &self.workflows
    }

    /// Whether the workflow `id` can be saved: it is in the list, or a new one fits.
    pub fn has_room_for(&self, id: &str) -> bool {
        self.workflows.len() < MAX_WORKFLOWS || self.workflows.iter().any(|w| w.id == id)
    }

    /// Insert or replace by id, keeping the list newest-first. The list is changed
    /// even when the write fails (`setItem` throwing), as with `persist`. A new workflow
    /// that does not fit is an error and changes nothing.
    pub fn upsert(&mut self, workflow: Workflow) -> io::Result<()> {
        self.upsert_at(workflow, now_ms())
    }

    /// [`upsert`](Self::upsert) with the clock passed in.
    pub fn upsert_at(&mut self, mut workflow: Workflow, now_ms: u64) -> io::Result<()> {
        if !self.has_room_for(&workflow.id) {
            return Err(io::Error::other(format!(
                "there are {MAX_WORKFLOWS} saved workflows already"
            )));
        }
        self.workflows.retain(|other| other.id != workflow.id);
        workflow.updated_at = now_ms;
        self.workflows.insert(0, workflow);
        self.persist()
    }

    pub fn remove(&mut self, id: &str) -> io::Result<()> {
        self.workflows.retain(|other| other.id != id);
        self.persist()
    }

    // zustand's persist writes after every `set`, including one that changes nothing.
    fn persist(&self) -> io::Result<()> {
        let workflows = self.kept.write(&self.workflows)?;
        let envelope = json!({ "state": { "workflows": workflows }, "version": 0 });
        self.storage.set(STORAGE_KEY, &envelope.to_string())
    }
}

fn load(storage: &dyn Storage) -> (Vec<Workflow>, KeptList) {
    let envelope = storage
        .get(STORAGE_KEY)
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .unwrap_or_default();
    if let Some(Value::Number(version)) = envelope.get("version")
        && version.as_f64() != Some(0.0)
    {
        return Default::default();
    }
    KeptList::read_field(envelope.pointer("/state/workflows"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rever_ui_state::MemoryStorage;

    fn workflow(id: &str, name: &str) -> Workflow {
        Workflow {
            id: id.into(),
            kind: "template".into(),
            name: name.into(),
            description: None,
            data: json!({ "body": "" }),
            created_at: 1,
            updated_at: 1,
        }
    }

    fn store() -> (Rc<MemoryStorage>, WorkflowsStore) {
        let storage = Rc::new(MemoryStorage::new());
        (storage.clone(), WorkflowsStore::new(storage))
    }

    fn ids(store: &WorkflowsStore) -> Vec<&str> {
        store.workflows().iter().map(|w| w.id.as_str()).collect()
    }

    #[test]
    fn reload_switches_to_list_another_side_wrote_to_storage() {
        let (storage, mut store) = store();
        store.upsert_at(workflow("a", "A"), 10).unwrap();
        // 에이전트의 매크로 도구가 같은 저장소에 쓴 것처럼.
        let (_, mut other) = (0, WorkflowsStore::new(storage.clone()));
        other.upsert_at(workflow("b", "B"), 20).unwrap();
        assert_eq!(ids(&store), ["a"]);
        store.reload();
        assert_eq!(ids(&store), ["b", "a"]);
    }

    #[test]
    fn starts_empty() {
        let (_, store) = store();
        assert!(store.workflows().is_empty());
    }

    #[test]
    fn new_workflow_goes_first_and_updated_at_becomes_now() {
        let (_, mut store) = store();
        store.upsert_at(workflow("a", "A"), 10).unwrap();
        store.upsert_at(workflow("b", "B"), 20).unwrap();
        assert_eq!(ids(&store), ["b", "a"]);
        assert_eq!(store.workflows()[0].updated_at, 20);
        // 만든 시각은 그대로다.
        assert_eq!(store.workflows()[0].created_at, 1);
    }

    #[test]
    fn reinserting_same_id_replaces_and_moves_to_front() {
        let (_, mut store) = store();
        store.upsert_at(workflow("a", "A"), 10).unwrap();
        store.upsert_at(workflow("b", "B"), 20).unwrap();
        store.upsert_at(workflow("a", "A2"), 30).unwrap();
        assert_eq!(ids(&store), ["a", "b"]);
        assert_eq!(store.workflows()[0].name, "A2");
        assert_eq!(store.workflows()[0].updated_at, 30);
    }

    #[test]
    fn a_new_one_beyond_two_hundred_is_refused_and_none_is_lost() {
        let (_, mut store) = store();
        for n in 0..MAX_WORKFLOWS {
            store
                .upsert_at(workflow(&format!("w{n}"), "x"), n as u64)
                .unwrap();
        }
        assert!(store.upsert_at(workflow("more", "x"), 900).is_err());
        assert_eq!(store.workflows().len(), MAX_WORKFLOWS);
        assert_eq!(store.workflows()[MAX_WORKFLOWS - 1].id, "w0");
        // One of the 200 can still be changed.
        store.upsert_at(workflow("w0", "y"), 901).unwrap();
        assert_eq!(store.workflows().len(), MAX_WORKFLOWS);
        assert_eq!(store.workflows()[0].name, "y");
    }

    #[test]
    fn removes_by_id_and_missing_id_removes_nothing() {
        let (_, mut store) = store();
        store.upsert_at(workflow("a", "A"), 10).unwrap();
        store.upsert_at(workflow("b", "B"), 20).unwrap();
        store.remove("zzz").unwrap();
        assert_eq!(ids(&store), ["b", "a"]);
        store.remove("b").unwrap();
        assert_eq!(ids(&store), ["a"]);
    }

    #[test]
    fn saves_in_persist_format_under_rev_workflows_key() {
        let (storage, mut store) = store();
        store.upsert_at(workflow("a", "A"), 10).unwrap();
        assert_eq!(
            storage.get(STORAGE_KEY).as_deref(),
            Some(
                r#"{"state":{"workflows":[{"id":"a","kind":"template","name":"A","data":{"body":""},"createdAt":1,"updatedAt":10}]},"version":0}"#
            )
        );
        store.remove("a").unwrap();
        assert_eq!(
            storage.get(STORAGE_KEY).as_deref(),
            Some(r#"{"state":{"workflows":[]},"version":0}"#)
        );
    }

    #[test]
    fn reads_saved_list_back() {
        let (storage, mut store) = store();
        store.upsert_at(workflow("a", "A"), 10).unwrap();
        store.upsert_at(workflow("b", "B"), 20).unwrap();
        let reopened = WorkflowsStore::new(storage);
        assert_eq!(ids(&reopened), ["b", "a"]);
        assert_eq!(reopened.workflows(), store.workflows());
    }

    #[test]
    fn broken_value_or_other_version_gives_empty_list() {
        for raw in [
            "not json",
            "null",
            "[]",
            r#"{"state":"text","version":0}"#,
            r#"{"state":{"workflows":"x"},"version":0}"#,
            r#"{"state":{"workflows":[{"id":"a"}]},"version":1}"#,
        ] {
            let storage = Rc::new(MemoryStorage::new());
            storage.set(STORAGE_KEY, raw).unwrap();
            assert!(WorkflowsStore::new(storage).workflows().is_empty(), "{raw}");
        }
    }

    #[test]
    fn missing_or_non_numeric_version_still_reads_skipping_only_broken_ones() {
        for raw in [
            r#"{"state":{"workflows":[{"id":"a"},5,{"id":"b","name":7},{"id":"c"}]}}"#,
            r#"{"state":{"workflows":[{"id":"a"},null,{"id":"c"}]},"version":"1"}"#,
        ] {
            let storage = Rc::new(MemoryStorage::new());
            storage.set(STORAGE_KEY, raw).unwrap();
            assert_eq!(ids(&WorkflowsStore::new(storage)), ["a", "c"], "{raw}");
        }
    }

    #[test]
    fn an_entry_that_is_no_workflow_stays_through_every_change() {
        let storage = Rc::new(MemoryStorage::new());
        let newer =
            json!({ "id": 7, "kind": "graph", "name": "Night run", "data": { "nodes": {} } });
        let file = json!({
            "state": { "workflows": [workflow("a", "A"), newer, 5, workflow("b", "B")] },
            "version": 0
        });
        storage.set(STORAGE_KEY, &file.to_string()).unwrap();
        let mut store = WorkflowsStore::new(storage.clone());
        assert_eq!(ids(&store), ["a", "b"]);
        assert_eq!(store.unread(), ["Night run", "#3"]);

        let saved = || {
            let raw = storage.get(STORAGE_KEY).unwrap();
            serde_json::from_str::<Value>(&raw).unwrap()["state"]["workflows"].take()
        };
        store.remove("no such one").unwrap();
        assert_eq!(saved(), file["state"]["workflows"]);
        store.upsert_at(workflow("c", "C"), 10).unwrap();
        store.remove("a").unwrap();
        store.remove("b").unwrap();
        store.remove("c").unwrap();
        assert_eq!(saved(), json!([newer, 5]));
        store.reload();
        assert_eq!(store.unread(), ["Night run", "#2"]);
    }

    /// A storage whose writes fail, as `localStorage.setItem` does over quota.
    struct FullStorage;

    impl Storage for FullStorage {
        fn get(&self, _: &str) -> Option<String> {
            None
        }
        fn set(&self, _: &str, _: &str) -> io::Result<()> {
            Err(io::Error::other("quota exceeded"))
        }
        fn remove(&self, _: &str) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn failed_save_still_changes_list_and_returns_error() {
        let mut store = WorkflowsStore::new(Rc::new(FullStorage));
        assert!(store.upsert_at(workflow("a", "A"), 10).is_err());
        assert_eq!(ids(&store), ["a"]);
        assert!(store.remove("a").is_err());
        assert!(store.workflows().is_empty());
    }
}
