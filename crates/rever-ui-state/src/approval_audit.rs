//! Port of `src/renderer/src/stores/approval-audit.ts` — a session audit trail
//! of agent permission decisions, so a user can later trace which sensitive
//! action was approved (or denied) and when.
//!
//! Mirrors the ARTEX guard/ audit-trail idea, scaled to a single-agent store.

use std::io;

use rever_core::kept_list::KeptList;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::random_suffix;
use crate::storage::{Storage, forget_unread, list_field, load_persisted, save_persisted};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalDecision {
    Allow,
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalAuditEntry {
    /// Best-effort tool label (matched risky tool id, else the request title).
    pub tool: String,
    /// Target host extracted from the tool input, if any.
    pub target: Option<String>,
    /// Whether the decision allowed or rejected the action.
    pub decision: ApprovalDecision,
    /// True when resolved by auto-approve without showing the prompt.
    pub auto: bool,
    /// True when this was a forced prompt for a risky tool.
    pub risky: bool,
    pub id: String,
    pub ts: u64,
}

/// An entry before `record` gives it an id and a timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalAuditInput {
    pub tool: String,
    pub target: Option<String>,
    pub decision: ApprovalDecision,
    pub auto: bool,
    pub risky: bool,
}

const MAX_ENTRIES: usize = 200;

const NAME: &str = "rever-browser:approval-audit";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ApprovalAuditStore {
    /// Newest first.
    entries: Vec<ApprovalAuditEntry>,
    /// The saved ones that cannot be read.
    #[serde(skip)]
    kept: KeptList,
}

impl ApprovalAuditStore {
    pub fn load(storage: &dyn Storage) -> Self {
        let state = load_persisted(storage, NAME);
        let (entries, kept) = list_field(&state, "entries");
        Self { entries, kept }
    }

    fn persist(&self, storage: &dyn Storage) -> io::Result<()> {
        let entries = self.kept.write(&self.entries)?;
        save_persisted(storage, NAME, &json!({ "entries": entries }))
    }

    pub fn entries(&self) -> &[ApprovalAuditEntry] {
        &self.entries
    }

    /// The state changes even when the write fails, as with `persist`.
    pub fn add(&mut self, storage: &dyn Storage, entry: ApprovalAuditEntry) -> io::Result<()> {
        self.entries.insert(0, entry);
        self.entries.truncate(MAX_ENTRIES);
        self.persist(storage)
    }

    pub fn clear(&mut self, storage: &dyn Storage) -> io::Result<()> {
        *self = Self::default();
        forget_unread(storage, NAME)?;
        self.persist(storage)
    }

    /// `recordApprovalAudit`: `now_ms` stands in for `Date.now()` and `random`
    /// for `Math.random()` (a value in `[0, 1)`).
    pub fn record(
        &mut self,
        storage: &dyn Storage,
        input: ApprovalAuditInput,
        now_ms: u64,
        random: f64,
    ) -> io::Result<()> {
        self.add(
            storage,
            ApprovalAuditEntry {
                tool: input.tool,
                target: input.target,
                decision: input.decision,
                auto: input.auto,
                risky: input.risky,
                id: format!("{now_ms}-{}", random_suffix(random)),
                ts: now_ms,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::MemoryStorage;

    fn entry(id: &str) -> ApprovalAuditEntry {
        ApprovalAuditEntry {
            tool: "replay_request".to_owned(),
            target: Some("api.a.test".to_owned()),
            decision: ApprovalDecision::Allow,
            auto: false,
            risky: true,
            id: id.to_owned(),
            ts: 1_700_000_000_000,
        }
    }

    #[test]
    fn starts_with_no_entries() {
        assert!(
            ApprovalAuditStore::load(&MemoryStorage::new())
                .entries()
                .is_empty()
        );
    }

    #[test]
    fn add_puts_newest_entry_first() {
        let storage = MemoryStorage::new();
        let mut store = ApprovalAuditStore::load(&storage);
        store.add(&storage, entry("a")).unwrap();
        store.add(&storage, entry("b")).unwrap();
        let ids: Vec<&str> = store.entries().iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["b", "a"]);
    }

    #[test]
    fn keeps_only_200_entries_dropping_oldest_first() {
        let storage = MemoryStorage::new();
        let mut store = ApprovalAuditStore::load(&storage);
        for i in 0..205 {
            store.add(&storage, entry(&i.to_string())).unwrap();
        }
        assert_eq!(store.entries().len(), 200);
        assert_eq!(store.entries().first().unwrap().id, "204");
        assert_eq!(store.entries().last().unwrap().id, "5");
        assert_eq!(ApprovalAuditStore::load(&storage).entries().len(), 200);
    }

    #[test]
    fn saves_in_persist_format_and_loads_back() {
        let storage = MemoryStorage::new();
        let mut store = ApprovalAuditStore::load(&storage);
        store
            .add(
                &storage,
                ApprovalAuditEntry {
                    target: None,
                    decision: ApprovalDecision::Reject,
                    ..entry("a")
                },
            )
            .unwrap();
        assert_eq!(
            storage.get("rever-browser:approval-audit").as_deref(),
            Some(
                r#"{"state":{"entries":[{"tool":"replay_request","target":null,"decision":"reject","auto":false,"risky":true,"id":"a","ts":1700000000000}]},"version":0}"#
            )
        );
        assert_eq!(ApprovalAuditStore::load(&storage), store);
    }

    #[test]
    fn clear_empties_entries_and_saved_copy() {
        let storage = MemoryStorage::new();
        let mut store = ApprovalAuditStore::load(&storage);
        store.add(&storage, entry("a")).unwrap();
        store.clear(&storage).unwrap();
        assert!(store.entries().is_empty());
        assert_eq!(
            storage.get("rever-browser:approval-audit").as_deref(),
            Some(r#"{"state":{"entries":[]},"version":0}"#)
        );
    }

    #[test]
    fn record_builds_id_from_time_and_random_and_adds_entry() {
        let storage = MemoryStorage::new();
        let mut store = ApprovalAuditStore::load(&storage);
        store
            .record(
                &storage,
                ApprovalAuditInput {
                    tool: "browser_navigate".to_owned(),
                    target: None,
                    decision: ApprovalDecision::Allow,
                    auto: true,
                    risky: false,
                },
                1_700_000_000_000,
                0.123456789,
            )
            .unwrap();
        assert_eq!(
            store.entries(),
            [ApprovalAuditEntry {
                tool: "browser_navigate".to_owned(),
                target: None,
                decision: ApprovalDecision::Allow,
                auto: true,
                risky: false,
                // `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`
                id: "1700000000000-4fzzzx".to_owned(),
                ts: 1_700_000_000_000,
            }]
        );
    }

    #[test]
    fn an_entry_that_cannot_be_read_stays_until_the_trail_is_cleared() {
        let storage = MemoryStorage::new();
        let newer = json!({ "tool": "t", "decision": "ask-again", "id": "new", "ts": 9 });
        let list = json!({ "state": { "entries": [newer] }, "version": 0 });
        storage.set(NAME, &list.to_string()).unwrap();
        let mut store = ApprovalAuditStore::load(&storage);
        store.add(&storage, entry("a")).unwrap();
        let saved = storage.get(NAME).unwrap();
        assert!(saved.contains(&newer.to_string()), "{saved}");
        store.clear(&storage).unwrap();
        let empty = r#"{"state":{"entries":[]},"version":0}"#;
        assert_eq!(storage.get(NAME).as_deref(), Some(empty));
    }

    #[test]
    fn drops_malformed_saved_entries_and_loads_the_rest() {
        let storage = MemoryStorage::new();
        storage
            .set(
                "rever-browser:approval-audit",
                r#"{"state":{"entries":[{"tool":"t","target":null,"decision":"allow","auto":false,"risky":false,"id":"ok","ts":1},{"tool":"t","decision":"maybe","id":"bad"},null,7]},"version":0}"#,
            )
            .unwrap();
        let store = ApprovalAuditStore::load(&storage);
        assert_eq!(store.entries().len(), 1);
        assert_eq!(store.entries()[0].id, "ok");

        storage
            .set(
                "rever-browser:approval-audit",
                r#"{"state":{"entries":"x"},"version":0}"#,
            )
            .unwrap();
        assert!(ApprovalAuditStore::load(&storage).entries().is_empty());
    }
}
