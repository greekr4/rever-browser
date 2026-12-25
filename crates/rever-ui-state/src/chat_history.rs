//! Port of `src/renderer/src/stores/chat-history.ts` — saved chat
//! conversations, newest first.

use std::io;

use rever_core::kept_list::KeptList;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::constants::AcpAgentId;
use crate::storage::{Storage, forget_unread, list_field, load_persisted, save_persisted};
use crate::{js_trim, random_suffix, to_base36, utf16_cut};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatConversation {
    pub id: String,
    pub agent_id: AcpAgentId,
    /// The chat's `UIMessage` objects, kept as the JSON they arrive in so a
    /// round trip through storage loses no part type or field.
    pub messages: Vec<Value>,
    pub title: String,
    pub created_at: u64,
    pub updated_at: u64,
}

// Bundle-heavy tool outputs live in messages, so cap the count to keep the
// serialized store small (the browser version had a ~5MB storage quota).
const MAX_CONVERSATIONS: usize = 30;

const TITLE_MAX_UNITS: usize = 60;

const NAME: &str = "rev:chat-history";

/// `now_ms` stands in for `Date.now()` and `random` for `Math.random()` (a
/// value in `[0, 1)`).
pub fn new_conversation_id(now_ms: u64, random: f64) -> String {
    format!("c{}{}", to_base36(now_ms), random_suffix(random))
}

fn text_of<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

// The first user message's text parts, cut to 60 UTF-16 units.
fn derive_title(messages: &[Value]) -> String {
    let text = messages
        .iter()
        .find(|m| text_of(m, "role") == Some("user"))
        .and_then(|m| m.get("parts"))
        .and_then(Value::as_array)
        .map(|parts| {
            parts
                .iter()
                .filter(|p| text_of(p, "type") == Some("text"))
                .map(|p| text_of(p, "text").unwrap_or(""))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    let text = js_trim(&text);
    if text.is_empty() {
        return "New conversation".to_owned();
    }
    match utf16_cut(text, TITLE_MAX_UNITS) {
        Some(head) => format!("{head}…"),
        None => text.to_owned(),
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ChatHistory {
    conversations: Vec<ChatConversation>,
    /// The saved ones that cannot be read, of an agent only a newer version has.
    #[serde(skip)]
    kept: KeptList,
}

impl ChatHistory {
    pub fn load(storage: &dyn Storage) -> Self {
        let state = load_persisted(storage, NAME);
        let (conversations, kept) = list_field(&state, "conversations");
        Self {
            conversations,
            kept,
        }
    }

    fn persist(&self, storage: &dyn Storage) -> io::Result<()> {
        if self.kept.is_empty() {
            return save_persisted(storage, NAME, self);
        }
        let conversations = self.kept.write(&self.conversations)?;
        save_persisted(storage, NAME, &json!({ "conversations": conversations }))
    }

    pub fn conversations(&self) -> &[ChatConversation] {
        &self.conversations
    }

    /// Insert or update a conversation, keeping the list newest-first.
    /// `now_ms` stands in for `Date.now()`. The state changes even when the
    /// write fails, as with `persist`.
    pub fn save(
        &mut self,
        storage: &dyn Storage,
        id: &str,
        agent_id: AcpAgentId,
        messages: Vec<Value>,
        now_ms: u64,
    ) -> io::Result<()> {
        // An empty conversation is not kept, but `persist` still wrote the
        // unchanged state on that call, so this does too.
        if !messages.is_empty() {
            let existing = self.conversations.iter().position(|c| c.id == id);
            let created_at = existing
                .and_then(|at| self.conversations.get(at))
                .map_or(now_ms, |c| c.created_at);
            self.conversations.retain(|c| c.id != id);
            self.conversations.insert(
                0,
                ChatConversation {
                    id: id.to_owned(),
                    agent_id,
                    title: derive_title(&messages),
                    messages,
                    created_at,
                    updated_at: now_ms,
                },
            );
            self.conversations.truncate(MAX_CONVERSATIONS);
        }
        self.persist(storage)
    }

    pub fn remove(&mut self, storage: &dyn Storage, id: &str) -> io::Result<()> {
        self.conversations.retain(|c| c.id != id);
        self.persist(storage)
    }

    pub fn clear(&mut self, storage: &dyn Storage) -> io::Result<()> {
        *self = Self::default();
        forget_unread(storage, NAME)?;
        self.persist(storage)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::storage::MemoryStorage;

    fn user(text: &str) -> Value {
        json!({ "id": "m1", "role": "user", "parts": [{ "type": "text", "text": text }] })
    }

    fn titled(messages: Vec<Value>) -> String {
        let storage = MemoryStorage::new();
        let mut history = ChatHistory::load(&storage);
        history
            .save(&storage, "c1", AcpAgentId::ClaudeCode, messages, 1)
            .unwrap();
        history.conversations()[0].title.clone()
    }

    fn ids(history: &ChatHistory) -> Vec<&str> {
        history
            .conversations()
            .iter()
            .map(|c| c.id.as_str())
            .collect()
    }

    #[test]
    fn conversation_id_is_c_base36_time_and_six_random_digits() {
        // `c${(1700000000000).toString(36)}${(0.123456789).toString(36).slice(2, 8)}`
        assert_eq!(
            new_conversation_id(1_700_000_000_000, 0.123456789),
            "cloyw3v284fzzzx"
        );
        // A random value with few base-36 digits gives a shorter id.
        assert_eq!(new_conversation_id(0, 0.5), "c0i");
    }

    #[test]
    fn puts_new_conversation_first_and_saves_in_persist_format() {
        let storage = MemoryStorage::new();
        let mut history = ChatHistory::load(&storage);
        history
            .save(
                &storage,
                "c1",
                AcpAgentId::ClaudeCode,
                vec![user("hello")],
                100,
            )
            .unwrap();
        history
            .save(&storage, "c2", AcpAgentId::Codex, vec![user("second")], 200)
            .unwrap();
        assert_eq!(ids(&history), ["c2", "c1"]);
        assert_eq!(
            history.conversations()[1],
            ChatConversation {
                id: "c1".to_owned(),
                agent_id: AcpAgentId::ClaudeCode,
                messages: vec![user("hello")],
                title: "hello".to_owned(),
                created_at: 100,
                updated_at: 100,
            }
        );
        assert_eq!(ChatHistory::load(&storage), history);

        let stored: Value =
            serde_json::from_str(&storage.get("rev:chat-history").unwrap()).unwrap();
        assert_eq!(stored["version"], 0);
        assert_eq!(
            stored["state"]["conversations"][1],
            json!({
                "id": "c1",
                "agentId": "claude-code",
                "messages": [{ "id": "m1", "role": "user", "parts": [{ "type": "text", "text": "hello" }] }],
                "title": "hello",
                "createdAt": 100,
                "updatedAt": 100
            })
        );
    }

    #[test]
    fn resaving_same_id_moves_it_first_and_keeps_creation_time() {
        let storage = MemoryStorage::new();
        let mut history = ChatHistory::load(&storage);
        history
            .save(
                &storage,
                "c1",
                AcpAgentId::ClaudeCode,
                vec![user("first")],
                100,
            )
            .unwrap();
        history
            .save(
                &storage,
                "c2",
                AcpAgentId::ClaudeCode,
                vec![user("other")],
                200,
            )
            .unwrap();
        history
            .save(
                &storage,
                "c1",
                AcpAgentId::Codex,
                vec![user("first"), json!({ "role": "assistant", "parts": [] })],
                300,
            )
            .unwrap();
        assert_eq!(ids(&history), ["c1", "c2"]);
        let c1 = &history.conversations()[0];
        assert_eq!((c1.created_at, c1.updated_at), (100, 300));
        assert_eq!(c1.agent_id, AcpAgentId::Codex);
        assert_eq!(c1.messages.len(), 2);
    }

    #[test]
    fn does_not_save_conversation_without_messages() {
        let storage = MemoryStorage::new();
        let mut history = ChatHistory::load(&storage);
        history
            .save(
                &storage,
                "c1",
                AcpAgentId::ClaudeCode,
                vec![user("keep")],
                100,
            )
            .unwrap();
        history
            .save(&storage, "c1", AcpAgentId::ClaudeCode, vec![], 200)
            .unwrap();
        history
            .save(&storage, "c2", AcpAgentId::ClaudeCode, vec![], 200)
            .unwrap();
        assert_eq!(ids(&history), ["c1"]);
        assert_eq!(history.conversations()[0].updated_at, 100);

        // The unchanged state is still written, as `persist` did on every set.
        let fresh = MemoryStorage::new();
        ChatHistory::load(&fresh)
            .save(&fresh, "c1", AcpAgentId::ClaudeCode, vec![], 1)
            .unwrap();
        assert_eq!(
            fresh.get("rev:chat-history").as_deref(),
            Some(r#"{"state":{"conversations":[]},"version":0}"#)
        );
    }

    #[test]
    fn keeps_only_30_conversations_dropping_oldest() {
        let storage = MemoryStorage::new();
        let mut history = ChatHistory::load(&storage);
        for i in 0..32u64 {
            history
                .save(
                    &storage,
                    &format!("c{i}"),
                    AcpAgentId::ClaudeCode,
                    vec![user("x")],
                    i,
                )
                .unwrap();
        }
        assert_eq!(history.conversations().len(), 30);
        assert_eq!(history.conversations().first().unwrap().id, "c31");
        assert_eq!(history.conversations().last().unwrap().id, "c2");
        // Re-saving a kept conversation reorders without dropping another one.
        history
            .save(&storage, "c2", AcpAgentId::ClaudeCode, vec![user("x")], 99)
            .unwrap();
        assert_eq!(history.conversations().len(), 30);
        assert_eq!(history.conversations().last().unwrap().id, "c3");
    }

    #[test]
    fn remove_and_clear_also_apply_to_saved_copy() {
        let storage = MemoryStorage::new();
        let mut history = ChatHistory::load(&storage);
        for id in ["c1", "c2", "c3"] {
            history
                .save(&storage, id, AcpAgentId::ClaudeCode, vec![user("x")], 1)
                .unwrap();
        }
        history.remove(&storage, "c2").unwrap();
        history.remove(&storage, "missing").unwrap();
        assert_eq!(ids(&history), ["c3", "c1"]);
        assert_eq!(ids(&ChatHistory::load(&storage)), ["c3", "c1"]);
        history.clear(&storage).unwrap();
        assert_eq!(
            storage.get("rev:chat-history").as_deref(),
            Some(r#"{"state":{"conversations":[]},"version":0}"#)
        );
    }

    #[test]
    fn title_joins_text_parts_of_first_user_message_with_spaces() {
        let messages = vec![
            json!({ "role": "assistant", "parts": [{ "type": "text", "text": "ignored" }] }),
            json!({ "role": "user", "parts": [
                { "type": "text", "text": "  find the" },
                { "type": "file", "url": "x" },
                { "type": "text", "text": "login API  " }
            ] }),
            user("later message"),
        ];
        assert_eq!(titled(messages), "find the login API");
    }

    #[test]
    fn text_part_without_text_joins_as_empty_string() {
        // Array.prototype.join writes undefined and null as "", so the
        // separator stays: ["a", undefined, "b"].join(" ") === "a  b".
        let messages = vec![json!({ "role": "user", "parts": [
            { "type": "text", "text": "a" },
            { "type": "text" },
            { "type": "text", "text": null },
            { "type": "text", "text": "b" }
        ] })];
        assert_eq!(titled(messages), "a   b");
        // Only the first user message counts, and the role is case-sensitive.
        assert_eq!(
            titled(vec![
                json!({ "role": "USER", "parts": [{ "type": "text", "text": "x" }] })
            ]),
            "New conversation"
        );
    }

    #[test]
    fn title_is_new_conversation_without_user_text() {
        for messages in [
            vec![json!({ "role": "assistant", "parts": [{ "type": "text", "text": "hi" }] })],
            vec![json!({ "role": "user", "parts": [] })],
            vec![json!({ "role": "user", "parts": [{ "type": "file", "url": "x" }] })],
            vec![user(" \n\t\u{FEFF} ")],
            // Malformed messages must not panic.
            vec![json!({ "role": "user" })],
            vec![json!({ "role": "user", "parts": "text" })],
            vec![json!(null), json!("user"), json!(5)],
        ] {
            assert_eq!(titled(messages.clone()), "New conversation", "{messages:?}");
        }
    }

    #[test]
    fn title_over_60_utf16_units_is_cut_with_ellipsis() {
        let sixty = "a".repeat(60);
        assert_eq!(titled(vec![user(&sixty)]), sixty);
        assert_eq!(titled(vec![user(&"a".repeat(61))]), format!("{sixty}…"));
        // Hangul is one UTF-16 unit per syllable, three bytes in UTF-8.
        let hangul = "가".repeat(61);
        assert_eq!(titled(vec![user(&hangul)]), format!("{}…", "가".repeat(60)));
        // An emoji is two units: 30 fit exactly, a 31st makes it too long.
        assert_eq!(titled(vec![user(&"😀".repeat(30))]), "😀".repeat(30));
        assert_eq!(
            titled(vec![user(&"😀".repeat(31))]),
            format!("{}…", "😀".repeat(30))
        );
    }

    #[test]
    fn drops_malformed_saved_conversations_and_loads_the_rest() {
        let storage = MemoryStorage::new();
        storage
            .set(
                "rev:chat-history",
                r#"{"state":{"conversations":[{"id":"ok","agentId":"grok","messages":[],"title":"t","createdAt":1,"updatedAt":2},{"id":"bad","agentId":"gemini","messages":[],"title":"t","createdAt":1,"updatedAt":2},{"id":"no-fields"},null]},"version":0}"#,
            )
            .unwrap();
        let history = ChatHistory::load(&storage);
        assert_eq!(ids(&history), ["ok"]);
        assert_eq!(history.conversations()[0].agent_id, AcpAgentId::Grok);

        storage.set("rev:chat-history", "{broken").unwrap();
        assert!(ChatHistory::load(&storage).conversations().is_empty());
    }

    #[test]
    fn a_conversation_that_cannot_be_read_stays_until_the_chats_are_cleared() {
        let storage = MemoryStorage::new();
        let mut newer = json!({
            "id": "g", "agentId": "gemini", "messages": [{ "role": "user", "parts": [] }],
            "title": "t", "createdAt": 1, "updatedAt": 2
        });
        let list = json!({ "state": { "conversations": [newer] }, "version": 0 });
        storage.set(NAME, &list.to_string()).unwrap();
        let mut history = ChatHistory::load(&storage);
        let message = json!({ "role": "user", "parts": [{ "type": "text", "text": "hi" }] });
        history
            .save(&storage, "c1", AcpAgentId::Grok, vec![message], 5)
            .unwrap();
        history.remove(&storage, "c1").unwrap();
        assert_eq!(storage.get(NAME), Some(list.to_string()));

        // The user wants the chats gone: also one of a list that did not read at all.
        storage.set(NAME, "{broken").unwrap();
        let mut history = ChatHistory::load(&storage);
        assert!(storage.get("rev:chat-history.unread-1").is_some());
        history.clear(&storage).unwrap();
        assert_eq!(storage.get("rev:chat-history.unread-1"), None);
        newer["id"] = json!("h");
        let list = json!({ "state": { "conversations": [newer] }, "version": 0 });
        storage.set(NAME, &list.to_string()).unwrap();
        ChatHistory::load(&storage).clear(&storage).unwrap();
        let empty = r#"{"state":{"conversations":[]},"version":0}"#;
        assert_eq!(storage.get(NAME).as_deref(), Some(empty));
    }
}
