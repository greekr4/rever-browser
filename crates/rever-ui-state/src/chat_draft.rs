//! Port of `src/renderer/src/stores/chat-draft.ts` — text another panel hands
//! to the chat input, taken exactly once.

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChatDraft {
    pending: Option<String>,
}

impl ChatDraft {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn pending(&self) -> Option<&str> {
        self.pending.as_deref()
    }

    pub fn push(&mut self, text: impl Into<String>) {
        self.pending = Some(text.into());
    }

    pub fn consume(&mut self) -> Option<String> {
        self.pending.take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_with_no_pending_draft() {
        let mut draft = ChatDraft::new();
        assert_eq!(draft.pending(), None);
        assert_eq!(draft.consume(), None);
    }

    #[test]
    fn consume_returns_draft_only_once() {
        let mut draft = ChatDraft::new();
        draft.push("explain this request");
        assert_eq!(draft.pending(), Some("explain this request"));
        assert_eq!(draft.consume().as_deref(), Some("explain this request"));
        assert_eq!(draft.consume(), None);
    }

    #[test]
    fn push_again_overwrites_previous_draft() {
        let mut draft = ChatDraft::new();
        draft.push("first");
        draft.push("second");
        assert_eq!(draft.consume().as_deref(), Some("second"));
    }

    #[test]
    fn returns_empty_string_draft_as_a_draft() {
        let mut draft = ChatDraft::new();
        draft.push("");
        assert_eq!(draft.consume().as_deref(), Some(""));
    }
}
