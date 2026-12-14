use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use gpui::{App, Context, Focusable, WeakEntity, Window};
use rever_ui_chat::chat_history_menu::{ChatHistoryMenuProps, HistoryRow};
use rever_ui_chat::model_picker::ModelPickerProps;
use rever_ui_state::chat_history::new_conversation_id;
use rever_ui_state::constants::AcpAgentId;

use serde_json::{Value, json};
use url::Url;

use crate::agent::AgentEvent;

use super::{Browser, now_ms};

/// Where a link in a chat message leads, if it is a page the app can open in a tab.
pub(crate) fn link_target(href: &str) -> Option<Url> {
    Url::parse(href)
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https"))
}

/// The composer's text after another panel hands it a draft: `prev ? prev + '\n' + text : text`
/// in ChatPanel.tsx.
pub(super) fn draft_text(previous: &str, draft: &str) -> String {
    if previous.is_empty() {
        draft.to_owned()
    } else {
        format!("{previous}\n{draft}")
    }
}

pub(crate) struct ChatLine {
    pub from_user: bool,
    pub text: String,
    /// A turn that failed: drawn as an error, not as the agent's Markdown.
    pub failed: bool,
    /// A tool the agent called: `text` is its name. `Some(true)` once it returned.
    pub tool: Option<bool>,
}

/// A message typed while a turn was running, waiting its turn. The queue is sent in
/// order as each turn finishes; "지금 보내기" sends one at once.
#[derive(Clone)]
pub(crate) struct QueuedMessage {
    /// Stable across edits and reorders, so a row keeps its identity.
    pub id: u64,
    pub text: String,
    /// Images attached to the message. Empty for now: the composer has no attach path
    /// yet, so the thumbnail and count only draw once something fills this.
    pub images: Vec<std::path::PathBuf>,
}

/// Append `text` to the queue under a fresh id, and return that id.
pub(super) fn queue_push(queue: &mut Vec<QueuedMessage>, seq: &mut u64, text: String) -> u64 {
    let id = *seq;
    *seq += 1;
    queue.push(QueuedMessage {
        id,
        text,
        images: Vec::new(),
    });
    id
}

/// Remove and return the front message (the next one to auto-send), if any.
pub(super) fn queue_pop_front(queue: &mut Vec<QueuedMessage>) -> Option<QueuedMessage> {
    (!queue.is_empty()).then(|| queue.remove(0))
}

/// Remove and return the message with `id`, leaving the rest in order.
pub(super) fn queue_take(queue: &mut Vec<QueuedMessage>, id: u64) -> Option<QueuedMessage> {
    let at = queue.iter().position(|m| m.id == id)?;
    Some(queue.remove(at))
}

/// Move the dragged message so it sits where `target` is now, keeping the others in
/// order. A no-op when either id is gone or they are the same.
pub(super) fn queue_reorder(queue: &mut [QueuedMessage], dragged: u64, target: u64) {
    if dragged == target {
        return;
    }
    let (Some(from), Some(to)) = (
        queue.iter().position(|m| m.id == dragged),
        queue.iter().position(|m| m.id == target),
    ) else {
        return;
    };
    if from < to {
        queue[from..=to].rotate_left(1);
    } else {
        queue[to..=from].rotate_right(1);
    }
}

/// How much of the reply being written is on screen: chat line `line`, its first
/// `chars` characters out of the `total` seen so far, drawn at `per_second` since `at`.
#[derive(Clone, Copy)]
pub(crate) struct Reveal {
    pub line: usize,
    pub chars: usize,
    pub total: usize,
    pub per_second: f32,
    pub at: Instant,
}

impl Reveal {
    pub fn start(line: usize, now: Instant) -> Self {
        Self {
            line,
            chars: 0,
            total: 0,
            per_second: 60.0,
            at: now,
        }
    }

    pub fn none() -> Self {
        Self::start(usize::MAX, Instant::now())
    }
}

/// The model sends a reply in bursts of a few words; drawing it at a steady pace reads
/// as writing. When more text arrives the pace is set to clear what waits in a quarter
/// second, never under 60 characters a second; the part of a character a frame did not
/// reach carries to the next frame.
pub(crate) fn reveal_step(mut reveal: Reveal, total: usize, now: Instant) -> Reveal {
    if total > reveal.total {
        reveal.per_second = ((total - reveal.chars) as f32 / 0.25).max(60.0);
        reveal.total = total;
    }
    let due = now.saturating_duration_since(reveal.at).as_secs_f32() * reveal.per_second;
    let advanced = (due as usize).min(total.saturating_sub(reveal.chars));
    if advanced > 0 {
        reveal.chars += advanced;
        reveal.at += Duration::from_secs_f32(advanced as f32 / reveal.per_second);
    }
    if reveal.chars >= total {
        // Nothing waits: idle time must not let the next burst jump out at once.
        reveal.at = now;
    }
    reveal
}

/// Whether a scrolled list shows its end: within a few lines of it counts, so a reader
/// who is at the newest line stays there as more arrives. `offset` is zero at the top
/// and negative below it, as GPUI reports it.
pub(crate) fn shows_end(offset: f32, max_offset: f32) -> bool {
    -offset >= max_offset - 40.0
}

/// Whether the activity log should stay pinned to the bottom after a wheel
/// gesture. Any upward scroll (`delta_y > 0`, toward earlier lines) detaches at
/// once, so a fast scan that re-pins every pump cannot swallow a small
/// scroll-up. Scrolling back down re-attaches only once the projected offset
/// reaches the bottom. A zero delta leaves the state unchanged. `offset` and
/// `delta_y` follow GPUI's sign: offset is zero at the top and negative below.
pub(crate) fn stick_after_scroll(
    offset_y: f32,
    max_offset: f32,
    delta_y: f32,
    stick: bool,
) -> bool {
    if delta_y > 0.0 {
        false
    } else if delta_y < 0.0 {
        let projected = (offset_y + delta_y).clamp(-max_offset, 0.0);
        shows_end(projected, max_offset)
    } else {
        stick
    }
}

/// The conversation as the history store keeps it: one message per line, shaped like
/// the Electron app's `UIMessage`s so the store's title (the first user text) works.
/// The empty reply line a turn starts with is not kept.
pub(super) fn lines_to_messages(chat: &[ChatLine]) -> Vec<Value> {
    chat.iter()
        .filter(|line| line.from_user || line.tool.is_some() || !line.text.is_empty())
        .map(|line| {
            let role = if line.from_user { "user" } else { "assistant" };
            let part = match line.tool {
                Some(_) => json!({ "type": "dynamic-tool", "toolName": line.text, "state": "output-available" }),
                None => json!({ "type": "text", "text": line.text }),
            };
            json!({ "role": role, "parts": [part], "failed": line.failed })
        })
        .collect()
}

/// The lines of a saved conversation. A tool that was still running when it was saved
/// reads as finished: nothing is running after a restart.
pub(super) fn messages_to_lines(messages: &[Value]) -> Vec<ChatLine> {
    messages
        .iter()
        .filter_map(|message| {
            let part = message["parts"].get(0)?;
            let tool = part["type"] == "dynamic-tool";
            let text = if tool {
                &part["toolName"]
            } else {
                &part["text"]
            };
            Some(ChatLine {
                from_user: message["role"] == "user",
                text: text.as_str()?.to_owned(),
                failed: message["failed"] == true,
                tool: tool.then_some(true),
            })
        })
        .collect()
}

/// How much of the earlier conversation a new session is told, in characters.
pub(super) const EARLIER_LIMIT: usize = 8_000;

/// What a session that has not seen the conversation is sent: the earlier lines as a
/// transcript, then the new message. A session started after a restart, a reopened
/// conversation or a change of agent would otherwise answer as if nothing was said.
pub(super) fn with_earlier(earlier: &[ChatLine], text: &str) -> String {
    let mut transcript = String::new();
    for line in earlier
        .iter()
        .filter(|line| line.tool.is_none() && !line.failed)
    {
        if line.text.is_empty() {
            continue;
        }
        let who = if line.from_user { "User" } else { "Assistant" };
        transcript.push_str(&format!("{who}: {}\n\n", line.text));
    }
    if transcript.is_empty() {
        return text.to_owned();
    }
    // The newest part is what matters when it does not all fit.
    let skip = transcript.chars().count().saturating_sub(EARLIER_LIMIT);
    let recent: String = transcript.chars().skip(skip).collect();
    format!(
        "[Earlier in this conversation, for context]\n{}[End of the earlier conversation]\n\n{text}",
        recent
    )
}

/// `mcp__rever-traffic__list_requests` is shown as `list_requests`.
fn tool_label(name: &str) -> &str {
    name.rsplit("__").next().unwrap_or(name)
}

/// One event of the agent's turn applied to the conversation. Text grows the reply
/// it belongs to; a tool call is a line of its own, so text after it starts a new reply.
pub(super) fn apply_agent_event(chat: &mut Vec<ChatLine>, event: &AgentEvent) {
    let finish_tools = |chat: &mut Vec<ChatLine>| {
        for line in chat.iter_mut().filter(|line| line.tool == Some(false)) {
            line.tool = Some(true);
        }
    };
    match event {
        AgentEvent::Text(text) => {
            let reply = chat
                .last_mut()
                .filter(|line| !line.from_user && !line.failed && line.tool.is_none());
            match reply {
                Some(line) => line.text.push_str(text),
                None => chat.push(ChatLine {
                    from_user: false,
                    text: text.clone(),
                    failed: false,
                    tool: None,
                }),
            }
        }
        AgentEvent::ToolCall(name, _) => chat.push(ChatLine {
            from_user: false,
            text: tool_label(name).to_owned(),
            failed: false,
            tool: Some(false),
        }),
        AgentEvent::ToolResult(name, _) => {
            let label = tool_label(name);
            let call = chat
                .iter_mut()
                .rev()
                .find(|line| line.tool == Some(false) && line.text == label);
            if let Some(line) = call {
                line.tool = Some(true);
            }
        }
        AgentEvent::Done | AgentEvent::Failed(_) => finish_tools(chat),
        // Shown as a prompt over the window, not as a line of the conversation.
        AgentEvent::Permission(_) | AgentEvent::Usage(_) => {}
    }
}

impl Browser {
    /// The picker's choice: remembered, and used from the next message on. A model of
    /// the same agent goes to the running session, which keeps the conversation;
    /// another agent starts its own session, which has not seen it.
    pub(super) fn choose_model(
        &mut self,
        agent: AcpAgentId,
        model_id: &str,
        name: &str,
        cx: &mut Context<Self>,
    ) {
        let same_agent = self.chat_agent == agent;
        self.chat_agent = agent;
        self.chat_model = Some((model_id.to_owned(), name.to_owned()));
        for (key, value) in [
            (AGENT_STORAGE_KEY, agent.as_str()),
            (MODEL_STORAGE_KEY, model_id),
            (MODEL_NAME_STORAGE_KEY, name),
        ] {
            if let Err(error) = self.stores.storage.set(key, value) {
                eprintln!("rever: {key} was not saved: {error}");
            }
        }
        // A session that cannot take the model is replaced at the next turn.
        let kept = same_agent
            && self
                .agent
                .as_mut()
                .is_none_or(|agent| agent.set_model(model_id).is_ok());
        if !kept {
            self.forget_agent();
        }
        cx.notify();
    }

    /// The first-run pick: the agent the chat talks to from now on.
    pub(crate) fn choose_agent(&mut self, agent: AcpAgentId, cx: &mut Context<Self>) {
        if self.chat_agent != agent {
            self.chat_agent = agent;
            // The other agent's model means nothing to this one.
            self.chat_model = None;
            for key in [MODEL_STORAGE_KEY, MODEL_NAME_STORAGE_KEY] {
                let _ = self.stores.storage.remove(key);
            }
            self.forget_agent();
        }
        if let Err(error) = self.stores.storage.set(AGENT_STORAGE_KEY, agent.as_str()) {
            eprintln!("rever: {AGENT_STORAGE_KEY} was not saved: {error}");
        }
        cx.notify();
    }

    /// Another panel hands text to the chat composer ("Ask about", "Send to chat").
    pub fn push_draft(&mut self, draft: &str, cx: &mut Context<Self>) {
        self.views.composer.update(cx, |input, cx| {
            let text = draft_text(input.text(), draft);
            input.set_text(text, cx);
        });
        // The draft waits in the composer: show it.
        self.request_in_front = false;
        cx.notify();
    }

    /// Hand the finished Red Team report to the chat and surface the composer.
    /// From the spaces grid this first leaves it for the single-space view, and
    /// a folded chat panel is opened, so the draft and the composer are actually
    /// visible instead of landing behind the overlay.
    pub fn send_report_to_chat(
        &mut self,
        draft: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // Enter the space: drop the grid overlay back to the active space.
        if self.spaces_open {
            self.close_spaces(window, cx);
        }
        // Open a folded chat panel, or the draft is hidden.
        if self.chat_collapsed {
            self.toggle_chat(cx);
        }
        self.push_draft(draft, cx);
        self.close_redteam(cx);
        // Activate the composer so the user can send or edit the draft at once.
        self.pending_focus = Some(self.views.composer.focus_handle(cx));
        cx.notify();
    }

    /// A request was picked in a panel: its detail comes to the front of the chat
    /// column, and a folded column opens for it.
    pub fn show_request(&mut self, cx: &mut Context<Self>) {
        self.request_in_front = true;
        if self.chat_collapsed {
            self.toggle_chat(cx);
        } else {
            cx.notify();
        }
    }

    pub fn send_chat(&mut self, text: &str, cx: &mut Context<Self>) {
        let text = text.trim();
        if text.is_empty() {
            return;
        }
        // One turn at a time: while a turn streams, Enter queues the message instead of
        // starting a second turn. It flushes in order as each turn ends.
        if self.agent_busy {
            queue_push(
                &mut self.chat_queue,
                &mut self.chat_queue_seq,
                text.to_owned(),
            );
            self.views
                .composer
                .update(cx, |input, cx| input.set_text("", cx));
            cx.notify();
            return;
        }
        self.chat.push(ChatLine {
            from_user: true,
            text: text.to_owned(),
            failed: false,
            tool: None,
        });
        self.views
            .composer
            .update(cx, |input, cx| input.set_text("", cx));
        // Sending is a move to the newest line, wherever the reader was.
        self.chat_scroll.scroll_to_bottom();
        // A session that has not seen the conversation gets it with the message.
        let earlier = &self.chat[..self.chat.len() - 1];
        let prompt = match self.agent {
            Some(_) => text.to_owned(),
            None => with_earlier(earlier, text),
        };
        if let Err(error) = self.start_turn(&prompt) {
            self.forget_agent();
            self.turn_failed(&error);
        }
        self.save_conversation();
        cx.notify();
    }

    /// Send the queued message with `id` right now, even while a turn streams. The
    /// running turn is stopped first (its session's history is replayed into the next
    /// one), so this is an interrupt-and-inject, not a second concurrent turn.
    pub(crate) fn send_queued_now(&mut self, id: u64, cx: &mut Context<Self>) {
        let Some(message) = queue_take(&mut self.chat_queue, id) else {
            return;
        };
        if self.editing_queue_id == Some(id) {
            self.editing_queue_id = None;
        }
        if self.agent_busy {
            self.stop_chat(cx);
        }
        self.send_chat(&message.text, cx);
    }

    /// Flush the front queued message as the next turn, once the running one has ended.
    pub(super) fn send_next_queued(&mut self, cx: &mut Context<Self>) {
        if self.agent_busy {
            return;
        }
        if let Some(message) = queue_pop_front(&mut self.chat_queue) {
            if self.editing_queue_id == Some(message.id) {
                self.editing_queue_id = None;
            }
            self.send_chat(&message.text, cx);
        }
    }

    /// Drop the queued message with `id`; the rest keep their order.
    pub(crate) fn remove_queued(&mut self, id: u64, cx: &mut Context<Self>) {
        if queue_take(&mut self.chat_queue, id).is_some() {
            if self.editing_queue_id == Some(id) {
                self.editing_queue_id = None;
            }
            cx.notify();
        }
    }

    /// Open the queued row `id` for editing, seeding the shared editor with its text.
    pub(crate) fn start_queue_edit(&mut self, id: u64, cx: &mut Context<Self>) {
        let Some(text) = self
            .chat_queue
            .iter()
            .find(|m| m.id == id)
            .map(|m| m.text.clone())
        else {
            return;
        };
        self.editing_queue_id = Some(id);
        self.views
            .queue_editor
            .update(cx, |input, cx| input.set_text(text, cx));
        cx.notify();
    }

    /// Write the editor's text back into the row being edited and close the editor.
    pub(crate) fn commit_queue_edit(&mut self, cx: &mut Context<Self>) {
        let Some(id) = self.editing_queue_id.take() else {
            return;
        };
        let text = self.views.queue_editor.read(cx).text().trim().to_owned();
        if let Some(message) = self.chat_queue.iter_mut().find(|m| m.id == id) {
            if text.is_empty() {
                // An edit cleared to nothing removes the row, as it does in the composer.
                queue_take(&mut self.chat_queue, id);
            } else {
                message.text = text;
            }
        }
        cx.notify();
    }

    /// Move the dragged queued row so it lands where `target` sits now.
    pub(crate) fn reorder_queue(&mut self, dragged: u64, target: u64, cx: &mut Context<Self>) {
        queue_reorder(&mut self.chat_queue, dragged, target);
        cx.notify();
    }

    /// Write the conversation on screen to the history store.
    pub(super) fn save_conversation(&mut self) {
        // A self-check run is the port harness's, not a conversation to keep.
        if self.self_check.is_some() {
            return;
        }
        let messages = lines_to_messages(&self.chat);
        let saved = self.chat_history.save(
            self.stores.storage.as_ref(),
            &self.conversation_id,
            self.chat_agent,
            messages,
            now_ms(),
        );
        if let Err(error) = saved {
            eprintln!("rever: the conversation was not saved: {error}");
        }
    }

    /// Start an empty conversation; the one on screen stays in the history.
    pub fn new_conversation(&mut self, cx: &mut Context<Self>) {
        if self.agent_busy {
            return;
        }
        self.chat.clear();
        self.chat_queue.clear();
        self.editing_queue_id = None;
        self.forget_agent();
        self.conversation_id = fresh_conversation_id();
        cx.notify();
    }

    /// Show a saved conversation. Its agent session is gone, so the next message
    /// starts one and tells it what was said (`with_earlier`).
    pub(super) fn open_conversation(&mut self, id: &str, cx: &mut Context<Self>) {
        if self.agent_busy {
            return;
        }
        let Some(saved) = self
            .chat_history
            .conversations()
            .iter()
            .find(|c| c.id == id)
        else {
            return;
        };
        self.chat = messages_to_lines(&saved.messages);
        self.chat_queue.clear();
        self.editing_queue_id = None;
        self.conversation_id = saved.id.clone();
        self.forget_agent();
        self.chat_scroll.scroll_to_bottom();
        cx.notify();
    }

    pub(super) fn remove_conversation(&mut self, id: &str, cx: &mut Context<Self>) {
        if let Err(error) = self.chat_history.remove(self.stores.storage.as_ref(), id) {
            eprintln!("rever: the conversation was not removed: {error}");
        }
        // Removing the one on screen leaves an empty conversation.
        if id == self.conversation_id && !self.agent_busy {
            self.new_conversation(cx);
        }
        cx.notify();
    }

    /// The name of the agent the conversation runs on, for the chat panel's tab.
    pub fn chat_agent_name(&self) -> &'static str {
        let agent = rever_ui_state::constants::ACP_AGENTS
            .iter()
            .find(|agent| agent.id == self.chat_agent);
        agent.map_or("Chat", |agent| agent.name)
    }

    /// Fold the chat panel away, or bring it back at its own width.
    pub fn toggle_chat(&mut self, cx: &mut Context<Self>) {
        self.chat_collapsed = !self.chat_collapsed;
        self.chat_fold.user_toggled(self.chat_collapsed);
        self.chat_expanded = false;
        self.chat_slide = Some((Instant::now(), self.chat_drawn));
        // A folded panel is drawn with no width and loses its place in the
        // conversation: it opens on the newest line, not on the first.
        if !self.chat_collapsed {
            self.chat_scroll.scroll_to_bottom();
        }
        let storage = self.stores.storage.as_ref();
        if let Err(error) = self
            .chat_collapsed_store
            .set_collapsed(storage, self.chat_collapsed)
        {
            eprintln!("rever: the chat panel's state was not saved: {error}");
        }
        cx.notify();
    }

    /// Fold or open the chat panel for the scan view. Not saved: the user's own
    /// choice is what the next start opens with.
    pub(super) fn set_chat_folded(&mut self, collapsed: bool) {
        self.chat_collapsed = collapsed;
        self.chat_expanded = false;
        self.chat_slide = Some((Instant::now(), self.chat_drawn));
        if !collapsed {
            self.chat_scroll.scroll_to_bottom();
        }
    }

    /// Let the chat panel cover the page, or give the page its room back.
    pub fn toggle_chat_expanded(&mut self, cx: &mut Context<Self>) {
        self.chat_expanded = !self.chat_expanded;
        self.chat_slide = Some((Instant::now(), self.chat_drawn));
        if std::mem::take(&mut self.chat_collapsed) {
            self.chat_fold.user_toggled(false);
            let _ = self
                .chat_collapsed_store
                .set_collapsed(self.stores.storage.as_ref(), false);
            self.chat_scroll.scroll_to_bottom();
        }
        cx.notify();
    }

    /// Resize the chat panel while its left edge is dragged (dragging left, so a
    /// smaller x, makes it wider). The window's width limits it when it is drawn.
    pub fn on_chat_drag(&mut self, x: f32, cx: &mut Context<Self>) {
        if let Some((start_x, start_width)) = self.chat_drag {
            self.chat_width = (start_width + (start_x - x)).max(crate::shell::CHAT_MIN_WIDTH);
            cx.notify();
        }
    }
}

/// The agents whose own CLIs report a model list, by the catalog's ids.
pub(super) const LIVE_MODEL_AGENTS: [&str; 2] = ["claude-code", "codex"];
pub(crate) const AGENT_STORAGE_KEY: &str = "rever.chat.agent";
pub(super) const MODEL_STORAGE_KEY: &str = "rever.chat.model";
pub(super) const MODEL_NAME_STORAGE_KEY: &str = "rever.chat.modelName";

/// An id for a conversation that starts now.
pub(super) fn fresh_conversation_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.subsec_nanos());
    // The id's random part only tells apart conversations started in one millisecond.
    new_conversation_id(now_ms(), f64::from(nanos) / 1e9)
}

pub(super) fn history_props(browser: &WeakEntity<Browser>, cx: &App) -> ChatHistoryMenuProps {
    browser
        .read_with(cx, |this, _| ChatHistoryMenuProps {
            conversations: this
                .chat_history
                .conversations()
                .iter()
                .map(HistoryRow::from)
                .collect(),
            current_id: Some(this.conversation_id.clone()),
            // A conversation is not swapped out under a running turn.
            disabled: this.agent_busy,
            column: None,
        })
        .unwrap_or_default()
}

/// The chosen entry of an agent's model list, and what the chip reads for it.
pub(super) fn model_names(
    this: &Browser,
    agent: AcpAgentId,
    chosen: Option<&(String, String)>,
) -> (Option<String>, Option<String>) {
    let chosen = chosen.map(|(_, name)| name.clone());
    let models = this.model_store.borrow().agent_models(agent);
    let chip = rever_ui_chat::model_picker::chip_model_name(chosen.as_deref(), &models);
    (chosen, chip)
}

pub(super) fn picker_props(browser: &WeakEntity<Browser>, cx: &App) -> ModelPickerProps {
    let (agent_id, (model_name, chip_name), busy) = browser
        .read_with(cx, |this, _| {
            let names = model_names(this, this.chat_agent, this.chat_model.as_ref());
            (this.chat_agent, names, this.agent_busy)
        })
        .unwrap_or((AcpAgentId::ClaudeCode, (None, None), false));
    ModelPickerProps {
        agent_id,
        model_name,
        chip_name,
        // One turn at a time: the model changes between turns.
        disabled: busy,
        new_tab: false,
        column: None,
    }
}
