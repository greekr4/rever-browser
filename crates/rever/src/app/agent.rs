use std::time::{Duration, Instant};

use gpui::Context;
use rever_chat_core::acp_permission::{ACP_PERMISSION_TIMEOUT_MS, ApproveOptions};
use rever_chat_core::format_error::inaccessible_model;
use rever_chat_core::red_team_mode::RedTeamMode;
use rever_ui_chat::permission_prompt::PermissionPromptEvent;
use rever_ui_state::constants::AcpAgentId;

use crate::agent::AgentEvent;
use crate::chat_agents;

use super::chat::{
    ChatLine, MODEL_NAME_STORAGE_KEY, MODEL_STORAGE_KEY, Reveal, apply_agent_event, shows_end,
};
use super::space::SpaceId;
use super::{Browser, Tab, agent_on_tab, data_dir, scan_worker_owns};

impl Browser {
    /// Whether an agent is at work in `tab`: the badge on its tab and its space.
    pub(crate) fn agent_on(&self, tab: &Tab) -> bool {
        let turn = self.turn_started.filter(|_| self.agent_busy);
        let slot = self
            .scan_slot_ids
            .iter()
            .find_map(|(&slot, &id)| (id == tab.id).then_some(slot));
        let worker = self.scan.as_ref().is_some_and(|scan| {
            scan_worker_owns(
                tab,
                scan.worker_on(&tab.url),
                slot.is_some_and(|slot| scan.drives_slot(slot)),
            )
        });
        agent_on_tab(tab.agent_acted, turn, worker, Instant::now())
    }

    /// Stop the chat agent at work in a space's tabs. A scan's tabs are in no space
    /// the grid shows: the Scan tab stops a scan. A client outside the app (the CLI)
    /// cannot be stopped from here; its mark goes.
    pub fn stop_agent_in(&mut self, space: SpaceId, cx: &mut Context<Self>) {
        let mut chat = false;
        for index in 0..self.tabs.len() {
            if self.tabs[index].space != space || !self.agent_on(&self.tabs[index]) {
                continue;
            }
            chat = true;
            self.tabs[index].agent_acted = None;
        }
        if chat {
            self.stop_chat(cx);
        }
        cx.notify();
    }

    /// Repaint once a second while a tab carries the agent's mark, so the mark
    /// goes when the agent has left.
    pub(super) fn watch_agent_marks(&mut self, cx: &mut Context<Self>) {
        if self.agent_marks_watched {
            return;
        }
        self.agent_marks_watched = true;
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(1)).await;
                let marked = this.update(cx, |this, cx| {
                    cx.notify();
                    this.agent_marks_watched = this.tabs.iter().any(|tab| this.agent_on(tab));
                    this.agent_marks_watched
                });
                if !matches!(marked, Ok(true)) {
                    // The agent left: the tabs it drove behind the shown one stop painting.
                    let _ = this.update(cx, |this, _| this.update_painting());
                    break;
                }
            }
        })
        .detach();
    }

    pub(super) fn turn_failed(&mut self, error: &str) {
        self.chat.push(ChatLine {
            from_user: false,
            text: format!("⚠ {}: {error}", self.lang.t("chat.turnFailed")),
            failed: true,
            tool: None,
        });
    }

    /// A codex model the account cannot run: drop it from the picker and forget it as the
    /// chosen model so the next turn opens a session on the account's default, then say so
    /// in the chat instead of showing the raw error.
    fn drop_inaccessible_model(&mut self, model_id: &str) {
        if !model_id.is_empty() {
            self.model_store
                .borrow_mut()
                .mark_unavailable(AcpAgentId::Codex, model_id);
        }
        self.chat_model = None;
        for key in [MODEL_STORAGE_KEY, MODEL_NAME_STORAGE_KEY] {
            let _ = self.stores.storage.remove(key);
        }
        self.chat.push(ChatLine {
            from_user: false,
            text: "⚠ 이 모델은 현재 계정에서 쓸 수 없습니다. 계정 기본 모델로 전환합니다."
                .to_owned(),
            failed: true,
            tool: None,
        });
    }

    /// Start the CLI if needed and hand it the prompt.
    pub(super) fn start_turn(&mut self, text: &str) -> Result<(), String> {
        self.start_agent_turn(text)?;
        // The empty assistant line the streamed reply fills in.
        self.chat.push(ChatLine {
            from_user: false,
            text: String::new(),
            failed: false,
            tool: None,
        });
        Ok(())
    }

    /// Spawn the agent if needed and send `text` as a turn, without touching the
    /// chat log — the Red Team dialog uses this so the scan streams into itself.
    fn start_agent_turn(&mut self, text: &str) -> Result<(), String> {
        if self.redteam_running {
            return Err("a red-team scan is running — stop it first".to_owned());
        }
        if self.agent.is_none() {
            // The same sandbox folder the Electron app gives its agents.
            let scratch = data_dir().join("agent-scratch");
            let wake = self.wake.clone();
            let control = self
                .control
                .as_ref()
                .map(|control| (control.url.as_str(), control.token.as_str()));
            let model = self.chat_model.as_ref().map(|(id, _)| id.as_str());
            let profile = self
                .control
                .as_ref()
                .map(|control| control.tool_profile().clone());
            let wake = move || {
                let _ = wake.unbounded_send(());
            };
            let mut agent =
                chat_agents::spawn_agent(self.chat_agent, model, &scratch, control, profile, wake)?;
            agent.set_auto_approve(self.permissions.borrow().acp_auto_approve());
            self.agent = Some(agent);
        }
        let agent = self.agent.as_mut().ok_or("no agent session")?;
        agent.send(text)?;
        self.agent_busy = true;
        self.turn_started = Some(Instant::now());
        self.chat_reveal.set(Reveal::none());
        Ok(())
    }

    /// Apply what the agent said since the last pump.
    /// The user's answer to the tool call the prompt shows.
    pub(super) fn answer_permission(
        &mut self,
        event: &PermissionPromptEvent,
        cx: &mut Context<Self>,
    ) {
        let grant = |grant_session: &bool| ApproveOptions {
            grant_session: *grant_session,
        };
        let mut store = self.permissions.borrow_mut();
        match event {
            PermissionPromptEvent::Respond {
                option_id,
                grant_session,
            } => store.respond_to_permission(option_id, grant(grant_session)),
            PermissionPromptEvent::Approve { grant_session } => {
                store.approve_current_permission(grant(grant_session))
            }
            PermissionPromptEvent::Reject => store.reject_current_permission(),
        }
        drop(store);
        self.permission_prompt.update(cx, |_, cx| cx.notify());
    }

    /// Stop the turn in progress. The agent's session ends with it; the next message
    /// starts a new one, which is handed the conversation so far.
    pub fn stop_chat(&mut self, cx: &mut Context<Self>) {
        if !self.agent_busy {
            return;
        }
        self.forget_agent();
        self.agent_busy = false;
        // Closes the tool rows still shown as running.
        apply_agent_event(&mut self.chat, &AgentEvent::Done);
        self.save_conversation();
        cx.notify();
    }

    /// The composer's chip: with auto-approve off, every tool call asks.
    pub fn toggle_auto_approve(&mut self, cx: &mut Context<Self>) {
        let mut store = self.permissions.borrow_mut();
        let on = !store.acp_auto_approve();
        store.set_acp_auto_approve(on);
        drop(store);
        if let Some(agent) = &mut self.agent {
            agent.set_auto_approve(on);
        }
        cx.notify();
    }

    /// End the agent's session: what it still waited to be allowed is refused, and what
    /// the user allowed for the session ends with it.
    pub(super) fn forget_agent(&mut self) {
        self.agent = None;
        self.permissions.borrow_mut().end_session();
    }

    pub(super) fn pump_agent(&mut self, cx: &mut Context<Self>) {
        let Some(agent) = self.agent.as_mut() else {
            return;
        };
        // The lock: new lines pull the conversation down only for a reader who is at its
        // end. Someone who scrolled up to read keeps their place.
        let follow = shows_end(
            self.chat_scroll.offset().y.into(),
            self.chat_scroll.max_offset().y.into(),
        );
        let mut turn_ended = false;
        for event in agent.drain() {
            // A scan streams into its own dialog, not into the conversation.
            if !self.redteam_running {
                apply_agent_event(&mut self.chat, &event);
                if follow {
                    self.chat_scroll.scroll_to_bottom();
                }
            }
            match event {
                AgentEvent::Text(_)
                | AgentEvent::ToolCall(..)
                | AgentEvent::ToolResult(..)
                | AgentEvent::Usage(_)
                | AgentEvent::Refusal(_)
                | AgentEvent::Model(_) => {}
                AgentEvent::Permission(ask) => {
                    let waiting = self.permissions.borrow_mut().request_permission_from_user(
                        ask.request,
                        &RedTeamMode::new(),
                        ask.answer,
                    );
                    self.permission_prompt.update(cx, |_, cx| cx.notify());
                    // Unanswered for a minute, it is refused: the agent is not left hanging.
                    if let Some(id) = waiting {
                        if self.chat_fold.ask(self.chat_collapsed) {
                            self.set_chat_folded(false);
                        }
                        cx.spawn(async move |this, cx| {
                            let wait = Duration::from_millis(ACP_PERMISSION_TIMEOUT_MS);
                            cx.background_executor().timer(wait).await;
                            let _ = this.update(cx, |this, cx| {
                                this.permissions.borrow_mut().expire(id);
                                this.permission_prompt.update(cx, |_, cx| cx.notify());
                            });
                        })
                        .detach();
                    }
                }
                AgentEvent::Done => {
                    self.agent_busy = false;
                    turn_ended = true;
                }
                AgentEvent::Failed(error) => {
                    // A failure outside a turn (the CLI exiting after a finished one) is not shown.
                    if self.agent_busy {
                        if self.chat_agent == AcpAgentId::Codex
                            && let Some(model) = inaccessible_model(&error)
                        {
                            self.drop_inaccessible_model(&model);
                        } else {
                            self.turn_failed(&error);
                        }
                        turn_ended = true;
                    }
                    self.agent_busy = false;
                    self.forget_agent();
                    break;
                }
            }
        }
        // The reply is kept once it is whole, not at every streamed piece.
        if turn_ended && !self.redteam_running {
            self.save_conversation();
            // The turn that just ended frees the agent: send the next queued message, if
            // any. One at a time — its own Done pumps the one after it.
            self.send_next_queued(cx);
        }
    }
}
