use std::time::{Duration, Instant};

use gpui::Context;
use rever_chat_core::acp_permission::{
    ACP_PERMISSION_TIMEOUT_MS, ApproveOptions, RequestPermissionOutcome, RequestPermissionResponse,
};
use rever_chat_core::format_error::{TurnTrouble, inaccessible_model, turn_trouble};
use rever_chat_core::red_team_mode::RedTeamMode;
use rever_tools_automation::workflow_executor::AskEveryTime;
use rever_ui_chat::permission_prompt::PermissionPromptEvent;
use rever_ui_kit::i18n::Lang;
use rever_ui_state::constants::{ACP_AGENTS, AcpAgentId};

use crate::agent::{AgentEvent, PermissionAsk};
use crate::chat_agents;
use crate::workflow_agents::StepAsks;

use super::chat::{
    ChatLine, MODEL_NAME_STORAGE_KEY, MODEL_STORAGE_KEY, Reveal, apply_agent_event, end_on_refusal,
    note_refusal, shows_end,
};
use super::space::SpaceId;
use super::{Browser, Tab, agent_on_tab, data_dir, scan_worker_owns};

/// Whether the turn these events end brought its answer. Only then the next queued message
/// goes out: after a failure it would fail the same way. A refusal right before the end is
/// how the turn ended. After one that another model took over, the answer of that model
/// follows. The agent can exit right after the end, which is not the end of the turn.
fn ended_well(events: &[AgentEvent]) -> bool {
    let end = events.iter().position(|event| {
        matches!(
            event,
            AgentEvent::Done | AgentEvent::Unfinished(_) | AgentEvent::Failed(_)
        )
    });
    end.is_some_and(|end| {
        events[end] == AgentEvent::Done
            && !matches!(events[..end].last(), Some(AgentEvent::Refusal(_)))
    })
}

/// Why the app itself starts no turn, as locale keys.
const SCAN_RUNS: &str = "chat.failed.scanRuns";
const CHECK_RUNS: &str = "chat.failed.checkRuns";

/// Why a turn of `agent` brought no whole answer and what the user can do, in one sentence.
/// A cause nobody knows is told in the agent's own words.
fn trouble_line(lang: Lang, agent: AcpAgentId, error: &str) -> String {
    let def = ACP_AGENTS.iter().find(|def| def.id == agent);
    let login = def.and_then(|def| def.login_hint);
    let by_key = login.is_none() && def.is_some_and(|def| def.provider.is_some());
    let trouble = turn_trouble(error);
    let key = match &trouble {
        TurnTrouble::SignIn if by_key => "chat.failed.key",
        TurnTrouble::SignIn => "chat.failed.signIn",
        TurnTrouble::Credit => "chat.failed.credit",
        TurnTrouble::Limit(None) => "chat.failed.limit",
        TurnTrouble::Limit(Some(_)) => "chat.failed.limitUntil",
        TurnTrouble::TooLong => "chat.failed.tooLong",
        TurnTrouble::Cut => "chat.failed.cut",
        TurnTrouble::Steps => "chat.failed.steps",
        TurnTrouble::Refused => "chat.failed.refused",
        TurnTrouble::Busy => "chat.failed.busy",
        TurnTrouble::Connection => "chat.failed.connection",
        TurnTrouble::Other if error == SCAN_RUNS => SCAN_RUNS,
        TurnTrouble::Other if error == CHECK_RUNS => CHECK_RUNS,
        TurnTrouble::Other => return format!("⚠ {}: {error}", lang.t("chat.turnFailed")),
    };
    let text = lang
        .t(key)
        .replace("{agent}", def.map_or("Chat", |def| def.name))
        .replace(
            "{command}",
            login.or(def.map(|def| def.command)).unwrap_or_default(),
        );
    let text = match &trouble {
        TurnTrouble::Limit(Some(when)) => text.replace("{when}", when),
        _ => text,
    };
    format!("⚠ {text}")
}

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
        // The line in the chat says the cause; the agent's own words are for the log.
        eprintln!("rever: the turn failed: {error}");
        self.chat.push(ChatLine {
            from_user: false,
            text: trouble_line(self.lang, self.chat_agent, error),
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
            text: format!("⚠ {}", self.lang.t("chat.failed.model")),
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
            return Err(SCAN_RUNS.to_owned());
        }
        if self.checks_again() {
            return Err(CHECK_RUNS.to_owned());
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
        self.time_shown_permission(cx);
        self.permission_prompt.update(cx, |_, cx| cx.notify());
    }

    /// The question the user sees from now on is refused when it stays unanswered for a
    /// minute: the agent is not left hanging. One that waits behind another has its time
    /// still before it.
    fn time_shown_permission(&mut self, cx: &mut Context<Self>) {
        let Some(id) = self.permissions.borrow_mut().newly_shown() else {
            return;
        };
        cx.spawn(async move |this, cx| {
            let wait = Duration::from_millis(ACP_PERMISSION_TIMEOUT_MS);
            cx.background_executor().timer(wait).await;
            let _ = this.update(cx, |this, cx| {
                this.permissions.borrow_mut().expire(id);
                this.time_shown_permission(cx);
                this.permission_prompt.update(cx, |_, cx| cx.notify());
            });
        })
        .detach();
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

    /// The composer's chip: with auto-approve off, every call that does something asks. The
    /// profile keeps the choice.
    pub fn toggle_auto_approve(&mut self, cx: &mut Context<Self>) {
        let storage = self.stores.storage.as_ref();
        let on =
            crate::permissions::toggle_auto_approve(&mut self.permissions.borrow_mut(), storage);
        if let Some(agent) = &mut self.agent {
            agent.set_auto_approve(on);
        }
        self.tool_context.state::<AskEveryTime>().set(!on);
        cx.notify();
    }

    /// End the agent's session: what it still waited to be allowed is refused, and what
    /// the user allowed for the session ends with it.
    pub(super) fn forget_agent(&mut self) {
        self.agent = None;
        self.permissions.borrow_mut().end_session();
    }

    /// Put a tool call to the user, or answer it when a rule covers it.
    fn ask_permission(&mut self, ask: PermissionAsk, cx: &mut Context<Self>) {
        let waiting = self.permissions.borrow_mut().request_permission_from_user(
            ask.request,
            &RedTeamMode::new(),
            ask.answer,
        );
        self.permission_prompt.update(cx, |_, cx| cx.notify());
        if waiting.is_some() {
            if self.chat_fold.ask(self.chat_collapsed) {
                self.set_chat_folded(false);
            }
            self.time_shown_permission(cx);
        }
    }

    pub(super) fn pump_agent(&mut self, cx: &mut Context<Self>) {
        // What the AI step of a workflow wants to run on "Ask every time". On auto-approve
        // nobody is asked for a step, and a yes of the queue would be too much for it.
        for ask in self.tool_context.state::<StepAsks>().take() {
            if self.permissions.borrow().acp_auto_approve() {
                (ask.answer)(RequestPermissionResponse {
                    outcome: RequestPermissionOutcome::Cancelled,
                });
            } else {
                self.ask_permission(ask, cx);
            }
        }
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
        let events = agent.drain();
        let well = ended_well(&events);
        // The CLI can also begin a turn by itself, when something it left running is over.
        let in_turn = self.agent_busy;
        for event in events {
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
                | AgentEvent::Model(_) => {}
                AgentEvent::Refusal(refusal) => {
                    if !self.redteam_running {
                        note_refusal(&mut self.chat, &refusal, self.lang);
                    }
                }
                AgentEvent::Permission(ask) => self.ask_permission(ask, cx),
                AgentEvent::Done => {
                    if !well {
                        end_on_refusal(&mut self.chat, self.lang);
                    }
                    self.agent_busy = false;
                    turn_ended = true;
                }
                AgentEvent::Unfinished(why) => {
                    if self.agent_busy {
                        self.turn_failed(&why);
                        turn_ended = true;
                    }
                    self.agent_busy = false;
                    // Only a new session reads the new sign-in or has room again.
                    if matches!(
                        turn_trouble(&why),
                        TurnTrouble::SignIn | TurnTrouble::TooLong
                    ) {
                        self.forget_agent();
                    }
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
            // any. One at a time — its own Done pumps the one after it. After a turn that
            // did not end well the queue waits for the user's press.
            if well && in_turn {
                self.send_next_queued(cx);
            } else if !well && let Some(edit) = &mut self.queue_edit {
                // The end of an edit sends nothing on then.
                edit.held = false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use rever_chat_core::provider_notice::Refusal;

    use super::*;

    #[test]
    fn the_queue_goes_on_only_after_a_turn_that_brought_its_answer() {
        let text = || AgentEvent::Text("half".into());
        let refusal = || AgentEvent::Refusal(Refusal::default());
        for (events, well) in [
            (vec![text(), AgentEvent::Done], true),
            (
                vec![AgentEvent::Done, AgentEvent::Failed("exited".into())],
                true,
            ),
            (vec![AgentEvent::Failed("API Error: 401".into())], false),
            (vec![text(), AgentEvent::Unfinished("cut".into())], false),
            // The turn ended on the refusal, or another model answered after it.
            (vec![refusal(), AgentEvent::Done], false),
            (vec![refusal(), text(), AgentEvent::Done], true),
            (vec![text()], false),
        ] {
            assert_eq!(ended_well(&events), well, "{events:?}");
        }
    }

    #[test]
    fn a_turn_that_ends_on_a_refusal_says_what_to_do() {
        let mut chat = Vec::new();
        note_refusal(&mut chat, &Refusal::default(), Lang::En);
        end_on_refusal(&mut chat, Lang::En);
        assert_eq!(chat.len(), 1);
        assert_eq!(
            chat[0].text,
            "⚠ Claude refused this message. Put it in other words or choose another model."
        );
    }

    #[test]
    fn a_failed_turn_says_the_reason_and_what_to_do_in_both_languages() {
        use AcpAgentId::{Anthropic, ClaudeCode, Codex, Omp};
        let limit = "You've hit your session limit · resets 3:45pm";
        for (agent, error, en, ko) in [
            (
                ClaudeCode,
                "Not logged in · Please run /login",
                "⚠ Claude Code is not signed in, so run claude auth login in a terminal and send the message again.",
                "⚠ Claude Code 로그인이 필요하니 터미널에서 claude auth login 명령을 실행한 뒤 메시지를 다시 보내세요.",
            ),
            (
                Omp,
                "Authentication required",
                "⚠ OMP is not signed in, so run omp in a terminal and send the message again.",
                "⚠ OMP 로그인이 필요하니 터미널에서 omp 명령을 실행한 뒤 메시지를 다시 보내세요.",
            ),
            (
                Anthropic,
                "Anthropic answered 401 Unauthorized: invalid x-api-key",
                "⚠ Claude (API) has no API key that works, so enter one in the model picker and send the message again.",
                "⚠ Claude (API)에 쓸 수 있는 API 키가 없으니 모델 선택 창에서 키를 넣은 뒤 메시지를 다시 보내세요.",
            ),
            (
                ClaudeCode,
                limit,
                "⚠ Claude Code reached its usage limit (resets 3:45pm), so wait until then or choose another model.",
                "⚠ Claude Code 사용 한도에 도달했으니 풀릴 때(3:45pm)까지 기다리거나 다른 모델을 고르세요.",
            ),
            (
                Codex,
                "the agent opened no session",
                "⚠ The agent had an error: the agent opened no session",
                "⚠ 에이전트에 오류가 났습니다: the agent opened no session",
            ),
            (
                Codex,
                SCAN_RUNS,
                "⚠ A scan is running. Stop it in the Scan tab or wait until it is done, then send the message again.",
                "⚠ 스캔이 실행 중입니다. Scan 탭에서 중지하거나 끝날 때까지 기다린 뒤 메시지를 다시 보내세요.",
            ),
            (
                Codex,
                CHECK_RUNS,
                "⚠ A finding is being checked. Send the message again in a minute.",
                "⚠ 발견 항목을 확인하는 중입니다. 잠시 뒤에 메시지를 다시 보내세요.",
            ),
        ] {
            assert_eq!(trouble_line(Lang::En, agent, error), en);
            assert_eq!(trouble_line(Lang::Ko, agent, error), ko);
        }
    }

    #[test]
    fn every_cause_of_a_failed_turn_has_a_sentence_without_a_gap() {
        for error in [
            "Not logged in",
            "Credit balance is too low",
            "API Error: 429",
            "You've hit your limit · resets 3pm",
            "Prompt is too long",
            "the reply hit the output limit",
            "the agent reached its limit of steps for one message",
            "the model declined this request (cyber)",
            "API Error: 529",
            "Unable to connect to API",
        ] {
            for lang in [Lang::En, Lang::Ko] {
                let line = trouble_line(lang, AcpAgentId::ClaudeCode, error);
                assert!(!line.contains(['{', '}']), "{line}");
                assert!(!line.contains("chat."), "{line}");
                assert!(!line.contains(lang.t("chat.turnFailed")), "{line}");
            }
        }
    }
}
