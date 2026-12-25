//! The agent behind a workflow's AI step (`__ai_prompt`): one of the chat's agents,
//! started for the run and driven to the end of each prompt.

use std::collections::HashMap;
use std::path::Path;
use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rever_chat_core::acp_permission::{RequestPermissionOutcome, RequestPermissionResponse};
use rever_control_server::ToolProfileState;
use rever_tools_api::tool::{BoxFuture, ToolContext};
use rever_tools_automation::workflow_executor::{AgentDef, AiAgents, AskEveryTime};
use serde_json::{Value, json};
use tokio::sync::Notify;

use crate::agent::{AgentEvent, ChatAgent, PermissionAsk};
use crate::api_keys::{ApiProvider, api_key};
use crate::chat_agents::{agent_by_id, spawn_agent};

/// The questions of the AI steps on "Ask every time" ([`AskEveryTime`]), in the state of the
/// tools. The chat's prompt shows them.
#[derive(Default)]
pub struct StepAsks {
    waiting: Mutex<Vec<PermissionAsk>>,
}

impl StepAsks {
    /// The questions the app has not taken yet.
    pub fn take(&self) -> Vec<PermissionAsk> {
        std::mem::take(&mut self.waiting.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

struct Session {
    /// Its key among the sessions.
    id: String,
    agent: Box<dyn ChatAgent>,
    /// Set by the agent's threads whenever it has something new.
    woken: Arc<Notify>,
}

/// The sessions of the workflows that are running.
pub struct WorkflowAgents {
    /// The app's control server as (url, token): the step's agent gets the
    /// app's tools, as the chat's agent does.
    control: Option<(String, String)>,
    profile: Option<Arc<ToolProfileState>>,
    every_time: Arc<AskEveryTime>,
    asks: Arc<StepAsks>,
    /// Has the app look at what waits in `asks`.
    wake: Box<dyn Fn() + Send + Sync>,
    sessions: Mutex<HashMap<String, Session>>,
    next: AtomicU64,
}

impl WorkflowAgents {
    pub fn new(
        control: Option<(String, String)>,
        profile: Option<Arc<ToolProfileState>>,
        context: &ToolContext,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> Self {
        Self {
            control,
            profile,
            every_time: context.state(),
            asks: context.state(),
            wake: Box::new(wake),
            sessions: Mutex::default(),
            next: AtomicU64::new(1),
        }
    }

    fn sessions(&self) -> MutexGuard<'_, HashMap<String, Session>> {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A piece of the agent's answer as the session notification the executor reads.
fn answer_chunk(text: &str) -> Value {
    json!({ "update": {
        "sessionUpdate": "agent_message_chunk",
        "content": { "type": "text", "text": text },
    } })
}

fn provider(name: &str) -> Option<ApiProvider> {
    Some(match name {
        "anthropic" => ApiProvider::Anthropic,
        "openai" => ApiProvider::Openai,
        "grok" => ApiProvider::Grok,
        "glm" => ApiProvider::Glm,
        "deepseek" => ApiProvider::Deepseek,
        _ => return None,
    })
}

/// Send `prompt` and pass the answer on piece by piece until the turn ends.
async fn run_prompt(
    session: &mut Session,
    prompt: &str,
    on_update: &mut (dyn FnMut(&Value) + Send),
    every_time: &AskEveryTime,
    asks: &StepAsks,
    wake: &(dyn Fn() + Send + Sync),
) -> Result<(), String> {
    let mut on = every_time.on();
    session.agent.set_auto_approve(!on);
    session.agent.send(prompt)?;
    loop {
        // The user may turn the switch while a step runs, also while its agent says nothing.
        let turned = every_time.turned();
        if every_time.on() != on {
            on = !on;
            session.agent.set_auto_approve(!on);
        }
        for event in session.agent.drain() {
            match event {
                AgentEvent::Text(text) => on_update(&answer_chunk(&text)),
                AgentEvent::ToolCall(..)
                | AgentEvent::ToolResult(..)
                | AgentEvent::Usage(_)
                | AgentEvent::Refusal(_)
                | AgentEvent::Model(_) => {}
                AgentEvent::Done => return Ok(()),
                AgentEvent::Unfinished(error) | AgentEvent::Failed(error) => return Err(error),
                // The user is there for every call.
                AgentEvent::Permission(mut ask) if on => {
                    // A yes "for this session" is for this step and not for the chat.
                    ask.request["sessionId"] = session.id.as_str().into();
                    let waiting = asks.waiting.lock();
                    waiting.unwrap_or_else(PoisonError::into_inner).push(ask);
                    wake();
                }
                // Otherwise a workflow runs unattended: there is nobody to ask.
                AgentEvent::Permission(ask) => (ask.answer)(RequestPermissionResponse {
                    outcome: RequestPermissionOutcome::Cancelled,
                }),
            }
        }
        let woken = session.woken.notified();
        futures::future::select(pin!(woken), pin!(turned)).await;
    }
}

impl AiAgents for WorkflowAgents {
    fn has_api_key(&self, name: &str) -> bool {
        provider(name).is_some_and(|provider| api_key(provider).is_some())
    }

    fn spawn_session<'a>(
        &'a self,
        agent: &'a AgentDef,
        cwd: &'a str,
    ) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            let id =
                agent_by_id(&agent.id).ok_or_else(|| format!("unknown agent: {}", agent.id))?;
            let woken = Arc::new(Notify::new());
            let wake = {
                let woken = woken.clone();
                move || woken.notify_one()
            };
            let control = self
                .control
                .as_ref()
                .map(|(url, auth)| (url.as_str(), auth.as_str()));
            let agent = spawn_agent(
                id,
                None,
                Path::new(cwd),
                control,
                self.profile.clone(),
                wake,
            )?;
            let key = format!("workflow-{}", self.next.fetch_add(1, Ordering::Relaxed));
            let id = key.clone();
            self.sessions()
                .insert(key.clone(), Session { id, agent, woken });
            Ok(key)
        })
    }

    fn prompt_session<'a>(
        &'a self,
        session_id: &'a str,
        prompt: &'a str,
        on_update: &'a mut (dyn FnMut(&Value) + Send),
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            // Taken out for the prompt, so the lock is not held while it waits.
            let Some(mut session) = self.sessions().remove(session_id) else {
                return Err("no agent session".to_owned());
            };
            let outcome = run_prompt(
                &mut session,
                prompt,
                on_update,
                &self.every_time,
                &self.asks,
                &*self.wake,
            )
            .await;
            self.sessions().insert(session_id.to_owned(), session);
            outcome
        })
    }

    fn kill_session<'a>(&'a self, session_id: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            // Dropping the session ends its process.
            self.sessions().remove(session_id);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use super::*;
    use crate::agent::PermissionAsk;

    /// An agent that says what it was scripted to say, all at once.
    struct Scripted {
        events: Vec<AgentEvent>,
        sent: Arc<Mutex<Vec<String>>>,
        /// What it was told of the chat's setting.
        told: Arc<Mutex<Vec<bool>>>,
    }

    impl ChatAgent for Scripted {
        fn send(&mut self, text: &str) -> Result<(), String> {
            self.sent.lock().unwrap().push(text.to_owned());
            Ok(())
        }
        fn drain(&mut self) -> Vec<AgentEvent> {
            std::mem::take(&mut self.events)
        }
        fn set_model(&mut self, _: &str) -> Result<(), String> {
            Ok(())
        }
        fn set_auto_approve(&mut self, on: bool) {
            self.told.lock().unwrap().push(on);
        }
    }

    fn session(events: Vec<AgentEvent>) -> (Session, Arc<Mutex<Vec<String>>>) {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let agent = Box::new(Scripted {
            events,
            sent: sent.clone(),
            told: Arc::default(),
        });
        let woken = Arc::new(Notify::new());
        let id = "workflow-1".to_owned();
        (Session { id, agent, woken }, sent)
    }

    /// Runs a prompt and returns how it ended and the text pieces passed on.
    async fn prompt(events: Vec<AgentEvent>) -> (Result<(), String>, Vec<String>) {
        let (mut session, _) = session(events);
        let mut pieces = Vec::new();
        let mut on_update = |update: &Value| {
            let text = update["update"]["content"]["text"]
                .as_str()
                .unwrap_or_default();
            pieces.push(text.to_owned());
        };
        let (never, asks) = (AskEveryTime::default(), StepAsks::default());
        let outcome = run_prompt(&mut session, "질문", &mut on_update, &never, &asks, &|| ()).await;
        assert!(asks.take().is_empty());
        (outcome, pieces)
    }

    #[tokio::test]
    async fn passes_answer_chunks_in_order_and_succeeds_at_turn_end() {
        let events = vec![
            AgentEvent::Text("안".into()),
            AgentEvent::Text("녕".into()),
            AgentEvent::Done,
        ];
        assert_eq!(
            prompt(events).await,
            (Ok(()), vec!["안".to_owned(), "녕".to_owned()])
        );
    }

    #[tokio::test]
    async fn ends_with_reason_when_agent_fails() {
        let events = vec![AgentEvent::Failed("키가 없습니다".into())];
        assert_eq!(prompt(events).await.0, Err("키가 없습니다".to_owned()));
    }

    #[tokio::test]
    async fn sends_prompt_to_agent_unchanged() {
        let (mut session, sent) = session(vec![AgentEvent::Done]);
        let (never, asks) = (AskEveryTime::default(), StepAsks::default());
        run_prompt(
            &mut session,
            "요약해 줘",
            &mut |_| {},
            &never,
            &asks,
            &|| (),
        )
        .await
        .unwrap();
        assert_eq!(*sent.lock().unwrap(), ["요약해 줘"]);
    }

    #[tokio::test]
    async fn answers_permission_request_with_cancel_as_nobody_can_be_asked() {
        let answered = Arc::new(Mutex::new(None));
        let ask = PermissionAsk {
            request: json!({}),
            answer: Box::new({
                let answered = answered.clone();
                move |response| *answered.lock().unwrap() = Some(response.outcome)
            }),
        };
        let events = vec![AgentEvent::Permission(ask), AgentEvent::Done];
        prompt(events).await.0.unwrap();
        assert_eq!(
            *answered.lock().unwrap(),
            Some(RequestPermissionOutcome::Cancelled)
        );
    }

    /// A step's agent is one of the app's, so "Ask every time" is about its calls too.
    #[tokio::test]
    async fn on_ask_every_time_the_user_answers_for_a_step() {
        let answered = Arc::new(Mutex::new(None));
        let ask = PermissionAsk {
            request: json!({ "toolCall": { "title": "Bash" } }),
            answer: Box::new({
                let answered = answered.clone();
                move |response| *answered.lock().unwrap() = Some(response.outcome)
            }),
        };
        let told = Arc::default();
        let agent = Box::new(Scripted {
            events: vec![AgentEvent::Permission(ask), AgentEvent::Done],
            sent: Arc::default(),
            told: Arc::clone(&told),
        });
        let woken = Arc::new(Notify::new());
        let id = "workflow-7".to_owned();
        let mut session = Session { id, agent, woken };
        let (every_time, asks) = (AskEveryTime::default(), StepAsks::default());
        every_time.set(true);
        let woke = AtomicBool::new(false);
        let wake = || woke.store(true, Ordering::Relaxed);
        run_prompt(&mut session, "질문", &mut |_| {}, &every_time, &asks, &wake)
            .await
            .unwrap();
        assert_eq!(*told.lock().unwrap(), [false]);
        assert!(woke.load(Ordering::Relaxed) && answered.lock().unwrap().is_none());
        let waiting = asks.take();
        assert_eq!(waiting.len(), 1);
        assert_eq!(waiting[0].request["toolCall"]["title"], "Bash");
        assert_eq!(waiting[0].request["sessionId"], "workflow-7");
    }

    /// The switch reaches a step whose agent says nothing: the thread of one with an API key
    /// reads it before its next tool.
    #[tokio::test]
    async fn a_step_hears_of_the_switch_while_its_agent_is_silent() {
        let told = Arc::default();
        let agent = Box::new(Scripted {
            events: Vec::new(),
            sent: Arc::default(),
            told: Arc::clone(&told),
        });
        let woken = Arc::new(Notify::new());
        let id = "workflow-8".to_owned();
        let mut session = Session { id, agent, woken };
        let (every_time, asks) = (AskEveryTime::default(), StepAsks::default());
        let mut quiet = |_: &Value| {};
        let step = run_prompt(&mut session, "질문", &mut quiet, &every_time, &asks, &|| ());
        let user = async {
            tokio::task::yield_now().await;
            every_time.set(true);
            while told.lock().unwrap().len() < 2 {
                tokio::task::yield_now().await;
            }
        };
        futures::future::select(pin!(step), pin!(user)).await;
        assert_eq!(*told.lock().unwrap(), [true, false]);
    }

    #[test]
    fn answer_chunk_has_session_notification_shape_runner_reads() {
        let update = &answer_chunk("x")["update"];
        assert_eq!(
            (
                update["sessionUpdate"].as_str(),
                update["content"]["type"].as_str()
            ),
            (Some("agent_message_chunk"), Some("text"))
        );
    }

    #[test]
    fn provider_not_using_keys_counts_as_having_no_key() {
        let agents = WorkflowAgents::new(None, None, &ToolContext::for_tests(), || ());
        assert!(!agents.has_api_key("claude-code"));
    }
}
