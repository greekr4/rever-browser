//! Port of `src/main/acp-session.ts`: a chat session with an agent that speaks the
//! Agent Client Protocol over stdio (Codex through `codex-acp`, and the other ACP CLIs).
//!
//! JSON-RPC 2.0, one message per line. Nothing here blocks: the handshake
//! (`initialize`, then `session/new`) advances as the answers arrive in
//! [`AcpSession::drain`], and a prompt sent before the session exists waits for it.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};

use rever_agent::acp_models::model_state_from_session;
use rever_agent::agent_env::agent_env;
use rever_agent::claude_cli::ClaudeCliFinder;
use rever_agent::start::{Started, start};
use rever_chat_core::acp_permission::RequestPermissionResponse;
use rever_chat_core::format_error::unfinished;
use rever_tool_profile::risky_tools::allow_once_option;
use serde_json::{Value, json};

use rever_agent::claude_cli_protocol::REVER_CLI_GUIDE;

use crate::agent::{AgentEvent, ChatAgent, Outbox, PermissionAsk, line_runs_without_asking};

/// The version of the protocol this client speaks.
const PROTOCOL_VERSION: u64 = 1;
/// Ids of the requests whose answers move the session forward.
const INITIALIZE: u64 = 1;
const NEW_SESSION: u64 = 2;

/// The mode a session should be in under the auto-approve setting, out of `modes`, the
/// agent's answer to `session/new`. An agent with the usual `default` mode asks the app in
/// it, so it gets that one under both settings. codex-acp has no such mode. It starts in
/// `agent`, in which Codex reviews its own requests, and stays there with auto-approve on.
/// With it off the user reviews them, in its `workspace-write`, which has the same sandbox.
/// The error is for the log: the session stays as it is and may not ask the app.
fn wanted_mode(modes: &Value, auto_approve: bool) -> Result<&str, String> {
    let started = modes["currentModeId"].as_str().unwrap_or_default();
    let offered: Vec<&str> = modes["availableModes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|mode| mode["id"].as_str())
        .collect();
    if started.is_empty() {
        return Ok(started);
    }
    if offered.contains(&"default") {
        return Ok("default");
    }
    // Codex asks the user in `read-only` too, and its sandbox is the stricter one.
    if auto_approve || started == "read-only" {
        return Ok(started);
    }
    // The sandbox comes from the user's own Codex settings: not the app's to replace.
    if started.starts_with("permission-profile:") {
        return Err(format!(
            "the agent stays in {started}, whose own settings say who reviews its requests"
        ));
    }
    if offered.contains(&"workspace-write") {
        return Ok("workspace-write");
    }
    Err(format!(
        "the agent stays in the mode {started} and may not ask the app: it offers only {}",
        offered.join(", ")
    ))
}

pub struct AcpSession {
    child: Started,
    stdin: ChildStdin,
    inbox: Arc<Mutex<Vec<Value>>>,
    state: AcpState,
}

/// Everything but the process: what [`AcpState::handle`] turns a message into.
struct AcpState {
    cwd: String,
    session_id: Option<String>,
    /// A prompt sent before `session/new` was answered.
    waiting_prompt: Option<String>,
    /// Id of the `session/prompt` in flight.
    prompt_id: Option<u64>,
    next_id: u64,
    /// The model to use once the session exists, and how the agent takes it.
    model: Option<String>,
    model_config_id: Option<String>,
    tool_names: HashMap<String, String>,
    /// The chat's auto-approve setting. With it on the session keeps the mode the agent
    /// starts in.
    auto_approve: bool,
    /// The modes the agent offered when the session opened, with the one it started in.
    modes: Value,
    /// The mode last asked for.
    mode: String,
    /// The `session/set_mode` requests in flight, each with its mode.
    mode_requests: HashMap<u64, String>,
    /// Lines for the app's log.
    notes: Vec<String>,
    /// Where the answer to a permission the user decides is written.
    outbox: Outbox,
    /// Nobody says which shell runs the lines of the agent: PowerShell, cmd.exe or sh.
    any_shell: bool,
}

fn request(id: u64, method: &str, params: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
}

impl AcpState {
    fn new(cwd: &Path, model: Option<&str>, outbox: Outbox) -> Self {
        Self {
            outbox,
            cwd: cwd.to_string_lossy().into_owned(),
            session_id: None,
            waiting_prompt: None,
            prompt_id: None,
            next_id: NEW_SESSION + 1,
            model: model.map(str::to_owned),
            model_config_id: None,
            tool_names: HashMap::new(),
            auto_approve: true,
            modes: Value::Null,
            mode: String::new(),
            mode_requests: HashMap::new(),
            notes: Vec::new(),
            any_shell: cfg!(windows),
        }
    }

    fn initialize(&self) -> Value {
        let params = json!({ "protocolVersion": PROTOCOL_VERSION, "clientCapabilities": {} });
        request(INITIALIZE, "initialize", params)
    }

    fn new_session(&self) -> Value {
        // ACP requires the empty server list in session/new. Tools use the CLI.
        request(
            NEW_SESSION,
            "session/new",
            json!({ "cwd": self.cwd, "mcpServers": [] }),
        )
    }

    fn prompt(&mut self, session_id: &str, text: &str) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.prompt_id = Some(id);
        let text = format!("{REVER_CLI_GUIDE}\n\n{text}");
        let params =
            json!({ "sessionId": session_id, "prompt": [{ "type": "text", "text": text }] });
        request(id, "session/prompt", params)
    }

    /// The request that makes the session use `model`: through the model config option
    /// when the agent has one, else the older `session/set_model`.
    fn set_model(&mut self, session_id: &str, model: &str) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        match &self.model_config_id {
            Some(config) => request(
                id,
                "session/set_config_option",
                json!({ "sessionId": session_id, "configId": config, "value": model }),
            ),
            None => request(
                id,
                "session/set_model",
                json!({ "sessionId": session_id, "modelId": model }),
            ),
        }
    }

    /// The request that puts the session into the mode it should be in, if it is not.
    fn set_mode(&mut self, session_id: &str) -> Option<Value> {
        let mode = match wanted_mode(&self.modes, self.auto_approve) {
            Ok(mode) if mode != self.mode => mode.to_owned(),
            Ok(_) => return None,
            Err(note) => {
                self.notes.push(note);
                return None;
            }
        };
        let id = self.next_id;
        self.next_id += 1;
        let params = json!({ "sessionId": session_id, "modeId": mode });
        self.mode.clone_from(&mode);
        self.mode_requests.insert(id, mode);
        Some(request(id, "session/set_mode", params))
    }

    /// The setting changed: the request that takes an open session along. codex-acp keeps
    /// the mode of a running turn, so the change counts from the next prompt.
    fn set_auto_approve(&mut self, on: bool) -> Option<Value> {
        self.auto_approve = on;
        let session_id = self.session_id.clone()?;
        self.set_mode(&session_id)
    }

    /// One message from the agent: what to write back, and what the chat should see.
    fn handle(&mut self, message: &Value) -> (Vec<Value>, Vec<AgentEvent>) {
        let (mut out, mut events) = (Vec::new(), Vec::new());
        let id = message.get("id").filter(|id| !id.is_null());
        match (message["method"].as_str(), id) {
            // The agent asks before a tool runs. What the Claude chat runs without asking
            // is allowed here too, once. Everything else is put to the user.
            (Some("session/request_permission"), Some(id)) => {
                let params = &message["params"];
                let reply = |id: &Value, outcome: Value| json!({ "jsonrpc": "2.0", "id": id, "result": { "outcome": outcome } });
                let asks = !line_runs_without_asking(params, self.auto_approve)
                    || self.any_shell && !means_the_same_in_every_shell(params);
                if asks {
                    let (outbox, id) = (self.outbox.clone(), id.clone());
                    events.push(AgentEvent::Permission(PermissionAsk {
                        request: params.clone(),
                        answer: Box::new(move |answer: RequestPermissionResponse| {
                            let outcome = serde_json::to_value(answer.outcome).unwrap_or_default();
                            outbox.push(format!("{}\n", reply(&id, outcome)));
                        }),
                    }));
                } else {
                    let option = allow_once_option(params);
                    out.push(reply(
                        id,
                        json!({ "outcome": "selected", "optionId": option }),
                    ));
                }
            }
            // Anything else it asks of the client (files, terminals) is not offered.
            (Some(method), Some(id)) => {
                let error =
                    json!({ "code": -32601, "message": format!("{method} is not supported") });
                out.push(json!({ "jsonrpc": "2.0", "id": id, "error": error }));
            }
            (Some("session/update"), None) => {
                let update = &message["params"]["update"];
                let call_id = update["toolCallId"].as_str().unwrap_or_default();
                match update["sessionUpdate"].as_str() {
                    Some("agent_message_chunk") => {
                        if let Some(text) = update["content"]["text"].as_str() {
                            events.push(AgentEvent::Text(text.to_owned()));
                        }
                    }
                    // The call is announced once, with its name; its end is the update
                    // that carries a final status.
                    Some("tool_call") => {
                        let name = update["title"].as_str().unwrap_or("tool").to_owned();
                        self.tool_names.insert(call_id.to_owned(), name.clone());
                        events.push(AgentEvent::ToolCall(name, update["rawInput"].clone()));
                    }
                    Some("tool_call_update") => {
                        let finished =
                            matches!(update["status"].as_str(), Some("completed" | "failed"));
                        if let Some(name) = self.tool_names.get(call_id).filter(|_| finished) {
                            let output = match &update["rawOutput"] {
                                Value::String(text) => text.clone(),
                                Value::Null => String::new(),
                                other => other.to_string(),
                            };
                            events.push(AgentEvent::ToolResult(name.clone(), output));
                        }
                    }
                    _ => {}
                }
            }
            (Some(_), None) => {}
            (None, _) => self.answer(message, &mut out, &mut events),
        }
        (out, events)
    }

    /// The agent answered one of this client's requests.
    fn answer(&mut self, message: &Value, out: &mut Vec<Value>, events: &mut Vec<AgentEvent>) {
        let id = message["id"].as_u64();
        let failure = message.get("error").map(|error| {
            let text = error["message"]
                .as_str()
                .unwrap_or("the agent reported an error");
            // codex-acp puts the cause (not signed in, no access to the model) in `data`.
            match error["data"]
                .as_str()
                .or_else(|| error["data"]["message"].as_str())
            {
                // codex-acp often repeats the cause in both fields.
                Some(detail) if !text.contains(detail) => format!("{text}: {detail}"),
                _ => text.to_owned(),
            }
        });
        if id == Some(INITIALIZE) {
            match failure {
                Some(error) => events.push(AgentEvent::Failed(error)),
                None => out.push(self.new_session()),
            }
        } else if id == Some(NEW_SESSION) {
            if let Some(error) = failure {
                events.push(AgentEvent::Failed(error));
                return;
            }
            let result = &message["result"];
            let Some(session_id) = result["sessionId"].as_str().map(str::to_owned) else {
                events.push(AgentEvent::Failed("the agent opened no session".to_owned()));
                return;
            };
            self.modes = result["modes"].clone();
            self.mode = result["modes"]["currentModeId"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            out.extend(self.set_mode(&session_id));
            let models = model_state_from_session(result);
            self.model_config_id = models.model_config_id;
            if let Some(model) = self
                .model
                .clone()
                .filter(|model| models.current_model_id.as_ref() != Some(model))
            {
                out.push(self.set_model(&session_id, &model));
            }
            if let Some(text) = self.waiting_prompt.take() {
                out.push(self.prompt(&session_id, &text));
            }
            self.session_id = Some(session_id);
        } else if id.is_some() && id == self.prompt_id {
            self.prompt_id = None;
            let reason = message["result"]["stopReason"].as_str();
            events.push(match (failure, reason.and_then(unfinished)) {
                (Some(error), _) => AgentEvent::Failed(error),
                (None, Some(why)) => AgentEvent::Unfinished(why.to_owned()),
                (None, None) => AgentEvent::Done,
            });
        } else if let Some(mode) = id.and_then(|id| self.mode_requests.remove(&id))
            && let Some(error) = failure
        {
            self.notes.push(format!(
                "the agent did not change to the mode {mode}: {error}"
            ));
        }
        // An answer to set_model needs nothing done.
    }
}

/// Whether the line of this request runs the same program with the same words, and no second
/// one, in sh, PowerShell and cmd.exe. The rules for a line read it as sh does. So each word is
/// a plain one, or one in single quotes with no sign in it that another shell acts on.
fn means_the_same_in_every_shell(ask: &Value) -> bool {
    let line = ask.pointer("/toolCall/rawInput/command");
    let Some(line) = line.and_then(Value::as_str) else {
        return false;
    };
    let quoted = |word: &str| {
        let text = word.strip_prefix('\'')?.strip_suffix('\'')?;
        // PowerShell 5.1 hands on no double quote, and nothing at all for an empty word. To
        // cmd.exe a single quote is a letter, so a space ends the word there.
        let same = |c: char| c.is_ascii_graphic() && !"'\"\\&|<>^%".contains(c);
        Some(!text.is_empty() && text.chars().all(same))
    };
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_./:".contains(c);
    line.split(' ')
        .all(|word| quoted(word).unwrap_or_else(|| word.chars().all(plain)))
}

impl AcpSession {
    /// Start `command args…` (the agent's ACP binary) with `env` on top of the app's
    /// environment, and begin the handshake. `wake` is called from a reader thread
    /// whenever [`AcpSession::drain`] has something new.
    pub fn spawn(
        command: &str,
        args: &[String],
        env: &[(&str, &str)],
        cwd: &Path,
        model: Option<&str>,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> Result<Self, String> {
        std::fs::create_dir_all(cwd).map_err(|error| format!("{}: {error}", cwd.display()))?;
        let mut cmd = Command::new(command);
        cmd.args(args)
            .current_dir(cwd)
            .env_clear()
            .envs(agent_env(command, &ClaudeCliFinder::new()))
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        crate::agent::prepend_revb_path(&mut cmd);
        let mut child =
            start(&mut cmd).map_err(|error| format!("{command} could not be started ({error})"))?;
        let (Some(stdin), Some(stdout), Some(mut stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            return Err(format!("{command} started without its pipes"));
        };
        let inbox = Arc::new(Mutex::new(Vec::new()));
        let stderr_text = Arc::new(Mutex::new(String::new()));
        let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(wake);
        let outbox = Outbox::new(wake.clone());
        {
            // Drained so a chatty agent cannot block on a full pipe; kept for the exit message.
            let stderr_text = stderr_text.clone();
            std::thread::spawn(move || {
                let mut text = String::new();
                let _ = stderr.read_to_string(&mut text);
                *stderr_text.lock().unwrap() = text;
            });
        }
        {
            let inbox = inbox.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                    if let Ok(message) = serde_json::from_str::<Value>(&line) {
                        inbox.lock().unwrap().push(message);
                        wake();
                    }
                }
                // stdout closed: the agent is gone. Give stderr a moment to be collected.
                std::thread::sleep(std::time::Duration::from_millis(100));
                let detail = stderr_text.lock().unwrap().trim().to_owned();
                inbox.lock().unwrap().push(json!({ "rever_exit": detail }));
                wake();
            });
        }
        let state = AcpState::new(cwd, model, outbox);
        let mut session = Self {
            child,
            stdin,
            inbox,
            state,
        };
        let hello = session.state.initialize();
        session
            .write(&[hello])
            .map_err(|error| format!("{command} is not accepting input: {error}"))?;
        Ok(session)
    }

    fn write(&mut self, messages: &[Value]) -> std::io::Result<()> {
        for message in messages {
            self.stdin.write_all(format!("{message}\n").as_bytes())?;
        }
        self.stdin.flush()
    }

    fn log_notes(&mut self) {
        for note in self.state.notes.drain(..) {
            eprintln!("rever: {note}");
        }
    }
}

impl ChatAgent for AcpSession {
    fn send(&mut self, text: &str) -> Result<(), String> {
        let Some(session_id) = self.state.session_id.clone() else {
            self.state.waiting_prompt = Some(text.to_owned());
            return Ok(());
        };
        let prompt = self.state.prompt(&session_id, text);
        self.write(&[prompt]).map_err(|error| error.to_string())
    }

    fn drain(&mut self) -> Vec<AgentEvent> {
        // Answers the user gave since the last call.
        for line in self.state.outbox.take() {
            let _ = self.stdin.write_all(line.as_bytes());
        }
        let _ = self.stdin.flush();
        let messages = std::mem::take(&mut *self.inbox.lock().unwrap());
        let mut events = Vec::new();
        for message in messages {
            if let Some(detail) = message["rever_exit"].as_str() {
                let last = detail.lines().last().unwrap_or("the agent exited");
                events.push(AgentEvent::Failed(last.to_owned()));
                continue;
            }
            let (out, mut new_events) = self.state.handle(&message);
            if self.write(&out).is_err() {
                new_events.push(AgentEvent::Failed(
                    "the agent is not accepting input".to_owned(),
                ));
            }
            events.append(&mut new_events);
        }
        self.log_notes();
        events
    }

    fn set_model(&mut self, model: &str) -> Result<(), String> {
        // The picker's own name for "whatever the agent is set to", which no agent knows. A
        // new session starts with that model.
        if model == "default" {
            return Err("only a new session goes back to the agent's own model".to_owned());
        }
        self.state.model = Some(model.to_owned());
        let Some(session_id) = self.state.session_id.clone() else {
            return Ok(());
        };
        let request = self.state.set_model(&session_id, model);
        self.write(&[request]).map_err(|error| error.to_string())
    }

    fn set_auto_approve(&mut self, on: bool) {
        let change = self.state.set_auto_approve(on);
        // This fails only when the agent is gone, which `drain` reports.
        let _ = self.write(change.as_slice());
        self.log_notes();
    }
}

impl Drop for AcpSession {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> AcpState {
        AcpState::new(Path::new("/tmp/w"), None, Outbox::new(Arc::new(|| {})))
    }

    fn methods(messages: &[Value]) -> Vec<&str> {
        messages
            .iter()
            .map(|m| m["method"].as_str().unwrap_or(""))
            .collect()
    }

    #[test]
    fn opens_a_cli_session_after_init_response() {
        let mut state = state();
        let (out, events) = state.handle(&json!({ "jsonrpc": "2.0", "id": 1, "result": {} }));
        assert!(events.is_empty());
        assert_eq!(methods(&out), ["session/new"]);
        assert_eq!(out[0]["params"]["mcpServers"], json!([]));
        assert_eq!(out[0]["params"]["cwd"], "/tmp/w");
    }

    #[test]
    fn message_sent_before_session_opens_goes_out_after_it_opens() {
        let mut state = state();
        state.waiting_prompt = Some("안녕".into());
        state.model = Some("gpt-6".into());
        let opened = json!({ "jsonrpc": "2.0", "id": 2, "result": {
            "sessionId": "s1",
            "modes": { "currentModeId": "plan", "availableModes": [{ "id": "default" }, { "id": "plan" }] },
            "models": { "currentModelId": "gpt-5", "availableModels": [] },
        } });
        let (out, events) = state.handle(&opened);
        assert!(events.is_empty());
        // 기본 모드로 돌리고, 고른 모델로 바꾸고, 기다리던 말을 보낸다.
        assert_eq!(
            methods(&out),
            ["session/set_mode", "session/set_model", "session/prompt"]
        );
        // 도구 안내가 앞에 붙고, 사용자가 한 말이 뒤에 온다.
        let text = out[2]["params"]["prompt"][0]["text"].as_str().unwrap();
        assert!(text.ends_with("안녕"), "{text}");
        assert!(text.contains("revb call"), "{text}");
        assert_eq!(state.session_id.as_deref(), Some("s1"));

        // 그 프롬프트의 응답이 턴의 끝이다.
        let done =
            json!({ "jsonrpc": "2.0", "id": out[2]["id"], "result": { "stopReason": "end_turn" } });
        assert_eq!(state.handle(&done).1, [AgentEvent::Done]);
    }

    #[test]
    fn a_turn_the_agent_stopped_early_is_no_finished_one() {
        for (reason, end) in [
            ("end_turn", None),
            ("cancelled", None),
            ("max_tokens", Some("the reply hit the output limit")),
            (
                "max_turn_requests",
                Some("the agent reached its limit of steps for one message"),
            ),
            ("refusal", Some("the model declined this request")),
        ] {
            let mut state = state();
            let prompt = state.prompt("s1", "hi");
            let answer =
                json!({ "jsonrpc": "2.0", "id": prompt["id"], "result": { "stopReason": reason } });
            let end = end.map_or(AgentEvent::Done, |why| AgentEvent::Unfinished(why.into()));
            assert_eq!(state.handle(&answer).1, [end], "{reason}");
        }
    }

    #[test]
    fn a_running_session_takes_a_model_and_not_the_pickers_default() {
        let folder = crate::scan::Scratch::new("acp-default");
        let mut session =
            AcpSession::spawn("cat", &[], &[], folder.path(), Some("gpt-6"), || {}).unwrap();
        assert!(session.set_model("gpt-7").is_ok());
        // The chat then starts a new session, which leaves the model to the agent.
        assert!(session.set_model("default").is_err());
        assert_eq!(session.state.model.as_deref(), Some("gpt-7"));
    }

    #[test]
    fn converts_text_chunks_and_tool_calls_to_chat_events() {
        let mut state = state();
        let update = |update: Value| json!({ "jsonrpc": "2.0", "method": "session/update", "params": { "sessionId": "s1", "update": update } });
        let text = update(
            json!({ "sessionUpdate": "agent_message_chunk", "content": { "type": "text", "text": "확인" } }),
        );
        assert_eq!(state.handle(&text).1, [AgentEvent::Text("확인".into())]);
        let call = update(
            json!({ "sessionUpdate": "tool_call", "toolCallId": "c1", "title": "list_requests" }),
        );
        assert_eq!(
            state.handle(&call).1,
            [AgentEvent::ToolCall("list_requests".into(), Value::Null)]
        );
        // 진행 중 알림은 지나가고, 끝난 알림만 결과가 된다.
        let running = update(
            json!({ "sessionUpdate": "tool_call_update", "toolCallId": "c1", "status": "in_progress" }),
        );
        assert!(state.handle(&running).1.is_empty());
        let finished = update(
            json!({ "sessionUpdate": "tool_call_update", "toolCallId": "c1", "status": "completed", "rawOutput": "3" }),
        );
        assert_eq!(
            state.handle(&finished).1,
            [AgentEvent::ToolResult("list_requests".into(), "3".into())]
        );
    }

    #[test]
    fn picks_allow_for_permission_request_and_rejects_unknown_requests() {
        let mut state = state();
        let ask = json!({ "jsonrpc": "2.0", "id": 7, "method": "session/request_permission", "params": {
            "toolCall": { "rawInput": { "command": "revb call list_requests" } },
            "options": [
                { "optionId": "allow", "kind": "allow_once" },
                { "optionId": "reject", "kind": "reject_once" },
            ],
        } });
        let (out, _) = state.handle(&ask);
        assert_eq!(out[0]["id"], 7);
        assert_eq!(out[0]["result"]["outcome"]["optionId"], "allow");

        let other =
            json!({ "jsonrpc": "2.0", "id": 8, "method": "fs/read_text_file", "params": {} });
        let (out, _) = state.handle(&other);
        assert_eq!(out[0]["error"]["code"], -32601);
    }

    /// Codex asking to run `command`, as codex-acp 2.14 writes it.
    fn codex_ask(command: &str) -> Value {
        json!({ "jsonrpc": "2.0", "id": 7, "method": "session/request_permission", "params": {
            "sessionId": "codex-1",
            "toolCall": {
                "toolCallId": "c1", "kind": "execute", "status": "pending",
                "title": command, "rawInput": { "command": command, "cwd": "/tmp/w" },
            },
            "options": [
                { "optionId": "allow_once", "kind": "allow_once", "name": "Yes, proceed" },
                { "optionId": "accept_execpolicy_amendment", "kind": "allow_always",
                  "name": "Yes, and don't ask again for commands that start with `revb`" },
                { "optionId": "cancel", "kind": "reject_once", "name": "No" },
            ],
        } })
    }

    #[test]
    fn codex_runs_the_apps_own_lines_without_asking_and_one_at_a_time() {
        for line in [
            "revb list",
            "revb describe browser_click",
            "revb call browser_click '{\"key\":\"value\"}'",
            "cd /a && revb call list_requests '{}' 2>&1 | head -40",
        ] {
            let (out, events) = state().handle(&codex_ask(line));
            assert!(events.is_empty(), "{line}: {events:?}");
            assert_eq!(
                out[0]["result"]["outcome"]["optionId"], "allow_once",
                "{line}"
            );
        }
    }

    #[test]
    fn on_ask_every_time_codex_asks_before_the_app_does_something() {
        for (line, does) in [
            ("revb list", false),
            ("revb call list_requests '{}'", false),
            ("revb call cookie_delete '{\"name\":\"a\"}'", true),
            (
                "revb call browser_navigate '{\"url\":\"https://a.test/\"}'",
                true,
            ),
        ] {
            for auto_approve in [false, true] {
                let mut state = state();
                state.set_auto_approve(auto_approve);
                let (out, events) = state.handle(&codex_ask(line));
                let asked = matches!(events.as_slice(), [AgentEvent::Permission(_)]);
                assert_eq!(asked, does && !auto_approve, "{line}");
                assert_eq!(out.is_empty(), asked, "{line}");
            }
        }
    }

    #[test]
    fn where_any_shell_may_run_a_line_only_one_that_all_read_alike_runs_unasked() {
        for (line, alike) in [
            ("revb list", true),
            (
                "revb call list_requests --url-contains /api --limit 5",
                true,
            ),
            ("revb call list_requests '{}'", true),
            ("revb call list_requests --url-contains '(c);$d'", true),
            // PowerShell 5.1 leaves the double quotes out: another name, and other arguments.
            ("revb call 'list_\"requests' '{}'", false),
            ("revb call list_requests '{\"a b\":1}'", false),
            ("revb call list_requests '{\"a\":\"b\\\\c\"}'", false),
            // And an empty one altogether, so that the next word comes in its place.
            ("revb call list_requests --url-contains '' --limit 5", false),
            // cmd.exe ends the word at the space.
            (
                "revb call list_requests --url-contains 'a --limit 5'",
                false,
            ),
            // PowerShell takes the curled sign for a quote.
            (
                "revb call list_requests '{\"a\":\"\u{2019}; calc; \u{2019}\"}'",
                false,
            ),
            // cmd.exe takes no single quote for one.
            (
                "revb call list_requests '{\"a\":\"b\\\" & calc \\\"\"}'",
                false,
            ),
            ("revb call list_requests '{\"a\":\"%PATH%\"}'", false),
            ("revb call list_requests '{\n\"a\":1}'", false),
            ("revb call list_requests \"{}\"", false),
            ("revb list; revb list", false),
        ] {
            let mut state = state();
            for any_shell in [false, true] {
                state.any_shell = any_shell;
                let (out, events) = state.handle(&codex_ask(line));
                // Without the rule each of these lines is answered at once.
                assert_eq!(out.len() == 1, alike || !any_shell, "{line}");
                assert_eq!(events.is_empty(), alike || !any_shell, "{line}");
            }
        }
        assert!(!means_the_same_in_every_shell(&json!({})));
        let open = codex_ask("revb list 'a");
        assert!(!means_the_same_in_every_shell(&open["params"]));
    }

    #[test]
    fn codex_asks_about_the_lines_the_claude_chat_asks_about() {
        let mut asks: Vec<Value> = [
            "revb run steps.json",
            "revb eval page.js",
            "revb install",
            "revb upgrade",
            "ls",
            "python3 build.py",
            "revb list && ls",
            "revb call payload_probe '{}'",
        ]
        .map(codex_ask)
        .to_vec();
        // An edit names no line, and neither does a call of another tool.
        for title in ["Edit files", "Additional sandbox permissions"] {
            let mut ask = codex_ask("");
            ask["params"]["toolCall"] = json!({ "toolCallId": "c1", "title": title });
            asks.push(ask);
        }
        for ask in asks {
            let (out, events) = state().handle(&ask);
            assert!(out.is_empty(), "answered at once: {ask}");
            assert!(
                matches!(events.as_slice(), [AgentEvent::Permission(_)]),
                "{ask}"
            );
        }
    }

    #[test]
    fn codex_asks_about_the_apps_own_line_when_it_also_asks_for_more() {
        for (field, more) in [
            (
                "additionalPermissions",
                json!({ "network": null, "fileSystem": { "write": ["/tmp/other"] } }),
            ),
            ("url", json!("https://example.com")),
        ] {
            let mut ask = codex_ask("revb list");
            ask["params"]["toolCall"]["rawInput"][field] = more;
            let (out, events) = state().handle(&ask);
            assert!(out.is_empty(), "answered at once: {ask}");
            assert!(
                matches!(events.as_slice(), [AgentEvent::Permission(_)]),
                "{field}"
            );
        }
        // A field without a value asks for nothing.
        let mut ask = codex_ask("revb list");
        ask["params"]["toolCall"]["rawInput"]["additionalPermissions"] = Value::Null;
        assert!(state().handle(&ask).1.is_empty());
    }

    /// Stands in for codex-acp 2.14.1 (`AgentMode` and `setSessionMode` in its source): the
    /// modes it offers, and who reviews a request in each. No Codex runs.
    struct Codex {
        /// The offered modes, each with whether the user is the reviewer.
        modes: Vec<(&'static str, bool)>,
        current: &'static str,
    }

    impl Codex {
        fn new() -> Self {
            Self {
                modes: vec![
                    ("read-only", true),
                    ("workspace-write", true),
                    ("agent", false),
                    ("agent-full-access", false),
                ],
                current: "agent",
            }
        }

        fn answer(&mut self, message: &Value) -> Option<Value> {
            let ok =
                |result: Value| json!({ "jsonrpc": "2.0", "id": message["id"], "result": result });
            match message["method"].as_str()? {
                "session/new" => {
                    let offered: Vec<Value> = self
                        .modes
                        .iter()
                        .map(|(id, _)| json!({ "id": id, "name": id }))
                        .collect();
                    let modes = json!({ "availableModes": offered, "currentModeId": self.current });
                    Some(ok(json!({ "sessionId": "codex-1", "modes": modes })))
                }
                "session/set_mode" => {
                    let wanted = message["params"]["modeId"].as_str();
                    match self.modes.iter().find(|(id, _)| Some(*id) == wanted) {
                        Some((id, _)) => {
                            self.current = *id;
                            Some(ok(json!({})))
                        }
                        None => Some(json!({ "jsonrpc": "2.0", "id": message["id"],
                            "error": { "code": -32602, "message": "Invalid params" } })),
                    }
                }
                // The model wants to run a line that needs a yes. The app hears of it only
                // when the user is the reviewer.
                "session/prompt" => self
                    .modes
                    .contains(&(self.current, true))
                    .then(|| codex_ask("ls /")),
                _ => Some(ok(json!({}))),
            }
        }

        /// Opens a chat under the setting and sends its first prompt: whether the app was
        /// asked.
        fn open(&mut self, auto_approve: bool) -> (AcpState, bool) {
            let mut state = state();
            assert_eq!(state.set_auto_approve(auto_approve), None);
            state.waiting_prompt = Some("list the folder".into());
            let hello = state.new_session();
            let asked = self.talk(&mut state, vec![hello]);
            (state, asked)
        }

        /// Turns the switch in an open chat and sends another prompt: the mode Codex is in
        /// then, and whether the app was asked.
        fn switch(&mut self, state: &mut AcpState, on: bool) -> (&'static str, bool) {
            let change = state.set_auto_approve(on).into_iter().collect();
            self.talk(state, change);
            let prompt = state.prompt("codex-1", "and the next one");
            let asked = self.talk(state, vec![prompt]);
            (self.current, asked)
        }

        /// Passes the messages back and forth: whether the app was asked.
        fn talk(&mut self, state: &mut AcpState, mut out: Vec<Value>) -> bool {
            let mut asked = false;
            while !out.is_empty() {
                for message in std::mem::take(&mut out) {
                    let Some(answer) = self.answer(&message) else {
                        continue;
                    };
                    let (next, events) = state.handle(&answer);
                    out.extend(next);
                    asked |= events
                        .iter()
                        .any(|event| matches!(event, AgentEvent::Permission(_)));
                }
            }
            asked
        }
    }

    #[test]
    fn with_auto_approve_off_codex_asks_the_app_from_the_first_prompt() {
        let mut codex = Codex::new();
        let (state, asked) = codex.open(false);
        assert!(asked, "Codex stayed in {}", codex.current);
        assert_eq!(codex.current, "workspace-write");
        assert!(state.notes.is_empty(), "{:?}", state.notes);
    }

    #[test]
    fn with_auto_approve_on_codex_keeps_the_mode_it_starts_in() {
        for started in ["agent", "agent-full-access", "read-only", "workspace-write"] {
            let mut codex = Codex::new();
            codex.current = started;
            let (state, _) = codex.open(true);
            assert_eq!(codex.current, started);
            assert!(state.notes.is_empty(), "{:?}", state.notes);
        }
        // Its own reviewer decides.
        assert!(!Codex::new().open(true).1);
    }

    #[test]
    fn the_auto_approve_switch_takes_an_open_codex_chat_along() {
        for started in ["agent", "agent-full-access"] {
            for on in [true, false] {
                let mut codex = Codex::new();
                codex.current = started;
                let (mut state, _) = codex.open(on);
                assert_eq!(codex.switch(&mut state, false), ("workspace-write", true));
                assert_eq!(codex.switch(&mut state, true), (started, false));
                assert_eq!(codex.switch(&mut state, false), ("workspace-write", true));
                assert!(state.notes.is_empty(), "{:?}", state.notes);
            }
        }
    }

    #[test]
    fn a_codex_sandbox_the_user_chose_is_kept() {
        let mut codex = Codex::new();
        codex.current = "read-only";
        let (state, asked) = codex.open(false);
        assert!(asked);
        assert_eq!(codex.current, "read-only");
        assert!(state.notes.is_empty(), "{:?}", state.notes);

        // Only the user's own Codex settings know who reviews in a permission profile.
        let mut codex = Codex::new();
        codex.modes.push(("permission-profile:strict", true));
        codex.current = "permission-profile:strict";
        let (state, asked) = codex.open(false);
        assert!(asked);
        assert_eq!(codex.current, "permission-profile:strict");
        assert!(
            matches!(state.notes.as_slice(), [note] if note.contains("permission-profile:strict")),
            "{:?}",
            state.notes
        );
    }

    #[test]
    fn the_log_says_when_no_offered_mode_asks_the_app() {
        let mut codex = Codex::new();
        codex.modes.retain(|(_, user)| !user);
        let (state, asked) = codex.open(false);
        assert!(!asked);
        assert_eq!(codex.current, "agent");
        assert!(
            matches!(state.notes.as_slice(), [note]
                if note.contains("offers only agent, agent-full-access")),
            "{:?}",
            state.notes
        );
    }

    #[test]
    fn the_log_says_when_the_agent_refuses_the_mode() {
        for (on, kept, refused) in [
            (false, "agent", "workspace-write"),
            (true, "workspace-write", "agent"),
        ] {
            let mut codex = Codex::new();
            let (mut state, _) = codex.open(!on);
            codex.modes.retain(|(id, _)| *id != refused);
            assert_eq!(codex.switch(&mut state, on).0, kept);
            let note = format!("the agent did not change to the mode {refused}: Invalid params");
            assert_eq!(state.notes, [note]);
        }
    }

    #[test]
    fn an_agent_with_a_default_mode_is_still_put_into_it() {
        let modes = |current: &str| {
            json!({ "currentModeId": current, "availableModes": [
                { "id": "read-only" }, { "id": "workspace-write" }, { "id": "default" }, { "id": "plan" },
            ] })
        };
        for auto_approve in [true, false] {
            for started in ["plan", "read-only", "workspace-write", "default"] {
                let mut state = state();
                state.auto_approve = auto_approve;
                let opened = json!({ "jsonrpc": "2.0", "id": 2,
                    "result": { "sessionId": "s1", "modes": modes(started) } });
                let (out, _) = state.handle(&opened);
                let asked_for: Vec<_> = out.iter().map(|m| &m["params"]["modeId"]).collect();
                if started == "default" {
                    assert!(asked_for.is_empty(), "{asked_for:?}");
                } else {
                    assert_eq!(asked_for, ["default"], "{started}");
                }
                // The switch changes nothing for it.
                assert_eq!(state.set_auto_approve(!auto_approve), None);
            }
            // An agent without modes.
            assert_eq!(wanted_mode(&Value::Null, auto_approve), Ok(""));
        }
    }

    /// The agent asking to run a tool the rules call risky.
    fn risky_ask() -> Value {
        json!({ "jsonrpc": "2.0", "id": 7, "method": "session/request_permission", "params": {
            "toolCall": { "toolCallId": "c1", "title": "intruder_run" },
            "options": [
                { "optionId": "allow", "kind": "allow_once" },
                { "optionId": "reject", "kind": "reject_once" },
            ],
        } })
    }

    #[test]
    fn hands_risky_tool_permission_request_to_user_instead_of_answering() {
        let (out, events) = state().handle(&risky_ask());
        assert!(out.is_empty(), "answered at once: {out:?}");
        assert!(matches!(events.as_slice(), [AgentEvent::Permission(_)]));
    }

    #[test]
    fn user_answer_returns_to_agent_with_request_id() {
        let mut state = state();
        let (_, mut events) = state.handle(&risky_ask());
        let Some(AgentEvent::Permission(ask)) = events.pop() else {
            panic!("no permission event");
        };
        let rejected = rever_chat_core::acp_permission::RequestPermissionOutcome::Selected {
            option_id: "reject".to_owned(),
        };
        (ask.answer)(RequestPermissionResponse { outcome: rejected });
        let lines = state.outbox.take();
        let reply: Value = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(
            (
                reply["id"].as_u64(),
                reply["result"]["outcome"]["optionId"].as_str()
            ),
            (Some(7), Some("reject"))
        );
    }

    #[test]
    fn reports_failure_with_reason_when_prompt_ends_in_error() {
        let mut state = state();
        let prompt = state.prompt("s1", "hi");
        let failed = json!({ "jsonrpc": "2.0", "id": prompt["id"], "error": {
            "code": -32603, "message": "Internal error", "data": "not signed in",
        } });
        assert_eq!(
            state.handle(&failed).1,
            [AgentEvent::Failed("Internal error: not signed in".into())]
        );
        // 같은 말이 두 필드에 다 있으면 한 번만 쓴다.
        let prompt = state.prompt("s1", "hi");
        let repeated = json!({ "jsonrpc": "2.0", "id": prompt["id"], "error": {
            "code": -32000, "message": "Authentication required: sign in again", "data": "sign in again",
        } });
        assert_eq!(
            state.handle(&repeated).1,
            [AgentEvent::Failed(
                "Authentication required: sign in again".into()
            )]
        );
    }
}
