//! A chat session with the Claude Code CLI over stream-json: spawn it, send a
//! prompt, stream the reply text back.
//!
//! Follows `src/main/providers/claude-cli-provider.ts`, using the protocol code
//! already ported in rever-agent. Not ported yet: the initialize handshake and
//! model list, set_model, interrupt, and the permission prompt.
//! The app's tools are the `revb` CLI, so the only Bash requests auto-approved are
//! lines of `revb` commands that run without asking and that the risky-tool rules do not
//! gate ([`line_runs_without_asking`]): the agent can read the capture and drive the
//! page, but anything else (another program, a file, attack traffic) is asked about or
//! refused. On "Ask every time" only the lines that just read are
//! ([`rever_tool_profile::asking`]).

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};

use rever_agent::agent_env::agent_env;
use rever_agent::claude_cli::{ClaudeCliFinder, find_claude_cli};
use rever_agent::claude_cli_protocol::{
    TranslateState, TurnOutcome, Usage, claude_cli_args, claude_cli_page_args,
    claude_cli_scan_args, claude_cli_text_args, control_request, error_response, permission_denied,
    permission_response, to_permission_request, translate, turn_outcome, usage_of, user_message,
};
use rever_agent::start::{Started, start};
use rever_chat_core::acp_permission::RequestPermissionResponse;
use rever_chat_core::format_error::unfinished;
use rever_chat_core::provider_notice::{Refusal, refusal_of};
use rever_tool_profile::asking::line_only_reads;
use rever_tool_profile::risky_tools::is_risky_tool_request;
use rever_tool_profile::risky_tools::{
    asks_for_more_than_the_line, is_own_cli, own_cli_calls, own_cli_parts, part_revb_command,
    revb_words,
};
use rever_tools_api::tool::TabRef;
use serde_json::{Value, json};

pub(crate) const SESSION_ID: &str = "rever";

/// The agent asking before a tool runs. Whoever takes the event answers it: the chat
/// puts it to the user, a scan refuses it.
pub struct PermissionAsk {
    /// The ACP `RequestPermissionRequest`.
    pub request: Value,
    /// Hands the answer back to the agent.
    pub answer: Box<dyn FnOnce(RequestPermissionResponse) + Send>,
}

impl std::fmt::Debug for PermissionAsk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PermissionAsk")
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
}

// Two asks are the same when they ask the same thing; where the answer goes is not
// something to compare.
impl PartialEq for PermissionAsk {
    fn eq(&self, other: &Self) -> bool {
        self.request == other.request
    }
}

/// What a scan may run with nobody to ask: tool calls, or reading the tool list,
/// through the `revb` the app put on the PATH. `revb run` runs a batch, and a
/// `revb` found by a path is not necessarily the app's.
fn scan_allows(command: &str) -> bool {
    let Some(parts) = own_cli_parts(command) else {
        return false;
    };
    let mut tool = false;
    for part in parts {
        // A `cd` or an `echo` is in a line only to keep it readable.
        if let Some(command) = part_revb_command(part) {
            let mut words = revb_words(command).into_iter();
            if !matches!(
                (words.next().as_deref(), words.next().as_deref()),
                (Some("revb"), Some("call" | "list" | "describe" | "skill"))
            ) {
                return false;
            }
            tool = true;
        }
    }
    tool
}

/// Lines for an agent's stdin that are ready only after its `drain` returned: the
/// answer to a permission the user took a while to give. The next `drain` writes them.
#[derive(Clone)]
pub(crate) struct Outbox {
    lines: Arc<Mutex<Vec<String>>>,
    wake: Arc<dyn Fn() + Send + Sync>,
}

impl Outbox {
    pub(crate) fn new(wake: Arc<dyn Fn() + Send + Sync>) -> Self {
        Self {
            lines: Arc::default(),
            wake,
        }
    }

    /// Queue `line` and wake the app, which drains the session.
    pub(crate) fn push(&self, line: String) {
        self.lines
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(line);
        (self.wake)();
    }

    pub(crate) fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.lines.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// True while a user-confirmed Red Team scan runs: the app's own risky browser
/// tools (probes, mutated replays) auto-approve for its worker turns. The
/// capture-not-send fence stays the safety net — off loopback it still answers
/// mutations with a synthetic 204. Chat turns cannot run concurrently with a
/// scan, so the global cannot leak into an ordinary turn.
pub static REDTEAM_SCAN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The only tools a scan's workers may call while it is set. An exploring API scan
/// puts its page tools here: its workers run without `REDTEAM_SCAN` and the
/// probe tools would otherwise pass as not risky. A call outside the list asks for
/// permission and the scan refuses it. Chat turns do not run with a scan.
pub static SCAN_TOOL_ALLOW: Mutex<Option<&'static [&'static str]>> = Mutex::new(None);

/// Whether `command` is `revb` tool calls or reads only and every tool it calls is
/// in `allow`. Under a public exploration's list every call also passes
/// [`public_call_refusal`].
fn allow_list_allows(command: &str, allow: &[&str]) -> bool {
    scan_allows(command)
        && own_cli_calls(command)
            .iter()
            .all(|(tool, _)| allow.contains(&tool.as_str()))
        && (allow != crate::scan::EXPLORE_TOOLS_PUBLIC || public_call_refusal(command).is_none())
}

/// Why a public exploration refuses `command` before it runs: every call names its
/// tab in a JSON argument, and `list_endpoints` reads that tab and not every site.
/// The app checks the tab is the scan's when the call acts on it.
fn public_call_refusal(command: &str) -> Option<&'static str> {
    let narrow = |tool: &str, args: Option<&Value>| {
        let Some(args) = args.and_then(Value::as_object) else {
            return false;
        };
        let tab = matches!(TabRef::parse(args.get("tab")), Ok(Some(_)));
        let wide = tool == "list_endpoints"
            && (args.contains_key("host") || args.get("all").is_some_and(|all| all != false));
        tab && !wide
    };
    let refused = own_cli_calls(command)
        .iter()
        .any(|(tool, args)| !narrow(tool, args.as_ref()));
    refused.then_some(PUBLIC_DENIAL)
}

/// What a public exploration's worker is told when a call does not name its tab.
pub const PUBLIC_DENIAL: &str = "Not allowed while this scan explores a public site. \
    Every call names your own tab in one JSON argument, for example \
    revb call browser_snapshot '{\"tab\":\"t3\"}' with the tab id from your instructions. \
    list_endpoints takes only \"tab\" and \"limit\": no \"all\" and no \"host\".";

/// The denial for a call a public exploration refuses ([`public_call_refusal`]), when
/// the scan holds that tool list.
fn public_denial(request: &Value) -> Option<&'static str> {
    let public = *SCAN_TOOL_ALLOW
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        == Some(crate::scan::EXPLORE_TOOLS_PUBLIC);
    let command = request.pointer("/input/command").and_then(Value::as_str)?;
    (public && is_own_cli(command))
        .then(|| public_call_refusal(command))
        .flatten()
}

/// Why a scan refused a tool call. A scan has nobody to ask, so the model is told
/// the rule and corrects its command in the next turn instead of guessing.
pub const SCAN_DENIAL: &str = "Not allowed in an unattended scan. Run a tool as one \
    `revb call` command: no other program, no file, no heredoc, no `revb run`. The \
    argument is one valid JSON object in single quotes, with an apostrophe in it written \
    as '\\''. A leading `cd <folder> &&`, a trailing `2>&1` and a pipe into head, tail, \
    grep or jq are fine. Behind the pipe use short options only (`-C3` or `-r`) with the \
    pattern last and in quotes and no file name. Put URLs in quotes. \
    Example: revb call list_requests '{}'";

/// Why a text session refused a tool call.
const NO_TOOLS: &str = "No tool is available in this session. Answer with text only.";

#[derive(Debug, PartialEq)]
pub enum AgentEvent {
    /// A piece of the reply, in order.
    Text(String),
    /// A tool call started carrying its full input: (name, input).
    ToolCall(String, Value),
    /// A tool call finished: (name, the result text).
    ToolResult(String, String),
    /// The turn finished normally.
    Done,
    /// The turn ended without a whole answer, for this reason. The session goes on.
    Unfinished(String),
    /// The turn or the CLI itself failed; the session is no longer usable.
    Failed(String),
    /// The agent waits for a yes or no before it runs a tool.
    Permission(PermissionAsk),
    /// Tokens one model call spent. Only the Claude Code CLI reports them.
    Usage(Usage),
    /// Claude refused a message. The turn goes on, or ends with its own event.
    Refusal(Refusal),
    /// The model that answers from here on. Only the Claude Code CLI names it.
    Model(String),
}

/// The tool events one ACP update carries: `tool_call` names the call,
/// `tool_call_update` carries its input (in_progress) or output (completed).
/// `names` maps call ids to names across the stream.
fn tool_events(
    update: &Value,
    names: &mut std::collections::HashMap<String, String>,
) -> Vec<AgentEvent> {
    let id = update["toolCallId"].as_str().unwrap_or_default().to_owned();
    match update["sessionUpdate"].as_str() {
        Some("tool_call") => {
            let name = update["title"].as_str().unwrap_or_default().to_owned();
            if !id.is_empty() && !name.is_empty() {
                names.insert(id, name);
            }
            Vec::new()
        }
        Some("tool_call_update") => {
            let name = names.get(&id).cloned().unwrap_or_default();
            if let Some(input) = update.get("rawInput").filter(|value| !value.is_null()) {
                Vec::from([AgentEvent::ToolCall(name, input.clone())])
            } else if let Some(output) = update["rawOutput"].as_str() {
                Vec::from([AgentEvent::ToolResult(name, output.to_owned())])
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    }
}

/// A chat session with one agent, whichever way it is reached: the Claude Code CLI,
/// an ACP binary, or a provider's API. The app pumps [`ChatAgent::drain`] whenever the
/// session woke it.
// `Send`: a workflow drives its agent from the executor's thread.
pub trait ChatAgent: Send {
    /// Hand the agent the user's message; its answer arrives through `drain`.
    fn send(&mut self, text: &str) -> Result<(), String>;
    /// Everything that happened since the last call.
    fn drain(&mut self) -> Vec<AgentEvent>;
    /// Use another model from the next message on, keeping the conversation.
    fn set_model(&mut self, model: &str) -> Result<(), String>;
    /// The chat's auto-approve setting, at the start of a session and on every switch. With
    /// it off the agent asks before each call that does something. A session that is not told
    /// (a worker of a scan the user started) keeps it on.
    fn set_auto_approve(&mut self, _on: bool) {}
}

impl ChatAgent for AgentSession {
    fn send(&mut self, text: &str) -> Result<(), String> {
        AgentSession::send(self, text)
            .map_err(|error| format!("Claude Code CLI is not accepting input: {error}"))
    }

    fn drain(&mut self) -> Vec<AgentEvent> {
        AgentSession::drain(self)
    }

    fn set_model(&mut self, model: &str) -> Result<(), String> {
        AgentSession::set_model(self, model).map_err(|error| error.to_string())
    }

    fn set_auto_approve(&mut self, on: bool) {
        self.auto_approve = on;
    }
}

pub struct AgentSession {
    child: Started,
    stdin: ChildStdin,
    inbox: Arc<Mutex<Vec<Value>>>,
    state: TranslateState,
    /// toolCallId → tool name, so a `tool_call_update` can be attributed.
    tool_names: std::collections::HashMap<String, String>,
    /// What the response in progress reported of its usage, so that no side of it
    /// is counted twice.
    usage_counted: Usage,
    outbox: Outbox,
    /// A session that only writes text: every tool request is refused.
    no_tools: bool,
    /// The chat's setting ([`ChatAgent::set_auto_approve`]).
    auto_approve: bool,
    /// A scan's worker. Nobody is there to ask: what it may not run by itself is refused
    /// with [`SCAN_DENIAL`].
    scan_worker: bool,
    /// What to say once the interrupted answer has ended ([`AgentSession::interrupt_with`]).
    last_message: Option<String>,
    /// The model that answered last ([`AgentEvent::Model`]).
    model: Option<String>,
}

/// The model that writes the answer a line of the CLI's stream belongs to. A text of the
/// CLI itself is signed `<synthetic>`: no model wrote it.
fn model_of(message: &Value) -> Option<&str> {
    let model = match message["type"].as_str()? {
        "stream_event" => &message["event"]["message"]["model"],
        "assistant" => &message["message"]["model"],
        _ => return None,
    };
    model.as_str().filter(|model| !model.starts_with('<'))
}

/// Shell agents learn the app tools through the revb guide.
fn cli_args(model: Option<&str>) -> Vec<String> {
    claude_cli_args(model)
}

/// Whether a `can_use_tool` request is answered "allow" without asking — see the
/// module comment. ToolSearch only loads tool schemas. `red_team`: a worker of a running Red
/// Team scan asks. A workflow can run beside it, and its steps get nothing from the scan.
fn auto_allowed(request: &Value, auto_approve: bool, red_team: bool) -> bool {
    let name = request["tool_name"].as_str().unwrap_or_default();
    if name == "ToolSearch" {
        return true;
    }
    // The app's tools run through `revb` in a shell; every other command is the
    // user's to approve.
    if name != "Bash" {
        return false;
    }
    let command = request
        .pointer("/input/command")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !is_own_cli(command) {
        return false;
    }
    if REDTEAM_SCAN.load(std::sync::atomic::Ordering::Relaxed) && !scan_allows(command) {
        return false;
    }
    let allow = *SCAN_TOOL_ALLOW
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if allow.is_some_and(|allow| !allow_list_allows(command, allow)) {
        return false;
    }
    red_team || line_runs_without_asking(&to_permission_request(SESSION_ID, request), auto_approve)
}

/// Whether a chat answers an agent's permission request with yes by itself, whichever
/// agent it is: the request is for a shell line of the app's own CLI without a risky tool,
/// and for nothing beside the line. Without auto-approve the line has to only read, too.
pub(crate) fn line_runs_without_asking(ask: &Value, auto_approve: bool) -> bool {
    ask.pointer("/toolCall/rawInput/command")
        .and_then(Value::as_str)
        .is_some_and(|line| is_own_cli(line) && (auto_approve || line_only_reads(line)))
        && !is_risky_tool_request(ask)
        && !asks_for_more_than_the_line(ask)
}

/// Remove the wrapper written by older builds, leaving custom launchers alone.
pub(crate) fn remove_legacy_revb_shim(data_dir: &Path) {
    let path = data_dir.join("bin/revb");
    if !path.symlink_metadata().is_ok_and(|meta| meta.is_file()) {
        return;
    }
    if let Ok(script) = std::fs::read_to_string(&path)
        && let Some(exec) = script.strip_prefix("#!/bin/sh\nexec ")
        && (exec.starts_with("node '") || exec.contains("/node' '"))
        && exec.ends_with("/revb.mjs' \"$@\"\n")
    {
        let _ = std::fs::remove_file(path);
    }
}

/// The bundled and development binaries both live beside the app executable.
/// The app's own workers never start the app: after the user quits it, a
/// worker's next revb call must fail instead of reopening it.
pub(crate) fn prepend_revb_path(cmd: &mut Command) {
    cmd.env("REVER_NO_LAUNCH", "1");
    let dir = std::env::var_os("REVER_REVB_DIR")
        .map(PathBuf::from)
        .or_else(|| std::env::current_exe().ok()?.parent().map(Path::to_owned));
    let revb = format!("revb{}", std::env::consts::EXE_SUFFIX);
    if let Some(dir) = dir.filter(|dir| dir.join(&revb).is_file()) {
        prepend_to_path(cmd, &dir);
    } else {
        eprintln!("[agent] revb not found beside rever. Build revb or set REVER_REVB_DIR.");
    }
}

fn prepend_to_path(cmd: &mut Command, dir: &Path) {
    let path = cmd
        .get_envs()
        .find(|(key, _)| *key == "PATH")
        .and_then(|(_, value)| value.map(ToOwned::to_owned))
        .or_else(|| std::env::var_os("PATH"))
        .unwrap_or_default();
    let paths = std::iter::once(dir.to_owned()).chain(std::env::split_paths(&path));
    if let Ok(path) = std::env::join_paths(paths) {
        cmd.env("PATH", path);
    }
}

/// `env` for a scan's CLI session, with the CLI's auto memory off. Every session of the
/// app runs in one folder, so the CLI would hand a note on one site to the next scan.
fn scan_env<'a>(env: &[(&'a str, String)]) -> Vec<(&'a str, String)> {
    let mut env = env.to_vec();
    env.push(("CLAUDE_CODE_DISABLE_AUTO_MEMORY", "1".to_owned()));
    env
}

fn cli_command(program: &str, cwd: &Path, args: &[String], env: &[(&str, String)]) -> Command {
    let mut cmd = Command::new(program);
    // An app started from the Finder has a short PATH, and `claude` from npm is a script that
    // looks there for its node. Only the PATH: the model of the CLI is the user's here.
    let path = agent_env(program, &ClaudeCliFinder::new()).remove("PATH");
    cmd.args(args)
        .current_dir(cwd)
        .envs(path.map(|path| ("PATH", path)))
        .envs(env.iter().map(|(key, value)| (key, value)))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    prepend_revb_path(&mut cmd);
    cmd
}

/// `REVER_CLAUDE_CLI` wins; otherwise the `claude` that the guide and the picker show as
/// ready. An `env` with a PATH of its own names the place to look first.
fn spawn_cli(cwd: &Path, args: &[String], env: &[(&str, String)]) -> Result<Started, String> {
    let program = match std::env::var("REVER_CLAUDE_CLI") {
        Ok(path) if !path.is_empty() => Some(path),
        _ => match env.iter().find(|(key, _)| *key == "PATH") {
            Some((_, path)) => find_claude_cli(Some(path)),
            None => ClaudeCliFinder::new().find().map(str::to_owned),
        },
    };
    let failed = |why: String| format!("Claude Code CLI could not be started ({why})");
    let program = program.ok_or_else(|| failed("claude was not found".to_owned()))?;
    start(&mut cli_command(&program, cwd, args, env))
        .map_err(|error| failed(format!("{program}: {error}")))
}

/// The stream-json control request that changes the session's model, as one line.
fn set_model_request(model: &str) -> String {
    let request = json!({
        "type": "control_request",
        "request_id": format!("rever-set-model-{model}"),
        "request": { "subtype": "set_model", "model": model },
    });
    format!("{request}\n")
}

impl AgentSession {
    /// `wake` is called from a reader thread whenever [`AgentSession::drain`] has something new.
    /// `model` is the CLI's `--model`; `None` leaves the CLI's own default.
    pub fn spawn(
        cwd: &Path,
        model: Option<&str>,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> Result<Self, String> {
        Self::start(cwd, &cli_args(model), &[], wake, false)
    }

    /// A scan worker's session: [`AgentSession::spawn`] without the CLI's auto memory and
    /// without a way to write files, and with extra env (another backend, as
    /// [`crate::chat_agents::glm_cli_env`] gives).
    pub fn spawn_scan_worker(
        cwd: &Path,
        model: Option<&str>,
        env: &[(&str, String)],
        wake: impl Fn() + Send + Sync + 'static,
    ) -> Result<Self, String> {
        Self::spawn_worker(cwd, &claude_cli_scan_args(model), env, wake)
    }

    /// The same for a worker that drives a page of an API scan ([`claude_cli_page_args`]).
    pub fn spawn_page_worker(
        cwd: &Path,
        model: Option<&str>,
        env: &[(&str, String)],
        wake: impl Fn() + Send + Sync + 'static,
    ) -> Result<Self, String> {
        Self::spawn_worker(cwd, &claude_cli_page_args(model), env, wake)
    }

    fn spawn_worker(
        cwd: &Path,
        args: &[String],
        env: &[(&str, String)],
        wake: impl Fn() + Send + Sync + 'static,
    ) -> Result<Self, String> {
        let mut session = Self::start(cwd, args, &scan_env(env), wake, false)?;
        session.scan_worker = true;
        // Before its first prompt, so before its first call.
        let started = rever_control::agent::process(session.pid()).map(|cli| cli.started);
        rever_tools_api::caller::add_scan_session(session.pid(), started);
        Ok(session)
    }

    /// A scan's session that only writes text (its report's summaries): no auto memory, no
    /// built-in tool, no tool guide, and every tool request it still makes is refused.
    pub fn spawn_text(
        cwd: &Path,
        model: Option<&str>,
        env: &[(&str, String)],
        wake: impl Fn() + Send + Sync + 'static,
    ) -> Result<Self, String> {
        let args = claude_cli_text_args(model);
        Self::start(cwd, &args, &scan_env(env), wake, true)
    }

    fn start(
        cwd: &Path,
        args: &[String],
        env: &[(&str, String)],
        wake: impl Fn() + Send + Sync + 'static,
        no_tools: bool,
    ) -> Result<Self, String> {
        std::fs::create_dir_all(cwd).map_err(|error| format!("{}: {error}", cwd.display()))?;
        let mut child = spawn_cli(cwd, args, env)?;
        let (Some(stdin), Some(stdout), Some(mut stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            return Err("Claude Code CLI started without its pipes".to_owned());
        };
        let inbox = Arc::new(Mutex::new(Vec::new()));
        let stderr_text = Arc::new(Mutex::new(String::new()));
        let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(wake);
        let outbox = Outbox::new(wake.clone());
        {
            // Drained so a chatty CLI cannot block on a full pipe; kept for the exit message.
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
                // stdout closed: the CLI is gone. Give stderr a moment to be collected.
                std::thread::sleep(std::time::Duration::from_millis(100));
                let detail = stderr_text.lock().unwrap().trim().to_owned();
                inbox
                    .lock()
                    .unwrap()
                    .push(json!({ "type": "rever_exit", "detail": detail }));
                wake();
            });
        }
        Ok(Self {
            child,
            stdin,
            inbox,
            state: TranslateState::default(),
            tool_names: std::collections::HashMap::new(),
            usage_counted: Usage::default(),
            outbox,
            no_tools,
            auto_approve: true,
            scan_worker: false,
            last_message: None,
            model: None,
        })
    }

    /// The process id of the CLI.
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn send(&mut self, text: &str) -> std::io::Result<()> {
        self.stdin.write_all(user_message(text).as_bytes())?;
        self.stdin.flush()
    }

    /// End what the session is doing and have it answer `text` instead. The turn ends
    /// with that answer: the end of the interrupted one is not reported.
    pub fn interrupt_with(&mut self, text: &str) -> std::io::Result<()> {
        // Sent once the interrupted answer has ended, so the interrupt cannot take it along.
        self.last_message = Some(text.to_owned());
        let stop = control_request("rever-interrupt", &json!({ "subtype": "interrupt" }));
        self.stdin.write_all(stop.as_bytes())?;
        self.stdin.flush()
    }

    /// Switch the running session to another model; the conversation is kept.
    pub fn set_model(&mut self, model: &str) -> std::io::Result<()> {
        self.stdin.write_all(set_model_request(model).as_bytes())?;
        self.stdin.flush()
    }

    /// Handle everything the CLI has said since the last call.
    pub fn drain(&mut self) -> Vec<AgentEvent> {
        // Answers the user gave since the last call.
        for line in self.outbox.take() {
            let _ = self.stdin.write_all(line.as_bytes());
        }
        let _ = self.stdin.flush();
        let messages = std::mem::take(&mut *self.inbox.lock().unwrap());
        let mut events = Vec::new();
        for message in messages {
            events.extend(refusal_of(&message).map(AgentEvent::Refusal));
            if let Some(model) = model_of(&message)
                && self.model.as_deref() != Some(model)
            {
                self.model = Some(model.to_owned());
                events.push(AgentEvent::Model(model.to_owned()));
            }
            match message["type"].as_str() {
                Some("control_request") => {
                    let id = message["request_id"].as_str().unwrap_or_default();
                    let request = &message["request"];
                    let red_team =
                        self.scan_worker && REDTEAM_SCAN.load(std::sync::atomic::Ordering::Relaxed);
                    let reply = if request["subtype"] != "can_use_tool" {
                        error_response(id, "unsupported control request")
                    } else if self.no_tools {
                        permission_denied(id, NO_TOOLS)
                    } else if auto_allowed(request, self.auto_approve, red_team) {
                        let allow =
                            json!({ "outcome": { "outcome": "selected", "optionId": "allow" } });
                        permission_response(id, &allow, request.get("input"))
                    } else if self.scan_worker {
                        permission_denied(id, public_denial(request).unwrap_or(SCAN_DENIAL))
                    } else {
                        // Someone has to say yes: the answer comes through the outbox.
                        let (outbox, id) = (self.outbox.clone(), id.to_owned());
                        let input = request.get("input").cloned();
                        events.push(AgentEvent::Permission(PermissionAsk {
                            request: to_permission_request(SESSION_ID, request),
                            answer: Box::new(move |answer| {
                                let answer = serde_json::to_value(answer).unwrap_or_default();
                                outbox.push(permission_response(&id, &answer, input.as_ref()));
                            }),
                        }));
                        continue;
                    };
                    let _ = self
                        .stdin
                        .write_all(reply.as_bytes())
                        .and_then(|_| self.stdin.flush());
                }
                // The answer that was interrupted ended: its session gets the last message.
                Some("result") if self.last_message.is_some() => {
                    let text = self.last_message.take().unwrap_or_default();
                    if let Err(error) = self.send(&text) {
                        events.push(AgentEvent::Failed(error.to_string()));
                    }
                }
                Some("result") => events.push(match turn_outcome(&message, false) {
                    // The event of the refusal says it already.
                    _ if refusal_of(&message).is_some() => AgentEvent::Done,
                    TurnOutcome::StopReason(reason) => match unfinished(&reason) {
                        Some(why) => AgentEvent::Unfinished(why.to_owned()),
                        None => AgentEvent::Done,
                    },
                    // The CLI takes the next message after a request that failed.
                    TurnOutcome::Error(error) if message["subtype"] == "success" => {
                        AgentEvent::Unfinished(error)
                    }
                    TurnOutcome::Error(error) => AgentEvent::Failed(error),
                }),
                Some("rever_exit") => {
                    let detail = message["detail"].as_str().unwrap_or_default();
                    let last_line = detail.lines().last().unwrap_or("no output");
                    events.push(AgentEvent::Failed(format!(
                        "Claude Code exited: {last_line}"
                    )));
                }
                _ => {
                    events
                        .extend(usage_of(&message, &mut self.usage_counted).map(AgentEvent::Usage));
                    for note in translate(&message, SESSION_ID, &mut self.state) {
                        let update = &note["update"];
                        if update["sessionUpdate"] == "agent_message_chunk" {
                            if let Some(text) = update["content"]["text"].as_str() {
                                events.push(AgentEvent::Text(text.to_owned()));
                            }
                        } else {
                            events.extend(tool_events(update, &mut self.tool_names));
                        }
                    }
                }
            }
        }
        events
    }
}

impl Drop for AgentSession {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With auto-approve on, as a session starts.
    fn auto_allowed(request: &Value) -> bool {
        super::auto_allowed(request, true, false)
    }

    #[test]
    fn keeps_the_agent_isolated_from_user_settings() {
        let args = cli_args(None);
        assert!(args.iter().any(|arg| arg == "--strict-mcp-config"));
        // 빈 값 인자가 제자리에 남아야 한다(뒤 인자를 값으로 먹지 않게).
        let at = args
            .iter()
            .position(|arg| arg == "--setting-sources")
            .unwrap();
        assert_eq!(args[at + 1], "");
        assert_eq!(args[at + 2], "--disallowed-tools");
    }

    const AUTO_MEMORY_SWITCH: &str = "CLAUDE_CODE_DISABLE_AUTO_MEMORY";

    #[test]
    fn a_scan_session_starts_without_auto_memory_and_a_worker_without_write_tools() {
        use std::os::unix::fs::PermissionsExt;
        // A stand-in CLI, found on the session's PATH, that prints what it was given.
        let bin = crate::scan::Scratch::new("auto-memory");
        let cli = bin.path().join("claude");
        let script = format!(
            "#!/bin/sh
            until [ \"$1\" = --disallowed-tools ]; do shift; done
            echo '{{\"memory_off\":\"'${AUTO_MEMORY_SWITCH}'\",\"url\":\"'$ANTHROPIC_BASE_URL'\",\"denied\":\"'\"$2\"'\"}}'\n"
        );
        std::fs::write(&cli, script).unwrap();
        std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = ("PATH", bin.path().display().to_string());

        let claude = vec![path.clone()];
        let mut glm = crate::chat_agents::glm_cli_env("k", None);
        glm.push(path);
        let zai = Some("https://api.z.ai/api/anthropic");
        for (env, url) in [(claude, None), (glm, zai)] {
            for text_only in [false, true] {
                let (tx, rx) = std::sync::mpsc::channel();
                let wake = move || {
                    let _ = tx.send(());
                };
                let session = if text_only {
                    AgentSession::spawn_text(bin.path(), None, &env, wake)
                } else {
                    AgentSession::spawn_scan_worker(bin.path(), None, &env, wake)
                }
                .unwrap();
                rx.recv_timeout(std::time::Duration::from_secs(20)).unwrap();
                let got = session.inbox.lock().unwrap()[0].clone();
                assert_eq!(got["memory_off"], "1", "text only {text_only}: {got}");
                assert_eq!(session.scan_worker, !text_only);
                if let Some(url) = url {
                    assert_eq!(got["url"], url, "the backend's env stays");
                }
                // The summary session has no built-in tool to refuse.
                if !text_only {
                    let denied = "Task,Agent,Workflow,Write,Edit,NotebookEdit,Edit(//**)";
                    assert_eq!(got["denied"], denied);
                }
            }
        }
    }

    #[test]
    fn a_chat_session_keeps_the_auto_memory_and_the_write_tools_of_the_cli() {
        let cmd = cli_command("claude", Path::new("/made/up"), &cli_args(None), &[]);
        assert!(!cmd.get_envs().any(|(key, _)| key == AUTO_MEMORY_SWITCH));
        assert!(cmd.get_args().any(|arg| arg == "Task,Agent,Workflow"));
    }

    // The guide showed the `claude` of npm as ready, and an app from the Finder did not look
    // where it is. It is a script too, and the short PATH of such an app has no node for it.
    #[test]
    fn the_chat_starts_the_claude_that_the_guide_shows() {
        use std::os::unix::fs::PermissionsExt;
        const HOME_OF_ITS_OWN: &str = "REVER_TEST_HOME";
        let Some(home) = std::env::var_os(HOME_OF_ITS_OWN) else {
            let home = crate::scan::Scratch::new("npm");
            let bin = home.path().join(".npm-global/bin");
            std::fs::create_dir_all(&bin).unwrap();
            for (name, script) in [
                ("claude", "#!/usr/bin/env node-of-this-test\n"),
                ("node-of-this-test", "#!/bin/sh\necho '{\"ran\":true}'\n"),
            ] {
                std::fs::write(bin.join(name), script).unwrap();
                let runs = std::fs::Permissions::from_mode(0o755);
                std::fs::set_permissions(bin.join(name), runs).unwrap();
            }
            // In a process of its own, for the environment.
            let run = Command::new(std::env::current_exe().unwrap())
                .arg("the_chat_starts_the_claude_that_the_guide_shows")
                .env(HOME_OF_ITS_OWN, home.path())
                .env("HOME", home.path())
                .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
                .env_remove("REVER_CLAUDE_CLI")
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&run.stdout);
            assert!(run.status.success() && said.contains("1 passed"), "{said}");
            return;
        };
        let home = PathBuf::from(home);
        let shown = ClaudeCliFinder::new().find().map(PathBuf::from).unwrap();
        // A real one in a folder of the whole computer comes first. It is not to be started.
        if !shown.starts_with(&home) {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let wake = move || {
            let _ = tx.send(());
        };
        let session = AgentSession::spawn(&home, None, wake).unwrap();
        rx.recv_timeout(std::time::Duration::from_secs(20)).unwrap();
        assert_eq!(session.inbox.lock().unwrap()[0], json!({ "ran": true }));
    }

    /// A session whose CLI is `cat`: what the session writes comes back as a line.
    fn echo_session(no_tools: bool) -> (AgentSession, BufReader<std::process::ChildStdout>) {
        let mut cat = Command::new("cat");
        cat.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut child = start(&mut cat).expect("cat");
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let session = AgentSession {
            child,
            stdin,
            inbox: Arc::default(),
            state: TranslateState::default(),
            tool_names: std::collections::HashMap::new(),
            usage_counted: Usage::default(),
            outbox: Outbox::new(Arc::new(|| ())),
            no_tools,
            auto_approve: true,
            scan_worker: false,
            last_message: None,
            model: None,
        };
        (session, BufReader::new(stdout))
    }

    #[test]
    fn a_text_session_refuses_every_tool_request() {
        let (mut session, mut echo) = echo_session(true);
        let asks = [
            ("r1", "ToolSearch", json!({})),
            (
                "r2",
                "Bash",
                json!({ "command": "revb call list_requests '{}'" }),
            ),
            ("r3", "Read", json!({ "file_path": "/made/up" })),
        ];
        for (id, tool, input) in &asks {
            session.inbox.lock().unwrap().push(json!({
                "type": "control_request",
                "request_id": id,
                "request": request(tool, input.clone()),
            }));
        }
        let events = session.drain();
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, AgentEvent::Permission(_))),
            "{events:?}"
        );
        for (id, _, _) in &asks {
            let mut line = String::new();
            echo.read_line(&mut line).unwrap();
            let reply: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(reply["response"]["request_id"], *id, "{line}");
            assert_eq!(reply["response"]["response"]["behavior"], "deny", "{line}");
        }
    }

    #[test]
    fn the_end_of_a_turn_says_whether_there_is_an_answer() {
        let end = |result: Value| {
            let (mut session, _echo) = echo_session(false);
            let mut message = json!({ "type": "result", "subtype": "success", "is_error": false,
                "result": "", "stop_reason": "end_turn" });
            for (key, value) in result.as_object().unwrap() {
                message[key] = value.clone();
            }
            // The CLI writes its own words as a whole message that no model wrote.
            session.inbox.lock().unwrap().extend([
                json!({ "type": "assistant", "message": { "model": "<synthetic>",
                    "content": [{ "type": "text", "text": message["result"] }] } }),
                message,
            ]);
            session.drain()
        };
        let unfinished = |why: &str| [AgentEvent::Unfinished(why.to_owned())];
        let limit = "You've hit your session limit · resets 3:45pm";
        assert_eq!(
            end(json!({ "is_error": true, "result": limit })),
            unfinished(limit)
        );
        assert_eq!(
            end(json!({ "stop_reason": "max_tokens" })),
            unfinished("the reply hit the output limit")
        );
        assert_eq!(end(json!({})), [AgentEvent::Done]);
        // The event of the refusal says it, and a scan goes on after one.
        assert_eq!(
            end(json!({ "is_error": true, "result": "x", "stop_reason": "refusal" })),
            [AgentEvent::Refusal(Refusal::default()), AgentEvent::Done]
        );
        assert_eq!(
            end(json!({ "subtype": "error_max_turns", "is_error": true, "errors": ["too many"] })),
            [AgentEvent::Failed(
                "Claude Code turn failed: too many".into()
            )]
        );
    }

    #[test]
    fn chosen_model_goes_into_start_args_and_switch_request() {
        let args = cli_args(Some("claude-opus-5-5"));
        let at = args.iter().position(|arg| arg == "--model").unwrap();
        assert_eq!(args[at + 1], "claude-opus-5-5");
        assert!(!cli_args(None).iter().any(|arg| arg == "--model"));

        let line = set_model_request("claude-opus-5-5");
        assert!(line.ends_with('\n'), "한 줄에 한 요청이다");
        let request: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(request["type"], "control_request");
        assert_eq!(request["request"]["subtype"], "set_model");
        assert_eq!(request["request"]["model"], "claude-opus-5-5");
    }

    fn request(tool: &str, input: Value) -> Value {
        json!({ "subtype": "can_use_tool", "tool_name": tool, "input": input })
    }

    #[test]
    fn tool_call_registers_name_and_emits_input_and_output_events() {
        let mut names = std::collections::HashMap::new();
        let named = json!({
            "sessionUpdate": "tool_call", "toolCallId": "t1", "title": "finding_add"
        });
        assert!(tool_events(&named, &mut names).is_empty());
        assert_eq!(names.get("t1").map(String::as_str), Some("finding_add"));

        let input = json!({
            "sessionUpdate": "tool_call_update", "toolCallId": "t1",
            "rawInput": { "title": "XSS in q" }, "status": "in_progress"
        });
        assert_eq!(
            tool_events(&input, &mut names),
            vec![AgentEvent::ToolCall(
                "finding_add".into(),
                json!({ "title": "XSS in q" })
            )]
        );

        let output = json!({
            "sessionUpdate": "tool_call_update", "toolCallId": "t1",
            "rawOutput": "added #7", "status": "completed"
        });
        assert_eq!(
            tool_events(&output, &mut names),
            vec![AgentEvent::ToolResult(
                "finding_add".into(),
                "added #7".to_owned()
            )]
        );
    }

    #[test]
    fn unregistered_call_id_emits_event_with_empty_name() {
        let mut names = std::collections::HashMap::new();
        let output = json!({
            "sessionUpdate": "tool_call_update", "toolCallId": "ghost", "rawOutput": "x"
        });
        assert_eq!(
            tool_events(&output, &mut names),
            vec![AgentEvent::ToolResult(String::new(), "x".to_owned())]
        );
    }

    #[test]
    fn removes_only_the_legacy_revb_shim() {
        let data = crate::scan::Scratch::new("revb-shim");
        let bin = data.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let path = bin.join("revb");
        for node in ["node", "'/opt/homebrew/bin/node'"] {
            std::fs::write(&path, format!("#!/bin/sh\nexec {node} '/Rever Browser.app/Contents/Resources/bin/revb.mjs' \"$@\"\n")).unwrap();
            remove_legacy_revb_shim(data.path());
            assert!(!path.exists());
        }
        std::fs::write(&path, "#!/bin/sh\nexec /custom/revb \"$@\"\n").unwrap();
        remove_legacy_revb_shim(data.path());
        assert!(path.exists());
    }

    #[test]
    fn revb_comes_first_and_preserves_the_agent_path() {
        let mut cmd = Command::new("agent");
        cmd.env("PATH", "/agent/bin:/usr/bin");
        prepend_to_path(&mut cmd, Path::new("/Rever Browser.app/Contents/MacOS"));
        let (_, path) = cmd.get_envs().find(|(key, _)| *key == "PATH").unwrap();
        assert_eq!(
            path.unwrap(),
            "/Rever Browser.app/Contents/MacOS:/agent/bin:/usr/bin"
        );
    }

    #[test]
    fn agent_workers_never_start_the_app() {
        let mut cmd = Command::new("agent");
        prepend_revb_path(&mut cmd);
        let flag = cmd.get_envs().find(|(key, _)| *key == "REVER_NO_LAUNCH");
        assert_eq!(flag, Some(("REVER_NO_LAUNCH".as_ref(), Some("1".as_ref()))));
    }

    #[test]
    fn a_revb_call_inside_a_folder_change_and_a_reader_is_allowed() {
        assert!(auto_allowed(&request(
            "Bash",
            json!({ "command": "cd /repo && revb call list_requests '{}' 2>&1 | head -40" })
        )));
    }

    #[test]
    fn a_scan_runs_tool_calls_and_tool_reads_of_the_revb_on_the_path_only() {
        assert!(scan_allows(
            "cd /repo && revb call list_requests '{}' | head"
        ));
        assert!(scan_allows("revb list"));
        assert!(scan_allows("revb describe finding_add"));
        assert!(scan_allows("revb skill"));
        assert!(!scan_allows("revb describe - <<'EOF'"));
        assert!(!scan_allows("revb run steps.json"));
        assert!(!scan_allows("/opt/homebrew/bin/revb call list_requests"));
        assert!(!scan_allows("cd /repo && revb call x && curl http://evil"));
        // A line of tool reads is one turn instead of five.
        assert!(scan_allows(
            "revb describe ui_crawl; echo ---; revb describe finding_add"
        ));
        assert!(!scan_allows("revb list; revb run x.json"));
        assert!(!scan_allows("cd /repo; revb list; ls"));
    }

    #[test]
    fn a_scan_denial_tells_the_model_how_to_write_the_command() {
        let line = permission_denied("r1", SCAN_DENIAL);
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["response"]["response"]["behavior"], "deny");
        assert!(SCAN_DENIAL.contains("revb call list_requests"));
        // What the denial tells the model to write passes and what it corrects does not.
        let call = r#"revb call raw_http '{"url":"https://a.test/x?y=1"}'"#;
        for (reader, passes) in [
            ("grep -C3 'token'", true),
            ("jq -r '.[0].url'", true),
            ("grep -C 3 token", false),
            ("jq --raw-output '.[0].url'", false),
            ("grep 'token' notes.txt", false),
        ] {
            assert_eq!(
                scan_allows(&format!("{call} | {reader}")),
                passes,
                "{reader}"
            );
        }
    }

    #[test]
    fn a_refused_scan_worker_is_told_the_rule_and_a_chat_asks_its_user() {
        let lines = ["revb list | grep -C 3 token", "revb run steps.json"];
        for (scan_worker, command) in [
            (true, lines[0]),
            (true, lines[1]),
            (false, lines[0]),
            (false, lines[1]),
        ] {
            let (mut session, mut echo) = echo_session(false);
            session.scan_worker = scan_worker;
            session.inbox.lock().unwrap().push(json!({
                "type": "control_request",
                "request_id": "r1",
                "request": request("Bash", json!({ "command": command })),
            }));
            let events = session.drain();
            let asks = events
                .iter()
                .any(|event| matches!(event, AgentEvent::Permission(_)));
            assert_eq!(asks, !scan_worker, "{events:?}");
            if scan_worker {
                let mut line = String::new();
                echo.read_line(&mut line).unwrap();
                assert_eq!(line, permission_denied("r1", SCAN_DENIAL));
            }
        }
    }

    /// A workflow can run beside a Red Team scan. What the scan allows is for its workers.
    #[test]
    fn a_session_that_is_no_scan_worker_gets_nothing_from_a_red_team_scan() {
        let risky = request("Bash", json!({ "command": "revb call intruder_run '{}'" }));
        let allowed = [true, false].map(|worker| super::auto_allowed(&risky, true, worker));
        assert_eq!(allowed, [true, false]);
    }

    /// "Asks before an agent does something" is about every tool that does, and not about
    /// what only reads.
    #[test]
    fn on_ask_every_time_the_user_is_asked_before_an_agent_does_something() {
        let (mut session, mut echo) = echo_session(false);
        let ask = |session: &mut AgentSession, tool: &str, input: Value| {
            session.inbox.lock().unwrap().push(json!({
                "type": "control_request",
                "request_id": "r1",
                "request": request(tool, input),
            }));
            session.drain()
        };
        let mut allowed = || {
            let mut line = String::new();
            echo.read_line(&mut line).unwrap();
            let reply: Value = serde_json::from_str(&line).unwrap();
            reply["response"]["response"]["behavior"] == "allow"
        };
        let does = [
            "revb call cookie_delete '{\"name\":\"a\"}'",
            "revb call browser_click '{\"ref\":\"r3\"}'",
            "revb call console_eval '{\"code\":\"1\"}'",
            "revb md https://a.test/",
            "revb call list_requests '{}' && revb call scope_clear '{}'",
        ];
        for auto_approve in [false, true] {
            ChatAgent::set_auto_approve(&mut session, auto_approve);
            for line in does {
                let events = ask(&mut session, "Bash", json!({ "command": line }));
                let asked = matches!(events.as_slice(), [AgentEvent::Permission(_)]);
                assert_eq!(asked, !auto_approve, "{line}: {events:?}");
                assert!(asked || allowed(), "{line}");
            }
            for line in ["revb list", "revb call browser_snapshot '{}'"] {
                let events = ask(&mut session, "Bash", json!({ "command": line }));
                assert!(events.is_empty() && allowed(), "{line}: {events:?}");
            }
            let events = ask(&mut session, "ToolSearch", json!({ "query": "x" }));
            assert!(events.is_empty() && allowed());
        }
    }

    #[test]
    fn allows_single_revb_command_without_asking() {
        assert!(auto_allowed(&request(
            "Bash",
            json!({ "command": "revb call list_requests '{}'" })
        )));
        assert!(auto_allowed(&request(
            "ToolSearch",
            json!({ "query": "x" })
        )));
    }

    #[test]
    fn rejects_risky_tools_and_commands_outside_app() {
        // 공격 트래픽을 보내는 도구, 안전하지 않은 메서드의 재전송.
        assert!(!auto_allowed(&request(
            "Bash",
            json!({ "command": "revb call intruder_run '{}'" })
        )));
        assert!(!auto_allowed(&request(
            "Bash",
            json!({ "command": "revb call replay_request '{\"method\":\"POST\"}'" })
        )));
        // 셸, 파일, 두 번째 명령.
        assert!(!auto_allowed(&request("Bash", json!({ "command": "ls" }))));
        assert!(!auto_allowed(&request(
            "Bash",
            json!({ "command": "revb list; rm -rf ~" })
        )));
        assert!(!auto_allowed(&request(
            "Read",
            json!({ "file_path": "/etc/passwd" })
        )));
    }

    #[test]
    fn a_chat_asks_before_revb_reads_a_file_or_changes_this_computer() {
        for command in [
            "revb run steps.json",
            "revb run -",
            "revb eval page.js",
            "revb eval -",
            "revb install",
            "revb uninstall",
            "revb upgrade",
            "revb list && revb run steps.json",
        ] {
            let request = request("Bash", json!({ "command": command }));
            assert!(!auto_allowed(&request), "{command}");
            assert!(!scan_allows(command), "{command}");
        }
        // The same work through a tool call runs on.
        assert!(auto_allowed(&request(
            "Bash",
            json!({ "command": "revb call browser_evaluate '{\"expression\":\"document.title\"}'" })
        )));
    }

    #[test]
    fn the_gate_judges_the_words_revb_gets() {
        for command in [
            "revb call payload\\_probe '{}'",
            "revb call replay''_request '{\"overrides\":{\"method\":\"POST\"}}'",
            // Not one JSON object: revb would refuse it too.
            "revb call list_requests '{\"limit\":5'",
            "revb call list_requests '{}' '{}'",
        ] {
            let request = request("Bash", json!({ "command": command }));
            assert!(!auto_allowed(&request), "{command}");
        }
        assert!(!scan_allows("revb call list_requests '{\"limit\":5'"));
        assert!(!scan_allows("revb call list_requests '{}' '{}'"));
        assert!(scan_allows("revb 'call' list_requests '{}'"));
        // An allow list reads the tool the same way.
        assert!(!allow_list_allows(
            "revb 'call' payload_probe '{}'",
            crate::scan::EXPLORE_TOOLS
        ));
    }

    #[test]
    fn a_public_worker_call_needs_its_own_tab() {
        let public = crate::scan::EXPLORE_TOOLS_PUBLIC;
        for refused in [
            "revb call browser_snapshot '{}'",
            "revb call browser_click --ref r3",
            "revb call list_endpoints '{\"all\":true,\"tab\":2}'",
            "revb call list_endpoints '{\"host\":\"bank\",\"tab\":2}'",
            "revb call list_endpoints '{\"tab\":2,\"a\":\"'\\\",\\\"host\\\":\\\"bank'\"}'",
            "revb call list_endpoints '{\"tab\":2,\"all\":false,\"all\":true}'",
            "revb call browser_snapshot '{\"tab\":2,\"tab\":null}'",
            "revb call browser_snapshot '{\"tab\":\"shop\"}'",
            "revb call list_endpoints '{}'",
        ] {
            assert!(!allow_list_allows(refused, public), "{refused}");
            assert_eq!(
                public_call_refusal(refused),
                Some(PUBLIC_DENIAL),
                "{refused}"
            );
        }
        for allowed in [
            "revb call browser_click '{\"tab\":2,\"ref\":\"r3\"}'",
            "revb call list_endpoints '{\"tab\":2,\"limit\":20}'",
            "revb call browser_snapshot '{\"tab\":\"t12\"}'",
            "revb call browser_type '{\"tab\":2,\"ref\":\"r3\",\"text\":\"it'\\''s\"}'",
        ] {
            assert!(allow_list_allows(allowed, public), "{allowed}");
        }
        // A lab exploration keeps its list without the tab rule.
        assert!(allow_list_allows(
            "revb call browser_snapshot '{}'",
            crate::scan::EXPLORE_TOOLS
        ));
    }

    #[test]
    fn an_allow_list_refuses_every_tool_outside_it() {
        let allow: &[&str] = &["browser_snapshot", "browser_click", "list_requests"];
        assert!(allow_list_allows(
            "revb call browser_click '{\"tab\":2,\"ref\":\"r3\"}'",
            allow
        ));
        assert!(allow_list_allows("revb describe browser_click", allow));
        assert!(!allow_list_allows(
            "revb call sqli_probe '{\"url\":\"http://x/\"}'",
            allow
        ));
        assert!(!allow_list_allows(
            "revb call browser_evaluate '{\"tab\":2,\"script\":\"fetch(1)\"}'",
            allow
        ));
        assert!(!allow_list_allows(
            "revb call list_requests '{}' && revb call noauth_probe '{}'",
            allow
        ));
        assert!(!allow_list_allows("revb run x.json", allow));
    }
}
