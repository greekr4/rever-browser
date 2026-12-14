//! A chat session with the Claude Code CLI over stream-json: spawn it, send a
//! prompt, stream the reply text back.
//!
//! Follows `src/main/providers/claude-cli-provider.ts`, using the protocol code
//! already ported in rever-agent. Not ported yet: the initialize handshake and
//! model list, set_model, interrupt, and the permission prompt.
//! The app's tools are the `revb` CLI, so the only Bash requests auto-approved are
//! a single `revb` command the risky-tool rules do not gate: the agent can read the
//! capture and drive the page, but anything else — a second command, a pipe, attack
//! traffic — is asked about or refused.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};

use rever_agent::claude_cli_protocol::{
    TranslateState, TurnOutcome, Usage, claude_cli_args, claude_cli_text_args, error_response,
    permission_denied, permission_response, to_permission_request, translate, turn_outcome,
    usage_of, user_message,
};
use rever_chat_core::acp_permission::RequestPermissionResponse;
use rever_tool_profile::risky_tools::is_risky_tool_request;
use rever_tool_profile::risky_tools::{
    is_own_cli, own_cli_calls, own_cli_parts, part_revb_command,
};
use serde_json::{Value, json};

use rever_core::paths::user_data_dir;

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
/// through the `revb` the app put on the PATH. `revb run` executes a program, and a
/// `revb` found by a path is not necessarily the app's.
fn scan_allows(command: &str) -> bool {
    let Some(parts) = own_cli_parts(command) else {
        return false;
    };
    let mut tool = false;
    for part in parts {
        // A `cd` or an `echo` is in a line only to keep it readable.
        if let Some(command) = part_revb_command(part) {
            let mut words = command.split_whitespace();
            if !matches!(
                (words.next(), words.next()),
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

/// True while a user-confirmed Red Team scan runs: the app's own risky MCP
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
        let tab = args.get("tab").is_some_and(|tab| tab.as_u64().is_some());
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
    revb call browser_snapshot '{\"tab\":3}' with the tab index from your instructions. \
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
    `revb call` command: no other program, no file, no heredoc, no `revb run`. A leading \
    `cd <folder> &&`, a trailing `2>&1` and a pipe into head, tail, grep or jq are \
    fine. Example: revb call list_requests '{}'";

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
    /// The turn or the CLI itself failed; the session is no longer usable.
    Failed(String),
    /// The agent waits for a yes or no before it runs a tool.
    Permission(PermissionAsk),
    /// Tokens one model call spent. Only the Claude Code CLI reports them.
    Usage(Usage),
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
}

pub struct AgentSession {
    child: Child,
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
}

/// The CLI's arguments. The app's tools are a CLI (`revb`), so no MCP server is
/// configured; `--strict-mcp-config` still keeps the user's own out.
fn cli_args(model: Option<&str>) -> Vec<String> {
    claude_cli_args(model)
}

/// Whether a `can_use_tool` request is answered "allow" without asking — see the
/// module comment. ToolSearch only loads tool schemas.
fn auto_allowed(request: &Value) -> bool {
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
    let risky = is_risky_tool_request(&to_permission_request(SESSION_ID, request));
    let redteam = REDTEAM_SCAN.load(std::sync::atomic::Ordering::Relaxed);
    !risky || redteam
}

/// The `revb` script next to `exe`: a dev checkout is `target/debug/rever` or
/// `target/release/rever` with the script at `<root>/bin/revb.mjs` three levels
/// up. A packaged app keeps it in `Contents/Resources/bin` beside the `MacOS`
/// folder the binary is in. Walk up at most six levels looking for either.
fn revb_script_from(exe: &Path) -> Option<PathBuf> {
    let mut dir = exe.parent();
    for _ in 0..6 {
        let root = dir?;
        for bin in [root.join("bin"), root.join("Resources").join("bin")] {
            let script = bin.join("revb.mjs");
            if script.is_file() {
                return Some(script);
            }
        }
        dir = root.parent();
    }
    None
}

/// The `revb` script the child CLI will call: `REVER_REVB_DIR` wins, otherwise
/// the checkout next to the running binary.
pub(crate) fn revb_script() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("REVER_REVB_DIR") {
        let script = PathBuf::from(dir).join("revb.mjs");
        return script.is_file().then_some(script);
    }
    revb_script_from(&std::env::current_exe().ok()?)
}

/// `path` as one single-quoted sh word: a quote inside it would end the string early.
fn sh_quote(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', "'\\''"))
}

/// `<versions>/v*/bin` of an nvm install, newest version first.
fn nvm_bins(versions: &Path) -> Vec<PathBuf> {
    let mut found: Vec<(Vec<u64>, PathBuf)> = std::fs::read_dir(versions)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            let version = name
                .strip_prefix('v')?
                .split('.')
                .map(|part| part.parse().ok())
                .collect::<Option<Vec<u64>>>()?;
            Some((version, entry.path().join("bin")))
        })
        .collect();
    found.sort_by(|a, b| b.0.cmp(&a.0));
    found.into_iter().map(|(_, bin)| bin).collect()
}

/// Folders a `node` may be in. A packaged app launched from Finder gets
/// `/usr/bin:/bin` and no login-shell PATH, so its own PATH comes first, then the
/// usual install folders, then volta and each nvm version, newest first.
fn node_dirs(path: Option<&std::ffi::OsStr>, home: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = path
        .map(|path| std::env::split_paths(path).collect())
        .unwrap_or_default();
    dirs.extend(
        rever_agent::acp_detect::extra_dirs()
            .into_iter()
            .map(PathBuf::from),
    );
    dirs.push(home.join(".volta").join("bin"));
    dirs.extend(nvm_bins(&home.join(".nvm").join("versions").join("node")));
    dirs
}

/// The first executable `node` in `dirs`.
fn find_node(dirs: &[PathBuf]) -> Option<PathBuf> {
    dirs.iter().map(|dir| dir.join("node")).find(|node| {
        node.is_file() && rever_agent::acp_detect::is_executable(&node.to_string_lossy())
    })
}

/// The shim's text. `node` by its absolute path when one was found: the shell
/// the agent's CLI runs has the app's minimal PATH, where a bare `node` failed
/// every `revb` call with exit 127 (2026-12-09). Bare `node` stays the fallback.
fn shim_body(script: &Path, node: Option<&Path>) -> String {
    let node = node.map_or_else(|| "node".to_owned(), sh_quote);
    format!("#!/bin/sh\nexec {node} {} \"$@\"\n", sh_quote(script))
}

/// Write a `revb` shim that runs `script` into `<data_dir>/bin`, returning the
/// directory to put first on a child's PATH. The shim is what lets the agent's
/// CLI reach the tools with no install step — the app's own PATH is minimal.
pub(crate) fn write_revb_shim(script: &Path, data_dir: &Path) -> Option<PathBuf> {
    let dir = data_dir.join("bin");
    if std::fs::create_dir_all(&dir).is_err() {
        return None;
    }
    let shim = dir.join("revb");
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    let node = find_node(&node_dirs(std::env::var_os("PATH").as_deref(), &home));
    if node.is_none() {
        eprintln!("[agent] node was not found; the revb shim falls back to the PATH");
    }
    let body = shim_body(script, node.as_deref());
    let stale = std::fs::read_to_string(&shim).map_or(true, |old| old != body);
    if stale {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if std::fs::write(&shim, &body).is_ok() {
                let _ = std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755));
            }
        }
    }
    Some(dir)
}

/// The shim directory first on the child's PATH, so the agent's shell finds it.
fn prepend_to_path(cmd: &mut Command, script: &Path, data_dir: &Path) -> Option<PathBuf> {
    let dir = write_revb_shim(script, data_dir)?;
    let mut paths = vec![dir.clone()];
    if let Some(path) = std::env::var_os("PATH") {
        paths.extend(std::env::split_paths(&path));
    }
    cmd.env("PATH", std::env::join_paths(paths).unwrap_or_default());
    Some(dir)
}

/// Resolve the script and the data dir from the environment, then prepend.
fn prepend_revb_path(cmd: &mut Command) {
    let Some(script) = revb_script() else {
        eprintln!(
            "[agent] revb.mjs was not found; the agent cannot call tools. Set REVER_REVB_DIR to its folder."
        );
        return;
    };
    let data = user_data_dir(
        |name| std::env::var(name).ok(),
        std::env::consts::OS,
        &std::env::var("HOME").unwrap_or_default(),
    );
    prepend_to_path(cmd, &script, &data);
}

/// `REVER_CLAUDE_CLI` wins; otherwise `claude` on PATH, then the usual install
/// folders (an app started from the Finder has a minimal PATH).
fn spawn_cli(cwd: &Path, args: &[String], env: &[(&str, String)]) -> Result<Child, String> {
    let home = std::env::var("HOME").unwrap_or_default();
    let candidates = match std::env::var("REVER_CLAUDE_CLI") {
        Ok(path) if !path.is_empty() => vec![path],
        _ => vec![
            "claude".to_owned(),
            format!("{home}/.local/bin/claude"),
            "/opt/homebrew/bin/claude".to_owned(),
            "/usr/local/bin/claude".to_owned(),
        ],
    };
    let mut last_error = String::new();
    for candidate in candidates {
        let mut cmd = Command::new(&candidate);
        cmd.args(args)
            .current_dir(cwd)
            .envs(env.iter().map(|(key, value)| (key, value)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        prepend_revb_path(&mut cmd);
        match cmd.spawn() {
            Ok(child) => return Ok(child),
            Err(error) => last_error = format!("{candidate}: {error}"),
        }
    }
    Err(format!(
        "Claude Code CLI could not be started ({last_error})"
    ))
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
        mcp: Option<(&str, &str)>,
        model: Option<&str>,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> Result<Self, String> {
        Self::spawn_with_env(cwd, mcp, model, &[], wake)
    }

    /// [`AgentSession::spawn`] with extra env for the CLI (another backend, as
    /// [`crate::chat_agents::glm_cli_env`] gives).
    pub fn spawn_with_env(
        cwd: &Path,
        _mcp: Option<(&str, &str)>,
        model: Option<&str>,
        env: &[(&str, String)],
        wake: impl Fn() + Send + Sync + 'static,
    ) -> Result<Self, String> {
        Self::start(cwd, &cli_args(model), env, wake, false)
    }

    /// A session that only writes text, such as a scan report's summaries: no built-in
    /// tool, no tool guide, and every tool request it still makes is refused.
    pub fn spawn_text(
        cwd: &Path,
        model: Option<&str>,
        env: &[(&str, String)],
        wake: impl Fn() + Send + Sync + 'static,
    ) -> Result<Self, String> {
        Self::start(cwd, &claude_cli_text_args(model), env, wake, true)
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
        })
    }

    pub fn send(&mut self, text: &str) -> std::io::Result<()> {
        self.stdin.write_all(user_message(text).as_bytes())?;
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
            match message["type"].as_str() {
                Some("control_request") => {
                    let id = message["request_id"].as_str().unwrap_or_default();
                    let request = &message["request"];
                    let reply = if request["subtype"] != "can_use_tool" {
                        error_response(id, "unsupported control request")
                    } else if self.no_tools {
                        permission_denied(id, NO_TOOLS)
                    } else if auto_allowed(request) {
                        let allow =
                            json!({ "outcome": { "outcome": "selected", "optionId": "allow" } });
                        permission_response(id, &allow, request.get("input"))
                    } else if let Some(reason) = public_denial(request) {
                        permission_denied(id, reason)
                    } else if REDTEAM_SCAN.load(std::sync::atomic::Ordering::Relaxed) {
                        permission_denied(id, SCAN_DENIAL)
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
                Some("result") => events.push(match turn_outcome(&message, false) {
                    TurnOutcome::StopReason(_) => AgentEvent::Done,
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

    #[test]
    fn attaches_no_mcp_servers() {
        let args = cli_args(None);
        let at = args.iter().position(|arg| arg == "--mcp-config").unwrap();
        let config: Value = serde_json::from_str(&args[at + 1]).unwrap();
        assert_eq!(config["mcpServers"], json!({}));
        assert!(args.iter().any(|arg| arg == "--strict-mcp-config"));
        // 빈 값 인자가 제자리에 남아야 한다(뒤 인자를 값으로 먹지 않게).
        let at = args
            .iter()
            .position(|arg| arg == "--setting-sources")
            .unwrap();
        assert_eq!(args[at + 1], "");
        assert_eq!(args[at + 2], "--disallowed-tools");
    }

    /// A session whose CLI is `cat`: what the session writes comes back as a line.
    fn echo_session(no_tools: bool) -> (AgentSession, BufReader<std::process::ChildStdout>) {
        let mut child = Command::new("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("cat");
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
    fn finds_revb_mjs_at_repo_root_above_executable() {
        let dir = std::env::temp_dir().join(format!("rever-script-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let script = dir.join("bin/revb.mjs");
        std::fs::create_dir_all(script.parent().unwrap()).unwrap();
        std::fs::write(&script, "// script\n").unwrap();
        let exe = dir.join("target/debug/rever");
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::write(&exe, "").unwrap();
        assert_eq!(revb_script_from(&exe), Some(script.clone()));
        // release 레이아웃도 같은 뿌리를 가리킨다.
        let exe = dir.join("target/release/rever");
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::write(&exe, "").unwrap();
        assert_eq!(
            revb_script_from(&exe).unwrap().to_string_lossy(),
            script.to_string_lossy()
        );
        // 스크립트가 없으면 아무것도 아니다. 같은 뿌리에 스크립트가 있으면
        // 안 되므로 별도 폴더에서 확인한다.
        let bare_root =
            std::env::temp_dir().join(format!("rever-script-bare-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&bare_root);
        let bare = bare_root.join("other/deep/nest/rever");
        std::fs::create_dir_all(bare.parent().unwrap()).unwrap();
        std::fs::write(&bare, "").unwrap();
        assert!(revb_script_from(&bare).is_none());
        let _ = std::fs::remove_dir_all(&bare_root);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn finds_revb_mjs_in_the_resources_folder_of_a_packaged_app() {
        let dir = std::env::temp_dir().join(format!("rever-bundle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // `Rever Browser.app/Contents/MacOS/rever` with the script the package
        // script copies into `Contents/Resources/bin`.
        let contents = dir.join("Rever Browser.app/Contents");
        let script = contents.join("Resources/bin/revb.mjs");
        std::fs::create_dir_all(script.parent().unwrap()).unwrap();
        std::fs::write(&script, "// script\n").unwrap();
        let exe = contents.join("MacOS/rever");
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::write(&exe, "").unwrap();
        assert_eq!(
            revb_script_from(&exe).unwrap().to_string_lossy(),
            script.to_string_lossy()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shim_runs_node_by_its_absolute_path_when_one_was_found() {
        let body = shim_body(
            Path::new("/App/Resources/bin/revb.mjs"),
            Some(Path::new("/opt/homebrew/bin/node")),
        );
        assert_eq!(
            body,
            "#!/bin/sh\nexec '/opt/homebrew/bin/node' '/App/Resources/bin/revb.mjs' \"$@\"\n"
        );
    }

    #[test]
    fn shim_falls_back_to_a_bare_node_and_quotes_a_quote_in_the_path() {
        let body = shim_body(Path::new("/it's/revb.mjs"), None);
        assert_eq!(body, "#!/bin/sh\nexec node '/it'\\''s/revb.mjs' \"$@\"\n");
    }

    #[test]
    fn nvm_versions_are_tried_newest_first_by_number() {
        let dir = std::env::temp_dir().join(format!("rever-nvm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for version in ["v9.11.2", "v20.20.2", "v24.12.0", "not-a-version"] {
            std::fs::create_dir_all(dir.join(version).join("bin")).unwrap();
        }
        let bins = nvm_bins(&dir);
        assert_eq!(
            bins,
            vec![
                dir.join("v24.12.0/bin"),
                dir.join("v20.20.2/bin"),
                dir.join("v9.11.2/bin"),
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn find_node_takes_the_first_executable_node() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("rever-node-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (plain, runnable) = (dir.join("plain"), dir.join("runnable"));
        for folder in [&plain, &runnable] {
            std::fs::create_dir_all(folder).unwrap();
            std::fs::write(folder.join("node"), "").unwrap();
        }
        std::fs::set_permissions(
            runnable.join("node"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::set_permissions(plain.join("node"), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        let missing = dir.join("missing");
        assert_eq!(
            find_node(&[missing, plain, runnable.clone()]),
            Some(runnable.join("node"))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn revb_shim_comes_first_in_agent_path() {
        let dir = std::env::temp_dir().join(format!("rever-revb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("scripts")).unwrap();
        let script = dir.join("scripts/revb.mjs");
        std::fs::write(&script, "// shim target\n").unwrap();
        let mut cmd = Command::new("true");
        let shim_dir = prepend_to_path(&mut cmd, &script, &dir.join("data")).unwrap();
        let envs: Vec<_> = cmd
            .get_envs()
            .filter_map(|(k, v)| v.map(|v| (k, v)))
            .collect();
        let path = envs
            .iter()
            .find(|(k, _)| *k == "PATH")
            .and_then(|(_, v)| v.to_str())
            .unwrap();
        assert!(path.starts_with(shim_dir.to_str().unwrap()));
        let shim = dir.join("data/bin/revb");
        assert!(shim.is_file());
        let body = std::fs::read_to_string(&shim).unwrap();
        assert!(body.contains("revb.mjs"), "{body}");
        let _ = std::fs::remove_dir_all(&dir);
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
        assert!(!scan_allows("revb run - <<'EOF'"));
        assert!(!scan_allows("revb run script.mjs"));
        assert!(!scan_allows("/opt/homebrew/bin/revb call list_requests"));
        assert!(!scan_allows("cd /repo && revb call x && curl http://evil"));
        // A line of tool reads is one turn instead of five.
        assert!(scan_allows(
            "revb describe ui_crawl; echo ---; revb describe finding_add"
        ));
        assert!(!scan_allows("revb list; revb run x.mjs"));
        assert!(!scan_allows("cd /repo; revb list; ls"));
    }

    #[test]
    fn a_scan_denial_tells_the_model_how_to_write_the_command() {
        let line = permission_denied("r1", SCAN_DENIAL);
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["response"]["response"]["behavior"], "deny");
        assert!(SCAN_DENIAL.contains("revb call list_requests"));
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
    fn a_public_worker_call_needs_its_own_tab() {
        let public = crate::scan::EXPLORE_TOOLS_PUBLIC;
        for refused in [
            "revb call browser_snapshot '{}'",
            "revb call browser_click --ref r3",
            "revb call list_endpoints '{\"all\":true,\"tab\":2}'",
            "revb call list_endpoints '{\"host\":\"bank\",\"tab\":2}'",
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
        assert!(!allow_list_allows("revb run x.mjs", allow));
    }
}
