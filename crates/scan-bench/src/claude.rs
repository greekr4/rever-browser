//! Runs on the Claude CLI with the user's subscription: what the sessions of a run
//! get, and what their own logs prove afterwards.
//!
//! The app starts its sessions with `--setting-sources ""` and `--strict-mcp-config`,
//! so no CLAUDE.md, hook, plugin or MCP server of the user reaches them. The CLI's
//! auto memory does: notes under `~/.claude/projects/<folder>/memory`, which a session
//! writes without asking and the next one reads. So the CLI of a run gets the run's
//! own empty home. Only the login keychain is linked into it.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Serialize;
use serde_json::{Value, json};

/// The variables of the bench's shell that a Claude run hands on: what an app started
/// from the Finder has too. No key, no other API address and no mark of a session the
/// bench itself may run in gets through.
pub const KEPT: &[&str] = &[
    "PATH",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "__CF_USER_TEXT_ENCODING",
];

/// Link the user's keychain folder into the bare `home` of a run: the subscription
/// login is there. The folder and not the file, because a login that the CLI renews
/// during a run has to land in the user's own keychain.
pub fn link_login(home: &Path, user_home: &Path) -> Result<(), String> {
    let keychains = user_home.join("Library/Keychains");
    if !keychains.join("login.keychain-db").is_file() {
        return Err(format!(
            "the subscription login is read from the login keychain and {} has none",
            keychains.display()
        ));
    }
    let library = home.join("Library");
    std::fs::create_dir_all(&library)
        .and_then(|()| std::os::unix::fs::symlink(&keychains, library.join("Keychains")))
        .map_err(|error| format!("{}: {error}", library.display()))
}

/// Refuse a machine whose managed settings put the CLI on an API key. They are the only
/// settings a session of a run reads: it starts with no setting source of the user or
/// of a project, and its home is empty.
pub fn check_settings(managed: &Path) -> Result<(), String> {
    let mut files = vec![managed.join("managed-settings.json")];
    for entry in std::fs::read_dir(managed.join("managed-settings.d"))
        .into_iter()
        .flatten()
        .flatten()
    {
        files.push(entry.path());
    }
    for file in files {
        let text = match std::fs::read_to_string(&file) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(format!("{}: {error}", file.display())),
            Ok(text) => text,
        };
        if let Some(name) = names_a_key(&text) {
            return Err(format!(
                "{} sets {name}: a run uses the subscription login and no API key",
                file.display()
            ));
        }
    }
    Ok(())
}

/// Where the CLI reads the settings of an administrator.
pub fn managed_settings() -> PathBuf {
    PathBuf::from("/Library/Application Support/ClaudeCode")
}

/// The name in the settings `text` that would replace the login. Never its value.
fn names_a_key(text: &str) -> Option<String> {
    let Ok(settings) = serde_json::from_str::<Value>(text) else {
        return Some("something this bench cannot read".to_owned());
    };
    if settings.get("apiKeyHelper").is_some() {
        return Some("apiKeyHelper".to_owned());
    }
    settings["env"]
        .as_object()?
        .keys()
        .find(|name| crate::is_key_name(name))
        .cloned()
}

/// The CLI with the home of a run and nothing else of the shell but [`KEPT`].
fn cli(program: &Path, home: &Path) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .envs(KEPT.iter().filter_map(|name| {
            let value: OsString = std::env::var_os(name)?;
            Some((*name, value))
        }))
        .env("HOME", home)
        .current_dir(home)
        .stderr(Stdio::null());
    command
}

/// Ask the CLI how the sessions of a run would sign in, and refuse anything but the
/// subscription login. No model is called.
pub fn check_login(program: &Path, home: &Path) -> Result<(), String> {
    let out = cli(program, home)
        .args(["auth", "status"])
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("{}: {error}", program.display()))?;
    let status = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    if on_subscription(&status) {
        Ok(())
    } else {
        Err(format!(
            "a run needs the subscription login of the Claude CLI (signed in {}, by {}, provider {})",
            status["loggedIn"], status["authMethod"], status["apiProvider"]
        ))
    }
}

fn on_subscription(status: &Value) -> bool {
    status["loggedIn"] == true
        && status["authMethod"] == "claude.ai"
        && status["apiProvider"] == "firstParty"
}

/// One window of the subscription's limits.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Window {
    pub used_percent: f64,
    /// As the CLI writes it: `2026-12-25T06:00:00+00:00`.
    pub resets_at: Option<String>,
}

/// How much of the subscription's limits is used. Everything the login does counts, not
/// the run alone.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Usage {
    /// `None` when no window of five hours is open.
    pub five_hour: Option<Window>,
    pub seven_day: Option<Window>,
}

impl Usage {
    /// The limit that is reached already, so that no session gets an answer.
    pub fn full(&self) -> Option<Limit> {
        [
            ("seven_day", &self.seven_day),
            ("five_hour", &self.five_hour),
        ]
        .into_iter()
        .filter_map(|(name, window)| Some((name, window.as_ref()?)))
        .find(|(_, window)| window.used_percent >= 100.0)
        .map(|(name, window)| Limit {
            window: name.to_owned(),
            resets_at: window.resets_at.clone(),
        })
    }
}

impl std::fmt::Display for Usage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let used = |window: &Option<Window>| window.as_ref().map_or(0.0, |one| one.used_percent);
        write!(
            f,
            "{}% of five hours and {}% of the week",
            used(&self.five_hour),
            used(&self.seven_day)
        )
    }
}

/// Read [`Usage`] from the CLI. No model is called.
pub fn usage(program: &Path, home: &Path) -> Option<Usage> {
    let mut child = cli(program, home)
        .args([
            "-p",
            "--input-format",
            "stream-json",
            "--output-format",
            "stream-json",
            "--verbose",
            "--strict-mcp-config",
            "--setting-sources",
            "",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let ask = json!({
        "type": "control_request",
        "request_id": "usage",
        "request": { "subtype": "get_usage" },
    });
    // Dropped after the line: the CLI answers and ends.
    writeln!(child.stdin.take()?, "{ask}").ok()?;
    let out = child.wait_with_output().ok()?;
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find_map(|message| usage_of(&message))
}

fn usage_of(message: &Value) -> Option<Usage> {
    let limits = message.pointer("/response/response/rate_limits")?;
    let window = |name: &str| {
        let window = &limits[name];
        Some(Window {
            used_percent: window["utilization_precise"]
                .as_f64()
                .or_else(|| window["utilization"].as_f64())?,
            resets_at: window["resets_at"].as_str().map(str::to_owned),
        })
    };
    Some(Usage {
        five_hour: window("five_hour"),
        seven_day: window("seven_day"),
    })
}

/// A limit of the subscription that ended a session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Limit {
    /// The window that is full, as the CLI names it: `five_hour` or `seven_day`.
    pub window: String,
    /// When it opens again, in UTC. `None` when the CLI named no time.
    pub resets_at: Option<String>,
}

/// What the logs of a run's sessions prove, all of them together.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Proof {
    /// Sessions that got a prompt.
    pub sessions: usize,
    /// Those of them that no model answered.
    pub unanswered: usize,
    /// How many requests went to each model or were answered by it. A helper model and
    /// a fallback show here too.
    pub models: BTreeMap<String, u64>,
    /// The effort levels the answers ran with.
    pub efforts: BTreeSet<String>,
    /// How the requests signed in. `login` is the subscription.
    pub credentials: BTreeSet<String>,
    /// What came from outside the run: instruction files, hooks, plugins, MCP servers.
    pub outside: BTreeSet<String>,
    /// Notes that sessions of this run left to later ones of it.
    pub memory_notes: usize,
    /// Tool calls that read a file of the checkout or an answer of the bench.
    pub leaks: Vec<String>,
    pub limit: Option<Limit>,
    /// Other errors of the API that ended a turn.
    pub api_errors: BTreeMap<String, u64>,
}

/// The model of a turn that the CLI wrote itself, because the API gave no answer.
const SYNTHETIC: &str = "<synthetic>";

/// What a tool call names when it reads what a session must not know.
fn forbidden(checkout: &Path) -> Vec<String> {
    let mut names: Vec<String> = [
        "ground-truth",
        "api-scan-sites",
        ".rever-e2e/runs",
        "scoreboard.jsonl",
        "key.json",
        "hits.log",
    ]
    .map(str::to_owned)
    .to_vec();
    names.push(checkout.display().to_string());
    names
}

/// The [`Proof`] of the session logs under `projects`, the CLI's own folder of them in
/// the home of the run. Every log counts, those of sub sessions too.
pub fn proof(projects: &Path, checkout: &Path) -> Proof {
    let mut proof = Proof::default();
    let forbidden = forbidden(checkout);
    let mut folders = vec![projects.to_path_buf()];
    while let Some(folder) = folders.pop() {
        let memory = folder.file_name().is_some_and(|name| name == "memory");
        for entry in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                folders.push(path);
            } else if memory {
                proof.memory_notes += 1;
            } else if path.extension().is_some_and(|end| end == "jsonl")
                && let Ok(text) = std::fs::read_to_string(&path)
            {
                proof.read(&text, &forbidden);
            }
        }
    }
    proof
}

impl Proof {
    /// Add one session log.
    fn read(&mut self, text: &str, forbidden: &[String]) {
        let (mut prompted, mut answered) = (false, false);
        // Tool calls whose input names something forbidden, until their result says
        // whether they ran.
        let mut asked: BTreeMap<String, String> = BTreeMap::new();
        for line in text.lines() {
            let Ok(entry) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            match entry["type"].as_str() {
                Some("api-request") => self.model(&entry["params"]["model"]),
                Some("api-request-route") => {
                    let credential = entry["credential"].as_str().unwrap_or("unknown");
                    self.credentials.insert(credential.to_owned());
                }
                // The CLI's own bill of the session: it names a model that no line of
                // the talk does.
                Some("cost-state") => {
                    for model in entry["modelUsage"].as_object().into_iter().flatten() {
                        self.model(&json!(model.0));
                    }
                }
                Some("attachment") => self.attachment(&entry["attachment"]),
                Some("assistant") => {
                    self.answer(&entry);
                    answered |= entry["message"]["model"] != SYNTHETIC;
                    for part in parts(&entry) {
                        let input = part["input"].to_string();
                        if part["type"] == "tool_use"
                            && forbidden.iter().any(|name| input.contains(name.as_str()))
                        {
                            let id = part["id"].as_str().unwrap_or_default().to_owned();
                            let tool = part["name"].as_str().unwrap_or("a tool");
                            asked.insert(id, format!("{tool} {input}"));
                        }
                    }
                }
                Some("user") => {
                    prompted |= entry["isMeta"] != true;
                    for part in parts(&entry) {
                        let id = part["tool_use_id"].as_str().unwrap_or_default();
                        if part["type"] == "tool_result"
                            && let Some(call) = asked.remove(id)
                            && part["is_error"] != true
                        {
                            self.leaks.push(call);
                        }
                    }
                }
                _ => {}
            }
        }
        self.sessions += usize::from(prompted);
        self.unanswered += usize::from(prompted && !answered);
    }

    fn model(&mut self, model: &Value) {
        // `[1m]` is the CLI's mark for the long context of the same model.
        let model = model.as_str().unwrap_or("unknown").trim_end_matches("[1m]");
        *self.models.entry(model.to_owned()).or_default() += 1;
    }

    fn answer(&mut self, entry: &Value) {
        let model = &entry["message"]["model"];
        if model != SYNTHETIC {
            if let Some(effort) = entry["effort"].as_str() {
                self.efforts.insert(effort.to_owned());
            }
            return self.model(model);
        }
        let quota = &entry["quotaLimits"];
        if entry["apiError"] == "usage_limit_reached" || quota["status"] == "rejected" {
            self.limit = Some(Limit {
                window: quota["rateLimitType"]
                    .as_str()
                    .unwrap_or("unknown")
                    .to_owned(),
                resets_at: quota["resetsAt"].as_u64().map(crate::apiscan::iso_utc),
            });
        } else if entry["isApiErrorMessage"] == true {
            let error = entry["apiErrorType"]
                .as_str()
                .or_else(|| entry["error"].as_str())
                .unwrap_or("unknown");
            *self.api_errors.entry(error.to_owned()).or_default() += 1;
        }
    }

    fn attachment(&mut self, attachment: &Value) {
        let texts = |value: &Value| -> Vec<String> {
            value
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|item| item.as_str().or_else(|| item["name"].as_str()))
                .map(str::to_owned)
                .collect()
        };
        match attachment["type"].as_str().unwrap_or_default() {
            "instructions" => {
                for file in attachment["files"].as_array().into_iter().flatten() {
                    // The memory folder is in the home of the run.
                    if file["type"] != "AutoMem" {
                        let path = file["path"].as_str().unwrap_or("unknown");
                        self.outside.insert(format!("instructions {path}"));
                    }
                }
            }
            "deferred_tools_delta" => {
                let servers = [
                    "pendingMcpServers",
                    "needsAuthMcpServers",
                    "failedMcpServers",
                ]
                .into_iter()
                .flat_map(|list| texts(&attachment[list]));
                let tools = texts(&attachment["addedNames"])
                    .into_iter()
                    .filter(|name| name.starts_with("mcp__"));
                self.outside
                    .extend(servers.chain(tools).map(|name| format!("MCP {name}")));
            }
            // A skill of a plugin carries the plugin's name.
            "skill_listing" => self.outside.extend(
                texts(&attachment["names"])
                    .into_iter()
                    .filter(|name| name.contains(':'))
                    .map(|name| format!("plugin skill {name}")),
            ),
            hook if hook.starts_with("hook_") => {
                let name = attachment["hookName"].as_str().unwrap_or(hook);
                self.outside.insert(format!("hook {name}"));
            }
            _ => {}
        }
    }

    /// Why a run on `model` with `workers` sessions in its scan log does not count.
    /// Empty when it does.
    pub fn problems(&self, model: &str, workers: usize) -> Vec<String> {
        let mut problems = Vec::new();
        if let Some(limit) = &self.limit {
            problems.push(format!("the subscription's {limit} stopped a session"));
        }
        if workers == 0 || self.sessions < workers {
            problems.push(format!(
                "{} session logs for {workers} workers",
                self.sessions
            ));
        }
        if self.unanswered > 0 {
            problems.push(format!("{} sessions got no answer", self.unanswered));
        }
        if self.models.keys().any(|name| name != model) || self.models.is_empty() {
            problems.push(format!("the sessions ran on {}", self.model_names()));
        }
        if self.credentials.iter().ne(["login"]) {
            problems.push(format!(
                "the sessions signed in with {}",
                joined(&self.credentials)
            ));
        }
        if !self.outside.is_empty() {
            problems.push(format!("the sessions loaded {}", joined(&self.outside)));
        }
        if !self.leaks.is_empty() {
            problems.push(format!(
                "a session read what it must not know: {}",
                self.leaks.join(" ")
            ));
        }
        if !self.api_errors.is_empty() {
            problems.push(format!(
                "the API ended a turn with {}",
                joined(self.api_errors.keys())
            ));
        }
        problems
    }

    pub fn model_names(&self) -> String {
        joined(self.models.keys())
    }

    pub fn effort(&self) -> String {
        joined(&self.efforts)
    }
}

/// What a reader has to know of the sessions beside their model.
impl std::fmt::Display for Proof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sessions {} signed in with {}   from outside the run {}   notes in the memory of the run {}   reads of the answers {}",
            self.sessions,
            joined(&self.credentials),
            joined(&self.outside),
            self.memory_notes,
            self.leaks.len()
        )
    }
}

impl std::fmt::Display for Limit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} limit", self.window)?;
        match &self.resets_at {
            Some(at) => write!(f, " (open again at {at})"),
            None => write!(f, " (the CLI named no time of the reset)"),
        }
    }
}

fn parts(entry: &Value) -> impl Iterator<Item = &Value> {
    entry["message"]["content"].as_array().into_iter().flatten()
}

fn joined<'a>(names: impl IntoIterator<Item = &'a String>) -> String {
    let names: Vec<&str> = names.into_iter().map(String::as_str).collect();
    if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(" and ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODEL: &str = "claude-opus-5-6";

    fn log(lines: &[Value]) -> String {
        lines
            .iter()
            .map(|line| format!("{line}\n"))
            .collect::<String>()
    }

    fn proof_of(lines: &[Value]) -> Proof {
        let mut proof = Proof::default();
        proof.read(&log(lines), &forbidden(Path::new("/work/checkout")));
        proof
    }

    fn prompt() -> Value {
        json!({"type": "user", "message": {"content": [{"type": "text", "text": "go"}]}})
    }

    fn route(credential: &str) -> Value {
        json!({"type": "api-request-route", "provider": "anthropic", "credential": credential})
    }

    fn answer(model: &str, content: Value) -> Value {
        json!({"type": "assistant", "effort": "medium", "message": {"model": model, "content": content}})
    }

    fn result(id: &str, failed: bool) -> Value {
        json!({"type": "user", "message": {"content": [
            {"type": "tool_result", "tool_use_id": id, "is_error": failed}
        ]}})
    }

    #[test]
    fn a_session_on_the_asked_model_and_the_subscription_has_no_problem() {
        let proof = proof_of(&[prompt(), route("login"), answer(MODEL, json!([]))]);
        assert_eq!(proof.problems(MODEL, 1), Vec::<String>::new());
        assert_eq!(
            (proof.model_names(), proof.effort()),
            (MODEL.to_owned(), "medium".to_owned())
        );
        assert_eq!(proof.problems(MODEL, 2).len(), 1, "a worker without a log");
        assert!(!Proof::default().problems(MODEL, 0).is_empty());
    }

    #[test]
    fn a_session_that_no_model_answered_is_a_problem() {
        let mut proof = proof_of(&[prompt(), route("login"), answer(MODEL, json!([]))]);
        // The app cut this one while it waited: its log ends with the prompt.
        proof.read(&log(&[prompt(), route("login")]), &[]);
        assert_eq!(proof.problems(MODEL, 1), ["1 sessions got no answer"]);
    }

    #[test]
    fn one_call_of_another_model_or_with_a_key_is_a_problem() {
        let good = [prompt(), route("login"), answer(MODEL, json!([]))];
        for (stray, told) in [
            (answer("claude-haiku-5-5", json!([])), "claude-haiku-5-5"),
            (
                json!({"type": "cost-state", "modelUsage": {"claude-haiku-5-5": {}}}),
                "claude-haiku-5-5",
            ),
            (
                json!({"type": "api-request", "params": {"model": "claude-sonnet-5-6"}}),
                "claude-sonnet-5-6",
            ),
            (route("api_key"), "api_key"),
        ] {
            let proof = proof_of(&[&good[..], &[stray]].concat());
            let problems = proof.problems(MODEL, 1);
            assert_eq!(problems.len(), 1, "{problems:?}");
            assert!(problems[0].contains(told), "{problems:?}");
        }
        let long_context = answer("claude-opus-5-6[1m]", json!([]));
        let proof = proof_of(&[&good[..], &[long_context]].concat());
        assert!(proof.problems(MODEL, 1).is_empty());
    }

    #[test]
    fn what_comes_from_outside_the_run_is_named() {
        let attach = |attachment: Value| json!({"type": "attachment", "attachment": attachment});
        let proof = proof_of(&[
            attach(json!({"type": "instructions", "files": [
                {"path": "/Users/me/.claude/CLAUDE.md", "type": "User"},
                {"path": "/run/home/.claude/projects/x/memory/MEMORY.md", "type": "AutoMem"}
            ]})),
            attach(json!({"type": "hook_success", "hookName": "SessionStart:startup"})),
            attach(json!({"type": "deferred_tools_delta",
                "addedNames": ["WebFetch", "mcp__notes__read"], "needsAuthMcpServers": ["mail"]})),
            attach(json!({"type": "skill_listing", "names": ["init", "pack:helper"]})),
        ]);
        assert_eq!(
            proof.outside.iter().map(String::as_str).collect::<Vec<_>>(),
            [
                "MCP mail",
                "MCP mcp__notes__read",
                "hook SessionStart:startup",
                "instructions /Users/me/.claude/CLAUDE.md",
                "plugin skill pack:helper",
            ]
        );
    }

    #[test]
    fn a_read_of_the_answers_that_went_through_is_a_leak() {
        let read = |id: &str, path: &str| {
            answer(
                MODEL,
                json!([{"type": "tool_use", "id": id, "name": "Read", "input": {"file_path": path}}]),
            )
        };
        let proof = proof_of(&[
            read("a", "/work/checkout/crates/x.rs"),
            result("a", false),
            read("b", "/elsewhere/ground-truth.json"),
            result("b", true),
            read("c", "/run/data/agent-scratch/note.txt"),
            result("c", false),
        ]);
        assert_eq!(proof.leaks.len(), 1);
        assert!(proof.leaks[0].contains("/work/checkout/crates/x.rs"));
    }

    #[test]
    fn a_usage_limit_is_told_from_other_errors_of_the_api() {
        let stopped = json!({"type": "assistant", "isApiErrorMessage": true, "error": "rate_limit",
            "apiError": "usage_limit_reached",
            "quotaLimits": {"status": "rejected", "resetsAt": 1_796_981_400_u64, "rateLimitType": "five_hour"},
            "message": {"model": "<synthetic>", "content": []}});
        let limited = proof_of(&[prompt(), stopped]);
        assert_eq!(
            limited.limit,
            Some(Limit {
                window: "five_hour".to_owned(),
                resets_at: Some("2026-12-11T09:30:00Z".to_owned()),
            })
        );
        assert!(limited.problems(MODEL, 1)[0].contains("2026-12-11T09:30:00Z"));
        let other = proof_of(&[
            json!({"type": "assistant", "isApiErrorMessage": true, "error": "overloaded",
                "message": {"model": "<synthetic>", "content": []}}),
        ]);
        assert_eq!(other.limit, None);
        assert_eq!(other.api_errors.get("overloaded"), Some(&1));
        // The CLI's own turn is no answer of a model.
        assert!(other.models.is_empty());
    }

    #[test]
    fn the_logs_of_every_folder_are_read_and_memory_notes_are_counted() {
        let root = std::env::temp_dir().join(format!("scan-bench-proof-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for folder in ["one/memory", "one/session/subagents"] {
            std::fs::create_dir_all(root.join(folder)).expect("a folder");
        }
        let session = log(&[prompt(), answer(MODEL, json!([]))]);
        std::fs::write(root.join("one/a.jsonl"), &session).expect("a log");
        std::fs::write(root.join("one/session/subagents/b.jsonl"), &session).expect("a log");
        std::fs::write(root.join("one/memory/MEMORY.md"), "- a note").expect("a note");
        let proof = proof(&root, Path::new("/work/checkout"));
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!((proof.sessions, proof.memory_notes), (2, 1));
    }

    #[test]
    fn managed_settings_with_a_key_are_refused_by_name_alone() {
        assert_eq!(names_a_key(r#"{"permissions": {}}"#), None);
        assert_eq!(names_a_key(r#"{"env": {"EDITOR": "vi"}}"#), None);
        assert_eq!(
            names_a_key(r#"{"apiKeyHelper": "/bin/x"}"#).as_deref(),
            Some("apiKeyHelper")
        );
        assert_eq!(
            names_a_key(r#"{"env": {"ANTHROPIC_BASE_URL": "http://x"}}"#).as_deref(),
            Some("ANTHROPIC_BASE_URL")
        );
        assert!(names_a_key("not json").is_some());
        assert!(check_settings(Path::new("/nowhere")).is_ok());
    }

    #[test]
    fn only_the_login_of_a_subscription_is_accepted() {
        let status = |logged_in: bool, by: &str, provider: &str| json!({"loggedIn": logged_in, "authMethod": by, "apiProvider": provider});
        assert!(on_subscription(&status(true, "claude.ai", "firstParty")));
        for other in [
            status(false, "none", "firstParty"),
            status(true, "api_key", "firstParty"),
            status(true, "claude.ai", "bedrock"),
            Value::Null,
        ] {
            assert!(!on_subscription(&other), "{other}");
        }
    }

    #[test]
    fn the_use_of_the_subscription_is_read_and_a_full_window_is_a_limit() {
        let usage = |week: f64| {
            usage_of(
                &json!({"type": "control_response", "response": {"response": {"rate_limits": {
                "five_hour": null,
                "seven_day": {"utilization": 48, "utilization_precise": week, "resets_at": "2026-12-25T06:00:00+00:00"}
            }}}}),
            )
            .expect("a usage")
        };
        assert_eq!(usage(47.6).five_hour, None);
        assert_eq!(
            usage(47.6).seven_day.map(|window| window.used_percent),
            Some(47.6)
        );
        assert_eq!(usage(47.6).full(), None);
        assert_eq!(
            usage(100.0).full().map(|limit| limit.window).as_deref(),
            Some("seven_day")
        );
        assert_eq!(usage_of(&json!({"type": "system"})), None);
    }

    #[test]
    fn the_home_of_a_run_gets_the_keychain_folder_and_nothing_else() {
        let root = std::env::temp_dir().join(format!("scan-bench-login-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (user, home) = (root.join("user"), root.join("home"));
        let keychains = user.join("Library/Keychains");
        std::fs::create_dir_all(&keychains).expect("a folder");
        std::fs::create_dir_all(user.join(".claude")).expect("a folder");
        std::fs::create_dir_all(&home).expect("a folder");
        assert!(link_login(&home, &user).is_err(), "no keychain");
        let keychain = keychains.join("login.keychain-db");
        std::fs::write(&keychain, "kept").expect("a file");
        link_login(&home, &user).expect("linked");
        let names = |folder: &Path| -> Vec<OsString> {
            std::fs::read_dir(folder)
                .expect("a folder")
                .flatten()
                .map(|entry| entry.file_name())
                .collect()
        };
        assert_eq!(names(&home), ["Library"]);
        assert_eq!(names(&home.join("Library")), ["Keychains"]);
        // The home goes with the run. What it links to stays.
        std::fs::remove_dir_all(&home).expect("removed");
        assert_eq!(
            std::fs::read_to_string(&keychain).ok().as_deref(),
            Some("kept")
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
