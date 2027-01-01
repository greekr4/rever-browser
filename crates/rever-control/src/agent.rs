//! Which outside agent a revb call comes from: one id per agent session, with no
//! setup by the user and nothing the agent has to remember.
//!
//! revb walks its parent chain to the agent process (Claude Code, Codex) and sends
//! that process's pid and start time with every call. Two agent sessions on one
//! machine are two processes, so they get two ids; every revb one session runs has
//! the same agent above it, so it gets the same id each time.
//!
//! The id is not a secret and not an authentication: any local process can send any
//! id, so one agent could copy another's. It only keeps honest agents apart. The
//! gate against other processes stays the control socket's token.

use rever_tools_api::caller::AgentId;

#[cfg(windows)]
use crate::windows_process::{Held, line_of};

/// Set it to give revb an agent id of its own choosing, for a harness whose
/// process chain is not stable between calls.
pub const ENV: &str = "REVB_AGENT";

/// One process of revb's parent chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Process {
    pub pid: u32,
    pub parent: u32,
    /// The executable's name, as the kernel keeps it.
    pub name: String,
    /// Start time in microseconds since the epoch: with the pid, it names one process
    /// for good, since a pid is reused once its process ends.
    pub started: u64,
}

/// Shells: the agent runs revb through one of these. A login shell's name starts with `-`.
fn is_shell(name: &str) -> bool {
    const SHELLS: &[&str] = &[
        "sh", "bash", "zsh", "dash", "fish", "ksh", "mksh", "tcsh", "csh", "nu", "elvish",
    ];
    const WINDOWS_SHELLS: &[&str] = &["cmd", "powershell", "pwsh"];
    SHELLS.contains(&name.trim_start_matches('-'))
        || cfg!(windows) && WINDOWS_SHELLS.contains(&name.to_ascii_lowercase().as_str())
}

/// Programs that only start another program: never the agent.
fn is_wrapper(name: &str) -> bool {
    const WRAPPERS: &[&str] = &[
        "env",
        "revb",
        "login",
        "sudo",
        "nohup",
        "nice",
        "timeout",
        "gtimeout",
        "sandbox-exec",
        "script",
        "xargs",
        "rtk",
        "caffeinate",
        "stdbuf",
        "time",
        // Task runners: each run is a new process, so one of these as the agent would
        // give every call an id of its own.
        "uv",
        "make",
        "gmake",
        "just",
        "pnpm",
        "npm",
        "watch",
        "cargo",
    ];
    WRAPPERS.contains(&name)
}

/// Script runtimes: below the first shell one is a wrapper (the `revb.mjs` shim); above
/// it one may be the agent itself, so it gets no name of its own.
fn is_runtime(name: &str) -> bool {
    const RUNTIMES: &[&str] = &["node", "bun", "deno", "npx", "python", "python3", "ruby"];
    RUNTIMES.contains(&name)
}

/// The agent among `chain` (revb's parent first, then its parent): the first process
/// that is not a shell or a wrapper. A script runtime below the first shell is a
/// wrapper too (the packaged app's `revb.mjs` shim); above it, it may be the agent.
pub fn agent_in(chain: &[Process]) -> Option<&Process> {
    let mut shell_seen = false;
    chain
        .iter()
        .find(|process| {
            let name = process.name.as_str();
            if is_shell(name) {
                shell_seen = true;
                return false;
            }
            !is_wrapper(name) && (shell_seen || !is_runtime(name))
        })
        .filter(|process| process.pid > 1)
}

/// `text` as a plain token: ASCII letters, digits, `-`, `_` and `.`, at most 64.
fn token(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(64)
        .collect()
}

/// The id revb sends: the environment's override, else the agent process of
/// `chain`, else the terminal session, else the parent process.
pub fn id_from(
    override_id: Option<&str>,
    chain: &[Process],
    session: Option<u32>,
    parent: u32,
) -> String {
    if let Some(name) = override_id.map(token).filter(|name| !name.is_empty()) {
        return format!("env:{name}");
    }
    if let Some(agent) = agent_in(chain) {
        return format!("pid:{}:{}", agent.pid, agent.started);
    }
    match session {
        Some(session) if session > 1 => format!("sid:{session}"),
        _ => format!("ppid:{parent}"),
    }
}

/// The pid and start time a `pid:` id names, also that of a process of the app's own.
pub fn pid_of(id: &str) -> Option<(u32, u64)> {
    let id = id.strip_prefix(AgentId::OWN).unwrap_or(id);
    let (pid, started) = id.strip_prefix("pid:")?.split_once(':')?;
    Some((pid.parse().ok()?, started.parse().ok()?))
}

/// Whether the process an id named still runs: the same pid with the same start time.
pub fn running(pid: u32, started: u64) -> bool {
    process(pid).is_some_and(|process| process.started == started)
}

/// The start of an agent's label, from the id alone: the name of the process a `pid:`
/// id names while it runs, `shared` for callers that send no id, `agent` otherwise.
/// Cleaned like page text, lower case and short. Of the app's own processes only a
/// scan's workers get a label.
pub fn label_base(id: &str) -> String {
    if id == AgentId::LEGACY {
        return "shared".to_owned();
    }
    if id.starts_with(AgentId::OWN) {
        return "scan worker".to_owned();
    }
    let name = pid_of(id)
        .and_then(|(pid, started)| process(pid).filter(|process| process.started == started))
        .map(|process| process.name);
    label_from(name.as_deref())
}

/// A label start from a process name; a runtime or an empty name is just `agent`.
pub fn label_from(name: Option<&str>) -> String {
    let name = rever_tools_api::tool::one_line(name.unwrap_or_default());
    let name: String = token(&name).to_ascii_lowercase().chars().take(16).collect();
    if name.is_empty() || is_runtime(&name) {
        return "agent".to_owned();
    }
    name
}

/// This process's agent id: what revb sends with every call.
#[cfg(unix)]
pub fn current_id() -> String {
    let parent = std::os::unix::process::parent_id();
    let mut chain = Vec::new();
    let mut pid = parent;
    // A process tree is never this deep; the bound only guards a cycle.
    while pid > 1 && chain.len() < 32 {
        let Some(process) = process(pid) else { break };
        pid = process.parent;
        let looped = pid == process.pid;
        chain.push(process);
        if looped {
            break;
        }
    }
    // SAFETY: getsid only reads the calling process's session id.
    let session = u32::try_from(unsafe { libc::getsid(0) }).ok();
    id_from(std::env::var(ENV).ok().as_deref(), &chain, session, parent)
}

/// This process's agent id: what revb sends with every call.
#[cfg(windows)]
pub fn current_id() -> String {
    // Where a shell of the user's own starts. Windows tells no terminal session, so a revb
    // typed by hand gets its id from the shell.
    const DESKTOP: &[&str] = &["explorer", "windowsterminal"];
    let line = line_of(std::process::id(), Held::open);
    let parent = line.first().map_or(0, |this| this.parent);
    let above = line.iter().skip(1).map(|process| Process::clone(process));
    let chain: Vec<_> = above
        .take_while(|process| !DESKTOP.contains(&process.name.to_ascii_lowercase().as_str()))
        .collect();
    id_from(std::env::var(ENV).ok().as_deref(), &chain, None, parent)
}

/// One process that runs, as Windows tells of it.
#[cfg(windows)]
pub fn process(pid: u32) -> Option<Process> {
    Held::open(pid).map(|process| Process::clone(&process))
}

/// One process, read with `proc_pidinfo`: plain process info any user may read of
/// their own processes, with no task port and no permission prompt.
#[cfg(target_os = "macos")]
pub fn process(pid: u32) -> Option<Process> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: proc_pidinfo writes at most `size` bytes into `info`.
    let written = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            (&raw mut info).cast(),
            size,
        )
    };
    if written != size {
        return None;
    }
    let text = |chars: &[libc::c_char]| -> String {
        let bytes: Vec<u8> = chars
            .iter()
            .take_while(|c| **c != 0)
            .map(|c| *c as u8)
            .collect();
        String::from_utf8_lossy(&bytes).into_owned()
    };
    let name = Some(text(&info.pbi_name))
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| text(&info.pbi_comm));
    Some(Process {
        pid,
        parent: info.pbi_ppid,
        name,
        started: info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec,
    })
}

/// shortcut: no process info on Linux, so revb falls back to the terminal session
/// there and no agent ever shows as gone; read /proc when the app ships for it.
#[cfg(all(unix, not(target_os = "macos")))]
pub fn process(_: u32) -> Option<Process> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain(names: &[&str]) -> Vec<Process> {
        names
            .iter()
            .enumerate()
            .map(|(index, name)| Process {
                pid: 100 + index as u32,
                parent: 101 + index as u32,
                name: (*name).to_owned(),
                started: 7,
            })
            .collect()
    }

    fn agent_name(names: &[&str]) -> Option<String> {
        agent_in(&chain(names)).map(|process| process.name.clone())
    }

    #[test]
    fn the_agent_is_the_first_real_program_above_the_shell() {
        let table: &[(&[&str], Option<&str>)] = &[
            // Claude Code runs each command in a shell of its own.
            (
                &["zsh", "claude", "zsh", "login", "Terminal"],
                Some("claude"),
            ),
            // Codex, started by its npm wrapper, runs commands through bash.
            (&["bash", "codex", "node", "zsh"], Some("codex")),
            // The packaged app's node shim and rtk sit between revb and the shell.
            (&["node", "zsh", "claude", "tmux"], Some("claude")),
            (&["rtk", "zsh", "-zsh", "claude"], Some("claude")),
            (&["zsh", "env", "sandbox-exec", "codex"], Some("codex")),
            // An agent installed with npm is a node process above the shell.
            (&["zsh", "node", "zsh"], Some("node")),
            // An agent that starts revb with no shell.
            (&["codex", "node", "zsh"], Some("codex")),
            (&["node", "env", "claude"], Some("claude")),
            // A runner between the agent and revb is skipped.
            (&["sh", "make", "zsh", "claude"], Some("claude")),
            (&["uv", "zsh", "codex"], Some("codex")),
            // Revb typed by hand: `login` runs as root, so the walk stops at the login
            // shell and revb falls back to the terminal session (measured on macOS).
            (&["-zsh"], None),
            (&["zsh", "bash"], None),
            (&[], None),
        ];
        for (names, expected) in table {
            assert_eq!(agent_name(names).as_deref(), *expected, "chain {names:?}");
        }
    }

    #[test]
    fn launchd_is_never_the_agent() {
        let mut chain = chain(&["zsh", "launchd"]);
        chain[1].pid = 1;
        assert_eq!(agent_in(&chain), None);
    }

    #[test]
    fn the_id_names_the_agent_process_by_pid_and_start_time() {
        let chain = chain(&["zsh", "claude"]);
        assert_eq!(id_from(None, &chain, Some(40), 100), "pid:101:7");
        assert_eq!(pid_of("pid:101:7"), Some((101, 7)));
        assert_eq!(pid_of("own/pid:101:7"), Some((101, 7)));
        // Two sessions are two processes.
        let mut other = chain.clone();
        other[1].pid = 202;
        assert_ne!(id_from(None, &other, Some(40), 100), "pid:101:7");
        for not_a_pid in ["env:x", "pid:1", "pid:a:b", "sid:4"] {
            assert_eq!(pid_of(not_a_pid), None, "{not_a_pid}");
        }
    }

    #[test]
    fn the_environment_overrides_and_the_session_is_the_fallback() {
        let chain = chain(&["zsh", "claude"]);
        assert_eq!(
            id_from(Some("ci job/7 \u{202E}"), &chain, Some(40), 100),
            "env:cijob7"
        );
        // An override with nothing usable in it is no override.
        assert_eq!(id_from(Some(" /"), &chain, Some(40), 100), "pid:101:7");
        assert_eq!(id_from(None, &[], Some(40), 100), "sid:40");
        assert_eq!(
            id_from(None, &self::chain(&["-zsh"]), Some(40), 100),
            "sid:40"
        );
        assert_eq!(id_from(None, &[], None, 100), "ppid:100");
        assert_eq!(id_from(None, &[], Some(1), 100), "ppid:100");
    }

    #[test]
    fn labels_come_from_the_process_name_cleaned_like_page_text() {
        assert_eq!(label_from(Some("claude")), "claude");
        assert_eq!(label_from(Some("Codex")), "codex");
        assert_eq!(label_from(Some("node")), "agent");
        assert_eq!(label_from(None), "agent");
        assert_eq!(label_from(Some("evil\n[page] x\u{202E}")), "evilpagex");
        assert_eq!(label_from(Some("a".repeat(40).as_str())).len(), 16);
        assert_eq!(label_base("legacy"), "shared");
        assert_eq!(label_base("env:ci"), "agent");
        assert_eq!(label_base("own/pid:101:7"), "scan worker");
    }

    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn this_process_reads_as_running_and_one_session_gives_one_id() {
        let me = process(std::process::id()).expect("own process info");
        assert!(running(me.pid, me.started));
        assert!(!running(me.pid, me.started + 1));
        assert_eq!(current_id(), current_id());
    }
}
