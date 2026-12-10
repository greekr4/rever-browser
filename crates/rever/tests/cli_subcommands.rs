//! The two subcommands that run before any window opens, through the real binary:
//! `rever mcp serve` talks to a client over a pipe, and `rever api call` answers.
//! Every run is killed at a limit, so a binary that opened a window instead of
//! answering fails the test instead of hanging it.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// How long the binary gets before the test kills it.
const LIMIT: Duration = Duration::from_secs(30);

const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#;
const INITIALIZED: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
const LIST_TOOLS: &str = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;

/// A bundle with one read, in a file that goes when the test ends.
struct Bundle(PathBuf);

impl Bundle {
    fn write() -> Self {
        const ONE_READ: &str = r#"{
          "version": 1, "kind": "rever-api", "site": "shop-test", "title": "shop.test",
          "baseUrl": "https://shop.test", "writes": false,
          "endpoints": [{
            "command": {
              "name": "get-api-me", "desc": "Observed GET 2 time(s), last status 200.",
              "method": "GET", "path": "/api/me", "effect": "read", "evidenceRequestIds": [],
              "params": {}, "query": {}, "sessionHeaders": [], "responsePointers": []
            },
            "tag": "me", "calls": 2, "lastStatus": 200
          }]
        }"#;
        // The tests run at once, so each one has to own its file.
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "rever-mcp-serve-{}-{}.json",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, ONE_READ).expect("writes the bundle");
        Self(path)
    }
}

impl Drop for Bundle {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// What a finished `rever` run left: its exit code and what it wrote.
struct Ran {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn rever(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rever"));
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

/// Kills the process at [`LIMIT`] unless the test is over first.
fn kill_at(pid: u32, test_over: mpsc::Receiver<()>) {
    thread::spawn(move || {
        if test_over.recv_timeout(LIMIT).is_err() {
            #[cfg(unix)]
            let _ = Command::new("kill").arg(pid.to_string()).status();
            #[cfg(not(unix))]
            let _ = Command::new("taskkill")
                .args(["/F", "/PID"])
                .arg(pid.to_string())
                .status();
        }
    });
}

/// Everything `read` gives until it ends, or until [`LIMIT`] passes.
fn read_all(mut read: impl Read + Send + 'static) -> String {
    let (sent, received) = mpsc::channel();
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = read.read_to_end(&mut bytes);
        // A run cut at the limit can end inside a multi-byte character.
        let _ = sent.send(String::from_utf8_lossy(&bytes).into_owned());
    });
    received.recv_timeout(LIMIT).unwrap_or_default()
}

fn run(mut command: Command) -> Ran {
    let mut child = command.spawn().expect("starts rever");
    let (over, test_over) = mpsc::channel();
    kill_at(child.id(), test_over);
    let stdout = read_all(child.stdout.take().expect("stdout is piped"));
    let stderr = read_all(child.stderr.take().expect("stderr is piped"));
    let code = child.wait().expect("rever ends").code();
    let _ = over.send(());
    Ran {
        code,
        stdout,
        stderr,
    }
}

/// `rever mcp serve` of `bundle`: `requests` go into its stdin one per line, then
/// the pipe closes. Answers with the lines it wrote and its exit code.
fn serve(bundle: &Bundle, requests: &[&str]) -> (Vec<String>, Option<i32>) {
    let mut command = rever(&["mcp", "serve"]);
    command.arg(&bundle.0).stdin(Stdio::piped());
    let mut child = command.spawn().expect("starts rever");
    let (over, test_over) = mpsc::channel();
    kill_at(child.id(), test_over);
    let mut stdin = child.stdin.take().expect("a pipe");
    for request in requests {
        writeln!(stdin, "{request}").expect("writes a request");
    }
    drop(stdin);
    let out = read_all(child.stdout.take().expect("stdout is piped"));
    let code = child.wait().expect("the server ends").code();
    let _ = over.send(());
    (out.lines().map(str::to_owned).collect(), code)
}

#[test]
fn mcp_serve_answers_a_2025_client_over_a_pipe() {
    let bundle = Bundle::write();
    let (lines, code) = serve(&bundle, &[INITIALIZE, INITIALIZED, LIST_TOOLS]);
    assert_eq!(code, Some(0), "{lines:?}");
    let initialize = lines
        .iter()
        .find(|line| line.contains(r#""id":1"#))
        .expect("the initialize answer");
    assert!(
        initialize.contains(r#""protocolVersion":"2025-06-18""#),
        "{lines:?}"
    );
    let tools = lines
        .iter()
        .find(|line| line.contains(r#""id":2"#))
        .expect("the tools answer");
    assert!(tools.contains(r#""name":"get-api-me""#), "{lines:?}");
}

#[test]
fn mcp_serve_ends_cleanly_when_stdin_closes_before_any_message() {
    let bundle = Bundle::write();
    assert_eq!(serve(&bundle, &[]), (Vec::new(), Some(0)));
}

#[test]
fn api_call_names_an_unknown_command_and_exits_one() {
    let bundle = Bundle::write();
    let mut command = rever(&["api", "call"]);
    command.arg(&bundle.0).arg("nope");
    let ran = run(command);
    assert_eq!(
        (ran.code, ran.stdout.as_str(), ran.stderr.as_str()),
        (
            Some(1),
            "",
            "rever api: unknown command \"nope\". The bundle has get-api-me.\n"
        )
    );
}

#[test]
fn api_without_a_command_prints_the_usage_and_exits_two() {
    let ran = run(rever(&["api"]));
    assert_eq!(ran.code, Some(2));
    assert!(
        ran.stderr
            .starts_with("usage:\n  rever mcp serve <api.json>"),
        "{:?}",
        ran.stderr
    );
}
