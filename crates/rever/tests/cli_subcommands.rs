//! Exercise the API CLI through the real binary without opening a window.
//! Every run is killed at a limit, so a binary that opened a window instead of
//! answering fails the test instead of hanging it.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};

/// How long the binary gets before the test kills it.
const LIMIT: Duration = Duration::from_secs(30);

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
            "rever-api-{}-{}.json",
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

#[test]
fn api_list_shows_the_command_without_sending_a_request() {
    let bundle = Bundle::write();
    let mut command = rever(&["api", "list"]);
    command.arg(&bundle.0);
    let ran = run(command);
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    assert!(ran.stdout.contains("get-api-me"));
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

/// The folder `rever api export` writes under `dir` for a capture of a GET of each of
/// `paths`. The first line it prints is the folder.
fn exported(dir: &Path, paths: &[&str]) -> PathBuf {
    let entries: Vec<_> = paths
        .iter()
        .map(|path| {
            json!({
                "startedDateTime": "2026-12-11T09:00:00.000Z",
                "_resourceType": "xhr",
                "request": {
                    "method": "GET", "url": format!("https://shop.test{path}"), "headers": []
                },
                "response": {
                    "status": 200, "headers": [],
                    "content": { "mimeType": "application/json", "size": 2 }
                }
            })
        })
        .collect();
    let log = json!({ "version": "1.2", "creator": { "name": "test" }, "entries": entries });
    std::fs::create_dir_all(dir).expect("makes the folder");
    let capture = dir.join("capture.har");
    std::fs::write(&capture, json!({ "log": log }).to_string()).expect("writes the capture");
    let mut command = rever(&["api", "export"]);
    command.arg(&capture).arg("--out").arg(dir);
    let ran = run(command);
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    PathBuf::from(ran.stdout.lines().next().expect("the folder"))
}

#[test]
fn api_diff_of_two_exports_prints_the_new_route_and_exits_one() {
    let root = std::env::temp_dir().join(format!("rever-api-diff-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let old = exported(&root.join("old"), &["/api/items"]);
    let new = exported(&root.join("new"), &["/api/items", "/api/orders"]);
    let document = std::fs::read_to_string(new.join("openapi.json")).expect("it is written");
    let mut command = rever(&["api", "diff"]);
    command.arg(&old).arg(&new);
    let ran = run(command);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!((ran.code, ran.stderr.as_str()), (Some(1), ""));
    assert!(
        ran.stdout
            .starts_with("New endpoints: 1\n  GET /api/orders  get-api-orders\n"),
        "{}",
        ran.stdout
    );
    let document: Value = serde_json::from_str(&document).expect("the document is JSON");
    assert_eq!(
        (
            document["openapi"].as_str(),
            document["paths"]["/api/orders"]["get"]["operationId"].as_str()
        ),
        (Some("3.1.0"), Some("get-api-orders"))
    );
}

#[test]
fn api_without_a_command_prints_the_usage_and_exits_two() {
    let ran = run(rever(&["api"]));
    assert_eq!(ran.code, Some(2));
    assert!(
        ran.stderr
            .starts_with("usage:\n  rever api call <api.json>"),
        "{:?}",
        ran.stderr
    );
}

#[test]
fn an_old_mcp_serve_registration_exits_two_without_a_window() {
    let bundle = Bundle::write();
    let mut command = rever(&["mcp", "serve"]);
    command.arg(&bundle.0);
    let ran = run(command);
    assert_eq!(ran.code, Some(2));
    assert!(ran.stderr.contains("MCP was removed"), "{:?}", ran.stderr);
}
