//! End-to-end control socket tests.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rever_control_server::{ServerOptions, start};
use rever_tools_api::tool::{BoxFuture, NoBrowser, Tool, ToolContext, ToolDef, ToolRegistry};
use rever_tools_api::utils::{ToolResult, ok};
use serde_json::{Value, json};

/// Answers with its own name and arguments.
struct Echo;

impl Tool for Echo {
    fn def(&self) -> ToolDef {
        ToolDef::new("echo", "Echoes its arguments.", json!({ "type": "object" }))
    }

    fn call<'a>(&'a self, _: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move { ok(format!("echo {args}")) })
    }
}

/// A tool under a real catalog name that counts its runs.
struct Named(&'static str, Arc<AtomicUsize>);

impl Tool for Named {
    fn def(&self) -> ToolDef {
        ToolDef::new(self.0, "Counts its runs.", json!({ "type": "object" }))
    }

    fn call<'a>(&'a self, _: &'a ToolContext, _: Value) -> BoxFuture<'a, ToolResult> {
        self.1.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { ok("ran") })
    }
}

const REFUSAL: &str = "This action needs approval in Rever. External agents are read-only for now.";

fn data_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let dir = std::env::temp_dir().join(format!("rever-socket-{label}-{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A running server and a client that already knows its token.
struct Fixture {
    dir: PathBuf,
    server: rever_control_server::ToolServer,
    runs: Arc<AtomicUsize>,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let dir = data_dir(label);
        let mut registry = ToolRegistry::default();
        registry.register(Echo);
        let runs = Arc::new(AtomicUsize::new(0));
        for name in ["list_requests", "browser_click", "browser_tabs"] {
            registry.register(Named(name, runs.clone()));
        }
        let context = ToolContext::new(
            Arc::new(Mutex::new(Default::default())),
            Arc::new(NoBrowser),
            dir.clone(),
        );
        let server = start(Arc::new(registry), Arc::new(context)).unwrap();
        Self { dir, server, runs }
    }

    fn send(&self, line: &str) -> Value {
        let stream = UnixStream::connect(self.server.url.as_str()).unwrap();
        let mut writer = stream.try_clone().unwrap();
        writeln!(writer, "{line}").unwrap();
        writer.flush().unwrap();
        let mut reply = String::new();
        BufReader::new(stream).read_line(&mut reply).unwrap();
        serde_json::from_str(&reply).unwrap()
    }

    /// An external caller: the token from the endpoint file.
    fn call(&self, tool: &str, args: Value) -> Value {
        self.call_with(&self.server.token, tool, args)
    }

    /// The app's own worker: the agent key.
    fn call_as_agent(&self, tool: &str, args: Value) -> Value {
        self.call_with(&self.server.agent_key, tool, args)
    }

    fn call_with(&self, key: &str, tool: &str, args: Value) -> Value {
        let line = json!({ "token": key, "tool": tool, "args": args }).to_string();
        self.send(&line)
    }

    fn runs(&self) -> usize {
        self.runs.load(Ordering::SeqCst)
    }
}

fn assert_refused(reply: &Value) {
    assert_eq!(reply["ok"], false, "{reply}");
    assert_eq!(reply["error"], REFUSAL);
    assert_eq!(reply["code"], "approval_required");
}

#[test]
fn external_caller_runs_read_tools() {
    let fixture = Fixture::new("xr");
    let reply = fixture.call("list_requests", json!({}));
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(fixture.runs(), 1);
}

#[test]
fn external_caller_is_refused_a_write_and_it_never_runs() {
    let fixture = Fixture::new("xw");
    assert_refused(&fixture.call("browser_click", json!({ "ref": "e1" })));
    assert_eq!(fixture.runs(), 0);
}

#[test]
fn external_caller_is_refused_a_tool_with_no_class() {
    let fixture = Fixture::new("xu");
    assert_refused(&fixture.call("echo", json!({})));
}

#[test]
fn external_caller_lists_tabs_but_cannot_switch_or_open_them() {
    let fixture = Fixture::new("xt");
    let reply = fixture.call("browser_tabs", json!({ "action": "list" }));
    assert_eq!(reply["ok"], true, "{reply}");
    assert_refused(&fixture.call("browser_tabs", json!({ "action": "select", "index": 1 })));
    assert_refused(&fixture.call(
        "browser_tabs",
        json!({ "action": "open", "url": "https://example.com" }),
    ));
    assert_eq!(fixture.runs(), 1);
}

#[test]
fn agent_key_runs_writes() {
    let fixture = Fixture::new("aw");
    let reply = fixture.call_as_agent("browser_click", json!({ "ref": "e1" }));
    assert_eq!(reply["ok"], true, "{reply}");
    let reply = fixture.call_as_agent("browser_tabs", json!({ "action": "select", "index": 1 }));
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(fixture.runs(), 2);
}

#[test]
fn agent_key_is_never_published() {
    let fixture = Fixture::new("ak");
    let text = std::fs::read_to_string(fixture.dir.join("control-endpoint.json")).unwrap();
    assert_ne!(fixture.server.agent_key, fixture.server.token);
    assert!(!fixture.server.agent_key.is_empty());
    assert!(!text.contains(&fixture.server.agent_key));
}

#[test]
fn calling_tool_over_socket_returns_result() {
    let fixture = Fixture::new("call");
    let reply = fixture.call_as_agent("echo", json!({ "n": 1 }));
    assert_eq!(reply["ok"], true);
    assert_eq!(reply["result"]["content"][0]["type"], "text");
    assert!(
        reply["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("echo")
    );
    drop(fixture.server);
}

#[test]
fn tool_list_includes_the_two_server_added_tools() {
    let fixture = Fixture::new("catalog");
    let reply = fixture.call("__catalog", Value::Null);
    let names: Vec<&str> = reply["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|tool| tool["name"].as_str())
        .collect();
    assert!(names.contains(&"echo"));
    assert!(names.contains(&"tool_result_more"));
    assert!(names.contains(&"tool_profile_set"));
    drop(fixture.server);
}

#[test]
fn unknown_tool_answers_with_error() {
    let fixture = Fixture::new("unknown");
    let reply = fixture.call("no_such_tool", json!({}));
    assert_eq!(reply["ok"], false);
    assert!(reply["error"].as_str().unwrap().contains("no_such_tool"));
    drop(fixture.server);
}

#[test]
fn rejects_missing_token() {
    let fixture = Fixture::new("token");
    let reply = fixture.send(&json!({ "tool": "echo" }).to_string());
    assert_eq!(reply["ok"], false);
    assert_eq!(reply["error"], "bad token");
    drop(fixture.server);
}

#[test]
fn writes_socket_and_token_to_endpoint_file() {
    let fixture = Fixture::new("endpoint");
    let file = fixture.dir.join("control-endpoint.json");
    let endpoint: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(endpoint["socket"], fixture.server.url.as_str());
    assert_eq!(endpoint["token"], fixture.server.token.as_str());
    assert_eq!(endpoint["pid"], std::process::id());
    assert_eq!(endpoint["version"], env!("CARGO_PKG_VERSION"));
    drop(fixture.server);
    assert!(!file.exists(), "닫으면 발행한 파일을 지운다");
}

#[test]
fn version_comes_from_server_options() {
    let dir = data_dir("version");
    let mut registry = ToolRegistry::default();
    registry.register(Echo);
    let context = ToolContext::new(
        Arc::new(Mutex::new(Default::default())),
        Arc::new(NoBrowser),
        dir,
    );
    let options = ServerOptions {
        version: "9.9.9".to_owned(),
        ..ServerOptions::default()
    };
    let server =
        rever_control_server::start_with(Arc::new(registry), Arc::new(context), options).unwrap();
    let stream = UnixStream::connect(server.url.as_str()).unwrap();
    let mut writer = stream.try_clone().unwrap();
    writeln!(
        writer,
        "{}",
        json!({ "token": server.token, "tool": "__catalog" })
    )
    .unwrap();
    writer.flush().unwrap();
    let mut reply = String::new();
    BufReader::new(stream).read_line(&mut reply).unwrap();
    let reply: Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(reply["result"]["version"], "9.9.9");
}
