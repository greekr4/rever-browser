//! Exercise the API CLI through the real binary without opening a window.
//! Every run is killed at a limit, so a binary that opened a window instead of
//! answering fails the test instead of hanging it.

use std::io::{Read, Write};
use std::net::TcpListener;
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

/// A start with a HOME of its own, which it has to leave empty: no window opened, no
/// profile was made.
fn run_at_an_empty_home(args: &[&str]) -> Ran {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let home = std::env::temp_dir().join(format!(
        "rever-home-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&home).expect("makes the folder");
    let mut command = rever(args);
    command.env("HOME", &home);
    for elsewhere in ["REVER_USER_DATA_DIR", "XDG_CONFIG_HOME", "LOCALAPPDATA"] {
        command.env_remove(elsewhere);
    }
    let ran = run(command);
    let left: Vec<_> = std::fs::read_dir(&home).expect("the folder").collect();
    let _ = std::fs::remove_dir_all(&home);
    assert!(left.is_empty(), "{args:?} left {left:?}");
    ran
}

#[test]
fn version_and_help_print_and_end() {
    let ran = run_at_an_empty_home(&["--version"]);
    let version = format!("rever {}\n", env!("CARGO_PKG_VERSION"));
    assert_eq!(
        (ran.code, ran.stdout, ran.stderr),
        (Some(0), version, String::new())
    );
    let ran = run_at_an_empty_home(&["--help"]);
    assert_eq!((ran.code, ran.stderr.as_str()), (Some(0), ""));
    assert!(ran.stdout.starts_with("usage: rever [options] [address]\n"));
}

#[test]
fn an_unknown_option_is_refused_with_the_known_ones() {
    for word in ["--nope", "-v", "--panel"] {
        let ran = run_at_an_empty_home(&[word]);
        assert_eq!((ran.code, ran.stdout.as_str()), (Some(2), ""), "{word}");
        assert!(
            ran.stderr
                .starts_with(&format!("rever: unknown option {word}\n")),
            "{}",
            ran.stderr
        );
        for known in [
            "--version",
            "--help",
            "--panel=",
            "--say=",
            "--self-check=",
            "--ui-shot=",
        ] {
            assert!(ran.stderr.contains(known), "{known}");
        }
    }
}

// It ended without a word and with status 0: nobody saw a window, and the address was lost.
#[test]
fn a_second_start_hands_its_address_over_or_ends_with_a_status_of_its_own() {
    use rever_control::socket::{Access, Call, Client, Reply, serve};
    let data = std::env::temp_dir().join(format!("rever-second-{}", std::process::id()));
    std::fs::create_dir_all(&data).expect("makes the folder");
    // This test is the app that runs. As long as it has the lock no window opens.
    let lock = std::fs::File::create(data.join("rever-instance.lock")).expect("the lock");
    lock.try_lock().expect("nobody has it");
    let start = || {
        let mut command = rever(&["a.test/?q=1"]);
        command.env("HOME", &data).env("REVER_USER_DATA_DIR", &data);
        run(command)
    };
    let (seen, asked) = mpsc::channel();
    let handler = std::sync::Arc::new(move |call: Call, _: Access, _: &Client| {
        let _ = seen.send((call.tool, call.args));
        Reply::result(json!(true))
    });
    let server = serve(&data.join("control.sock"), "t", None, handler).expect("a socket");
    let endpoint = json!({ "socket": server.path(), "token": "t" }).to_string();
    std::fs::write(data.join("control-endpoint.json"), endpoint).expect("writes the file");
    let ran = start();
    assert_eq!((ran.code, ran.stderr.as_str()), (Some(0), ""));
    let address = json!({ "url": "https://a.test/?q=1" });
    assert_eq!(asked.try_recv(), Ok(("__show".to_owned(), address)));

    server.close();
    let ran = start();
    assert_eq!(ran.code, Some(3), "{}", ran.stderr);
    assert!(ran.stderr.contains("did not take over"), "{}", ran.stderr);
    let _ = std::fs::remove_dir_all(&data);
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
fn api_call_names_an_unknown_command_and_exits_two() {
    let bundle = Bundle::write();
    let mut command = rever(&["api", "call"]);
    command.arg(&bundle.0).arg("nope");
    let ran = run(command);
    assert_eq!(
        (ran.code, ran.stdout.as_str(), ran.stderr.as_str()),
        (
            Some(2),
            "",
            "rever api: unknown command \"nope\". The bundle has get-api-me.\n"
        )
    );
}

/// A site on this computer that gives `answers` one after the other, one to each
/// connection. Its address.
fn site(answers: &'static [&'static str]) -> String {
    let server = TcpListener::bind("127.0.0.1:0").expect("binds");
    let address = format!("http://{}", server.local_addr().expect("address"));
    thread::spawn(move || {
        for answer in answers {
            let (mut socket, _) = server.accept().expect("a client");
            let _ = socket.read(&mut [0; 4096]);
            let _ = write!(socket, "HTTP/1.1 {answer}");
        }
    });
    address
}

/// A file that holds the bundle of `address` with a read that had the names `id` and `name`.
fn bundle_of(address: &str) -> Bundle {
    let bundle = Bundle::write();
    let text = std::fs::read_to_string(&bundle.0).expect("reads");
    let text = text.replace("https://shop.test", address).replace(
        r#""responsePointers": []"#,
        r#""responsePointers": ["/id", "/name"]"#,
    );
    std::fs::write(&bundle.0, text).expect("writes the bundle");
    bundle
}

#[test]
fn api_call_prints_the_body_alone_and_its_exit_code_tells_a_refusal() {
    let address = site(&[
        "200 OK\r\nConnection: close\r\n\r\n[{\"id\":1,\"name\":\"Hat\"},{\"id\":2}]",
        "404 Not Found\r\nConnection: close\r\n\r\n{\"error\":\"gone\"}",
    ]);
    let bundle = bundle_of(&address);
    let file = bundle.0.to_str().expect("UTF-8");
    let call = [
        "api",
        "call",
        file,
        "--fields",
        "id",
        "--limit",
        "1",
        "get-api-me",
    ];
    let ran = run_at_an_empty_home(&call);
    assert_eq!(
        (ran.code, ran.stdout.as_str(), ran.stderr.as_str()),
        (Some(0), "[{\"id\":1}]\n", "HTTP 200\n")
    );
    let ran = run_at_an_empty_home(&call);
    assert_eq!(
        (ran.code, ran.stdout.as_str(), ran.stderr.as_str()),
        (Some(1), "{\"error\":\"gone\"}\n", "HTTP 404\n")
    );
}

#[test]
fn api_check_says_what_changed_with_its_exit_code() {
    let address = site(&[
        "200 OK\r\nConnection: close\r\n\r\n{\"id\":1,\"name\":\"Hat\"}",
        "200 OK\r\nConnection: close\r\n\r\n{\"error\":\"moved\"}",
        "401 Unauthorized\r\nConnection: close\r\n\r\n",
    ]);
    let bundle = bundle_of(&address);
    let file = bundle.0.to_str().expect("UTF-8");
    let ran = run_at_an_empty_home(&["api", "check", file]);
    assert_eq!(
        (ran.code, ran.stdout.as_str(), ran.stderr.as_str()),
        (
            Some(0),
            "same            get-api-me  HTTP 200\n\nAsked 1 of 1 command(s): 0 changed, 0 without a verdict, 1 as before.\n",
            ""
        )
    );
    let ran = run_at_an_empty_home(&["api", "check", file, "--json"]);
    let report: Value = serde_json::from_str(&ran.stdout).expect("JSON alone");
    assert_eq!(
        (
            ran.code,
            &report["changed"],
            &report["commands"][0]["missing"]
        ),
        (Some(1), &json!(true), &json!(["id", "name"]))
    );
    let ran = run_at_an_empty_home(&["api", "check", file]);
    assert_eq!(ran.code, Some(2), "{}", ran.stdout);
    assert!(ran.stdout.starts_with("signed out "), "{}", ran.stdout);
    // The values file is read before anything is sent.
    let ran = run_at_an_empty_home(&["api", "check", file, "--values", "/no/such/file.json"]);
    assert_eq!((ran.code, ran.stdout.as_str()), (Some(2), ""));
    assert!(
        ran.stderr
            .starts_with("rever api: /no/such/file.json: cannot read it: "),
        "{}",
        ran.stderr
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
    // The same with the older API as an OpenAPI file.
    let mut command = rever(&["api", "diff"]);
    command.arg(old.join("openapi.json")).arg(&new);
    let beside_a_file = run(command);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!((ran.code, ran.stderr.as_str()), (Some(1), ""));
    assert!(
        ran.stdout
            .starts_with("New endpoints: 1\n  GET /api/orders  get-api-orders\n"),
        "{}",
        ran.stdout
    );
    assert_eq!(
        (beside_a_file.code, beside_a_file.stdout.as_str()),
        (
            Some(1),
            "Calls that are not in the file: 1\n  GET /api/orders  get-api-orders  (last status 200)\n\n1 of 2 call(s) of the export are in the file.\n"
        ),
        "{}",
        beside_a_file.stderr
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
