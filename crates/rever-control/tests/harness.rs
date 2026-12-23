//! The harness hook across real processes. The test process is the harness: it starts a
//! copy of itself as the app and other copies as the clients of the app's socket.
#![cfg(target_os = "macos")]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;

use rever_control::socket::{Reply, serve};

const DATA: &str = "REVER_USER_DATA_DIR";
const HARNESS: &str = "REVER_TEST_HARNESS";

/// What a copy of this program does as the app: serve until its stdin closes.
#[test]
#[ignore = "a process of the tests below"]
fn app_process() {
    let data = PathBuf::from(std::env::var_os(DATA).unwrap());
    let _server = serve(
        &data.join("control.sock"),
        "token",
        Some(std::process::id()),
        Arc::new(|_, access| Reply::result(format!("access={access:?}").into())),
    )
    .unwrap();
    println!("ready");
    let _ = std::io::stdin().read_to_end(&mut Vec::new());
}

/// What a copy of this program does as a client: one call, and what it was let in as.
#[test]
#[ignore = "a process of the tests below"]
fn client_process() {
    let data = PathBuf::from(std::env::var_os(DATA).unwrap());
    let mut socket = UnixStream::connect(data.join("control.sock")).unwrap();
    socket
        .write_all(b"{\"token\":\"token\",\"tool\":\"any\"}\n")
        .unwrap();
    let mut reply = String::new();
    BufReader::new(socket).read_line(&mut reply).unwrap();
    println!("{reply}");
}

/// The app of one test, on a folder of its own.
struct Instance {
    folder: PathBuf,
    app: Child,
}

impl Instance {
    /// `named` is what the variable of the hook says; `None` leaves it out.
    fn start(name: &str, named: Option<u32>) -> Self {
        // Not the temp folder: a socket's path may hold 104 bytes only.
        let folder = PathBuf::from(format!("/tmp/rever-harness-{name}-{}", std::process::id()));
        std::fs::create_dir_all(folder.join("data")).unwrap();
        let this = std::env::current_exe().unwrap();
        for program in ["rever", "revb", "other"] {
            std::fs::copy(&this, folder.join(program)).unwrap();
        }
        let mut command = Command::new(folder.join("rever"));
        command
            .args(["--exact", "app_process", "--ignored", "--nocapture"])
            .env(DATA, folder.join("data"))
            .env_remove(HARNESS)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(pid) = named {
            command.env(HARNESS, pid.to_string());
        }
        let mut app = command.spawn().unwrap();
        let ready = BufReader::new(app.stdout.as_mut().unwrap())
            .lines()
            .map_while(Result::ok)
            .any(|line| line.contains("ready"));
        assert!(ready, "the app did not start");
        Self { folder, app }
    }

    /// The access `command` gets when this test process starts it.
    fn access(&self, mut command: Command) -> &'static str {
        let out = command
            .env(DATA, self.folder.join("data"))
            .output()
            .unwrap();
        let out = String::from_utf8_lossy(&out.stdout).into_owned();
        match (out.contains("access=Full"), out.contains("access=ReadOnly")) {
            (true, false) => "full",
            (false, true) => "read only",
            _ => panic!("no answer: {out}"),
        }
    }

    fn client(program: &Path) -> Command {
        let mut command = Command::new(program);
        command.args(["--exact", "client_process", "--ignored", "--nocapture"]);
        command
    }

    /// Ends the app and returns what it wrote to stderr.
    fn end(mut self) -> String {
        drop(self.app.stdin.take());
        let mut text = String::new();
        let mut stderr = self.app.stderr.take().unwrap();
        stderr.read_to_string(&mut text).unwrap();
        text
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        let _ = self.app.kill();
        let _ = self.app.wait();
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

#[test]
fn only_a_revb_the_harness_started_gets_every_tool() {
    let app = Instance::start("on", Some(std::process::id()));
    let revb = app.folder.join("revb");
    assert_eq!(app.access(Instance::client(&revb)), "full");
    // Another program of the harness.
    let other = app.folder.join("other");
    assert_eq!(app.access(Instance::client(&other)), "read only");
    // The same revb, started by a shell that the harness started.
    let mut shell = Command::new("/bin/sh");
    shell.arg("-c").arg(format!(
        "'{}' --exact client_process --ignored --nocapture; :",
        revb.display()
    ));
    assert_eq!(app.access(shell), "read only");
    let said = app.end();
    assert_eq!(
        said.matches("[test-hooks] REVER_TEST_HARNESS is on")
            .count(),
        1,
        "{said}"
    );
}

#[test]
fn without_the_variable_a_revb_of_the_harness_stays_an_outside_agent() {
    let app = Instance::start("off", None);
    let revb = app.folder.join("revb");
    assert_eq!(app.access(Instance::client(&revb)), "read only");
    assert!(!app.end().contains("test-hooks"));
}

#[test]
fn a_variable_that_names_another_process_opens_nothing() {
    let app = Instance::start("other", Some(std::os::unix::process::parent_id()));
    let revb = app.folder.join("revb");
    assert_eq!(app.access(Instance::client(&revb)), "read only");
    assert!(app.end().contains("REVER_TEST_HARNESS is off"));
}
