//! The control socket: the CLI's way into the running app.
//!
//! One JSON request per line in, one JSON reply per line out, over a Unix
//! domain socket that only the user can open. The socket carries a token
//! because the file's mode is the only other lock on the door.
//!
//! ```text
//! → {"token":"…","tool":"list_requests","args":{},"agent":"pid:4242:1765000000000000"}
//! ← {"ok":true,"result":{…}}
//! ← {"ok":false,"error":"…"}
//! ← {"ok":false,"error":"…","code":"approval_required"}
//! ```
//!
//! The token in `control-endpoint.json` opens it. What a caller may then run
//! depends on who it is, not on a secret: a process the app started (an agent
//! worker, or a revb that worker runs) gets [`Access::Full`], every other
//! process [`Access::ReadOnly`]. The kernel names the peer's pid, so there is
//! no key to copy out of an environment. The handler decides what each may run.
//! For the same reason a process the app started has no say in who it is: its
//! `agent` is replaced by the pid of the app's child it runs under, or by that of the app.
//!
//! On Windows a named pipe takes the place of the socket, see `pipe`.

#[cfg(windows)]
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
#[cfg(unix)]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

#[cfg(windows)]
use crate::pipe::PipeStream as UnixStream;
#[cfg(windows)]
pub use crate::pipe::serve;
#[cfg(windows)]
use crate::windows_process::branch_of;

/// The answer to a caller with another token than the server's.
pub const BAD_TOKEN: &str = "bad token";

/// One tool call, as the CLI wrote it.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Call {
    pub tool: String,
    #[serde(default = "empty_args")]
    pub args: Value,
    /// Which outside agent sent it (see [`crate::agent`]); none from an old revb. With
    /// [`Access::Full`] never what the caller said: the process the app started that the
    /// caller is or runs under, and none for the app itself.
    #[serde(default)]
    pub agent: Option<String>,
    /// A tab this call opens closes when the connection ends.
    #[serde(default)]
    pub temporary: bool,
}

fn empty_args() -> Value {
    json!({})
}

impl Call {
    /// `{"tool":"list_requests","args":{…}}`; `args` may be left out.
    fn parse(request: &Value) -> Result<Call, String> {
        let tool = request["tool"]
            .as_str()
            .ok_or_else(|| "request has no `tool`".to_owned())?;
        let args = request.get("args").cloned().unwrap_or(Value::Null);
        let agent = request["agent"].as_str().map(str::to_owned);
        Ok(Call {
            tool: tool.to_owned(),
            args,
            agent,
            temporary: request["temporary"] == true,
        })
    }
}

/// Which secret the caller presented.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// The app's own process tree: every tool.
    Full,
    /// Any other process with the endpoint file's token: read and drive tools only.
    ReadOnly,
}

/// What the transport hands back: a tool result, or the reason there is none.
pub struct Reply {
    pub ok: bool,
    pub payload: Value,
    /// A stable code for an error a client should tell apart.
    pub code: Option<&'static str>,
}

impl Reply {
    pub fn result(value: Value) -> Self {
        Self {
            ok: true,
            payload: value,
            code: None,
        }
    }

    pub fn error(message: impl Into<String>) -> Self {
        let message = message.into();
        Self {
            ok: false,
            payload: Value::String(message),
            code: None,
        }
    }

    /// An error with a stable `code` beside its text.
    pub fn refused(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code: Some(code),
            ..Self::error(message)
        }
    }

    fn to_line(&self) -> String {
        let envelope = match (self.ok, self.code) {
            (true, _) => json!({ "ok": true, "result": self.payload }),
            (false, None) => json!({ "ok": false, "error": self.payload }),
            (false, Some(code)) => json!({ "ok": false, "error": self.payload, "code": code }),
        };
        format!("{envelope}\n")
    }
}

/// The program at the other end of one connection.
pub struct Client {
    stream: UnixStream,
    at_end: Mutex<Vec<Box<dyn FnOnce() + Send>>>,
}

impl Client {
    /// Whether it hung up, so nobody reads the answer. One that only stopped sending is
    /// still there: `poll` and `recv` cannot tell the two apart, but the kernel names a
    /// peer just as long as it holds its end.
    // shortcut: always false on Linux, where there is no peer pid (see `peer_pid`).
    pub fn gone(&self) -> bool {
        #[cfg(unix)]
        return cfg!(target_os = "macos") && peer_pid(&self.stream).is_none();
        #[cfg(windows)]
        return self.stream.gone();
    }

    /// Run `work` when the connection ends, whoever ends it.
    pub fn at_end(&self, work: impl FnOnce() + Send + 'static) {
        self.at_end
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Box::new(work));
    }
}

/// Runs one call. The adapter crate owns dispatch; this module owns the wire.
pub type Handler = Arc<dyn Fn(Call, Access, &Client) -> Reply + Send + Sync>;

#[cfg(unix)]
const SOCKET_FILE: &str = "control.sock";

/// A folder for one socket, which only this user can enter. It goes with this value.
#[cfg(unix)]
struct ShortFolder(PathBuf);

#[cfg(unix)]
impl ShortFolder {
    fn new() -> Result<Self, String> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH);
        let nanos = nanos.map_or(0, |since| since.as_nanos());
        let name = format!("rever-{}-{nanos}", std::process::id());
        let mut why = String::new();
        // The folder for temporary files can lie deep too.
        for base in [std::env::temp_dir(), PathBuf::from("/tmp")] {
            let folder = base.join(&name);
            // It fails on a folder that is there already, so nobody else can have made it.
            let made = SocketAddr::from_pathname(folder.join(SOCKET_FILE))
                .and_then(|_| std::fs::DirBuilder::new().mode(0o700).create(&folder));
            match made {
                Ok(()) => return Ok(Self(folder)),
                Err(error) => why = format!("{}: {error}", folder.display()),
            }
        }
        Err(format!("no folder for the control socket: {why}"))
    }
}

#[cfg(unix)]
impl Drop for ShortFolder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A listening socket. Dropping it stops the accept loop and removes the file.
pub struct ControlServer {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    /// Kept alive, not read: where the socket lies when its own path was too long.
    #[cfg(unix)]
    #[allow(dead_code)]
    folder: Option<ShortFolder>,
    /// Kept open, not read: what keeps a second server off this data folder.
    #[cfg(windows)]
    _held: File,
}

impl ControlServer {
    #[cfg(windows)]
    pub(crate) fn new(
        path: PathBuf,
        stop: Arc<AtomicBool>,
        thread: JoinHandle<()>,
        held: File,
    ) -> Self {
        Self {
            path,
            stop,
            thread: Some(thread),
            _held: held,
        }
    }

    /// Where it listens. Not always the path it was given, see [`serve`].
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Unlinks the socket and waits for the accept loop to notice.
    pub fn close(mut self) {
        self.stop();
    }

    fn stop(&mut self) {
        if self.thread.is_none() {
            return;
        }
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        // A pipe goes with the thread that served it.
        #[cfg(unix)]
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// How [`serve`] starts its error when somebody else answers at the path.
pub const TAKEN: &str = "another instance already serves";

/// Binds `path` and answers calls in the background. The system takes no longer path than
/// 103 bytes on macOS, and a data folder can lie deeper than that: the socket is then in a
/// short folder of its own, and [`ControlServer::path`] says where.
///
/// The file is created with mode 0600, so only the user can connect at all;
/// the token catches a client that somehow got past the file. A client whose
/// process descends from `trusted_root` (the app's own pid) gets
/// [`Access::Full`]; `None` trusts nobody.
#[cfg(unix)]
pub fn serve(
    path: &Path,
    token: &str,
    trusted_root: Option<u32>,
    handler: Handler,
) -> Result<ControlServer, String> {
    let folder = match SocketAddr::from_pathname(path) {
        Ok(_) => None,
        Err(_) => Some(ShortFolder::new()?),
    };
    let own = folder.as_ref().map(|folder| folder.0.join(SOCKET_FILE));
    let path = own.as_deref().unwrap_or(path);
    // A live listener means another instance already serves this path. Taking
    // the file over would leave that instance running but unreachable.
    if UnixStream::connect(path).is_ok() {
        return Err(format!("{TAKEN} {}", path.display()));
    }
    // Nothing answers there, so the file is left over from a crashed run and
    // `bind` would fail with "address already in use". Not `create_dir_all`: a
    // data folder that cannot be written is the app's to report, and creating
    // it here would hide that from its own test.
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path).map_err(|e| format!("failed to bind {path:?}: {e}"))?;
    // Polled rather than blocked: a blocking accept cannot be woken from
    // another thread without connecting, which races with a rebind.
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("failed to poll {path:?}: {e}"))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("failed to lock down {path:?}: {e}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let token: Arc<str> = token.into();
    let owned_path = path.to_path_buf();
    let thread_stop = stop.clone();
    let thread = std::thread::Builder::new()
        .name("rever-control".to_owned())
        .spawn(move || {
            while !thread_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        // BSD and macOS hand the accepted socket the listener's
                        // non-blocking flag, which would fail a write halfway
                        // through a large reply.
                        if stream.set_nonblocking(false).is_err() {
                            continue;
                        }
                        let token = token.clone();
                        let handler = handler.clone();
                        // Asked once, as the client connects: the kernel keeps
                        // the pid of the process that called connect().
                        let peer = trusted_root
                            .zip(peer_pid(&stream))
                            .and_then(|(root, pid)| branch_of(pid, root));
                        let (access, own) = match peer {
                            Some(child) => (Access::Full, own_id(child)),
                            None => (Access::ReadOnly, None),
                        };
                        // One thread per client: a scan's workers may all be
                        // talking at once, and each call blocks on the page.
                        let _ = std::thread::Builder::new()
                            .name("rever-control-client".to_owned())
                            .spawn(move || {
                                serve_client(stream, &token, access, own.as_deref(), &handler);
                            });
                    }
                    // Nobody is waiting: sleep a tick and look at the flag.
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    // A bad connection is one client's problem, not the server's.
                    Err(_) => continue,
                }
            }
        })
        .map_err(|e| format!("failed to start the control socket thread: {e}"))?;

    Ok(ControlServer {
        path: owned_path,
        stop,
        thread: Some(thread),
        folder,
    })
}

/// The pid of the process at the other end of `stream`.
#[cfg(target_os = "macos")]
fn peer_pid(stream: &UnixStream) -> Option<u32> {
    use std::os::fd::AsRawFd;
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `len` bytes into `pid`, which outlives the call.
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&raw mut pid).cast(),
            &raw mut len,
        )
    };
    (status == 0 && pid > 0).then_some(pid as u32)
}

/// shortcut: no peer pid off macOS, so every client is read-only there; add
/// SO_PEERCRED when the app ships for Linux.
#[cfg(all(unix, not(target_os = "macos")))]
fn peer_pid(_: &UnixStream) -> Option<u32> {
    None
}

/// The parent of `pid`, if it is still running.
#[cfg(target_os = "macos")]
fn parent_pid(pid: u32) -> Option<u32> {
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
    (written == size).then_some(info.pbi_ppid)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn parent_pid(_: u32) -> Option<u32> {
    None
}

/// Whether `pid` is `root` or one of its descendants. An orphan is handed to
/// launchd, so a process that outlived its agent loses access, never gains it.
pub fn descends_from(pid: u32, root: u32) -> bool {
    branch_of(pid, root).is_some()
}

/// The child of `root` that `pid` is or descends from, or `root` for `root` itself.
/// `None` when `pid` does not descend from it.
#[cfg(unix)]
fn branch_of(pid: u32, root: u32) -> Option<u32> {
    let (mut child, mut current) = (pid, pid);
    // A process tree is never this deep; the bound only guards a cycle.
    for _ in 0..64 {
        if current == root {
            return Some(child);
        }
        match parent_pid(current) {
            Some(parent) if parent > 1 && parent != current => {
                (child, current) = (current, parent);
            }
            _ => return None,
        }
    }
    None
}

/// The id of a process of the app's own, by pid and start time as in [`crate::agent`]. The
/// app itself has one too: what it asks here comes from the agent of its chat that runs on an
/// API key. Its macros, its crawl and its checks call the tools without the socket.
#[cfg(unix)]
fn own_id(pid: u32) -> Option<String> {
    let process = crate::agent::process(pid)?;
    Some(format!("pid:{}:{}", process.pid, process.started))
}

/// `own`: the process of the app's own at the other end, which it cannot change.
pub(crate) fn serve_client(
    stream: UnixStream,
    token: &str,
    access: Access,
    own: Option<&str>,
    handler: &Handler,
) {
    let Ok(read_half) = stream.try_clone() else {
        return;
    };
    let client = Client {
        stream,
        at_end: Mutex::default(),
    };
    for line in BufReader::new(read_half).lines() {
        let reply = match line {
            Ok(line) if !line.trim().is_empty() => {
                answer(&line, token, access, own, &client, handler)
            }
            Ok(_) => continue,
            Err(_) => break,
        };
        let mut writer = &client.stream;
        if writer.write_all(reply.to_line().as_bytes()).is_err() {
            break;
        }
        let _ = writer.flush();
    }
    let at_end = client.at_end.into_inner();
    for work in at_end.unwrap_or_else(PoisonError::into_inner) {
        work();
    }
}

fn answer(
    line: &str,
    token: &str,
    access: Access,
    own: Option<&str>,
    client: &Client,
    handler: &Handler,
) -> Reply {
    let Ok(request) = serde_json::from_str::<Value>(line) else {
        return Reply::error("request is not JSON");
    };
    if request["token"].as_str() != Some(token) {
        return Reply::error(BAD_TOKEN);
    }
    match Call::parse(&request) {
        Ok(mut call) => {
            if access == Access::Full {
                call.agent = own.map(str::to_owned);
            }
            (handler)(call, access, client)
        }
        Err(message) => Reply::error(message),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufWriter;
    use std::time::Duration;

    fn echo_handler() -> Handler {
        Arc::new(|call: Call, access: Access, _: &Client| {
            Reply::result(json!({
                "tool": call.tool,
                "args": call.args,
                "full": access == Access::Full,
                "agent": call.agent,
            }))
        })
    }

    fn temp_socket(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rever-control-{label}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("control.sock")
    }

    fn send(server: &ControlServer, line: &str) -> Value {
        let stream = UnixStream::connect(server.path().to_str().unwrap()).unwrap();
        let mut writer = BufWriter::new(stream.try_clone().unwrap());
        writeln!(writer, "{line}").unwrap();
        writer.flush().unwrap();
        let mut reader = BufReader::new(stream);
        let mut reply = String::new();
        reader.read_line(&mut reply).unwrap();
        serde_json::from_str(&reply).unwrap()
    }

    #[test]
    fn takes_tool_call_and_returns_result() {
        let path = temp_socket("call");
        let server = serve(&path, "t0ken", None, echo_handler()).unwrap();
        let reply = send(
            &server,
            r#"{"token":"t0ken","tool":"list_requests","args":{"limit":2}}"#,
        );
        assert_eq!(reply["ok"], true);
        assert_eq!(reply["result"]["tool"], "list_requests");
        assert_eq!(reply["result"]["args"]["limit"], 2);
        assert_eq!(
            reply["result"]["full"], false,
            "the endpoint token is read-only"
        );
        // An old revb sends no agent id.
        assert!(reply["result"]["agent"].is_null());
        let reply = send(
            &server,
            r#"{"token":"t0ken","tool":"list_requests","agent":"pid:42:7"}"#,
        );
        assert_eq!(reply["result"]["agent"], "pid:42:7");
        server.close();
    }

    #[test]
    fn a_client_in_the_trusted_process_tree_gets_full_access() {
        let path = temp_socket("tree");
        let server = serve(&path, "t0ken", Some(std::process::id()), echo_handler()).unwrap();
        let line = r#"{"token":"t0ken","tool":"browser_click","agent":"pid:42:7"}"#;
        let reply = send(&server, line);
        assert_eq!(reply["result"]["full"], true);
        // The agent of the chat that runs on an API key lives in the app.
        let started = crate::agent::process(std::process::id()).unwrap().started;
        let own = format!("pid:{}:{started}", std::process::id());
        assert_eq!(reply["result"]["agent"], own);
        server.close();
    }

    #[cfg(unix)]
    #[test]
    fn a_process_the_app_started_is_named_by_the_kernel_and_not_by_itself() {
        let path = temp_socket("own");
        let server = serve(&path, "t0ken", Some(std::process::id()), echo_handler()).unwrap();
        // As a worker's CLI does: it runs a program that talks to the socket.
        let mut cli = std::process::Command::new("/bin/sh")
            .args(["-c", "/usr/bin/nc -U \"$0\"; true"])
            .arg(&path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = cli.stdin.take().unwrap();
        writeln!(
            input,
            r#"{{"token":"t0ken","tool":"browser_click","agent":"pid:42:7"}}"#
        )
        .unwrap();
        let mut reply = String::new();
        BufReader::new(cli.stdout.take().unwrap())
            .read_line(&mut reply)
            .unwrap();
        let started = crate::agent::process(cli.id()).map(|process| process.started);
        drop(input);
        server.close();
        let _ = cli.kill();
        let _ = cli.wait();
        let reply: Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(reply["result"]["full"], true);
        assert_eq!(
            reply["result"]["agent"],
            format!("pid:{}:{}", cli.id(), started.unwrap())
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_client_outside_the_trusted_tree_stays_read_only() {
        // A live process that is not an ancestor of this test.
        let mut other = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let path = temp_socket("outside");
        let server = serve(&path, "t0ken", Some(other.id()), echo_handler()).unwrap();
        let reply = send(&server, r#"{"token":"t0ken","tool":"browser_click"}"#);
        assert_eq!(reply["result"]["full"], false);
        server.close();
        let _ = other.kill();
        let _ = other.wait();
    }

    #[test]
    fn the_right_token_is_still_required_inside_the_tree() {
        let path = temp_socket("treetok");
        let server = serve(&path, "t0ken", Some(std::process::id()), echo_handler()).unwrap();
        let reply = send(&server, r#"{"token":"wrong","tool":"browser_click"}"#);
        assert_eq!(reply["error"], "bad token");
        server.close();
    }

    #[cfg(unix)]
    #[test]
    fn descent_follows_parents_and_never_children() {
        let me = std::process::id();
        let parent = std::os::unix::process::parent_id();
        assert!(descends_from(me, me));
        assert!(
            descends_from(me, parent),
            "a child descends from its parent"
        );
        assert!(!descends_from(parent, me), "a parent is not a descendant");
        assert!(!descends_from(me, u32::MAX));
        assert_eq!(branch_of(me, parent), Some(me));
    }

    #[test]
    fn refusal_carries_its_code() {
        let path = temp_socket("code");
        let handler: Handler = Arc::new(|_: Call, _: Access, _: &Client| {
            Reply::refused("approval_required", "needs approval")
        });
        let server = serve(&path, "t0ken", None, handler).unwrap();
        let reply = send(&server, r#"{"token":"t0ken","tool":"browser_click"}"#);
        assert_eq!(
            reply,
            json!({ "ok": false, "error": "needs approval", "code": "approval_required" })
        );
        server.close();
    }

    #[test]
    fn reply_larger_than_socket_buffer_arrives_in_full() {
        // macOS marks an accepted socket non-blocking, which used to cut the
        // reply at one buffer and hang the caller.
        let path = temp_socket("big");
        let big = "x".repeat(256 * 1024);
        let handler: Handler = Arc::new(move |_: Call, _: Access, _: &Client| {
            Reply::result(json!({ "text": big.clone() }))
        });
        let server = serve(&path, "t0ken", None, handler).unwrap();
        let reply = send(&server, r#"{"token":"t0ken","tool":"big"}"#);
        assert_eq!(reply["result"]["text"].as_str().unwrap().len(), 256 * 1024);
        server.close();
    }

    /// A client that hung up is told from one that sent its last line and still reads,
    /// also with a line of it left unread. The work for the end runs either way.
    #[test]
    #[cfg(any(target_os = "macos", windows))]
    fn a_client_that_hung_up_is_told_from_one_that_only_stopped_sending() {
        let path = temp_socket("gone");
        let (told, seen) = std::sync::mpsc::channel();
        let handler: Handler = Arc::new(move |call: Call, _: Access, client: &Client| {
            let told = told.clone();
            if call.tool == "wait" {
                let end = std::time::Instant::now() + Duration::from_secs(5);
                while !client.gone() && std::time::Instant::now() < end {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            told.send(format!("{} gone={}", call.tool, client.gone()))
                .unwrap();
            client.at_end(move || told.send("end".to_owned()).unwrap());
            Reply::result(Value::Null)
        });
        let server = serve(&path, "t0ken", None, handler).unwrap();
        let next = || seen.recv_timeout(Duration::from_secs(10)).unwrap();

        let connect = || UnixStream::connect(server.path().to_str().unwrap()).unwrap();

        let mut reads = connect();
        writeln!(reads, r#"{{"token":"t0ken","tool":"ask"}}"#).unwrap();
        #[cfg(unix)]
        reads.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(next(), "ask gone=false");
        // A pipe has no half to close.
        #[cfg(windows)]
        drop(reads);
        assert_eq!(next(), "end");

        let mut quits = connect();
        let calls = concat!(
            r#"{"token":"t0ken","tool":"wait"}"#,
            "\n",
            r#"{"token":"t0ken","tool":"unread"}"#,
            "\n"
        );
        quits.write_all(calls.as_bytes()).unwrap();
        drop(quits);
        assert_eq!(next(), "wait gone=true");
        assert_eq!(next(), "end");
        server.close();
    }

    #[test]
    fn does_not_take_socket_from_other_live_server() {
        let path = temp_socket("busy");
        let first = serve(&path, "t0ken", None, echo_handler()).unwrap();
        let second = serve(&path, "t0ken", None, echo_handler());
        assert!(second.is_err(), "두 번째 서버가 같은 소켓을 잡으면 안 된다");
        // 빼앗기지 않았으니 첫 번째는 그대로 답한다.
        let reply = send(&first, r#"{"token":"t0ken","tool":"list_requests"}"#);
        assert_eq!(reply["ok"], true);
        first.close();
    }

    #[test]
    fn removes_stale_socket_file_and_listens_again() {
        let path = temp_socket("stale");
        // A crashed run leaves the file behind with nothing listening on it.
        #[cfg(unix)]
        drop(UnixListener::bind(&path).unwrap());
        #[cfg(windows)]
        std::fs::write(&path, "").unwrap();
        assert!(path.exists());
        let server = serve(&path, "t0ken", None, echo_handler()).unwrap();
        let reply = send(&server, r#"{"token":"t0ken","tool":"list_requests"}"#);
        assert_eq!(reply["ok"], true);
        server.close();
    }

    #[test]
    fn rejects_wrong_token() {
        let path = temp_socket("token");
        let server = serve(&path, "t0ken", None, echo_handler()).unwrap();
        let reply = send(&server, r#"{"token":"wrong","tool":"list_requests"}"#);
        assert_eq!(reply["ok"], false);
        assert_eq!(reply["error"], "bad token");
        server.close();
    }

    #[cfg(unix)]
    #[test]
    fn socket_file_opens_for_owner_only() {
        let path = temp_socket("mode");
        let server = serve(&path, "t0ken", None, echo_handler()).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        server.close();
    }

    // A home folder with a name of 9 bytes puts the socket of an incognito window at 104.
    #[cfg(unix)]
    #[test]
    fn a_path_over_the_limit_of_the_system_gets_a_short_folder_of_its_own() {
        let folder = PathBuf::from(format!("/tmp/rever-deep-{}", std::process::id()));
        let deep = |bytes: usize| {
            let rest = bytes - folder.as_os_str().len() - "//control.sock".len();
            let folder = folder.join("d".repeat(rest));
            std::fs::create_dir_all(&folder).unwrap();
            folder.join(SOCKET_FILE)
        };
        let longest = std::mem::size_of::<libc::sockaddr_un>()
            - std::mem::offset_of!(libc::sockaddr_un, sun_path)
            - 1;
        let fits = deep(longest);
        let server = serve(&fits, "t0ken", None, echo_handler()).unwrap();
        assert_eq!(server.path(), fits);
        server.close();

        let server = serve(&deep(longest + 1), "t0ken", None, echo_handler()).unwrap();
        let socket = server.path().to_owned();
        let own = socket.parent().unwrap().to_owned();
        let mode = std::fs::metadata(&own).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        let reply = send(&server, r#"{"token":"t0ken","tool":"list_requests"}"#);
        assert_eq!(reply["ok"], true);
        server.close();
        assert!(!own.exists(), "{}", own.display());
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn close_removes_socket_file() {
        let path = temp_socket("close");
        let server = serve(&path, "t0ken", None, echo_handler()).unwrap();
        assert!(path.exists());
        server.close();
        assert!(!path.exists());
    }
}
