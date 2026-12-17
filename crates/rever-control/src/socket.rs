//! The control socket: the CLI's way into the running app.
//!
//! One JSON request per line in, one JSON reply per line out, over a Unix
//! domain socket that only the user can open. The socket carries a token
//! because the file's mode is the only other lock on the door.
//!
//! ```text
//! → {"token":"…","tool":"list_requests","args":{}}
//! ← {"ok":true,"result":{…}}
//! ← {"ok":false,"error":"…"}
//! ← {"ok":false,"error":"…","code":"approval_required"}
//! ```
//!
//! Two secrets open it. The token in `control-endpoint.json` gives
//! [`Access::ReadOnly`]; the agent key the app hands only to its own workers
//! gives [`Access::Full`]. The handler decides what each may run.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::{Value, json};

/// One tool call, as the CLI wrote it.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Call {
    pub tool: String,
    #[serde(default = "empty_args")]
    pub args: Value,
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
        Ok(Call {
            tool: tool.to_owned(),
            args,
        })
    }
}

/// The environment variable the app sets on its own workers to the agent key.
pub const AGENT_KEY_ENV: &str = "REVER_AGENT_KEY";

/// Which secret the caller presented.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// The app's own workers: every tool.
    Full,
    /// Anyone with the endpoint file's token: read tools only.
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

/// Runs one call. The adapter crate owns dispatch; this module owns the wire.
pub type Handler = Arc<dyn Fn(Call, Access) -> Reply + Send + Sync>;

/// A listening socket. Dropping it stops the accept loop and removes the file.
pub struct ControlServer {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ControlServer {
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
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Binds `path` and answers calls in the background.
///
/// The file is created with mode 0600, so only the user can connect at all;
/// the token catches a client that somehow got past the file. `agent_key` is
/// never written anywhere; a caller that presents it gets [`Access::Full`].
pub fn serve(
    path: &Path,
    token: &str,
    agent_key: &str,
    handler: Handler,
) -> Result<ControlServer, String> {
    if token.is_empty() || agent_key.is_empty() || token == agent_key {
        return Err("the control token and agent key must differ and not be empty".to_owned());
    }
    // A live listener means another instance already serves this path. Taking
    // the file over would leave that instance running but unreachable.
    if UnixStream::connect(path).is_ok() {
        return Err(format!(
            "another instance already serves {}",
            path.display()
        ));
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
    let keys = Arc::new(Keys {
        token: token.to_owned(),
        agent_key: agent_key.to_owned(),
    });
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
                        let keys = keys.clone();
                        let handler = handler.clone();
                        // One thread per client: a scan's workers may all be
                        // talking at once, and each call blocks on the page.
                        let _ = std::thread::Builder::new()
                            .name("rever-control-client".to_owned())
                            .spawn(move || serve_client(stream, &keys, &handler));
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
    })
}

struct Keys {
    token: String,
    agent_key: String,
}

fn serve_client(stream: UnixStream, keys: &Keys, handler: &Handler) {
    let Ok(read_half) = stream.try_clone() else {
        return;
    };
    let mut writer = stream;
    for line in BufReader::new(read_half).lines() {
        let reply = match line {
            Ok(line) if !line.trim().is_empty() => answer(&line, keys, handler),
            Ok(_) => continue,
            Err(_) => break,
        };
        if writer.write_all(reply.to_line().as_bytes()).is_err() {
            break;
        }
        let _ = writer.flush();
    }
}

fn answer(line: &str, keys: &Keys, handler: &Handler) -> Reply {
    let Ok(request) = serde_json::from_str::<Value>(line) else {
        return Reply::error("request is not JSON");
    };
    let access = match request["token"].as_str() {
        Some(presented) if presented == keys.agent_key => Access::Full,
        Some(presented) if presented == keys.token => Access::ReadOnly,
        _ => return Reply::error("bad token"),
    };
    match Call::parse(&request) {
        Ok(call) => (handler)(call, access),
        Err(message) => Reply::error(message),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufWriter;

    fn echo_handler() -> Handler {
        Arc::new(|call: Call, access: Access| {
            Reply::result(
                json!({ "tool": call.tool, "args": call.args, "full": access == Access::Full }),
            )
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

    fn send(path: &Path, line: &str) -> Value {
        let stream = UnixStream::connect(path).unwrap();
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
        let server = serve(&path, "t0ken", "k3y", echo_handler()).unwrap();
        let reply = send(
            &path,
            r#"{"token":"t0ken","tool":"list_requests","args":{"limit":2}}"#,
        );
        assert_eq!(reply["ok"], true);
        assert_eq!(reply["result"]["tool"], "list_requests");
        assert_eq!(reply["result"]["args"]["limit"], 2);
        assert_eq!(
            reply["result"]["full"], false,
            "the endpoint token is read-only"
        );
        server.close();
    }

    #[test]
    fn agent_key_gives_full_access() {
        let path = temp_socket("agent");
        let server = serve(&path, "t0ken", "k3y", echo_handler()).unwrap();
        let reply = send(&path, r#"{"token":"k3y","tool":"browser_click"}"#);
        assert_eq!(reply["result"]["full"], true);
        server.close();
    }

    #[test]
    fn refuses_an_empty_or_shared_secret() {
        let path = temp_socket("same");
        assert!(serve(&path, "t0ken", "t0ken", echo_handler()).is_err());
        assert!(serve(&path, "t0ken", "", echo_handler()).is_err());
    }

    #[test]
    fn refusal_carries_its_code() {
        let path = temp_socket("code");
        let handler: Handler =
            Arc::new(|_: Call, _: Access| Reply::refused("approval_required", "needs approval"));
        let server = serve(&path, "t0ken", "k3y", handler).unwrap();
        let reply = send(&path, r#"{"token":"t0ken","tool":"browser_click"}"#);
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
        let handler: Handler =
            Arc::new(move |_: Call, _: Access| Reply::result(json!({ "text": big.clone() })));
        let server = serve(&path, "t0ken", "k3y", handler).unwrap();
        let reply = send(&path, r#"{"token":"t0ken","tool":"big"}"#);
        assert_eq!(reply["result"]["text"].as_str().unwrap().len(), 256 * 1024);
        server.close();
    }

    #[test]
    fn does_not_take_socket_from_other_live_server() {
        let path = temp_socket("busy");
        let first = serve(&path, "t0ken", "k3y", echo_handler()).unwrap();
        let second = serve(&path, "t0ken", "k3y", echo_handler());
        assert!(second.is_err(), "두 번째 서버가 같은 소켓을 잡으면 안 된다");
        // 빼앗기지 않았으니 첫 번째는 그대로 답한다.
        let reply = send(&path, r#"{"token":"t0ken","tool":"list_requests"}"#);
        assert_eq!(reply["ok"], true);
        first.close();
    }

    #[test]
    fn removes_stale_socket_file_and_listens_again() {
        let path = temp_socket("stale");
        // A crashed run leaves the file behind with nothing listening on it.
        drop(UnixListener::bind(&path).unwrap());
        assert!(path.exists());
        let server = serve(&path, "t0ken", "k3y", echo_handler()).unwrap();
        let reply = send(&path, r#"{"token":"t0ken","tool":"list_requests"}"#);
        assert_eq!(reply["ok"], true);
        server.close();
    }

    #[test]
    fn rejects_wrong_token() {
        let path = temp_socket("token");
        let server = serve(&path, "t0ken", "k3y", echo_handler()).unwrap();
        let reply = send(&path, r#"{"token":"wrong","tool":"list_requests"}"#);
        assert_eq!(reply["ok"], false);
        assert_eq!(reply["error"], "bad token");
        server.close();
    }

    #[test]
    fn socket_file_opens_for_owner_only() {
        let path = temp_socket("mode");
        let server = serve(&path, "t0ken", "k3y", echo_handler()).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        server.close();
    }

    #[test]
    fn close_removes_socket_file() {
        let path = temp_socket("close");
        let server = serve(&path, "t0ken", "k3y", echo_handler()).unwrap();
        assert!(path.exists());
        server.close();
        assert!(!path.exists());
    }
}
