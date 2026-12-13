//! The MCP client of `scan-bench export`: the Model Context Protocol over the stdin
//! and stdout of `rever mcp serve`, the way an agent's client speaks it. One JSON-RPC
//! message per line, the `initialize` handshake, then `tools/list` and `tools/call`.
//! Written out here so the bench needs no client library: what is checked is the
//! server, and the wire format is the contract.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// How long the server gets to answer one message.
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(15);

/// The server's lines, read by a thread into a channel so that a wait can time out.
/// A line that cannot be read ends the channel.
fn lines_of(mut reader: impl BufRead + Send + 'static) -> mpsc::Receiver<String> {
    const LIMIT: usize = 1024 * 1024;
    let (send, lines) = mpsc::sync_channel(8);
    thread::spawn(move || {
        loop {
            let mut line = String::new();
            let size = reader
                .by_ref()
                .take((LIMIT + 1) as u64)
                .read_line(&mut line);
            if !matches!(size, Ok(1..=LIMIT)) || send.send(line).is_err() {
                return;
            }
        }
    });
    lines
}

type Outgoing = (String, mpsc::Sender<std::io::Result<()>>);

/// A server may stop reading its pipe. Only the writer thread may block on it.
fn writes_to(mut writer: impl Write + Send + 'static) -> mpsc::SyncSender<Outgoing> {
    let (send, messages) = mpsc::sync_channel::<Outgoing>(1);
    thread::spawn(move || {
        for (line, done) in messages {
            if done.send(writeln!(writer, "{line}")).is_err() {
                break;
            }
        }
    });
    send
}

/// A tool as `tools/list` shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tool {
    pub name: String,
    /// The JSON type of each argument, as the tool's schema states it.
    pub types: BTreeMap<String, String>,
}

/// What a tool call answered: the text either way, and whether the tool failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Called {
    pub failed: bool,
    pub text: String,
}

/// One client and the server it speaks to.
pub struct Client {
    /// The server process, which ends when the client drops. `None` over a pipe.
    child: Option<Child>,
    writer: mpsc::SyncSender<Outgoing>,
    /// The server's lines, read by a thread so that a wait can time out.
    lines: mpsc::Receiver<String>,
    timeout: Duration,
    next_id: u64,
}

impl Client {
    /// Starts `rever mcp serve <api_json>` with `environment` added to this process's
    /// environment. The server ends when the client is dropped.
    pub fn serve(
        rever: &Path,
        api_json: &Path,
        environment: &BTreeMap<String, String>,
    ) -> Result<Self, String> {
        let mut child = Command::new(rever)
            .args(["mcp", "serve"])
            .arg(api_json)
            .envs(environment)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| format!("{} mcp serve: {error}", rever.display()))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "the server started without a stdin pipe".to_owned())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "the server started without a stdout pipe".to_owned())?;
        Ok(Self {
            child: Some(child),
            writer: writes_to(stdin),
            lines: lines_of(BufReader::new(stdout)),
            timeout: REPLY_TIMEOUT,
            next_id: 0,
        })
    }

    /// A client that writes `writer` and reads the lines of `reader`.
    #[cfg(test)]
    pub fn over(
        writer: impl Write + Send + 'static,
        reader: impl BufRead + Send + 'static,
    ) -> Self {
        Self {
            child: None,
            writer: writes_to(writer),
            lines: lines_of(reader),
            timeout: REPLY_TIMEOUT,
            next_id: 0,
        }
    }

    /// The `initialize` handshake. Until it is done the server answers no request.
    pub fn initialize(&mut self) -> Result<(), String> {
        let info = self.request(
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "scan-bench", "version": "0" },
            }),
        )?;
        if info["protocolVersion"].as_str().is_none_or(str::is_empty) {
            return Err("the server named no protocol version".to_owned());
        }
        self.send(
            &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            Instant::now() + self.timeout,
        )
    }

    /// Every tool the server lists.
    pub fn tools(&mut self) -> Result<Vec<Tool>, String> {
        let listed = self.request("tools/list", json!({}))?;
        listed["tools"]
            .as_array()
            .ok_or_else(|| "tools/list answered no tools array".to_owned())?
            .iter()
            .map(|tool| {
                let types = tool["inputSchema"]["properties"]
                    .as_object()
                    .map(|properties| {
                        properties
                            .iter()
                            .filter_map(|(name, property)| {
                                Some((name.clone(), property["type"].as_str()?.to_owned()))
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(Tool {
                    name: tool["name"]
                        .as_str()
                        .filter(|name| !name.is_empty())
                        .ok_or_else(|| "a tool of the list has no name".to_owned())?
                        .to_owned(),
                    types,
                })
            })
            .collect()
    }

    /// Calls the tool. `Err` when the call never came back as a tool answer, as for
    /// a tool the server does not have. A tool that fails answers `Called` with
    /// `failed` set, as the protocol has it.
    pub fn call(&mut self, tool: &str, arguments: &Value) -> Result<Called, String> {
        let result = self.request(
            "tools/call",
            json!({ "name": tool, "arguments": arguments }),
        )?;
        let text: String = result["content"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|block| block["text"].as_str())
            .collect();
        Ok(Called {
            failed: result["isError"].as_bool().unwrap_or(false),
            text,
        })
    }

    /// Sends one request and waits for the answer with its id. A request the server
    /// makes meanwhile is refused: this client serves nothing.
    fn request(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let deadline = Instant::now() + self.timeout;
        self.next_id += 1;
        let id = self.next_id;
        self.send(
            &json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }),
            deadline,
        )?;
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(|| format!("the server did not answer {method} in time"))?;
            let line = self
                .lines
                .recv_timeout(remaining)
                .map_err(|error| match error {
                    RecvTimeoutError::Timeout => {
                        format!("the server did not answer {method} in time")
                    }
                    RecvTimeoutError::Disconnected => {
                        format!("the server closed its stdout before it answered {method}")
                    }
                })?;
            // A line that is not JSON cannot be an answer.
            let Ok(message) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            let is_request = message.get("method").is_some_and(Value::is_string);
            match message.get("id") {
                Some(_) if is_request => {
                    self.send(
                        &json!({
                            "jsonrpc": "2.0",
                            "id": message["id"],
                            "error": { "code": -32601, "message": "this client serves nothing" },
                        }),
                        deadline,
                    )?;
                }
                Some(answer_id) if answer_id.as_u64() == Some(id) => {
                    if let Some(error) = message.get("error").filter(|error| !error.is_null()) {
                        return Err(format!("{method} answered an error: {error}"));
                    }
                    return Ok(message["result"].clone());
                }
                _ => {}
            }
        }
    }

    fn send(&mut self, message: &Value, deadline: Instant) -> Result<(), String> {
        let (done, result) = mpsc::channel();
        self.writer
            .try_send((message.to_string(), done))
            .map_err(|_| "the server's stdin is unavailable")?;
        result
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|_| "the server did not read its stdin in time")?
            .map_err(|error| format!("the server's stdin: {error}"))
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::pipe;

    use super::*;

    /// What the scripted server answers a request: its result, or the error it
    /// answers instead. `None` when it stays silent.
    type Reply = Result<Value, Value>;

    /// A scripted server on the other end of two pipes. It answers each request with
    /// what `reply` gives for its method. The joined handle holds every message it
    /// read once its input closes.
    fn scripted(
        reply: impl Fn(&str) -> Option<Reply> + Send + 'static,
    ) -> (Client, thread::JoinHandle<Vec<Value>>) {
        let (from_client, to_server) = pipe().expect("a pipe");
        let (from_server, to_client) = pipe().expect("a pipe");
        let seen = thread::spawn(move || {
            let reader = BufReader::new(from_client);
            let mut writer = to_client;
            let mut seen = Vec::new();
            for line in reader.lines().map_while(Result::ok) {
                let Ok(message) = serde_json::from_str::<Value>(&line) else {
                    continue;
                };
                let (Some(method), Some(id)) = (message["method"].as_str(), message.get("id"))
                else {
                    seen.push(message);
                    continue;
                };
                if let Some(reply) = reply(method) {
                    let answer = match reply {
                        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
                        Err(error) => json!({ "jsonrpc": "2.0", "id": id, "error": error }),
                    };
                    if writeln!(writer, "{answer}").is_err() {
                        return seen;
                    }
                }
                seen.push(message);
            }
            seen
        });
        (Client::over(to_server, BufReader::new(from_server)), seen)
    }

    /// A reply that is a result.
    fn ok(value: Value) -> Reply {
        Ok(value)
    }

    fn handshake() -> Reply {
        ok(json!({ "protocolVersion": "2025-06-18", "capabilities": { "tools": {} } }))
    }

    #[test]
    fn initialize_is_sent_with_the_client_name_and_followed_by_initialized() {
        let (mut client, seen) = scripted(|method| (method == "initialize").then(handshake));
        client.initialize().expect("the handshake");
        drop(client);
        let seen = seen.join().expect("the scripted server ends");
        assert_eq!(
            (
                seen[0]["params"]["protocolVersion"].clone(),
                seen[0]["params"]["clientInfo"]["name"].clone(),
                seen.iter()
                    .filter_map(|m| m["method"].as_str())
                    .collect::<Vec<_>>(),
            ),
            (
                json!("2025-06-18"),
                json!("scan-bench"),
                vec!["initialize", "notifications/initialized"],
            )
        );
    }

    #[test]
    fn a_server_that_names_no_version_fails_the_handshake() {
        let (mut client, _seen) =
            scripted(|method| (method == "initialize").then(|| ok(json!({}))));
        let error = client.initialize().expect_err("no version");
        assert_eq!(error, "the server named no protocol version");
    }

    #[test]
    fn tools_list_reads_every_tool_with_its_argument_types() {
        let (mut client, _seen) = scripted(|method| {
            (method == "tools/list").then(|| {
                ok(json!({ "tools": [
                { "name": "get-api-items", "inputSchema": { "type": "object", "properties": {
                    "page": { "type": "string" }, "size": { "type": "number" } } } },
                { "name": "post-api-notes", "inputSchema": { "type": "object" } },
            ] }))
            })
        });
        assert_eq!(
            client.tools().expect("the tools"),
            [
                Tool {
                    name: "get-api-items".to_owned(),
                    types: [
                        ("page".to_owned(), "string".to_owned()),
                        ("size".to_owned(), "number".to_owned()),
                    ]
                    .into_iter()
                    .collect(),
                },
                Tool {
                    name: "post-api-notes".to_owned(),
                    types: BTreeMap::new(),
                },
            ]
        );
    }

    #[test]
    fn a_call_gives_the_text_and_whether_the_tool_failed() {
        let (mut client, _seen) = scripted(|method| {
            (method == "tools/call").then(|| ok(json!({
                "content": [{ "type": "text", "text": "HTTP 404\n{\"error\":\"no such item\"}" }],
                "isError": true,
            })))
        });
        assert_eq!(
            client.call("get-api-items-id0", &json!({ "id0": "7" })),
            Ok(Called {
                failed: true,
                text: "HTTP 404\n{\"error\":\"no such item\"}".to_owned(),
            })
        );
    }

    #[test]
    fn a_protocol_error_is_not_an_answer_of_the_tool() {
        let (mut client, _seen) = scripted(|method| {
            (method == "tools/call")
                .then(|| Err(json!({ "code": -32602, "message": "Unknown tool: nope" })))
        });
        let error = client
            .call("nope", &json!({}))
            .expect_err("the protocol error");
        assert_eq!(
            error,
            "tools/call answered an error: {\"code\":-32602,\"message\":\"Unknown tool: nope\"}"
        );
    }

    #[test]
    fn unrelated_lines_do_not_extend_the_request_deadline() {
        let (from_client, to_server) = pipe().expect("a pipe");
        let (from_server, mut to_client) = pipe().expect("a pipe");
        thread::spawn(move || {
            let mut line = String::new();
            let _ = BufReader::new(from_client).read_line(&mut line);
            for id in [2, 3, 1] {
                thread::sleep(Duration::from_millis(40));
                let _ = writeln!(to_client, "{}", json!({"id":id, "result":{"tools":[]}}));
            }
        });
        let mut client = Client::over(to_server, BufReader::new(from_server));
        client.timeout = Duration::from_millis(90);
        assert_eq!(
            client.tools().expect_err("late"),
            "the server did not answer tools/list in time"
        );
    }

    #[test]
    fn a_blocked_write_uses_the_request_deadline() {
        struct Slow;
        impl Write for Slow {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                thread::sleep(Duration::from_millis(60));
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut client = Client::over(Slow, &b"{\"id\":1,\"result\":{\"tools\":[]}}\n"[..]);
        client.timeout = Duration::from_millis(10);
        assert!(client.tools().is_err());
    }

    #[test]
    fn an_oversized_line_ends_the_connection() {
        let bytes = vec![b'x'; 1024 * 1024 + 1];
        assert!(lines_of(std::io::Cursor::new(bytes)).recv().is_err());
    }

    #[test]
    fn a_server_that_stays_silent_fails_after_the_timeout() {
        let (mut client, _seen) = scripted(|_| None);
        client.timeout = Duration::from_millis(50);
        let error = client.tools().expect_err("no answer");
        assert_eq!(error, "the server did not answer tools/list in time");
    }

    #[test]
    fn a_line_that_is_not_json_is_skipped() {
        let (from_client, to_server) = pipe().expect("a pipe");
        let (from_server, to_client) = pipe().expect("a pipe");
        thread::spawn(move || {
            let mut reader = BufReader::new(from_client);
            let mut writer = to_client;
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            // A server that prints a warning to stdout before its answer.
            let _ = writeln!(writer, "warning: starting");
            let _ = writeln!(
                writer,
                "{}",
                json!({ "jsonrpc": "2.0", "id": 1, "result": { "protocolVersion": "2025-06-18" } })
            );
            // It reads on until the client is gone, as a server does.
            while reader.read_line(&mut line).unwrap_or(0) > 0 {}
        });
        Client::over(to_server, BufReader::new(from_server))
            .initialize()
            .expect("the handshake past the warning");
    }
}
