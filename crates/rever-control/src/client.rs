//! Blocking control socket client shared by the app and revb.

use std::io::{self, BufRead, BufReader, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::time::Duration;

use serde_json::{Value, json};

#[cfg(windows)]
use crate::pipe::PipeStream as UnixStream;

/// A tool may wait on the page (a navigation, a promise) for minutes.
const TOOL_TIMEOUT: Duration = Duration::from_secs(600);

fn socket_error(error: io::Error) -> String {
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
            format!(
                "control socket timed out after {} s",
                TOOL_TIMEOUT.as_secs()
            )
        }
        _ => format!("control socket: {error}"),
    }
}

pub struct ControlClient {
    writer: UnixStream,
    reader: BufReader<UnixStream>,
    token: String,
    /// Sent with every call: which outside agent this is (see [`crate::agent`]).
    agent: Option<String>,
    /// Sent with every call: see [`Self::closes_its_tabs`].
    temporary: bool,
}

/// The id of the tab that `browser_tabs open` says it opened.
pub fn opened_tab(answer: &str) -> Option<&str> {
    let rest = answer.strip_prefix("opened background tab ")?;
    rest.split_once(':').map(|(tab, _)| tab)
}

/// Text blocks in wire order, including images encoded as data URLs.
pub fn text_blocks(result: &Value) -> impl Iterator<Item = &str> {
    result["content"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|block| block["type"] == "text")
        .filter_map(|block| block["text"].as_str())
}

fn tool_text(result: &Value) -> (String, bool) {
    let parts: Vec<_> = text_blocks(result).collect();
    (parts.join("\n"), result["isError"] == true)
}

impl ControlClient {
    /// `path` is the socket the app published; `token` comes from the same file.
    pub fn connect(path: &str, token: &str) -> Result<Self, String> {
        let stream =
            UnixStream::connect(path).map_err(|error| format!("control socket {path}: {error}"))?;
        stream
            .set_read_timeout(Some(TOOL_TIMEOUT))
            .map_err(|error| error.to_string())?;
        stream
            .set_write_timeout(Some(TOOL_TIMEOUT))
            .map_err(|error| error.to_string())?;
        let reader = BufReader::new(stream.try_clone().map_err(|error| error.to_string())?);
        Ok(Self {
            writer: stream,
            reader,
            token: token.to_owned(),
            agent: None,
            temporary: false,
        })
    }

    /// Name the agent every call of this client comes from.
    pub fn with_agent(mut self, agent: String) -> Self {
        self.agent = Some(agent);
        self
    }

    /// Every tab this client opens from now on closes when its connection ends, also when
    /// the program is killed before it could close one.
    pub fn closes_its_tabs(&mut self) {
        self.temporary = true;
    }

    pub fn request(&mut self, tool: &str, args: Value) -> Result<Value, String> {
        let mut line = json!({ "token": self.token, "tool": tool, "args": args });
        if let Some(agent) = &self.agent {
            line["agent"] = json!(agent);
        }
        if self.temporary {
            line["temporary"] = json!(true);
        }
        let line = line.to_string();
        self.writer
            .write_all(format!("{line}\n").as_bytes())
            .map_err(socket_error)?;
        self.writer.flush().map_err(socket_error)?;
        let mut reply = String::new();
        self.reader.read_line(&mut reply).map_err(socket_error)?;
        if reply.is_empty() {
            return Err("the app closed the control socket".to_owned());
        }
        let mut reply: Value =
            serde_json::from_str(&reply).map_err(|_| "invalid control socket reply")?;
        if reply["ok"] != true {
            let error = reply["error"].as_str().unwrap_or("the tool call failed");
            return Err(match reply["code"].as_str() {
                Some(code) => format!("{error} (error code: {code})"),
                None => error.to_owned(),
            });
        }
        Ok(reply["result"].take())
    }

    /// Every tool as the app describes it: `name`, `description`, `inputSchema`.
    pub fn list_tools(&mut self) -> Result<Vec<Value>, String> {
        let catalog = self.request("__catalog", Value::Null)?;
        Ok(catalog["tools"].as_array().cloned().unwrap_or_default())
    }

    /// Run a tool: its text, and whether the tool reported an error.
    pub fn call_tool(&mut self, name: &str, arguments: &Value) -> Result<(String, bool), String> {
        let result = self.request(name, arguments.clone())?;
        Ok(tool_text(&result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_timeout_reports_the_control_socket_limit() {
        let (socket, _silent_peer) = UnixStream::pair().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let mut client = ControlClient {
            reader: BufReader::new(socket.try_clone().unwrap()),
            writer: socket,
            token: String::new(),
            agent: None,
            temporary: false,
        };
        assert_eq!(
            client.request("silent", json!({})).unwrap_err(),
            "control socket timed out after 600 s"
        );
    }

    #[test]
    fn every_call_names_the_agent_when_one_is_set() {
        let (socket, peer) = UnixStream::pair().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let mut client = ControlClient {
            reader: BufReader::new(socket.try_clone().unwrap()),
            writer: socket,
            token: "t".to_owned(),
            agent: None,
            temporary: false,
        }
        .with_agent("pid:42:7".to_owned());
        let _ = client.request("browser_tabs", json!({}));
        let mut line = String::new();
        BufReader::new(peer).read_line(&mut line).unwrap();
        let sent: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(sent["agent"], "pid:42:7");
        assert_eq!(sent["tool"], "browser_tabs");
    }

    #[test]
    fn tool_result_joins_only_text_blocks_and_reports_error_flag() {
        let result = json!({ "content": [
            { "type": "text", "text": "첫 줄" },
            { "type": "image", "data": "..." },
            { "type": "text", "text": "둘째 줄" },
        ], "isError": true });
        assert_eq!(tool_text(&result), ("첫 줄\n둘째 줄".to_owned(), true));
        assert_eq!(tool_text(&json!({})), (String::new(), false));
    }
}
