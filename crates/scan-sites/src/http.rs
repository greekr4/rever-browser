//! HTTP/1.1 on std: read one request and write one answer. A copy answers every
//! connection with `Connection: close` and so keeps no state per connection.

use std::io::Write;
use std::net::TcpStream;
use std::time::Duration;

use serde_json::Value;

/// A request. Header names are lowercased.
pub struct Request {
    pub method: String,
    /// The target as it came over the wire: the path with its query and the escapes
    /// still in it.
    pub target: String,
    /// The path without the query. Percent escapes are decoded.
    pub path: String,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The port the call went to as its `Host` names it. 0 when it names none.
    pub port: u16,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    pub fn cookie(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .filter(|(key, _)| key == "cookie")
            .flat_map(|(_, value)| value.split(';'))
            .find_map(|part| {
                let (key, value) = part.trim().split_once('=')?;
                (key == name).then_some(value)
            })
    }

    /// A query parameter by name.
    pub fn param(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// The fields of the form a browser sends with `application/x-www-form-urlencoded`:
    /// a name and a value with the escapes decoded.
    pub fn form(&self) -> Vec<(String, String)> {
        pairs(&String::from_utf8_lossy(&self.body))
    }
}

/// The request that starts the bytes read so far. `None` until all of it arrived.
pub fn parse(buffer: &[u8]) -> Option<Request> {
    let end = buffer.windows(4).position(|window| window == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&buffer[..end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, target) = (first.next()?, first.next()?);
    if method.is_empty() || target.is_empty() {
        return None;
    }
    let headers = lines
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            Some((name.to_ascii_lowercase(), value.trim().to_owned()))
        })
        .collect::<Vec<_>>();
    let length = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    let start = end + 4;
    let body = buffer.get(start..start.checked_add(length)?)?;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let port = headers
        .iter()
        .find(|(name, _)| name == "host")
        .and_then(|(_, host)| host.rsplit_once(':')?.1.parse().ok())
        .unwrap_or(0);
    Some(Request {
        method: method.to_owned(),
        target: target.to_owned(),
        path: unescape(path, false),
        query: pairs(query),
        headers,
        body: body.to_vec(),
        port,
    })
}

/// The pairs of a query or of a form body: a name and a value with `&` between them.
fn pairs(text: &str) -> Vec<(String, String)> {
    text.split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((key, value)) => (unescape(key, true), unescape(value, true)),
            None => (unescape(pair, true), String::new()),
        })
        .collect()
}

/// Percent escapes decoded. A plus is a space in a query and a plus in a path.
fn unescape(text: &str, form: bool) -> String {
    let from = text.as_bytes();
    let mut to = Vec::with_capacity(from.len());
    let mut at = 0;
    while at < from.len() {
        let byte = from[at];
        if form && byte == b'+' {
            to.push(b' ');
        } else if byte == b'%' {
            let escaped = from
                .get(at + 1..at + 3)
                .and_then(|hex| std::str::from_utf8(hex).ok())
                .and_then(|hex| u8::from_str_radix(hex, 16).ok());
            match escaped {
                Some(byte) => {
                    to.push(byte);
                    at += 2;
                }
                None => to.push(b'%'),
            }
        } else {
            to.push(byte);
        }
        at += 1;
    }
    String::from_utf8_lossy(&to).into_owned()
}

/// The answer to one request.
pub struct Response {
    pub status: u16,
    pub content_type: String,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
    /// A stream instead of a body: each event goes out after its pause in milliseconds.
    pub events: Vec<(u64, String)>,
}

impl Response {
    pub fn json(status: u16, value: &Value) -> Self {
        Self::text(status, "application/json", &value.to_string())
    }

    pub fn text(status: u16, content_type: &str, body: &str) -> Self {
        Self {
            status,
            content_type: content_type.to_owned(),
            headers: Vec::new(),
            body: body.as_bytes().to_vec(),
            events: Vec::new(),
        }
    }

    /// A status with no body at all.
    pub fn empty(status: u16) -> Self {
        Self::text(status, "", "")
    }

    /// A stream of server sent events out of `[pause, text]` pairs. Anything that is
    /// not an array of pairs is an empty stream.
    pub fn events(pairs: &Value) -> Self {
        let events = pairs
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|pair| {
                let (pause, text) = (pair[0].as_u64()?, pair[1].as_str()?.to_owned());
                Some((pause, text))
            })
            .collect();
        Self {
            events,
            ..Self::bytes(200, "text/event-stream; charset=utf-8", Vec::new())
        }
    }

    /// A body that is not text.
    pub fn bytes(status: u16, content_type: &str, body: Vec<u8>) -> Self {
        Self {
            body,
            ..Self::text(status, content_type, "")
        }
    }

    pub fn header(mut self, name: &'static str, value: &str) -> Self {
        self.headers.push((name, value.to_owned()));
        self
    }

    pub fn write_to(&self, stream: &mut TcpStream) -> std::io::Result<()> {
        if self.status == 101 {
            return self.upgrade(stream);
        }
        if self.events.is_empty() {
            return self.whole(stream);
        }
        // The head goes out at once. The length of a stream is not known before the end.
        let mut head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
            self.content_type
        );
        for (name, value) in &self.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes())?;
        stream.flush()?;
        for (pause, event) in &self.events {
            std::thread::sleep(Duration::from_millis(*pause));
            stream.write_all(event.as_bytes())?;
            stream.flush()?;
        }
        Ok(())
    }

    /// The head that turns a connection into a WebSocket.
    fn upgrade(&self, stream: &mut TcpStream) -> std::io::Result<()> {
        let mut head =
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                .to_owned();
        for (name, value) in &self.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes())
    }

    /// One answer with its length in the head.
    fn whole(&self, stream: &mut TcpStream) -> std::io::Result<()> {
        let mut answer = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
            self.status,
            reason(self.status),
            self.content_type
        );
        if !self.body.is_empty() {
            answer.push_str(&format!("Content-Length: {}\r\n", self.body.len()));
        }
        for (name, value) in &self.headers {
            answer.push_str(&format!("{name}: {value}\r\n"));
        }
        answer.push_str("\r\n");
        stream.write_all(answer.as_bytes())?;
        stream.write_all(&self.body)
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        302 => "Found",
        303 => "See Other",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        410 => "Gone",
        422 => "Unprocessable Content",
        426 => "Upgrade Required",
        429 => "Too Many Requests",
        _ => "Internal Server Error",
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::net::TcpListener;

    use serde_json::json;

    use super::*;

    fn request(raw: &str) -> Option<Request> {
        parse(raw.as_bytes())
    }

    #[test]
    fn parses_the_method_the_decoded_path_the_query_and_the_headers() {
        let req = request(
            "GET /api/search?q=blue%20lamp&sort=price&flag HTTP/1.1\r\n\
             Host: 127.0.0.1:8200\r\nX-Api-Key: abc\r\n\r\n",
        )
        .expect("a complete request");
        assert_eq!(req.method, "GET");
        assert_eq!(req.target, "/api/search?q=blue%20lamp&sort=price&flag");
        assert_eq!(req.path, "/api/search");
        assert_eq!(req.param("q"), Some("blue lamp"));
        assert_eq!(req.param("sort"), Some("price"));
        assert_eq!(req.param("flag"), Some(""));
        assert_eq!(req.header("x-api-key"), Some("abc"));
        assert_eq!(
            request("GET /a%2Fb+c?x=a+b HTTP/1.1\r\n\r\n")
                .expect("a request")
                .path,
            "/a/b+c"
        );
    }

    #[test]
    fn waits_for_the_whole_body() {
        let head = "POST /api/cart/items HTTP/1.1\r\nContent-Length: 7\r\n\r\n";
        assert!(request(&format!("{head}{{\"a\":1")).is_none());
        let req = request(&format!("{head}{{\"a\":1}}")).expect("the complete request");
        assert_eq!(req.body, b"{\"a\":1}");
        let endless = head.replace('7', &usize::MAX.to_string());
        assert!(request(&endless).is_none());
    }

    #[test]
    fn reads_one_cookie_out_of_the_cookie_header() {
        let req =
            request("GET / HTTP/1.1\r\nCookie: csrf=abc; sid=zz=\r\n\r\n").expect("a request");
        assert_eq!(req.cookie("csrf"), Some("abc"));
        assert_eq!(req.cookie("sid"), Some("zz="));
        assert_eq!(req.cookie("none"), None);
    }

    #[test]
    fn a_head_without_a_request_line_is_no_request() {
        assert!(request("\r\n\r\n").is_none());
        assert!(request("GET /").is_none());
    }

    #[test]
    fn the_answer_is_one_http_response_with_its_headers_and_body() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
        let address = listener.local_addr().expect("the address");
        let mut client = TcpStream::connect(address).expect("the client side");
        let mut server = listener.accept().expect("the server side").0;
        let response =
            Response::json(201, &json!({ "ok": true })).header("location", "/api/items/1");
        response.write_to(&mut server).expect("written");
        drop(server);
        let mut raw = String::new();
        client.read_to_string(&mut raw).expect("the whole answer");
        assert_eq!(
            raw,
            "HTTP/1.1 201 Created\r\n\
             Content-Type: application/json\r\n\
             Cache-Control: no-store\r\n\
             Connection: close\r\n\
             Content-Length: 11\r\n\
             location: /api/items/1\r\n\
             \r\n\
             {\"ok\":true}"
        );
    }

    #[test]
    fn an_empty_answer_has_no_body() {
        let response = Response::empty(204);
        assert_eq!(response.body, Vec::<u8>::new());
        assert_eq!(response.status, 204);
    }
}
