//! Send a raw HTTP/1.1 request over a
//! TCP (or TLS) socket, with the request line written exactly as given.
//!
//! This is a transport primitive, like Burp Repeater's raw mode: it carries no
//! payloads of its own. It is gated to loopback / lab hosts by the fence, so it
//! cannot be aimed at the wider internet without the host being marked an owned
//! lab target.

use std::borrow::Cow;
use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rever_core::traffic::{StoredRequest, joined_headers};
use rever_scope::fence::{is_lab_host, is_loopback_host};
use rever_scope::own_send::{Admitted, admit_raw, raw_block};
use rever_tools_api::caller::is_scans;
use rever_tools_api::sent::SentLog;
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef, ToolRegistry};
use rever_tools_api::utils::{ToolResult, err, ok};
use serde_json::{Value, json};

use crate::request_spec::RequestSpec;
use crate::send::{NoAnswer, count_answer, not_stopped, note_held};
use crate::{pretty, schema};

pub fn register(registry: &mut ToolRegistry) {
    registry.register(RawHttp);
}

/// Build an HTTP/1.1 request text. The request line is written verbatim — no URL
/// normalisation, no fragment stripping — so a target like `/x#/healthcheck-dev`
/// reaches the server intact (CVE-2023-45539 and the like).
pub fn build_raw_request(
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&str>,
    host: &str,
) -> String {
    raw_head(method, path, headers, body.map(str::len), host) + body.unwrap_or_default()
}

/// [`build_raw_request`] of a captured request, with other headers and its own body, which
/// may be no text.
pub fn raw_request_of(
    spec: &RequestSpec,
    path: &str,
    headers: &[(String, String)],
    host: &str,
) -> Vec<u8> {
    let sent: HashSet<&String> = spec.sent_headers().map(|(name, _)| name).collect();
    // The caller's own headers go out. One of the capture goes when the capture drops it.
    let headers: Vec<_> = headers
        .iter()
        .filter(|(name, _)| !spec.headers.contains_key(name) || sent.contains(name))
        .cloned()
        .collect();
    let body = spec.body_bytes();
    let head = raw_head(&spec.method, path, &headers, body.map(<[u8]>::len), host);
    [head.as_bytes(), body.unwrap_or_default()].concat()
}

/// The request line and the headers, up to and with the empty line behind them.
fn raw_head(
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body_bytes: Option<usize>,
    host: &str,
) -> String {
    let lower: Vec<String> = headers
        .iter()
        .map(|(name, _)| name.to_lowercase())
        .collect();
    let has = |name: &str| lower.iter().any(|header| header == name);
    let mut lines = vec![format!("{method} {path} HTTP/1.1")];
    if !has("host") {
        lines.push(format!("Host: {host}"));
    }
    for (name, value) in headers {
        lines.push(format!("{name}: {value}"));
    }
    if !has("connection") {
        lines.push("Connection: close".to_owned());
    }
    if let Some(bytes) = body_bytes
        && !has("content-length")
    {
        lines.push(format!("Content-Length: {bytes}"));
    }
    lines.join("\r\n") + "\r\n\r\n"
}

/// A raw HTTP response split into its parts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RawResponse {
    pub status_line: String,
    pub status: u16,
    /// Lowercased header names → values, as the TypeScript keyed them.
    pub headers: Vec<(String, String)>,
    pub body: String,
}

/// Split a raw HTTP response into status line, headers, and body. Bytes are read
/// as Latin-1 (each byte one char), as the TypeScript did.
pub fn parse_raw_response(raw: &[u8]) -> RawResponse {
    let latin1 = |bytes: &[u8]| bytes.iter().map(|&byte| byte as char).collect::<String>();
    let sep = raw.windows(4).position(|window| window == b"\r\n\r\n");
    let (head, body) = match sep {
        Some(at) => (latin1(&raw[..at]), latin1(&raw[at + 4..])),
        None => (latin1(raw), String::new()),
    };
    let mut parts = head.split("\r\n");
    let status_line = parts.next().unwrap_or("").to_owned();
    let headers = parts
        .filter_map(|line| {
            let at = line.find(':').filter(|at| *at > 0)?;
            Some((
                line[..at].trim().to_lowercase(),
                line[at + 1..].trim().to_owned(),
            ))
        })
        .collect();
    // `Number(statusLine.split(' ')[1]) || 0`.
    let status = status_line
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    RawResponse {
        status_line,
        status,
        headers,
        body,
    }
}

/// Accepts any server certificate, like the TypeScript's `rejectUnauthorized: false`.
/// Sound here: `raw_http` only reaches loopback / lab hosts, where self-signed
/// certificates are the norm and there is no trust decision to protect.
#[derive(Debug)]
pub(crate) struct AcceptAnyCert(pub(crate) Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// What came back over a socket.
struct Reply {
    bytes: Vec<u8>,
    /// The server closed the socket.
    closed: bool,
    /// The status of the last interim answer. Its head is not in `bytes`.
    interim: Option<u16>,
}

/// Read `socket` until the reply is complete, the socket closes or its time is over,
/// returning whatever arrived behind the interim answers. A reply ends where its
/// `Content-Length` says; one with no length (or chunked) is read to the close, and a short
/// response that never sends FIN comes back at the timeout. With `head_only` the
/// read ends at the blank line after the headers: a server on keep-alive holds
/// the socket for a next request and a 101 upgrade carries frames after it, so
/// there a wait for the close only runs to the timeout.
fn read_reply(socket: &mut impl Read, head_only: bool) -> Reply {
    let mut out = Vec::new();
    let mut interim = None;
    let mut buffer = [0u8; 16 * 1024];
    let closed = loop {
        match socket.read(&mut buffer) {
            Ok(0) => break true,
            Ok(n) => {
                out.extend_from_slice(&buffer[..n]);
                while let Some((status, end)) = interim_head(&out) {
                    interim = Some(status);
                    out.drain(..end);
                }
                if reply_complete(&out, head_only) {
                    break false;
                }
            }
            // The end of the time just ends the collection. Many servers close TLS without
            // saying so first.
            Err(error) => break error.kind() == io::ErrorKind::UnexpectedEof,
        }
    };
    Reply {
        bytes: out,
        closed,
        interim,
    }
}

/// The status of the interim answer that `reply` starts with, and where its head ends. The
/// answer itself comes behind it. A 101 is one: from there on the socket has another protocol.
fn interim_head(reply: &[u8]) -> Option<(u16, usize)> {
    let (head, rest) = split_head(reply)?;
    let status = status_in(&head).filter(|status| matches!(status, 100 | 102..=199))?;
    Some((status, reply.len() - rest.len()))
}

/// Whether `reply` came to the end that its head says: its length, its last chunk, or with
/// neither of them that the server `closed` the socket. One that broke off before that is no
/// answer, whatever its status.
fn is_whole(reply: &[u8], closed: bool, head_only: bool) -> bool {
    if reply_complete(reply, head_only) {
        return true;
    }
    let Some((head, body)) = split_head(reply) else {
        return false;
    };
    match header_in(&head, "transfer-encoding") {
        Some(kind) if kind.to_ascii_lowercase().contains("chunked") => has_last_chunk(body),
        // It did not come to its length.
        _ => closed && length_in(&head).is_none(),
    }
}

/// Whether the chunks of `body` go on to the last one, which is empty.
fn has_last_chunk(mut body: &[u8]) -> bool {
    loop {
        let Some(line) = body.windows(2).position(|at| at == b"\r\n") else {
            return false;
        };
        let size = String::from_utf8_lossy(&body[..line]);
        let size = size.split(';').next().unwrap_or_default().trim();
        let Ok(size) = usize::from_str_radix(size, 16) else {
            return false;
        };
        if size == 0 {
            return true;
        }
        // Behind the size and behind the chunk is a line end.
        let next = size.checked_add(line + 4);
        let Some(rest) = next.and_then(|next| body.get(next..)) else {
            return false;
        };
        body = rest;
    }
}

/// The head of `reply` and what came behind it, once the head is there.
fn split_head(reply: &[u8]) -> Option<(Cow<'_, str>, &[u8])> {
    let end = reply.windows(4).position(|window| window == b"\r\n\r\n")?;
    Some((String::from_utf8_lossy(&reply[..end]), &reply[end + 4..]))
}

/// The status in the first line of `head`.
fn status_in(head: &str) -> Option<u16> {
    let line = head.split("\r\n").next()?;
    line.split(' ').nth(1)?.parse().ok()
}

/// The value of the header `wanted` in `head`.
fn header_in<'a>(head: &'a str, wanted: &str) -> Option<&'a str> {
    let mut named = head
        .split("\r\n")
        .skip(1)
        .filter_map(|line| line.split_once(':'));
    let found = named.find(|(name, _)| name.eq_ignore_ascii_case(wanted));
    found.map(|(_, value)| value.trim())
}

/// The length of the body that `head` names.
fn length_in(head: &str) -> Option<usize> {
    header_in(head, "content-length")?.parse().ok()
}

/// Whether `reply` holds a whole reply: its head, then the body to the length the
/// head names. A reply with no `Content-Length` or a chunked one ends only at the
/// close, so this says false for it (and for a 204 or 304, which has no body
/// whatever its head says).
fn reply_complete(reply: &[u8], head_only: bool) -> bool {
    let Some((head, body)) = split_head(reply) else {
        return false;
    };
    if head_only {
        return true;
    }
    if status_in(&head).is_none_or(|status| matches!(status, 101 | 204 | 304)) {
        return true;
    }
    // It never ends: its first events are enough.
    if header_in(&head, "content-type").is_some_and(|kind| kind.starts_with(crate::send::EVENTS)) {
        return !body.is_empty();
    }
    length_in(&head).is_some_and(|length| body.len() >= length)
}

/// A socket with one end for all that goes over it, the TLS handshake too: a server that
/// says nothing, or one byte now and then, holds a request no longer than that.
struct Timed {
    socket: TcpStream,
    until: Instant,
}

impl Timed {
    fn left(&self) -> io::Result<Duration> {
        let left = self.until.saturating_duration_since(Instant::now());
        (!left.is_zero()).then_some(left).ok_or_else(time_over)
    }
}

fn time_over() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "the server did not answer in time")
}

/// A read or write that ran out of time says `WouldBlock`, and rustls can go on after that.
fn ended(error: io::Error) -> io::Error {
    match error.kind() {
        io::ErrorKind::WouldBlock => time_over(),
        _ => error,
    }
}

// macOS refuses a time limit on a socket that the server closed, and that one never blocks:
// so the error of setting it is left out.
impl Read for Timed {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let _ = self.socket.set_read_timeout(Some(self.left()?));
        self.socket.read(buffer).map_err(ended)
    }
}

impl Write for Timed {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let _ = self.socket.set_write_timeout(Some(self.left()?));
        self.socket.write(bytes).map_err(ended)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

/// Open a socket to `host:port`, write `payload` verbatim, and collect the raw
/// response bytes, all of it within `timeout`. Public so probes that must control the
/// `Cookie` header (idor/noauth) can replay over a raw socket: fetch forbids that header.
pub fn send_raw_over_socket(
    host: &str,
    port: u16,
    payload: &[u8],
    tls: bool,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    send_raw(host, port, payload, tls, timeout, false).map(|reply| reply.bytes)
}

/// [`send_raw_over_socket`] that stops at the end of the reply's headers. For a
/// handshake that upgrades (the socket then carries frames) and for a timing
/// measurement (the reply's arrival is the measurement): there a wait for the
/// close only runs to the timeout. It does not wait for a pause of the site either:
/// its caller does ([`crate::wait_for_site`]).
pub fn send_raw_until_headers(
    host: &str,
    port: u16,
    payload: &[u8],
    tls: bool,
    timeout: Duration,
) -> Result<Vec<u8>, String> {
    send_raw(host, port, payload, tls, timeout, true).map(|reply| reply.bytes)
}

/// What is read of a reply for its Retry-After.
const HEAD_READ: usize = 16 * 1024;

fn send_raw(
    host: &str,
    port: u16,
    payload: &[u8],
    tls: bool,
    timeout: Duration,
    head_only: bool,
) -> Result<Reply, String> {
    if !head_only {
        crate::site_wait::wait_for_site();
    }
    let started = Instant::now();
    let reply = admit_and_exchange(host, port, payload, tls, timeout, head_only);
    // The status line is at the start.
    let (bytes, whole) = reply.as_ref().map_or((&[][..], false), |(reply, whole)| {
        (&reply.bytes[..], *whole)
    });
    let start = &bytes[..bytes.len().min(64)];
    // Only its text is left of the error.
    let says = |word: &str| reply.as_ref().is_err_and(|error| error.contains(word));
    let case = if started.elapsed() >= timeout {
        Some(NoAnswer::TimedOut)
    } else if says("refused") {
        Some(NoAnswer::Refused)
    } else {
        (says("lookup") || says("resolve")).then_some(NoAnswer::NoHost)
    };
    count_answer(parse_raw_response(start).status, whole, case);
    let head = &bytes[..bytes.len().min(HEAD_READ)];
    crate::site_wait::heard_raw(host, port, tls, started, head);
    reply.map(|(reply, _)| reply)
}

/// The reply, and whether it is whole ([`is_whole`]).
fn admit_and_exchange(
    host: &str,
    port: u16,
    payload: &[u8],
    tls: bool,
    timeout: Duration,
    head_only: bool,
) -> Result<(Reply, bool), String> {
    // A raw socket asks for no scope otherwise: its callers ask for a host of the user.
    let allowed =
        not_stopped().and_then(|()| raw_block(host, port, tls, payload).map_or(Ok(()), Err));
    let admitted = allowed.and_then(|()| {
        if is_scans() {
            admit_raw(host, port, tls, payload)
        } else {
            Ok(Admitted::default())
        }
    });
    let admitted = admitted.inspect_err(|reason| note_held(reason))?;
    let reply = exchange(host, port, payload, tls, timeout, head_only)?;
    admitted.answered(parse_raw_response(&reply.bytes).status);
    // The answer to a HEAD names the length of a body that does not come.
    let no_body = head_only || payload.starts_with(b"HEAD ");
    let whole = is_whole(&reply.bytes, reply.closed, no_body);
    Ok((reply, whole))
}

fn exchange(
    host: &str,
    port: u16,
    payload: &[u8],
    tls: bool,
    timeout: Duration,
    head_only: bool,
) -> Result<Reply, String> {
    let address = (host, port)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or_else(|| format!("could not resolve {host}"))?;
    let until = Instant::now() + timeout;
    let socket = TcpStream::connect_timeout(&address, timeout).map_err(|e| e.to_string())?;
    let mut socket = Timed { socket, until };
    crate::send::count_send();
    if !tls {
        socket.write_all(payload).map_err(|e| e.to_string())?;
        return Ok(read_reply(&mut socket, head_only));
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
        .with_no_client_auth();
    let server_name = rustls_pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| format!("invalid TLS server name: {host}"))?;
    let mut conn =
        rustls::ClientConnection::new(Arc::new(config), server_name).map_err(|e| e.to_string())?;
    let mut stream = rustls::Stream::new(&mut conn, &mut socket);
    stream.write_all(payload).map_err(|e| e.to_string())?;
    Ok(read_reply(&mut stream, head_only))
}

pub struct RawHttp;

impl Tool for RawHttp {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "raw_http",
            "Send a raw HTTP/1.1 request over a TCP socket with the request line written EXACTLY as given — no URL normalisation, no fragment stripping. Use to reach path-confused routes (e.g. \"/x#/healthcheck-dev\") a normal client would rewrite. Gated to loopback / lab hosts by the capture-not-send fence.",
            schema(
                json!({
                    "host": { "type": "string", "description": "Target host, e.g. \"127.0.0.1\"" },
                    "port": { "type": "integer", "description": "Target port, e.g. 1337" },
                    "method": { "type": "string", "description": "e.g. GET (ignored if raw is set)" },
                    "path": { "type": "string", "description": "Request target sent verbatim, e.g. \"/x#/healthcheck-dev\" (ignored if raw is set)" },
                    "headers": { "type": "object", "description": "Extra request headers" },
                    "body": { "type": "string" },
                    "raw": { "type": "string", "description": "A complete raw request to send byte-for-byte (use \\r\\n line endings); overrides method/path/headers/body" },
                    "tls": { "type": "boolean", "description": "Wrap in TLS (default false)" },
                    "timeoutMs": { "type": "integer", "description": "default 8000" }
                }),
                &["host", "port"],
            ),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            let Some(host) = args["host"].as_str().map(str::to_owned) else {
                return err("host is required");
            };
            let Some(port) = args["port"].as_u64().and_then(|p| u16::try_from(p).ok()) else {
                return err("port is required");
            };
            // Only loopback / lab targets, as the fence allows.
            let url = format!(
                "{}://{host}:{port}/",
                if args["tls"].as_bool().unwrap_or(false) {
                    "https"
                } else {
                    "http"
                }
            );
            if !is_loopback_host(&url) && !is_lab_host(&url) {
                return err(format!(
                    "raw_http is gated to loopback / lab hosts (fence policy); {host} is neither. Mark it as a lab target first if you own it."
                ));
            }
            let tls = args["tls"].as_bool().unwrap_or(false);
            let timeout = Duration::from_millis(args["timeoutMs"].as_u64().unwrap_or(8000));
            let payload = match args["raw"].as_str() {
                Some(raw) => raw.to_owned(),
                None => build_raw_request(
                    args["method"].as_str().unwrap_or("GET"),
                    args["path"].as_str().unwrap_or("/"),
                    &header_pairs(&args["headers"]),
                    args["body"].as_str(),
                    &format!("{host}:{port}"),
                ),
            };
            // Latin-1, each char 0..=255 one byte, so any byte can be written. Only the
            // `body` field goes out as the text that its length counts.
            let text = match (args["raw"].as_str(), args["body"].as_str()) {
                (None, Some(body)) => body,
                _ => "",
            };
            let head = &payload[..payload.len() - text.len()];
            let mut bytes: Vec<u8> = head.chars().map(|c| c as u8).collect();
            bytes.extend_from_slice(text.as_bytes());
            let result = match send_raw(&host, port, &bytes, tls, timeout, false) {
                Ok(result) => result,
                Err(error) => return err(error),
            };
            if result.bytes.is_empty() {
                let came = result.interim.map_or("nothing".to_owned(), |status| {
                    format!("only an interim answer (HTTP {status})")
                });
                return err(format!(
                    "no response (connection made, {came} returned before timeout)"
                ));
            }
            let parsed = parse_raw_response(&result.bytes);
            // A line for each, in their order: an answer that signs in can set two cookies.
            let headers: Vec<String> = parsed
                .headers
                .iter()
                .map(|(name, value)| format!("{name}: {value}"))
                .collect();
            let body_bytes = parsed.body.chars().count();
            let kept_as = ctx.state::<SentLog>().keep(sent_row(&url, &bytes, &parsed));
            let mut answer = json!({});
            if let Some(id) = kept_as {
                answer["requestId"] = json!(id);
            }
            answer["sent"] = json!(payload.split("\r\n").next().unwrap_or_default());
            answer["statusLine"] = json!(parsed.status_line);
            answer["status"] = json!(parsed.status);
            answer["headers"] = json!(headers);
            answer["bodyPreview"] = json!(parsed.body.chars().take(1200).collect::<String>());
            answer["bodyBytes"] = json!(body_bytes);
            ok(pretty(&answer))
        })
    }
}

/// The raw request `sent` to `origin` (`http://host:port/`) and its answer as the capture
/// would have them. What came in one byte a letter is read as UTF-8 where it is that.
fn sent_row(origin: &str, sent: &[u8], answer: &RawResponse) -> StoredRequest {
    let text = String::from_utf8_lossy(sent);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.split("\r\n");
    let mut line = lines.next().unwrap_or_default().split(' ');
    let (method, target) = (line.next().unwrap_or_default(), line.next().unwrap_or("/"));
    let header = |line: &str| {
        let (name, value) = line.split_once(':')?;
        Some((name.trim().to_owned(), value.trim().to_owned()))
    };
    let bytes: Vec<u8> = answer.body.chars().map(|c| c as u8).collect();
    let answered = String::from_utf8(bytes).unwrap_or_else(|_| answer.body.clone());
    StoredRequest {
        url: if target.starts_with('/') {
            format!("{}{target}", origin.trim_end_matches('/'))
        } else {
            target.to_owned()
        },
        method: method.to_ascii_uppercase(),
        request_headers: Some(lines.filter_map(header).collect()),
        request_post_data: (!body.is_empty()).then(|| body.to_owned()),
        status: Some(answer.status),
        response_headers: Some(joined_headers(answer.headers.iter().cloned())),
        response_body: Some(answered),
        ..StoredRequest::default()
    }
}

/// Header object → (name, value) pairs in the order given.
fn header_pairs(value: &Value) -> Vec<(String, String)> {
    value
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(name, value)| Some((name.clone(), value.as_str()?.to_owned())))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn writes_request_line_verbatim_without_stripping_fragment() {
        let request = build_raw_request("GET", "/x#/healthcheck-dev", &[], None, "127.0.0.1:1337");
        assert_eq!(
            request.split("\r\n").next(),
            Some("GET /x#/healthcheck-dev HTTP/1.1")
        );
        assert!(request.contains("Host: 127.0.0.1:1337"));
        assert!(request.contains("Connection: close"));
        assert!(request.ends_with("\r\n\r\n"));
    }

    #[test]
    fn computes_content_length_automatically_when_body_present() {
        let request = build_raw_request(
            "POST",
            "/x",
            &headers(&[("Content-Type", "application/json")]),
            Some("{\"a\":1}"),
            "h:80",
        );
        assert!(request.contains("Content-Length: 7"));
        assert!(request.contains("Content-Type: application/json"));
        assert!(request.ends_with("\r\n\r\n{\"a\":1}"));
    }

    #[test]
    fn does_not_duplicate_user_given_host_connection_content_length() {
        let request = build_raw_request(
            "GET",
            "/",
            &headers(&[("Host", "evil"), ("Connection", "keep-alive")]),
            None,
            "real:80",
        );
        assert!(request.contains("Host: evil"));
        assert!(!request.contains("Host: real:80"));
        assert_eq!(request.matches("Connection:").count(), 1);
    }

    #[test]
    fn a_raw_request_is_kept_as_the_capture_would_have_it() {
        let sent = "POST /notes/2 HTTP/1.1\r\nHost: a\r\nCookie: s=1\r\n\r\nx=메모";
        let answer =
            "HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nX-A: 1\r\nSet-Cookie: b=2\r\n\r\n남의 메모";
        let answer = parse_raw_response(answer.as_bytes());
        let row = sent_row("http://127.0.0.1:81/", sent.as_bytes(), &answer);
        assert_eq!(
            (&*row.method, &*row.url),
            ("POST", "http://127.0.0.1:81/notes/2")
        );
        assert_eq!(row.request_headers.unwrap()["Cookie"], "s=1");
        assert_eq!(row.request_post_data.as_deref(), Some("x=메모"));
        assert_eq!(
            (row.status, row.response_body.as_deref()),
            (Some(200), Some("남의 메모"))
        );
        let headers = row.response_headers.unwrap();
        assert_eq!(
            (&*headers["x-a"], &*headers["set-cookie"]),
            ("1", "a=1\nb=2")
        );
    }

    #[test]
    fn splits_status_line_headers_and_body() {
        let raw =
            b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nno";
        let parsed = parse_raw_response(raw);
        assert_eq!(parsed.status_line, "HTTP/1.1 403 Forbidden");
        assert_eq!(parsed.status, 403);
        assert_eq!(
            parsed.headers.iter().find(|(n, _)| n == "content-type"),
            Some(&("content-type".to_owned(), "text/html".to_owned()))
        );
        assert_eq!(parsed.body, "no");
    }

    #[tokio::test]
    async fn the_answer_of_the_tool_has_every_header_line_in_its_order() {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut socket, _) = server.accept().unwrap();
            let _ = socket.read(&mut [0; 2048]);
            let _ = socket.write_all(
                b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=1; Path=/\r\nVary: Origin\r\n\
                Set-Cookie: csrf=2\r\nVary: Cookie\r\nContent-Length: 0\r\n\r\n",
            );
        });
        let args = json!({ "host": "127.0.0.1", "port": port });
        let answer = RawHttp.call(&ToolContext::for_tests(), args).await;
        let rever_tools_api::utils::Content::Text { text } = &answer.content[0];
        let answer: Value = serde_json::from_str(text).unwrap();
        assert_eq!(
            answer["headers"],
            json!([
                "set-cookie: sid=1; Path=/",
                "vary: Origin",
                "set-cookie: csrf=2",
                "vary: Cookie",
                "content-length: 0",
            ]),
            "{text}"
        );
    }

    #[test]
    fn response_without_body() {
        let parsed = parse_raw_response(b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\n");
        assert_eq!(parsed.status, 200);
        assert_eq!(
            parsed.headers.iter().find(|(n, _)| n == "server"),
            Some(&("server".to_owned(), "x".to_owned()))
        );
        assert_eq!(parsed.body, "");
    }

    #[test]
    fn a_reply_is_complete_at_the_length_its_head_names() {
        let mut reply = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n".to_vec();
        assert!(!reply_complete(&reply, false));
        assert!(reply_complete(&reply, true));
        reply.extend_from_slice(b"proxied OK");
        // One byte short of the length: still reading.
        assert!(!reply_complete(&reply, false));
        reply.push(b'\n');
        assert!(reply_complete(&reply, false));
    }

    #[test]
    fn a_reply_with_no_length_is_read_to_the_close() {
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert!(!reply_complete(chunked, false));
        // A reply that has no body whatever its head says.
        let no_content = b"HTTP/1.1 204 No Content\r\nContent-Length: 10\r\n\r\n";
        assert!(reply_complete(no_content, false));
        assert!(!reply_complete(b"HTTP/1.1 200 OK\r\n", true));
    }

    #[test]
    fn a_reply_is_whole_when_it_came_to_the_end_its_head_says() {
        const CHUNKED: &str = "HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n";
        const SIZED: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n";
        const NEITHER: &str = "HTTP/1.1 200 OK\r\n\r\n";
        for (head, body, open, closed) in [
            (CHUNKED, "2;x=y\r\nok\r\n0\r\n\r\n", true, true),
            // A zero inside of a chunk is not the last one.
            (CHUNKED, "5\r\n\r\n0\r\n", false, false),
            (CHUNKED, "2\r\nok\r\n", false, false),
            (CHUNKED, "", false, false),
            (CHUNKED, "ffffffffffffffff\r\nok\r\n0\r\n", false, false),
            (SIZED, "ok", true, true),
            (SIZED, "o", false, false),
            (NEITHER, "ok", false, true),
            ("HTTP/1.1 200 OK\r\n", "", false, false),
        ] {
            let reply = format!("{head}{body}");
            let whole = |closed| is_whole(reply.as_bytes(), closed, false);
            assert_eq!((whole(false), whole(true)), (open, closed), "{reply}");
        }
        // The head is all that was asked for.
        assert!(is_whole(SIZED.as_bytes(), false, true));
    }

    /// The length counts bytes: a body outside of ASCII goes out whole, and `raw`
    /// still writes one byte per character.
    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn a_built_request_sends_as_many_bytes_as_its_length_says() {
        let _serial = crate::send::tests::serial();
        let context = ToolContext::for_tests();
        for (args, expected) in [
            (
                json!({ "method": "POST", "path": "/\u{a0}", "body": "\u{ac00}\u{e9}" }),
                "\u{ac00}\u{e9}".as_bytes(),
            ),
            (
                json!({ "raw": "POST /\u{a0} HTTP/1.1\r\nContent-Length: 1\r\n\r\n\u{e9}" }),
                b"\xe9".as_slice(),
            ),
        ] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                TcpStream::set_read_timeout(&socket, Some(Duration::from_millis(500))).unwrap();
                let mut request = Vec::new();
                // The request holds no end of its own, so read until it falls silent.
                let _ = socket.read_to_end(&mut request);
                let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                request
            });
            let mut args = args;
            args["host"] = json!("127.0.0.1");
            args["port"] = json!(port);
            assert!(!RawHttp.call(&context, args).await.is_error);
            let request = server.join().unwrap();
            let end = request.windows(4).position(|at| at == b"\r\n\r\n").unwrap();
            let head = String::from_utf8_lossy(&request[..end]).into_owned();
            let body = &request[end + 4..];
            assert_eq!(body, expected);
            // One byte of the path stays one.
            assert!(request.starts_with(b"POST /\xa0 HTTP/1.1\r\n"), "{head}");
            assert!(
                head.contains(&format!("Content-Length: {}", body.len())),
                "{head}"
            );
        }
    }

    /// A server that answers at once and then holds the socket open, as one on
    /// keep-alive or a 101 upgrade does: it closes only when the client goes away.
    fn holding_server(reply: &'static str) -> (u16, std::thread::JoinHandle<()>) {
        use std::io::Write as _;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = [0u8; 2048];
            let _ = std::io::Read::read(&mut socket, &mut request);
            let _ = socket.write_all(reply.as_bytes());
            let _ = std::io::Read::read(&mut socket, &mut request);
        });
        (port, handle)
    }

    /// A server that accepts and reads nothing. With `says` it sends that and then one byte
    /// now and then. It holds the socket until the sender is dropped.
    fn stalling_server(says: Option<&'static [u8]>) -> (u16, std::sync::mpsc::Sender<()>) {
        use std::sync::mpsc::{RecvTimeoutError, channel};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (hold, held) = channel::<()>();
        std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut next = says;
            while held.recv_timeout(Duration::from_millis(50)) == Err(RecvTimeoutError::Timeout) {
                let _ = socket.write_all(next.unwrap_or_default());
                next = next.map(|_| b"\0".as_slice());
            }
        });
        (port, hold)
    }

    #[test]
    fn a_server_that_stalls_holds_a_request_no_longer_than_its_timeout() {
        const TIMEOUT: Duration = Duration::from_millis(400);
        const HEAD: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n";
        // The head of a TLS record of 16 KB with a part of the handshake.
        const RECORD: &[u8] = &[0x16, 3, 3, 0x40, 0];
        let _serial = crate::send::tests::serial();
        let get = || b"GET / HTTP/1.1\r\n\r\n".to_vec();
        // More than the buffers of both sockets hold.
        let large = vec![b'a'; 32 * 1024 * 1024];
        for (name, tls, says, payload) in [
            ("no answer", false, None, get()),
            ("no answer, and the request is not read", false, None, large),
            ("an answer without an end", false, Some(HEAD), get()),
            ("no TLS handshake", true, None, get()),
            ("a TLS handshake without an end", true, Some(RECORD), get()),
        ] {
            // Each in a thread of its own: one that is held fails the test and ends with it.
            let within = |what: &str, request: Box<dyn FnOnce() + Send>| {
                let (done, ended) = std::sync::mpsc::channel();
                std::thread::spawn(move || {
                    request();
                    let _ = done.send(());
                });
                let ended = ended.recv_timeout(Duration::from_secs(5));
                assert!(ended.is_ok(), "{what} was held: {name}");
            };
            let (port, hold) = stalling_server(says);
            let body = String::from_utf8(payload.clone()).unwrap();
            let raw = move || {
                let _ = send_raw_over_socket("127.0.0.1", port, &payload, tls, TIMEOUT);
            };
            within("a raw request", Box::new(raw));
            drop(hold);
            // The other transport has a limit for the whole exchange as well.
            let (port, hold) = stalling_server(says);
            let scheme = if tls { "https" } else { "http" };
            let spec = crate::RequestSpec {
                method: "POST".to_owned(),
                url: format!("{scheme}://127.0.0.1:{port}/"),
                body: Some(body),
                binary_body: None,
                ..Default::default()
            };
            let sent = move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(crate::send(&spec, TIMEOUT));
            };
            within("a request", Box::new(sent));
            drop(hold);
        }
    }

    /// The real answer comes behind it, in the same write or in a later one.
    #[test]
    fn an_interim_answer_is_not_the_answer() {
        const EARLY: &str = "HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n";
        const FOUND: &str = "HTTP/1.1 302 Found\r\nLocation: /in\r\nContent-Length: 2\r\n\r\nok";
        let go_on = "HTTP/1.1 100 Continue\r\n\r\n";
        for (first, second, interim) in [
            (EARLY.to_owned(), FOUND, 103),
            (format!("{EARLY}{FOUND}"), "", 103),
            (format!("{EARLY}{go_on}{}", &FOUND[..9]), &FOUND[9..], 100),
        ] {
            for head_only in [false, true] {
                let mut socket = first.as_bytes().chain(second.as_bytes());
                let reply = read_reply(&mut socket, head_only);
                assert_eq!(String::from_utf8_lossy(&reply.bytes), FOUND);
                assert_eq!((reply.interim, reply.closed), (Some(interim), false));
            }
        }
        // It is there, and the socket goes on with frames.
        let upgrade = "HTTP/1.1 101 Switching Protocols\r\n\r\nframe";
        let reply = read_reply(&mut upgrade.as_bytes(), false);
        assert_eq!((&*reply.bytes, reply.interim), (upgrade.as_bytes(), None));
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn an_interim_answer_alone_is_no_answer_and_raw_http_names_it() {
        let _serial = crate::send::tests::serial();
        let (port, held) = holding_server("HTTP/1.1 103 Early Hints\r\n\r\n");
        let args = json!({ "host": "127.0.0.1", "port": port, "timeoutMs": 300 });
        let context = ToolContext::for_tests();
        let (out, answers) = crate::with_answers(RawHttp.call(&context, args)).await;
        held.join().unwrap();
        assert!(out.is_error);
        let [rever_tools_api::utils::Content::Text { text }] = out.content.as_slice() else {
            panic!("{:?}", out.content);
        };
        assert!(text.contains("interim answer (HTTP 103)"), "{text}");
        assert_eq!((answers.asked, answers.silent), (1, 1));
    }

    #[test]
    fn does_not_wait_for_a_close_the_server_does_not_send() {
        use std::time::Instant;
        let _serial = crate::send::tests::serial();
        let timeout = Duration::from_millis(400);
        let upgrade = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n";
        let (port, held) = holding_server(upgrade);
        let started = Instant::now();
        let reply = send_raw_until_headers(
            "127.0.0.1",
            port,
            b"GET /ws HTTP/1.1\r\n\r\n",
            false,
            timeout,
        )
        .unwrap();
        held.join().unwrap();
        assert_eq!(reply, upgrade.as_bytes());
        assert!(
            started.elapsed() < timeout,
            "the head arrived but the read went on"
        );

        // A body of the length the head names ends the read too.
        let full = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let (port, held) = holding_server(full);
        let started = Instant::now();
        let reply =
            send_raw_over_socket("127.0.0.1", port, b"GET / HTTP/1.1\r\n\r\n", false, timeout)
                .unwrap();
        held.join().unwrap();
        assert_eq!(reply, full.as_bytes());
        assert!(
            started.elapsed() < timeout,
            "the body was complete but the read went on"
        );

        // With no length to go by the reply ends at the close, here the timeout.
        let unlengthed = "HTTP/1.1 200 OK\r\n\r\nok";
        let (port, held) = holding_server(unlengthed);
        let started = Instant::now();
        let reply =
            send_raw_over_socket("127.0.0.1", port, b"GET / HTTP/1.1\r\n\r\n", false, timeout)
                .unwrap();
        held.join().unwrap();
        assert_eq!(reply, unlengthed.as_bytes());
        assert!(started.elapsed() >= timeout);
    }
}
