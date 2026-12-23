//! The server side of a WebSocket (RFC 6455) on std: the handshake and text frames.

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha1::{Digest, Sha1};

use crate::http::{Request, Response};

/// The pause between two beats of a connection that hears nothing.
const BEAT: Duration = Duration::from_millis(500);

/// The most one frame may hold.
const MAX_FRAME: usize = 64 * 1024;

/// The answer that opens a WebSocket. A call without the upgrade headers gets a 426.
pub fn handshake(request: &Request) -> Response {
    let asks = request
        .header("upgrade")
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"));
    let Some(key) = request.header("sec-websocket-key").filter(|_| asks) else {
        return Response::json(426, &serde_json::json!({ "error": "upgrade_required" }));
    };
    let digest = Sha1::digest(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11"));
    Response::empty(101).header("sec-websocket-accept", &STANDARD.encode(digest))
}

/// Talks on an open socket until one side goes away. `say` gets each text that came in
/// and `None` on every beat. It gives the texts to send.
pub fn talk(stream: &mut TcpStream, mut say: impl FnMut(Option<&str>) -> Vec<String>) {
    let _ = stream.set_read_timeout(Some(BEAT));
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let sent = match read(&mut buffer) {
            Frame::Text(text) => say(Some(&text)),
            Frame::Ping(body) => {
                if frame(stream, 0x8a, &body).is_err() {
                    return;
                }
                continue;
            }
            Frame::Other => continue,
            Frame::Close => {
                let _ = frame(stream, 0x88, &[]);
                return;
            }
            Frame::More => match stream.read(&mut chunk) {
                Ok(0) => return,
                Ok(count) => {
                    buffer.extend_from_slice(&chunk[..count]);
                    continue;
                }
                Err(error)
                    if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
                {
                    say(None)
                }
                Err(_) => return,
            },
        };
        for text in sent {
            if frame(stream, 0x81, text.as_bytes()).is_err() {
                return;
            }
        }
    }
}

enum Frame {
    Text(String),
    Ping(Vec<u8>),
    Close,
    /// A pong or a frame this server does not read.
    Other,
    /// The bytes so far hold no whole frame.
    More,
}

/// Takes the first whole frame out of the bytes read so far.
// shortcut: a message in several frames is not read. No page of a copy sends one.
fn read(buffer: &mut Vec<u8>) -> Frame {
    let (Some(first), Some(second)) = (buffer.first().copied(), buffer.get(1).copied()) else {
        return Frame::More;
    };
    let (extra, length) = match second & 0x7f {
        126 => match buffer.get(2..4) {
            Some(bytes) => (2, usize::from(u16::from_be_bytes([bytes[0], bytes[1]]))),
            None => return Frame::More,
        },
        // A frame over 64 KB or one without a mask is no frame of a browser.
        127 => return Frame::Close,
        length => (0, usize::from(length)),
    };
    if second & 0x80 == 0 || length > MAX_FRAME {
        return Frame::Close;
    }
    let start = 2 + extra + 4;
    let Some(body) = buffer.get(start..start + length) else {
        return Frame::More;
    };
    let mask = &buffer[start - 4..start];
    let body: Vec<u8> = body
        .iter()
        .zip(mask.iter().cycle())
        .map(|(byte, mask)| byte ^ mask)
        .collect();
    buffer.drain(..start + length);
    match first & 0x0f {
        1 => Frame::Text(String::from_utf8_lossy(&body).into_owned()),
        8 => Frame::Close,
        9 => Frame::Ping(body),
        _ => Frame::Other,
    }
}

/// Sends one whole frame. `first` is its first byte: the end mark and the kind.
fn frame(stream: &mut TcpStream, first: u8, body: &[u8]) -> std::io::Result<()> {
    let mut bytes = vec![first];
    match u16::try_from(body.len()) {
        Ok(length) if length < 126 => bytes.push(length as u8),
        Ok(length) => {
            bytes.push(126);
            bytes.extend_from_slice(&length.to_be_bytes());
        }
        Err(_) => {
            bytes.push(127);
            bytes.extend_from_slice(&(body.len() as u64).to_be_bytes());
        }
    }
    bytes.extend_from_slice(body);
    stream.write_all(&bytes)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// A frame as a browser sends it: masked.
    fn masked(first: u8, body: &[u8]) -> Vec<u8> {
        let mask = [7u8, 11, 13, 17];
        let mut bytes = vec![first, 0x80 | body.len() as u8];
        bytes.extend_from_slice(&mask);
        bytes.extend(body.iter().zip(mask.iter().cycle()).map(|(b, m)| b ^ m));
        bytes
    }

    #[test]
    fn the_handshake_answers_the_key_of_the_rfc() {
        let raw = b"GET /ws HTTP/1.1\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        let request = crate::http::parse(raw).expect("a request");
        let response = handshake(&request);
        assert_eq!(response.status, 101);
        assert_eq!(
            response.headers,
            [(
                "sec-websocket-accept",
                "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=".to_owned()
            )]
        );
        let plain = crate::http::parse(b"GET /ws HTTP/1.1\r\n\r\n").expect("a request");
        assert_eq!(handshake(&plain).status, 426);
    }

    #[test]
    fn a_talk_answers_each_text_and_ends_with_the_close_frame() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
        let address = listener.local_addr().expect("the address");
        let mut client = TcpStream::connect(address).expect("the client side");
        let mut server = listener.accept().expect("the server side").0;
        let mut sent = masked(0x81, b"hi");
        sent.extend(masked(0x89, b"p"));
        sent.extend(masked(0x88, b""));
        client.write_all(&sent).expect("three frames");
        talk(&mut server, |text| {
            text.map(|text| format!("{text} there"))
                .into_iter()
                .collect()
        });
        drop(server);
        let mut got = Vec::new();
        client.read_to_end(&mut got).expect("the answers");
        assert_eq!(got, b"\x81\x08hi there\x8a\x01p\x88\x00");
    }
}
