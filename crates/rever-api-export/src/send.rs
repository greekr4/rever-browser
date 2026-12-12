//! The transport of both runners: [`send_verified`], the one send path that
//! checks the server certificate.

use rever_tools_http::{replay_spec, send_verified};

use crate::call::{BoxFuture, Reply, Request, TIMEOUT, Transport};

/// Sends through [`send_verified`] and gives the call core [`TIMEOUT`] for it.
pub struct Verified;

impl Transport for Verified {
    fn send<'a>(&'a self, request: &'a Request) -> BoxFuture<'a, Reply> {
        Box::pin(async move {
            let spec = replay_spec(
                request.url.clone(),
                &request.method,
                request.headers.clone(),
                request.body.clone(),
            );
            let outcome = send_verified(&spec, TIMEOUT).await;
            // One pair per header, so a server that sets two cookies has two.
            let set_cookies = outcome
                .headers
                .iter()
                .filter(|(name, _)| name == "set-cookie")
                .map(|(_, value)| value.clone())
                .collect();
            Reply {
                status: outcome.status,
                body: outcome.body,
                error: outcome.error,
                set_cookies,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    fn request(url: String) -> Request {
        Request {
            url,
            method: "POST".to_owned(),
            headers: vec![
                ("content-type".to_owned(), "application/json".to_owned()),
                ("cookie".to_owned(), "sid=abc".to_owned()),
                ("host".to_owned(), "another.example".to_owned()),
            ],
            body: Some(r#"{"a":1}"#.to_owned()),
        }
    }

    #[tokio::test]
    async fn a_request_reaches_a_loopback_server_and_its_answer_comes_back() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("binds");
        let url = format!(
            "http://{}/api/items",
            listener.local_addr().expect("address")
        );
        let body = r#"{"a":1}"#;
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("a client");
            let mut received = Vec::new();
            let mut buffer = [0u8; 2048];
            while !received.ends_with(body.as_bytes()) {
                let read = socket.read(&mut buffer).await.expect("reads");
                if read == 0 {
                    break;
                }
                received.extend_from_slice(&buffer[..read]);
            }
            socket
                .write_all(
                    b"HTTP/1.1 201 Created\r\nContent-Length: 7\r\nSet-Cookie: sid=abc; Path=/\r\nSet-Cookie: theme=; Max-Age=0\r\nConnection: close\r\n\r\n{\"a\":1}",
                )
                .await
                .expect("answers");
            String::from_utf8_lossy(&received).to_lowercase()
        });

        let reply = Verified.send(&request(url)).await;

        assert_eq!(
            (reply.status, reply.body.as_str(), reply.error.as_deref()),
            (201, "{\"a\":1}", None)
        );
        let received = server.await.expect("the server ends");
        for line in [
            "post /api/items http/1.1",
            "content-type: application/json",
            "cookie: sid=abc",
            r#"{"a":1}"#,
        ] {
            assert!(received.contains(line), "{line} is missing in:\n{received}");
        }
        // The client writes the Host header itself.
        assert!(!received.contains("another.example"), "{received}");
        // Every cookie the server set comes back, one per `Set-Cookie` header.
        assert_eq!(reply.set_cookies, ["sid=abc; Path=/", "theme=; Max-Age=0"]);
    }

    #[tokio::test]
    async fn a_server_that_is_not_there_answers_with_an_error_and_no_status() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let url = format!("http://{}/x", listener.local_addr().expect("address"));
        drop(listener);

        let reply = Verified.send(&request(url)).await;

        assert_eq!((reply.status, reply.body.as_str()), (0, ""));
        assert!(reply.error.is_some(), "{reply:?}");
    }
}
