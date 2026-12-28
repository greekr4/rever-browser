//! The transport of both runners: [`send_verified_same_origin`], the send path
//! that checks the server certificate and talks to the bundle's own origin only.

use rever_tools_http::{
    NoAnswer, replay_spec, send_verified_passing, send_verified_same_origin, send_verified_sign_in,
};

use crate::call::{BoxFuture, Reply, Request, TIMEOUT, Transport};

/// Sends through [`send_verified_same_origin`] and gives the call core [`TIMEOUT`]
/// for it. A redirect to another scheme, host or port comes back as its 3xx answer:
/// no sign-in body, header or cookie goes there, and none of its cookies is kept. The call
/// that signs in goes through [`send_verified_sign_in`], for the cookies of its own answer.
/// The redirects of a check have to pass its rule too.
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
            let outcome = match request.rule.clone() {
                Some(rule) => {
                    send_verified_passing(&spec, TIMEOUT, move |to| rule.follows(to)).await
                }
                None if request.signs_in => send_verified_sign_in(&spec, TIMEOUT).await,
                None => send_verified_same_origin(&spec, TIMEOUT).await,
            };
            // One pair per header, so a server that sets two cookies has two.
            let set_cookies = outcome
                .headers
                .iter()
                .filter(|(name, _)| name == "set-cookie")
                .map(|(_, value)| value.clone())
                .collect();
            let led_to = match outcome.redirect() {
                Some(location) => Some(location.to_owned()),
                None => Some(outcome.url).filter(|url| !url.is_empty() && *url != request.url),
            };
            // The text of the client does not say what went wrong.
            let error = outcome.error.map(|error| match outcome.no_answer {
                Some(why) if outcome.unsent => said(why).to_owned(),
                Some(why) => format!("{error}: {}", said(why)),
                None => error,
            });
            Reply {
                status: outcome.status,
                body: outcome.body,
                error,
                set_cookies,
                cut: outcome.cut,
                lossy: outcome.lossy,
                led_to,
                unsent: outcome.unsent,
            }
        })
    }
}

fn said(why: NoAnswer) -> &'static str {
    match why {
        NoAnswer::NoHost => "the host was not found",
        NoAnswer::Refused => "the connection was refused",
        NoAnswer::TimedOut => "it took too long",
        NoAnswer::Certificate => "the certificate of the site is not valid",
        NoAnswer::Redirects => "it kept redirecting",
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use rstest::rstest;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::call::{Credentials, Runner};
    use crate::test_support::{bundle, flags};

    /// Answers one connection after another with the next of `answers`, each once
    /// the whole request is in, and keeps every request it got.
    fn serve(
        listener: TcpListener,
        answers: Vec<impl Into<Vec<u8>> + Send + 'static>,
    ) -> Arc<Mutex<Vec<String>>> {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&requests);
        tokio::spawn(async move {
            for answer in answers {
                let (mut socket, _) = listener.accept().await.expect("a client");
                let mut received = Vec::new();
                let mut buffer = [0u8; 4096];
                loop {
                    let text = String::from_utf8_lossy(&received).to_lowercase();
                    if let Some(end) = text.find("\r\n\r\n") {
                        let length = text
                            .lines()
                            .find_map(|line| line.strip_prefix("content-length:"))
                            .and_then(|length| length.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if received.len() >= end + 4 + length {
                            break;
                        }
                    }
                    let read = socket.read(&mut buffer).await.expect("reads");
                    if read == 0 {
                        break;
                    }
                    received.extend_from_slice(&buffer[..read]);
                }
                kept.lock()
                    .expect("not poisoned")
                    .push(String::from_utf8_lossy(&received).into_owned());
                socket.write_all(&answer.into()).await.expect("answers");
            }
        });
        requests
    }

    async fn listener() -> (TcpListener, u16) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
        let port = listener.local_addr().expect("address").port();
        (listener, port)
    }

    fn redirect(status: u16, location: &str) -> String {
        format!(
            "HTTP/1.1 {status} Moved\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    }

    const DONE: &str = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone";

    #[rstest]
    #[case::a_302_to_another_port(302, "127.0.0.1")]
    #[case::a_307_to_another_port(307, "127.0.0.1")]
    #[case::a_302_to_another_host(302, "localhost")]
    #[case::a_307_to_another_host(307, "localhost")]
    #[tokio::test]
    async fn a_redirect_off_the_origin_comes_back_and_nothing_goes_there(
        #[case] status: u16,
        #[case] host: &str,
    ) {
        let (site, port) = listener().await;
        let (other, other_port) = listener().await;
        serve(
            site,
            vec![redirect(
                status,
                &format!("http://{host}:{other_port}/take"),
            )],
        );
        let reached = serve(other, vec![DONE.to_owned()]);

        let reply = Verified
            .send(&request(format!("http://127.0.0.1:{port}/api/login")))
            .await;

        assert_eq!((reply.status, reply.error.as_deref()), (status, None));
        assert_eq!(
            reply.led_to,
            Some(format!("http://{host}:{other_port}/take"))
        );
        assert!(
            reached.lock().expect("not poisoned").is_empty(),
            "the other server got {:?}",
            reached.lock().expect("not poisoned")
        );
    }

    #[tokio::test]
    async fn a_redirect_within_the_origin_is_followed_and_named() {
        let (site, port) = listener().await;
        let requests = serve(site, vec![redirect(307, "/api/next"), DONE.to_owned()]);

        let reply = Verified
            .send(&request(format!("http://127.0.0.1:{port}/api/login")))
            .await;

        assert_eq!((reply.status, reply.body.as_str()), (200, "done"));
        assert_eq!(
            reply.led_to,
            Some(format!("http://127.0.0.1:{port}/api/next"))
        );
        let requests = requests.lock().expect("not poisoned");
        assert_eq!(requests.len(), 2);
        assert!(
            requests[1].starts_with("POST /api/next "),
            "{}",
            requests[1]
        );
    }

    #[tokio::test]
    async fn an_address_with_odd_characters_is_no_redirect() {
        let (site, port) = listener().await;
        serve(site, vec![DONE.to_owned()]);
        let mut bundle = bundle();
        bundle.base_url = format!("http://127.0.0.1:{port}");
        let runner = Runner::new(bundle, Credentials::None, Arc::new(Verified));
        let given = flags(&[("id0", "it's a^b|c\u{e9}"), ("sig", "it's a^b|c\u{e9}")]);

        let answer = runner.call(&runner.bundle().endpoints[0], &given).await;

        assert_eq!(answer.expect("answers").led_to, None);
    }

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
            signs_in: false,
            rule: None,
        }
    }

    #[tokio::test]
    async fn the_answer_to_a_sign_in_is_the_one_with_its_cookie() {
        let (site, port) = listener().await;
        let to_page = "HTTP/1.1 303 See Other\r\nLocation: /home\r\nSet-Cookie: sid=abc; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let requests = serve(site, vec![redirect(308, "/login/"), to_page.to_owned()]);

        let reply = Verified
            .send(&Request {
                signs_in: true,
                ..request(format!("http://127.0.0.1:{port}/login"))
            })
            .await;

        assert_eq!((reply.status, reply.error), (303, None));
        assert_eq!(reply.set_cookies, ["sid=abc; Path=/"]);
        let requests = requests.lock().expect("not poisoned");
        assert_eq!(requests.len(), 2);
        assert!(requests[1].starts_with("POST /login/ "), "{}", requests[1]);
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
        assert_eq!((reply.led_to, reply.cut), (None, false));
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
    async fn a_server_that_is_not_there_gets_nothing_and_that_is_said() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let url = format!("http://{}/x", listener.local_addr().expect("address"));
        drop(listener);

        let reply = Verified.send(&request(url)).await;

        assert_eq!((reply.status, reply.body.as_str()), (0, ""));
        assert_eq!(
            (reply.error.as_deref(), reply.unsent),
            (Some("the connection was refused"), true)
        );
    }

    #[tokio::test]
    async fn a_body_that_is_no_text_says_so() {
        let (site, port) = listener().await;
        let image = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n\x89PNG";
        serve(site, vec![image.to_vec(), DONE.into()]);
        let mut lossy = Vec::new();
        for _ in 0..2 {
            let request = request(format!("http://127.0.0.1:{port}/api/image"));
            lossy.push(Verified.send(&request).await.lossy);
        }
        assert_eq!(lossy, [true, false]);
    }

    #[tokio::test]
    async fn a_body_that_is_longer_than_what_is_read_says_so() {
        let (site, port) = listener().await;
        let long = "x".repeat(600 * 1024);
        let answer = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{long}",
            long.len()
        );
        serve(site, vec![answer]);

        let reply = Verified
            .send(&request(format!("http://127.0.0.1:{port}/api/all")))
            .await;

        assert!(
            reply.cut && reply.body.len() < long.len(),
            "{}",
            reply.body.len()
        );
    }
}
