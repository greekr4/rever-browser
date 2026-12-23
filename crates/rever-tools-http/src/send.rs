//! The single send path every probe funnels through, so the capture-not-send
//! safety net lives in one place. Mirrors the engine's `intercept::on_load`
//! fence rule: out-of-scope URLs are refused, and while the fence is active a
//! state-changing request is recorded instead of sent.

use std::cell::Cell;
use std::time::{Duration, Instant};

use rever_scope::fence::{
    HELD_BACK, fence_reason, held_before, is_fence_active, is_lab_host, is_loopback_host,
    record_fence_block,
};
use rever_scope::ip_guard;
use rever_scope::scope::scope_block_for_url;

use crate::request_spec::RequestSpec;

thread_local! {
    /// Requests this thread has put on the wire through [`send`] and the raw
    /// socket. A probe runs on one thread, so a caller that reads it before and
    /// after a probe knows how many requests that probe made.
    static SENT: Cell<u64> = const { Cell::new(0) };
}

/// Requests this thread has sent through [`send`] and [`send_raw_over_socket`].
pub fn sent_on_this_thread() -> u64 {
    SENT.with(Cell::get)
}

/// Counts one request as it leaves. Only the two transports call this.
pub(crate) fn count_send() {
    SENT.with(|sent| sent.set(sent.get() + 1));
}

/// Returned body is capped so a huge response can't blow up probe memory; the
/// probes only read status, headers, and a bounded slice of the body.
const MAX_BODY_BYTES: usize = 512 * 1024;

/// The outcome of one send. A request that never went out (scope refusal, fence
/// block, transport error) has `status` 0 (or 204 for a fence block) and says
/// why in `error`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SendOutcome {
    pub status: u16,
    /// Lowercased header names → values, as the TypeScript keyed them.
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub elapsed_ms: u64,
    pub error: Option<String>,
}

/// The start of the error of a reply whose body broke off after its status came.
const BODY_BROKE_OFF: &str = "sent, but the response body could not be read";

impl SendOutcome {
    /// The server answered with a status, even if the body broke off later. A refused,
    /// held (the fence's 204) or failed send did not.
    pub fn answered(&self) -> bool {
        self.status != 0
            && self
                .error
                .as_deref()
                .is_none_or(|error| error.starts_with(BODY_BROKE_OFF))
    }

    fn refused(error: String) -> Self {
        SendOutcome {
            error: Some(error),
            ..SendOutcome::default()
        }
    }

    /// Case-insensitive header lookup.
    pub fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(n, _)| *n == lower)
            .map(|(_, v)| v.as_str())
    }
}

/// Send one spec. Out of scope → refused; fence active and the request mutates
/// state → recorded and returned as 204, not sent. Every probe must go through
/// here so none can open its own socket and leak past the safety net.
pub async fn send(spec: &RequestSpec, timeout: Duration) -> SendOutcome {
    send_gated(spec, timeout, false, Redirects::Any).await
}

/// [`send`] for a request a person sends by hand to any site: the same scope and
/// fence gates, and the server certificate is checked. A self-signed host fails
/// with a TLS error.
pub async fn send_verified(spec: &RequestSpec, timeout: Duration) -> SendOutcome {
    send_gated(spec, timeout, true, Redirects::Any).await
}

/// [`send_verified`] that follows a redirect only to the scheme, host and port of
/// `spec.url`. A redirect anywhere else comes back as its 3xx answer, so neither
/// the body nor a header of the request goes there.
pub async fn send_verified_same_origin(spec: &RequestSpec, timeout: Duration) -> SendOutcome {
    send_gated(spec, timeout, true, Redirects::SameOrigin).await
}

/// The most redirects one send follows.
const MAX_REDIRECTS: usize = 20;

/// Which redirects a send follows.
#[derive(Clone, Copy)]
enum Redirects {
    /// Up to [`MAX_REDIRECTS`], to any host.
    Any,
    /// Up to [`MAX_REDIRECTS`], to the origin of the first URL only.
    SameOrigin,
}

impl Redirects {
    /// A redirect to a call the scan held back is not followed: a 307 or 308 repeats the
    /// method and the body there ([`held_before`]).
    fn policy(self, method: &str) -> reqwest::redirect::Policy {
        let (policy, method) = (self.reach(), method.to_owned());
        reqwest::redirect::Policy::custom(move |attempt| {
            if held_before(&method, attempt.url().as_str()) {
                attempt.stop()
            } else {
                policy.redirect(attempt)
            }
        })
    }

    fn reach(self) -> reqwest::redirect::Policy {
        match self {
            Self::Any => reqwest::redirect::Policy::limited(MAX_REDIRECTS),
            Self::SameOrigin => reqwest::redirect::Policy::custom(|attempt| {
                let first = attempt.previous().first().map(reqwest::Url::origin);
                if attempt.previous().len() >= MAX_REDIRECTS {
                    attempt.error("too many redirects")
                } else if first == Some(attempt.url().origin()) {
                    attempt.follow()
                } else {
                    attempt.stop()
                }
            }),
        }
    }
}

async fn send_gated(
    spec: &RequestSpec,
    timeout: Duration,
    verify_tls: bool,
    redirects: Redirects,
) -> SendOutcome {
    if let Some(block) = scope_block_for_url(Some(&spec.url)) {
        return SendOutcome::refused(block);
    }
    if is_fence_active()
        && let Some(reason) = fence_reason(&spec.method, &spec.url)
    {
        record_fence_block(&spec.method, &spec.url, reason);
        return SendOutcome {
            status: 204,
            error: Some(format!(
                "fence active: {reason:?} request recorded, not sent (capture-not-send). Mark the host a lab target to let it through."
            )),
            ..SendOutcome::default()
        };
    }
    // No 204 here: a probe would read it as an answer of the server.
    if held_before(&spec.method, &spec.url) {
        return SendOutcome::refused(HELD_BACK.to_owned());
    }
    // IP-level backstop, mirroring the page-load path in rever's intercept:
    // a scoped host that resolves only to forbidden addresses (DNS rebinding
    // into internal ranges or cloud metadata) must not be sent to either.
    // Loopback and lab hosts are exempt by name in fence_reason already.
    if is_fence_active()
        && !is_loopback_host(&spec.url)
        && !is_lab_host(&spec.url)
        && let Some(reason) = ip_guard::block_reason(&spec.url)
    {
        record_fence_block(&spec.method, &spec.url, reason);
        return SendOutcome {
            status: 204,
            error: Some(format!(
                "fence active: {reason:?} request recorded, not sent (host resolves only to forbidden addresses)"
            )),
            ..SendOutcome::default()
        };
    }
    send_unfenced(spec, timeout, verify_tls, redirects).await
}

/// The transport, with no scope/fence check — keep this private so the gate
/// above is the only entry point.
async fn send_unfenced(
    spec: &RequestSpec,
    timeout: Duration,
    verify_tls: bool,
    redirects: Redirects,
) -> SendOutcome {
    let started = Instant::now();
    let method = match reqwest::Method::from_bytes(spec.method.as_bytes()) {
        Ok(method) => method,
        Err(_) => return SendOutcome::refused(format!("invalid method: {}", spec.method)),
    };

    let mut header_map = reqwest::header::HeaderMap::new();
    for (name, value) in &spec.headers {
        // Skip a header reqwest can't represent rather than failing the whole
        // send — a probe tolerates a dropped header, not a dead request.
        if let (Ok(name), Ok(value)) = (
            reqwest::header::HeaderName::from_bytes(name.as_bytes()),
            reqwest::header::HeaderValue::from_str(value),
        ) {
            header_map.insert(name, value);
        }
    }

    // A client per send on purpose: a probe runs on a runtime of its own, and a
    // connection pooled across probes would outlive the runtime that drives it
    // (its next send then ends with an incomplete message).
    // A probe's targets are scoped / owned (loopback, lab, or an authorized host),
    // where self-signed certs are the norm — same rationale as raw_http's
    // AcceptAnyCert. A hand-sent request goes to any site, so it verifies.
    let client = match reqwest::Client::builder()
        .danger_accept_invalid_certs(!verify_tls)
        .redirect(redirects.policy(&spec.method))
        .timeout(timeout)
        .build()
    {
        Ok(client) => client,
        Err(error) => return SendOutcome::refused(error.to_string()),
    };

    let mut request = client.request(method, &spec.url).headers(header_map);
    if let Some(body) = &spec.body {
        request = request.body(body.clone());
    }

    count_send();
    let response = match request.send().await {
        Ok(response) => response,
        Err(error) => {
            return SendOutcome {
                elapsed_ms: elapsed_ms(started),
                error: Some(error.to_string()),
                ..SendOutcome::default()
            };
        }
    };

    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| {
            // Latin-1, as fetch keys header bytes.
            let value: String = value.as_bytes().iter().map(|&b| char::from(b)).collect();
            (name.as_str().to_ascii_lowercase(), value)
        })
        .collect();
    // The request left: a body that breaks off keeps its status but says why.
    let (body, error) = match response.bytes().await {
        Ok(bytes) => {
            let slice = &bytes[..bytes.len().min(MAX_BODY_BYTES)];
            (String::from_utf8_lossy(slice).into_owned(), None)
        }
        Err(error) => (String::new(), Some(format!("{BODY_BROKE_OFF}: {error}"))),
    };

    SendOutcome {
        status,
        headers,
        body,
        elapsed_ms: elapsed_ms(started),
        error,
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request_spec::RequestSpec;
    use std::sync::{Mutex, MutexGuard, PoisonError};

    fn spec(url: &str, method: &str) -> RequestSpec {
        RequestSpec {
            url: url.to_owned(),
            method: method.to_owned(),
            ..RequestSpec::default()
        }
    }

    /// Scope and fence are process-wide; cargo runs tests in parallel, so the
    /// ones touching that global state run one at a time and start clean.
    fn serial() -> MutexGuard<'static, ()> {
        static SERIAL: Mutex<()> = Mutex::new(());
        let guard = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        rever_scope::scope::clear_scope();
        while rever_scope::fence::is_fence_active() {
            rever_scope::fence::release_fence();
        }
        guard
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn refuses_out_of_scope_url_without_sending() {
        let _serial = serial();
        rever_scope::scope::set_scope(&["allowed.test"]);
        let out = send(&spec("https://evil.test/x", "GET"), Duration::from_secs(1)).await;
        assert_eq!(out.status, 0);
        assert!(out.error.as_deref().unwrap_or("").contains("Out of scope"));
        assert!(!out.answered());
        rever_scope::scope::clear_scope();
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn active_fence_records_mutating_request_as_204_without_sending() {
        let _serial = serial();
        rever_scope::fence::acquire_fence();
        // A non-loopback POST is a mutation the fence must hold.
        let out = send(
            &spec("https://api.example.com/x", "POST"),
            Duration::from_secs(1),
        )
        .await;
        rever_scope::fence::release_fence();
        assert_eq!(out.status, 204);
        assert!(
            out.error
                .as_deref()
                .unwrap_or("")
                .contains("recorded, not sent")
        );
        assert!(
            rever_scope::fence::get_fence_blocks()
                .iter()
                .any(|b| b.url == "https://api.example.com/x")
        );
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn a_call_the_strict_fence_held_is_refused_after_its_release() {
        use rever_scope::fence::{FenceReason, forget_held, record_fence_block};
        let _serial = serial();
        let order = "https://api.example.com/orders/7";
        rever_scope::fence::acquire_strict_fence();
        record_fence_block("POST", order, FenceReason::Mutation);
        rever_scope::fence::release_strict_fence();
        let out = send(&spec(order, "POST"), Duration::from_secs(1)).await;
        forget_held();
        assert_eq!(out.status, 0);
        assert!(out.error.as_deref().unwrap_or("").starts_with("not sent"));
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn a_redirect_to_a_held_call_is_not_followed() {
        use rever_scope::fence::{FenceReason, forget_held, record_fence_block};
        let _serial = serial();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let site = format!("http://{}", listener.local_addr().unwrap());
        let held = format!("{site}/api/orders/7/cancel");
        let location = held.clone();
        // One connection only: a second one would hang and fail the send.
        let answered = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = [0u8; 2048];
            let _ = std::io::Read::read(&mut socket, &mut request).unwrap();
            let answer = format!(
                "HTTP/1.1 308 Permanent Redirect\r\nLocation: {location}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
            );
            std::io::Write::write_all(&mut socket, answer.as_bytes()).unwrap();
        });
        rever_scope::fence::acquire_strict_fence();
        record_fence_block("POST", &held, FenceReason::Mutation);
        rever_scope::fence::release_strict_fence();
        let out = send(
            &spec(&format!("{site}/old/cancel"), "POST"),
            Duration::from_secs(5),
        )
        .await;
        forget_held();
        answered.join().unwrap();
        assert_eq!((out.status, out.error), (308, None));
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn counts_only_the_requests_that_reached_the_wire() {
        let _serial = serial();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let answered = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = [0u8; 2048];
            let read = std::io::Read::read(&mut socket, &mut request).unwrap();
            assert!(request[..read].starts_with(b"GET /count HTTP/1.1"));
            std::io::Write::write_all(
                &mut socket,
                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
            )
            .unwrap();
        });
        let before = sent_on_this_thread();
        let out = send(
            &spec(&format!("http://127.0.0.1:{port}/count"), "GET"),
            Duration::from_secs(5),
        )
        .await;
        answered.join().unwrap();
        assert_eq!((out.status, sent_on_this_thread()), (204, before + 1));

        // A request the scope refused never left, so it is not counted.
        rever_scope::scope::set_scope(&["allowed.test"]);
        let out = send(&spec("https://evil.test/x", "GET"), Duration::from_secs(1)).await;
        rever_scope::scope::clear_scope();
        assert_eq!((out.status, sent_on_this_thread()), (0, before + 1));
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn a_body_that_breaks_off_is_an_error_and_not_an_empty_answer() {
        let _serial = serial();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let answered = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = [0u8; 2048];
            let _ = std::io::Read::read(&mut socket, &mut request).unwrap();
            std::io::Write::write_all(
                &mut socket,
                b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort",
            )
            .unwrap();
        });
        let out = send(
            &spec(&format!("http://127.0.0.1:{port}/cut"), "GET"),
            Duration::from_secs(5),
        )
        .await;
        answered.join().unwrap();
        assert_eq!(out.status, 200);
        assert!(
            out.error.as_deref().unwrap_or("").contains("response body"),
            "{:?}",
            out.error
        );
        assert!(out.answered());
    }

    /// A throwaway self-signed certificate for 127.0.0.1 and its key, DER in
    /// base64. It signs nothing outside this test.
    const TEST_CERT: &str = "MIIBfTCCASKgAwIBAgIUOCgOTw70H5wRk4mmb9ZjCCpkH2IwCgYIKoZIzj0EAwIwFTETMBEGA1UEAwwKcmV2ZXItdGVzdDAgFw0yNjEyMDkwMjE4NDdaGA8yMTI2MTExNTAyMTg0N1owFTETMBEGA1UEAwwKcmV2ZXItdGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABMdPrFvr/wA8QOQIcTc4SDCh6NN+Oi/upY7PMif0fFxXhTpnPkEyRi9W5CWS9ErrXMNyoS5Y0rPsXHYcFjuxxyKjTjBMMB0GA1UdDgQWBBR22IB4yQP5bH7p4PL8rGogAFrF1TAPBgNVHRMBAf8EBTADAQH/MBoGA1UdEQQTMBGHBH8AAAGCCWxvY2FsaG9zdDAKBggqhkjOPQQDAgNJADBGAiEA9IX4GgMgt0otCe0fSP+4dP16dXBH94TWma3eGiBaZLQCIQCELBXgkfcZ5wElHqSQEDXFRRlbMTo00oJ/hkTHjL3FLw==";
    const TEST_KEY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg1ztLTQyZnDiUmSxTIojj7VOSziJ7VwN7dEfICEDs+iyhRANCAATHT6xb6/8APEDkCHE3OEgwoejTfjov7qWOzzIn9HxcV4U6Zz5BMkYvVuQlkvRK61zDcqEuWNKz7Fx2HBY7scci";

    /// An HTTPS server on loopback with the self-signed certificate. It answers
    /// 200 to every connection whose handshake completes.
    async fn self_signed_server() -> u16 {
        use base64::Engine as _;
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let der = |text: &str| {
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .unwrap()
        };
        let key = rustls_pki_types::PrivatePkcs8KeyDer::from(der(TEST_KEY));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![der(TEST_CERT).into()], key.into())
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                // A client that rejects the certificate ends the handshake.
                let Ok(mut tls) = acceptor.accept(socket).await else {
                    continue;
                };
                let mut request = [0u8; 2048];
                let _ = tls.read(&mut request).await;
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
                let _ = tls.shutdown().await;
            }
        });
        port
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn verified_send_refuses_self_signed_certificate_that_probe_send_accepts() {
        let _serial = serial();
        let port = self_signed_server().await;
        let request = spec(&format!("https://127.0.0.1:{port}/x"), "GET");

        let verified = send_verified(&request, Duration::from_secs(5)).await;
        assert_eq!(verified.status, 0);
        assert!(verified.error.is_some());

        let probe = send(&request, Duration::from_secs(5)).await;
        assert_eq!((probe.status, probe.body.as_str()), (200, "ok"));
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn verified_send_keeps_the_fence() {
        let _serial = serial();
        rever_scope::fence::acquire_fence();
        let out = send_verified(
            &spec("https://api.example.com/x", "DELETE"),
            Duration::from_secs(1),
        )
        .await;
        rever_scope::fence::release_fence();
        assert_eq!(out.status, 204);
        assert!(
            out.error
                .as_deref()
                .unwrap_or("")
                .contains("recorded, not sent")
        );
        // A held request is a 204 that never left: it is not an answer.
        assert!(!out.answered());
    }

    #[tokio::test]
    #[expect(
        clippy::await_holding_lock,
        reason = "the guard keeps tests off the process-wide scope; a test runtime has one thread, so nothing else waits on it"
    )]
    async fn hand_sent_request_carries_session_headers_and_needs_no_cors_reply() {
        let _serial = serial();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = [0u8; 4096];
            let read = std::io::Read::read(&mut socket, &mut request).unwrap();
            // No Access-Control-Allow-* header: a page on another origin could not
            // read this reply through `fetch`.
            std::io::Write::write_all(
                &mut socket,
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            )
            .unwrap();
            String::from_utf8_lossy(&request[..read]).to_lowercase()
        });
        let typed = [
            ("Host", "captured.example"),
            ("Cookie", "sid=abc"),
            ("Authorization", "Bearer t0ken"),
            ("Origin", "https://app.example.com"),
            ("Referer", "https://app.example.com/page"),
            ("sec-fetch-mode", "cors"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()));
        let request = crate::request_spec::replay_spec(
            format!("http://127.0.0.1:{port}/api/items"),
            "post",
            typed,
            Some("{\"a\":1}".to_owned()),
        );
        let out = send_verified(&request, Duration::from_secs(5)).await;
        let received = server.join().unwrap();
        assert_eq!((out.status, out.body.as_str()), (200, "ok"));
        for line in [
            "post /api/items http/1.1",
            "cookie: sid=abc",
            "authorization: bearer t0ken",
            "origin: https://app.example.com",
            "referer: https://app.example.com/page",
            "sec-fetch-mode: cors",
            &format!("host: 127.0.0.1:{port}"),
        ] {
            assert!(received.contains(line), "{line} is missing in:\n{received}");
        }
        assert!(!received.contains("captured.example"), "{received}");
    }

    #[test]
    fn header_lookup_ignores_case() {
        let out = SendOutcome {
            headers: vec![("x-injected".to_owned(), "1".to_owned())],
            ..SendOutcome::default()
        };
        assert_eq!(out.header("X-Injected"), Some("1"));
        assert_eq!(out.header("missing"), None);
    }
}
