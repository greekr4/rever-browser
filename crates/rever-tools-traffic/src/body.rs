//! `fetch_body`.

use std::time::Duration;

use base64::Engine as _;
use reqwest::header::{CONTENT_LENGTH, HeaderMap, HeaderName, HeaderValue};
use rever_core::traffic::Headers;
use rever_scope::ip_guard;
use rever_scope::own_send::{Outgoing, admit};
use rever_scope::scope::{limit_block, rule_block};
use rever_tools_api::caller::is_scans;
use rever_tools_api::tool::{ToolContext, ToolDef};
use rever_tools_api::utils::{ToolResult, ok};
use serde_json::json;
use url::Url;

use crate::args::{Args, schema};
use crate::store;

const MAX_BYTES: usize = 8 * 1024 * 1024;

// Headers that must not be forwarded on a re-fetch (the HTTP client sets its
// own, and some break the request). The TypeScript pattern,
// /^(host|content-length|connection|accept-encoding|:.*)/i, has no end anchor:
// it drops every name that merely starts with one of these.
fn is_dropped_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    [
        "host",
        "content-length",
        "connection",
        "accept-encoding",
        ":",
    ]
    .iter()
    .any(|prefix| name.starts_with(prefix))
}

fn looks_binary(buf: &[u8]) -> bool {
    buf.iter().take(1024).any(|byte| *byte == 0)
}

// /^https?:/i
fn is_http_url(url: &str) -> bool {
    let starts_with = |scheme: &str| {
        url.get(..scheme.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(scheme))
    };
    starts_with("http:") || starts_with("https:")
}

tool!(
    FetchBody,
    ToolDef::new(
        "fetch_body",
        "Force-retrieve the response body for a captured request whose body was skipped (image, video, audio and font bodies are not kept) or dropped (served from cache / a service worker). Tries the body the engine still holds first, then re-fetches the URL reusing the original request headers (so auth/cookies still apply) and the original body. Binary bodies are returned base64. Use when you decided after the fact that you need a body list_requests/get_request does not have.",
        schema(
            json!({
                "requestId": { "type": "string", "description": "requestId from list_requests" }
            }),
            &["requestId"],
        ),
    ),
    |ctx, args| fetch_body(ctx, &args).await
);

async fn fetch_body(ctx: &ToolContext, args: &Args<'_>) -> Result<ToolResult, String> {
    let request_id = args.required_str("requestId")?;
    let (url, method, headers, sent) = {
        let store = store(ctx);
        let Some(entry) = store.get(request_id) else {
            return Err(format!("unknown requestId: {request_id}"));
        };
        if entry
            .response_body
            .as_deref()
            .is_some_and(|b| !b.is_empty())
        {
            let already = json!({
                "source": "already-captured",
                "note": "This request already has a stored body — use get_request.",
                "requestId": request_id
            });
            return Ok(ok(already.to_string()));
        }
        // The answer to a request without its body, or with a part of it, is another one.
        entry.check_body_is_whole()?;
        (
            entry.url.clone(),
            entry.method.clone(),
            entry.request_headers.clone().unwrap_or_default(),
            entry.request_bytes().unwrap_or_default().into_owned(),
        )
    };

    // 1) The TypeScript first asks CDP for the live copy
    // (Network.getResponseBody). `Browser` has no call for the engine's own
    // copy of a body, so this goes on as the TypeScript does once that copy
    // has been evicted.

    // 2) Re-fetch the URL with the original request headers and the original body.
    if !is_http_url(&url) {
        return Err("no live CDP body and the URL is not http(s) — cannot re-fetch".to_owned());
    }
    let (status, buf, byte_length) = refetch(&url, &method, &headers, sent, SILENCE_LIMIT).await?;
    let truncated = byte_length > MAX_BYTES;
    let binary = looks_binary(&buf);
    let body = if binary {
        base64::engine::general_purpose::STANDARD.encode(&buf)
    } else {
        String::from_utf8_lossy(&buf).into_owned()
    };
    let out = json!({
        "source": "re-fetch",
        "status": status,
        "base64": binary,
        "truncated": truncated,
        "byteLength": byte_length,
        "url": url,
        "body": body
    });
    Ok(ok(out.to_string()))
}

/// The method as fetch() sends it, or the TypeError fetch() throws for it: GET
/// when there is none, and these six in upper case whatever case they were
/// stored in. Any other method goes out as it is ("patch" stays "patch").
fn fetch_method(method: &str) -> Result<reqwest::Method, String> {
    if method.is_empty() {
        return Ok(reqwest::Method::GET);
    }
    let is = |known: &&str| known.eq_ignore_ascii_case(method);
    if ["CONNECT", "TRACE", "TRACK"].iter().any(is) {
        return Err(format!("'{method}' HTTP method is unsupported."));
    }
    let sent = ["DELETE", "GET", "HEAD", "OPTIONS", "POST", "PUT"]
        .into_iter()
        .find(|known| is(known))
        .unwrap_or(method);
    reqwest::Method::from_bytes(sent.as_bytes())
        .map_err(|_| format!("'{method}' is not a valid HTTP method."))
}

/// A string as fetch() puts it on the wire, one byte per UTF-16 unit, or the
/// TypeError fetch() throws for a unit that does not fit in a byte. CDP reports
/// header bytes one per character, so this sends back the bytes the page sent;
/// encoding as UTF-8 would double-encode a non-ASCII cookie.
fn byte_string(text: &str) -> Result<Vec<u8>, String> {
    text.encode_utf16()
        .enumerate()
        .map(|(index, unit)| {
            u8::try_from(unit).map_err(|_| {
                format!(
                    "Cannot convert argument to a ByteString because the character at index \
                     {index} has a value of {unit} which is greater than 255."
                )
            })
        })
        .collect()
}

const HTTP_WHITESPACE: [char; 4] = ['\t', '\n', '\r', ' '];

/// The headers Node's fetch() sends for these captured ones: the captured
/// headers that may be forwarded, then the ones fetch() sets itself.
fn fetch_headers(captured: &Headers, method: &str, https: bool) -> Result<HeaderMap, String> {
    let mut headers = HeaderMap::new();
    for (name, value) in captured {
        if is_dropped_header(name) {
            continue;
        }
        let invalid = |what: &str, text: &str| {
            format!("Headers.append: \"{text}\" is an invalid header {what}.")
        };
        let header_name =
            HeaderName::from_bytes(&byte_string(name)?).map_err(|_| invalid("name", name))?;
        let value = value.trim_matches(HTTP_WHITESPACE);
        if value.contains(['\0', '\n', '\r']) {
            return Err(invalid("value", value));
        }
        // Any other control character passes Headers and fails in the client.
        let value =
            HeaderValue::from_bytes(&byte_string(value)?).map_err(|_| "fetch failed".to_owned())?;
        headers.append(header_name, value);
    }
    let has_range = headers.contains_key("range");
    let mut default = |name: &'static str, value: &'static str, replace: bool| {
        if replace || !headers.contains_key(name) {
            headers.insert(name, HeaderValue::from_static(value));
        }
    };
    default("accept", "*/*", false);
    default("accept-language", "*", false);
    default("user-agent", "node", false);
    default("sec-fetch-mode", "cors", true);
    default("connection", "keep-alive", true);
    // A captured accept-encoding is never forwarded: the client decodes what
    // it asks for here.
    let encodings = match (has_range, https) {
        (true, _) => "identity",
        (false, true) => "br, gzip, deflate",
        (false, false) => "gzip, deflate",
    };
    default("accept-encoding", encodings, true);
    if matches!(method, "POST" | "PUT" | "PATCH") {
        default("content-length", "0", true);
    }
    Ok(headers)
}

/// How long a server may send nothing. A long download that goes on is no hanging one.
const SILENCE_LIMIT: Duration = Duration::from_secs(30);

/// Status, the first `MAX_BYTES` of the body, and the body's full length. A
/// failure is worded as Node's fetch() words it, checked in the order fetch()
/// checks: header characters, the URL, the method, header syntax, the network. A server
/// that sends nothing for `silence`, before its answer or in the body, fails too.
async fn refetch(
    url: &str,
    method: &str,
    headers: &Headers,
    body: Vec<u8>,
    silence: Duration,
) -> Result<(u16, Vec<u8>, usize), String> {
    for (name, value) in headers {
        if !is_dropped_header(name) {
            byte_string(name)?;
            byte_string(value)?;
        }
    }
    let parsed = Url::parse(url).map_err(|_| format!("Failed to parse URL from {url}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some_and(|p| !p.is_empty()) {
        return Err(format!(
            "Request cannot be constructed from a URL that includes credentials: {url}"
        ));
    }
    if let Some(block) = rule_block(url) {
        return Err(block);
    }
    let method = fetch_method(method)?;
    let mut sent = fetch_headers(headers, method.as_str(), parsed.scheme() == "https")?;
    let has_body =
        !body.is_empty() && ![reqwest::Method::GET, reqwest::Method::HEAD].contains(&method);
    if has_body {
        // The client writes the length of what it sends.
        sent.remove(CONTENT_LENGTH);
    }
    // This repeats the request, a write too, and the request hook does not see it.
    let admitted = if is_scans() {
        let text = String::from_utf8_lossy(&body);
        let body = has_body.then_some(&*text);
        Some(admit(Outgoing::new(method.as_str(), url, headers, body))?)
    } else {
        None
    };
    // fetch() has two words for a network failure, and none for a silent server.
    let failed = |error: reqwest::Error, what: &str| {
        if error.is_timeout() {
            format!("the server sent nothing for {silence:?}")
        } else {
            what.to_owned()
        }
    };
    let judge = admitted.clone();
    let redirects = reqwest::redirect::Policy::custom(move |attempt| {
        let (status, next) = (attempt.status().as_u16(), attempt.url().as_str());
        let goes = match &judge {
            Some(judge) => judge.follows(status, next),
            // It gets once more what a page of the user got, so the hosts of the scope do
            // not count. Their rules for agents do.
            None => limit_block(next).is_none() && ip_guard::refusal("REDIRECT", next).is_none(),
        };
        if goes {
            // Node's fetch follows up to 20.
            reqwest::redirect::Policy::limited(20).redirect(attempt)
        } else {
            attempt.stop()
        }
    });
    let client = reqwest::Client::builder()
        .redirect(redirects)
        // Node's fetch ignores the proxy environment variables.
        .no_proxy()
        .read_timeout(silence)
        .build()
        .map_err(|error| failed(error, "fetch failed"))?;
    let mut request = client.request(method, parsed).headers(sent);
    if has_body {
        request = request.body(body);
    }
    let mut response = request
        .send()
        .await
        .map_err(|error| failed(error, "fetch failed"))?;
    let status = response.status().as_u16();
    if let Some(admitted) = &admitted {
        admitted.answered(status);
    }
    // The TypeScript buffers the whole body and then cuts it; reading in chunks
    // gives the same result without holding more than the cap.
    let mut buf = Vec::new();
    let mut byte_length = 0;
    // A body that breaks off or does not decode is "terminated" to fetch().
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| failed(error, "terminated"))?
    {
        byte_length += chunk.len();
        let room = MAX_BYTES.saturating_sub(buf.len()).min(chunk.len());
        buf.extend_from_slice(chunk.get(..room).unwrap_or_default());
    }
    Ok((status, buf, byte_length))
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;

    use rever_tools_api::tool::ToolContext;
    use serde_json::Value;

    use super::*;
    use crate::test_support::{call, call_json, put, request};

    /// Serves one HTTP response on a loopback port; returns the URL and a
    /// channel that yields the request head the client sent.
    fn serve_once(response: Vec<u8>) -> (String, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let (seen, head) = mpsc::channel();
        std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else {
                return;
            };
            let mut request = Vec::new();
            let mut chunk = [0; 1024];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                match socket.read(&mut chunk) {
                    Ok(n) if n > 0 => request.extend_from_slice(&chunk[..n]),
                    _ => break,
                }
            }
            let _ = seen.send(String::from_utf8_lossy(&request).to_lowercase());
            let _ = socket.write_all(&response);
        });
        (format!("http://127.0.0.1:{port}/data?x=1"), head)
    }

    /// Answers one request with `parts`, `pause` apart, and then keeps the connection open
    /// for as long as the sender lives, 10 s at most.
    fn serve_parts(parts: &[&'static str], pause: Duration) -> (String, mpsc::Sender<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("addr");
        let (open, over) = mpsc::channel::<()>();
        let parts = parts.to_vec();
        std::thread::spawn(move || {
            let Ok((mut socket, _)) = listener.accept() else {
                return;
            };
            let _ = socket.read(&mut [0; 4096]);
            for part in parts {
                let _ = socket.write_all(part.as_bytes());
                std::thread::sleep(pause);
            }
            let _ = over.recv_timeout(Duration::from_secs(10));
        });
        (format!("http://{address}/data"), open)
    }

    #[tokio::test]
    async fn a_body_ends_when_the_server_goes_silent_and_not_while_it_sends() {
        let silence = Duration::from_secs(1);
        let head = "HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n";
        for parts in [&[][..], &[head, "a"]] {
            let (url, open) = serve_parts(parts, Duration::ZERO);
            let answer = refetch(&url, "GET", &Headers::new(), Vec::new(), silence).await;
            drop(open);
            assert_eq!(
                answer,
                Err("the server sent nothing for 1s".to_owned()),
                "{parts:?}"
            );
        }
        // It takes longer than that in all and never pauses for so long.
        let parts = [head, "a", "b", "c", "d", "e"];
        let (url, _open) = serve_parts(&parts, Duration::from_millis(300));
        let answer = refetch(&url, "GET", &Headers::new(), Vec::new(), silence).await;
        assert_eq!(answer, Ok((200, b"abcde".to_vec(), 5)));
    }

    fn http_response(status: &str, body: &[u8]) -> Vec<u8> {
        let mut out = format!(
            "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn filters_headers_unsafe_to_resend_by_prefix() {
        for name in [
            "Host",
            "content-length",
            "Connection",
            "Accept-Encoding",
            ":authority",
            ":path",
        ] {
            assert!(is_dropped_header(name), "{name}");
        }
        // No end anchor in the TypeScript pattern: a longer name is dropped too.
        assert!(is_dropped_header("hostname-hint"));
        for name in [
            "cookie",
            "authorization",
            "x-host",
            "accept",
            "content-type",
        ] {
            assert!(!is_dropped_header(name), "{name}");
        }
    }

    #[test]
    fn treats_nul_in_first_1024_bytes_as_binary() {
        assert!(looks_binary(&[b'a', 0, b'b']));
        assert!(!looks_binary(b"plain text"));
        assert!(!looks_binary(&[]));
        let mut late = vec![b'a'; 1024];
        late.push(0);
        assert!(!looks_binary(&late));
        late[1023] = 0;
        assert!(looks_binary(&late));
    }

    #[test]
    fn uppercases_only_the_six_methods_fetch_normalizes() {
        // What `new Request(url, { method }).method` gives in node.
        for (stored, sent) in [
            ("", "GET"),
            ("GET", "GET"),
            ("get", "GET"),
            ("Post", "POST"),
            ("delete", "DELETE"),
            ("options", "OPTIONS"),
            ("head", "HEAD"),
            ("put", "PUT"),
            ("patch", "patch"),
            ("PATCH", "PATCH"),
            ("propfind", "propfind"),
        ] {
            let method = fetch_method(stored).expect(stored);
            assert_eq!(method.as_str(), sent, "{stored}");
        }
    }

    #[tokio::test]
    async fn methods_fetch_rejects_are_not_sent_and_return_same_error() {
        let ctx = ToolContext::for_tests();
        // Port 9 is never contacted: the method is refused first.
        for (id, method, error) in [
            ("1", "TRACE", "'TRACE' HTTP method is unsupported."),
            ("2", "connect", "'connect' HTTP method is unsupported."),
            ("3", "track", "'track' HTTP method is unsupported."),
            ("4", "a b", "'a b' is not a valid HTTP method."),
        ] {
            put(&ctx, request(id, "http://127.0.0.1:9/", method, "XHR"), 100);
            assert_eq!(
                call(&FetchBody, &ctx, json!({ "requestId": id })).await,
                Err(error.to_owned())
            );
        }
    }

    #[tokio::test]
    async fn a_red_team_scan_repeats_no_write_it_may_not_send() {
        use rever_scope::fence::{
            OwnSiteScan, clear_owned_hosts, judge_tools, set_own_site_scan, set_owned_hosts,
        };

        let ctx = ToolContext::for_tests();
        for (id, method) in [("1", "GET"), ("2", "POST"), ("3", "DELETE")] {
            let url = "https://own-site.invalid/notes/1";
            put(&ctx, request(id, url, method, "XHR"), 100);
        }
        set_owned_hosts(&["own-site.invalid"]);
        let mut answers = Vec::new();
        let yes = OwnSiteScan::Forms("https://own-site.invalid/".to_owned());
        for rule in [OwnSiteScan::Held, yes] {
            set_own_site_scan(Some(rule));
            judge_tools();
            for id in ["1", "2", "3"] {
                answers.push(call(&FetchBody, &ctx, json!({ "requestId": id })).await);
            }
        }
        // Where a redirect leads is judged too.
        let led = "HTTP/1.1 307 Temporary Redirect\r\nLocation: https://own-site.invalid/orders\r\n\
                   Content-Length: 0\r\nConnection: close\r\n\r\n";
        let (url, _asked) = serve_once(led.as_bytes().to_vec());
        put(&ctx, request("4", &url, "POST", "XHR"), 100);
        let led = call(&FetchBody, &ctx, json!({ "requestId": "4" })).await;
        assert!(led.unwrap().contains("\"status\":307"));
        // The delete of an outside agent is not the scan's.
        let outside = call(&FetchBody, &ctx, json!({ "requestId": "3" }));
        let outside = rever_tools_api::caller::as_external(outside).await;
        set_own_site_scan(None);
        clear_owned_hosts();
        assert_eq!(outside, Err("fetch failed".to_owned()));
        // No such host exists, so what goes out fails.
        let went: Vec<bool> = answers
            .iter()
            .map(|answer| answer.as_ref().unwrap_err() == "fetch failed")
            .collect();
        assert_eq!(went, [true, false, false, true, true, false], "{answers:?}");
    }

    /// The hosts of the scope do not count for a body the user's page got already. What they
    /// excluded does, whoever asks.
    #[tokio::test]
    async fn a_body_the_user_excluded_is_not_fetched_again() {
        let _scope = crate::test_support::SCOPE.lock().await;
        use rever_scope::scope_rules::{ScopeRules, clear_rules, set_rules};
        let ctx = ToolContext::for_tests();
        let (url, asked) = serve_once(http_response("200 OK", b"private"));
        let port = url
            .split(':')
            .nth(2)
            .and_then(|rest| rest.split('/').next())
            .unwrap();
        set_rules(ScopeRules {
            include: Vec::new(),
            exclude: vec![format!("localhost:{port}/data*")],
        });
        put(&ctx, request("kept", &url, "GET", "XHR"), 100);
        let args = json!({ "requestId": "kept" });
        let answer = rever_tools_api::caller::as_external(call(&FetchBody, &ctx, args)).await;
        clear_rules();
        assert!(answer.unwrap_err().contains("Out of scope"));
        assert!(asked.try_recv().is_err());
    }

    #[tokio::test]
    async fn only_a_scans_redirect_stops_at_the_scope_of_the_user() {
        let _scope = crate::test_support::SCOPE.lock().await;
        let ctx = ToolContext::for_tests();
        rever_scope::scope::set_scope(&["shop.test"]);
        let mut fetched = Vec::new();
        for id in ["scan", "user"] {
            let (picture, _asked) = serve_once(http_response("200 OK", b"picture"));
            let led = format!(
                "HTTP/1.1 302 Found\r\nLocation: {picture}\r\nContent-Length: 0\r\n\
                 Connection: close\r\n\r\n"
            );
            let (avatar, _asked) = serve_once(led.into_bytes());
            put(&ctx, request(id, &avatar, "GET", "XHR"), 100);
            let call = call_json(&FetchBody, &ctx, json!({ "requestId": id }));
            fetched.push(match id {
                "scan" => call.await,
                _ => rever_tools_api::caller::as_external(call).await,
            });
        }
        rever_scope::scope::clear_scope();
        let fetched = fetched.iter().map(|out| (&out["status"], &out["body"]));
        let fetched: Vec<_> = fetched.collect();
        assert_eq!(
            fetched,
            [(&json!(302), &json!("")), (&json!(200), &json!("picture"))]
        );
    }

    #[test]
    fn only_http_and_https_urls_can_be_refetched() {
        assert!(is_http_url("http://a.test/"));
        assert!(is_http_url("HTTPS://a.test/"));
        assert!(!is_http_url("ws://a.test/"));
        assert!(!is_http_url("data:text/plain,hi"));
        assert!(!is_http_url("httpx://a.test/"));
        assert!(!is_http_url(""));
        // A multi-byte head must not be cut inside a character.
        assert!(!is_http_url("한글://a"));
    }

    #[tokio::test]
    async fn unknown_request_and_invalid_args_are_errors() {
        let ctx = ToolContext::for_tests();
        assert_eq!(
            call(&FetchBody, &ctx, json!({ "requestId": "nope" })).await,
            Err("unknown requestId: nope".to_owned())
        );
        assert!(call(&FetchBody, &ctx, json!({})).await.is_err());
        assert!(
            call(&FetchBody, &ctx, json!({ "requestId": 7 }))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn says_to_use_get_request_when_body_already_stored() {
        let ctx = ToolContext::for_tests();
        let mut patch = request("1", "https://a.test/x", "GET", "XHR");
        patch.response_body = Some("hello".to_owned());
        put(&ctx, patch, 100);
        assert_eq!(
            call(&FetchBody, &ctx, json!({ "requestId": "1" }))
                .await
                .unwrap(),
            r#"{"source":"already-captured","note":"This request already has a stored body — use get_request.","requestId":"1"}"#
        );
    }

    #[tokio::test]
    async fn does_not_refetch_non_http_urls() {
        let ctx = ToolContext::for_tests();
        put(
            &ctx,
            request("1", "blob:https://a.test/1234", "GET", "Other"),
            100,
        );
        assert_eq!(
            call(&FetchBody, &ctx, json!({ "requestId": "1" })).await,
            Err("no live CDP body and the URL is not http(s) — cannot re-fetch".to_owned())
        );
    }

    #[tokio::test]
    async fn refetches_with_original_request_headers_and_returns_text_body() {
        let (url, head) = serve_once(http_response("200 OK", "안녕 body".as_bytes()));
        let ctx = ToolContext::for_tests();
        let mut patch = request("1", &url, "GET", "Image");
        patch.request_headers = Some(
            [
                ("Cookie", "sid=1"),
                ("X-Token", "abc"),
                ("Host", "evil.test"),
                ("Accept-Encoding", "br"),
                (":authority", "evil.test"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect(),
        );
        put(&ctx, patch, 100);

        let text = call(&FetchBody, &ctx, json!({ "requestId": "1" }))
            .await
            .unwrap();
        assert_eq!(
            text,
            format!(
                r#"{{"source":"re-fetch","status":200,"base64":false,"truncated":false,"byteLength":11,"url":"{url}","body":"안녕 body"}}"#
            )
        );
        let head = head.recv().expect("request head");
        assert!(head.starts_with("get /data?x=1 http/1.1\r\n"), "{head}");
        assert!(head.contains("cookie: sid=1\r\n"));
        assert!(head.contains("x-token: abc\r\n"));
        assert!(!head.contains("evil.test"));
        assert!(!head.contains("accept-encoding: br"));
    }

    #[tokio::test]
    async fn returns_binary_body_as_base64_keeping_original_method_and_status() {
        let (url, head) = serve_once(http_response("404 Not Found", &[0x89, b'P', 0, 0xff]));
        let ctx = ToolContext::for_tests();
        put(&ctx, request("1", &url, "POST", "Image"), 100);

        let out = call_json(&FetchBody, &ctx, json!({ "requestId": "1" })).await;
        assert_eq!(
            out,
            json!({
                "source": "re-fetch", "status": 404, "base64": true, "truncated": false,
                "byteLength": 4, "url": url, "body": "iVAA/w=="
            })
        );
        assert!(head.recv().expect("request head").starts_with("post /data"));
    }

    #[tokio::test]
    async fn reads_invalid_utf8_as_replacement_characters() {
        // A stray byte, cut-off sequences, a surrogate, an overlong form and an
        // out-of-range lead byte.
        let bytes = [
            b'a', 0xff, b'b', 0xe0, 0xa4, b'c', 0xf0, 0x9f, 0x98, b'd', 0xed, 0xa0, 0x80, b'e',
            0xc0, 0xaf, b'f', 0xf5, 0x80, b'g', 0xe2, 0x82,
        ];
        let (url, _head) = serve_once(http_response("200 OK", &bytes));
        let ctx = ToolContext::for_tests();
        put(&ctx, request("1", &url, "GET", "Font"), 100);
        let out = call_json(&FetchBody, &ctx, json!({ "requestId": "1" })).await;
        // What Buffer.from(bytes).toString('utf8') gives in node.
        let expected = "a\u{fffd}b\u{fffd}c\u{fffd}d\u{fffd}\u{fffd}\u{fffd}e\u{fffd}\u{fffd}f\u{fffd}\u{fffd}g\u{fffd}";
        assert_eq!(out["body"], Value::from(expected));
        assert_eq!(out["byteLength"], bytes.len());
    }

    #[tokio::test]
    async fn body_over_8mb_returns_only_prefix_and_reports_full_length() {
        let (url, _head) = serve_once(http_response("200 OK", &vec![b'a'; MAX_BYTES + 5]));
        let ctx = ToolContext::for_tests();
        put(&ctx, request("1", &url, "GET", "Media"), 100);
        let out = call_json(&FetchBody, &ctx, json!({ "requestId": "1" })).await;
        assert_eq!(out["truncated"], true);
        assert_eq!(out["byteLength"], MAX_BYTES + 5);
        assert_eq!(out["body"].as_str().map(str::len), Some(MAX_BYTES));
    }

    #[tokio::test]
    async fn connection_failure_is_an_error_result() {
        // Bind then drop: nothing listens on the port any more.
        let port = {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            listener.local_addr().expect("addr").port()
        };
        let ctx = ToolContext::for_tests();
        put(
            &ctx,
            request("1", &format!("http://127.0.0.1:{port}/"), "GET", "Image"),
            100,
        );
        // Node's fetch() says only this for any network failure.
        assert_eq!(
            call(&FetchBody, &ctx, json!({ "requestId": "1" })).await,
            Err("fetch failed".to_owned())
        );
    }

    fn captured(pairs: &[(&str, &str)]) -> Headers {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    /// Header lines as "name: value", sorted; a value is shown one char per byte.
    fn lines(headers: &HeaderMap) -> Vec<String> {
        let mut lines: Vec<String> = headers
            .iter()
            .map(|(name, value)| {
                let value: String = value.as_bytes().iter().map(|b| char::from(*b)).collect();
                format!("{name}: {value}")
            })
            .collect();
        lines.sort();
        lines
    }

    #[test]
    fn also_sends_the_headers_fetch_adds_itself() {
        // What a server receives from Node's fetch(url, { method, headers }).
        assert_eq!(
            lines(&fetch_headers(&Headers::new(), "GET", false).unwrap()),
            [
                "accept-encoding: gzip, deflate",
                "accept-language: *",
                "accept: */*",
                "connection: keep-alive",
                "sec-fetch-mode: cors",
                "user-agent: node"
            ]
        );
        let given = captured(&[
            ("User-Agent", "UA"),
            ("Accept-Language", "ko"),
            ("Accept", "text/html"),
            ("Sec-Fetch-Mode", "navigate"),
            ("Range", "bytes=0-5"),
        ]);
        assert_eq!(
            lines(&fetch_headers(&given, "POST", true).unwrap()),
            [
                // No compression is asked for with a Range.
                "accept-encoding: identity",
                "accept-language: ko",
                "accept: text/html",
                "connection: keep-alive",
                "content-length: 0",
                "range: bytes=0-5",
                // Always cors, whatever was captured.
                "sec-fetch-mode: cors",
                "user-agent: UA"
            ]
        );
        let encoding = |method: &str, https: bool| {
            let headers = fetch_headers(&Headers::new(), method, https).unwrap();
            let length = headers.contains_key("content-length");
            (
                headers["accept-encoding"].to_str().unwrap().to_owned(),
                length,
            )
        };
        assert_eq!(
            encoding("GET", true),
            ("br, gzip, deflate".to_owned(), false)
        );
        assert!(encoding("PUT", false).1);
        assert!(encoding("PATCH", false).1);
        // fetch() does not upper-case "patch", and sends no length for it.
        assert!(!encoding("patch", false).1);
        assert!(!encoding("DELETE", false).1);
    }

    #[test]
    fn header_values_send_one_byte_per_char_and_trim_whitespace() {
        let headers = fetch_headers(
            &captured(&[("X-Latin", "caf\u{e9}\u{ff}"), ("x-ws", "\t\n a\tb \r\n")]),
            "GET",
            false,
        )
        .unwrap();
        // 0xE9, not the two bytes of UTF-8.
        assert_eq!(headers["x-latin"].as_bytes(), b"caf\xe9\xff");
        assert_eq!(headers["x-ws"].as_bytes(), b"a\tb");
        assert_eq!(byte_string("a\u{ff}"), Ok(vec![b'a', 0xff]));
    }

    #[test]
    fn unsendable_headers_give_same_error_as_fetch() {
        let error = |name: &str, value: &str| {
            fetch_headers(&captured(&[(name, value)]), "GET", false).unwrap_err()
        };
        // The index and the value are those of the UTF-16 unit.
        assert_eq!(
            error("x-k", "ab😀"),
            "Cannot convert argument to a ByteString because the character at index 2 has a value of 55357 which is greater than 255."
        );
        assert_eq!(
            error("한", "v"),
            "Cannot convert argument to a ByteString because the character at index 0 has a value of 54620 which is greater than 255."
        );
        assert_eq!(
            error("bad name", "v"),
            "Headers.append: \"bad name\" is an invalid header name."
        );
        assert_eq!(
            error("", "v"),
            "Headers.append: \"\" is an invalid header name."
        );
        assert_eq!(
            error("x-k", " a\nb "),
            "Headers.append: \"a\nb\" is an invalid header value."
        );
        assert_eq!(
            error("x-k", "a\0b"),
            "Headers.append: \"a\0b\" is an invalid header value."
        );
        // Other control characters get past Headers and fail in the client.
        assert_eq!(error("x-k", "a\u{1}b"), "fetch failed");
        assert_eq!(error("x-k", "a\u{7f}b"), "fetch failed");
        // A header that is not forwarded is not checked.
        assert!(fetch_headers(&captured(&[("Hostess", "한"), (":x", "한")]), "GET", false).is_ok());
    }

    #[tokio::test]
    async fn errors_follow_the_order_fetch_checks_them() {
        let ctx = ToolContext::for_tests();
        let add = |id: &str, url: &str, method: &str, header: Option<(&str, &str)>| {
            let mut patch = request(id, url, method, "XHR");
            patch.request_headers = header.map(|pair| captured(&[pair]));
            put(&ctx, patch, 100);
        };
        // Header characters, then the URL, then the method, then header syntax.
        add("1", "http://a b/", "TRACE", Some(("x", "한")));
        add("2", "http://a b/", "TRACE", Some(("bad name", "x")));
        add("3", "http://u:p@127.0.0.1:9/", "TRACE", None);
        add("4", "http://127.0.0.1:9/", "TRACE", Some(("bad name", "x")));
        add("5", "http://127.0.0.1:9/", "GET", Some(("bad name", "x")));
        add("6", "http://127.0.0.1:99999/", "GET", None);
        for (id, error) in [
            (
                "1",
                "Cannot convert argument to a ByteString because the character at index 0 has a value of 54620 which is greater than 255.",
            ),
            ("2", "Failed to parse URL from http://a b/"),
            (
                "3",
                "Request cannot be constructed from a URL that includes credentials: http://u:p@127.0.0.1:9/",
            ),
            ("4", "'TRACE' HTTP method is unsupported."),
            (
                "5",
                "Headers.append: \"bad name\" is an invalid header name.",
            ),
            ("6", "Failed to parse URL from http://127.0.0.1:99999/"),
        ] {
            assert_eq!(
                call(&FetchBody, &ctx, json!({ "requestId": id })).await,
                Err(error.to_owned()),
                "{id}"
            );
        }
    }

    #[tokio::test]
    async fn a_request_is_fetched_again_with_its_body_or_not_at_all() {
        let ctx = ToolContext::for_tests();
        let (url, head) = serve_once(http_response("200 OK", b"found"));
        for (id, body, cut) in [("1", r#"{"q":"x"}"#, None), ("2", r#"{"q":"#, Some(true))] {
            let mut search = request(id, &url, "POST", "XHR");
            search.request_post_data = Some(body.to_owned());
            search.request_post_data_truncated = cut;
            put(&ctx, search, 100);
        }
        let out = call_json(&FetchBody, &ctx, json!({ "requestId": "1" })).await;
        assert_eq!(out["body"], "found");
        let head = head.recv().expect("request head");
        assert!(head.contains("content-length: 9\r\n"), "{head}");
        let refused = call(&FetchBody, &ctx, json!({ "requestId": "2" })).await;
        let refused = refused.unwrap_err();
        assert!(
            refused.contains("request 2 was not kept whole"),
            "{refused}"
        );
    }

    #[tokio::test]
    async fn decompresses_compressed_responses() {
        // gzip of "zipped body", sent whether or not it was asked for.
        let gzip = base64::engine::general_purpose::STANDARD
            .decode("H4sIAAAAAAAC/6vKLChITVFIyk+pBADAE813CwAAAA==")
            .expect("base64");
        let mut response = format!(
            "HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            gzip.len()
        )
        .into_bytes();
        response.extend_from_slice(&gzip);
        let (url, head) = serve_once(response);
        let ctx = ToolContext::for_tests();
        put(&ctx, request("1", &url, "GET", "Stylesheet"), 100);
        let out = call_json(&FetchBody, &ctx, json!({ "requestId": "1" })).await;
        assert_eq!(out["body"], "zipped body");
        assert_eq!(out["base64"], false);
        assert_eq!(out["byteLength"], 11);
        let head = head.recv().expect("request head");
        assert!(
            head.contains("accept-encoding: gzip, deflate\r\n"),
            "{head}"
        );
        assert!(head.contains("user-agent: node\r\n"), "{head}");
    }

    #[tokio::test]
    async fn body_cut_off_midway_is_terminated_error() {
        let (url, _head) = serve_once(
            b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\nconnection: close\r\n\r\n0123456789"
                .to_vec(),
        );
        let ctx = ToolContext::for_tests();
        put(&ctx, request("1", &url, "GET", "Image"), 100);
        assert_eq!(
            call(&FetchBody, &ctx, json!({ "requestId": "1" })).await,
            Err("terminated".to_owned())
        );
    }
}
