//! Active injection / fuzzing probes: send crafted variants of a captured
//! request and report what the server did.
//!
//! Every probe sends through [`rever_tools_http::send`], so the
//! capture-not-send fence and the session scope are enforced in one place — a
//! probe never opens its own socket.

use rever_tools_api::tool::{Tool, ToolRegistry};
use serde_json::{Value, json};
use unanswered::Honest;

/// How the scan reads that a check fired, and that the site did not answer it.
pub use unanswered::{fired, is_unanswered, unanswered_in};

/// The fields of a JSON body the parameter probes can fill, by the name they take.
pub use common::{field_name, json_fields, json_pointer};

/// The narrow GraphQL-endpoint matcher, so the scan attaches `graphql_probe`
/// only to real GraphQL endpoints.
pub use graphql::is_graphql_endpoint;

/// The narrow attach matcher for `race_probe`, used by the scan engine to wire
/// the probe only to single-use state-changing endpoints.
pub use race::is_race_sensitive;

/// The narrow attach matcher for `file_upload_probe`: a multipart/form-data
/// POST/PUT/PATCH that carries a file part. Used by the scan engine so the probe
/// attaches only to real file uploads.
pub use file_upload::is_multipart_file_upload;

/// The narrow attach matcher for `csrf_probe`: a state-changing, form-style
/// request that carries cookies, used by the scan engine to wire the probe only
/// to the classic CSRF shape (and not to JSON APIs, which are CSRF-resistant).
pub use csrf::is_csrf_candidate;

/// The narrow attach matcher for `xxe_probe`: whether an endpoint accepts XML,
/// used by the scan engine to wire the probe only to XML / SOAP endpoints.
pub use xxe::is_xml_endpoint;

/// The narrow attach matcher for `websocket_probe`: a captured WebSocket
/// handshake (a `ws://` / `wss://` endpoint). The scan wires the probe only to
/// these.
pub use websocket::is_websocket_handshake;

/// The narrow attach matcher for `http_smuggling_probe`: an endpoint fronted by
/// a proxy / CDN chain (offline signals in the captured response headers). The
/// scan engine attaches the probe only there.
pub use http_smuggling::is_smuggling_candidate;

mod answers;
mod args;
mod cache_poison;
mod cmd;
mod common;
mod cors;
mod crlf;
mod csrf;
mod db_error;
#[cfg(test)]
mod evidence;
mod file_upload;
mod foreign;
mod graphql;
mod host_header;
mod http_smuggling;
mod idor;
mod jwt;
#[cfg(test)]
mod listening;
mod nosqli;
mod oauth;
mod open_redirect;
mod path;
mod path_write;
mod payload;
mod pickle;
mod race;
mod refused_path;
mod shown_where;
mod sqli;
mod ssrf;
mod ssti;
mod unanswered;
mod websocket;
mod xxe;

/// Where the tools go that [`register`] names: each one is [`Honest`].
struct Checks<'a>(&'a mut ToolRegistry);

impl Checks<'_> {
    fn register(&mut self, check: impl Tool + 'static) {
        self.0.register(Honest(check));
    }
}

/// Registers the tools in catalog order.
pub fn register(registry: &mut ToolRegistry) {
    let mut registry = Checks(registry);
    registry.register(crlf::CrlfTest);
    registry.register(sqli::SqliProbe);
    registry.register(nosqli::NosqliProbe);
    registry.register(ssti::SstiProbe);
    registry.register(cmd::CmdProbe);
    registry.register(payload::PayloadProbe);
    registry.register(path::PathProbe);
    registry.register(path::LfiProbe);
    registry.register(path_write::PathWriteProbe);
    registry.register(file_upload::FileUploadProbe);
    registry.register(pickle::PickleGadget);
    registry.register(race::RaceProbe);
    registry.register(host_header::HostHeaderProbe);
    registry.register(http_smuggling::HttpSmugglingProbe);
    registry.register(idor::NoauthProbe);
    registry.register(idor::RedteamAltSessionSet);
    registry.register(idor::IdorProbe);
    registry.register(cors::CorsProbe);
    registry.register(csrf::CsrfProbe);
    registry.register(jwt::JwtProbe);
    registry.register(graphql::GraphqlProbe);
    registry.register(oauth::OauthProbe);
    registry.register(open_redirect::OpenRedirectProbe);
    registry.register(cache_poison::CachePoisonProbe);
    registry.register(xxe::XxeProbe);
    registry.register(websocket::WebsocketProbe);
    registry.register(ssrf::SsrfProbe);
    registry.register(refused_path::RefusedPathProbe);
    registry.register(shown_where::ShownWhere);
}

/// The narrow attach matcher for `cache_poison_probe`: the scan wires it only to
/// cacheable GET responses, or ones that already reflect an unkeyed header.
pub use cache_poison::is_cache_poison_candidate;

/// Whether a request is an OAuth2 / OIDC endpoint, so the scan attaches
/// `oauth_probe` to it and only it. Narrow by design (see [`oauth`]).
pub use oauth::is_oauth_endpoint;

/// SSRF matcher helpers the scan uses to attach `ssrf_probe` narrowly: a
/// URL-bearing parameter name whose value is a server-fetched URL (see [`ssrf`]).
pub use ssrf::{is_ssrf_param, looks_like_url_value, ssrf_url_params};

/// The JSON Schema the TypeScript SDK derives from a zod shape.
pub(crate) fn schema(properties: Value, required: &[&str]) -> Value {
    let mut schema = json!({
        "$schema": "http://json-schema.org/draft-07/schema#",
        "type": "object",
        "properties": properties,
    });
    if !required.is_empty() {
        schema["required"] = json!(required);
    }
    schema
}

/// `JSON.stringify(value, null, 2)`.
pub(crate) fn pretty(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::TcpStream;
    use std::sync::{Arc, Mutex};

    use rever_core::traffic::{RequestPatch, TrafficStore};
    use rever_tools_api::tool::{NoBrowser, ToolContext, ToolRegistry};
    use serde_json::{Value, json};

    use super::listening::Listening;

    /// One request as the server read it: its target and its body.
    fn read_request(socket: &mut TcpStream) -> Option<(String, String)> {
        let mut raw = Vec::new();
        let mut piece = [0u8; 4096];
        loop {
            let text = String::from_utf8_lossy(&raw).into_owned();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = head
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if body.len() >= length {
                    let target = head.split(' ').nth(1)?.to_owned();
                    return Some((target, body.to_owned()));
                }
            }
            match socket.read(&mut piece) {
                Ok(0) | Err(_) => return None,
                Ok(read) => raw.extend_from_slice(&piece[..read]),
            }
        }
    }

    /// What `tool` sent for `param` of a captured `POST` with this query, body and type.
    async fn sent(
        tool: &str,
        query: &str,
        content_type: &str,
        body: &str,
        param: &str,
    ) -> Vec<(String, String)> {
        let seen: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
        let log = seen.clone();
        let site = Listening::new(move |mut socket| {
            if let Some(request) = read_request(&mut socket) {
                log.lock().unwrap().push(request);
            }
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        });
        let mut store = TrafficStore::default();
        let headers = [("Content-Type".to_owned(), content_type.to_owned())];
        let request = RequestPatch {
            request_id: "r".to_owned(),
            url: Some(format!("http://127.0.0.1:{}/search{query}", site.port)),
            method: Some("POST".to_owned()),
            request_headers: Some(headers.into_iter().collect()),
            request_post_data: Some(body.to_owned()),
            ..Default::default()
        };
        store.upsert(request, 1);
        let ctx = ToolContext::new(
            Arc::new(Mutex::new(store)),
            Arc::new(NoBrowser),
            std::env::temp_dir(),
        );
        let mut registry = ToolRegistry::default();
        super::register(&mut registry);
        let args = json!({ "requestId": "r", "param": param });
        let result = registry.find(tool).unwrap().call(&ctx, args).await;
        assert!(!result.is_error, "{tool}: {:?}", result.content);
        let seen = seen.lock().unwrap().clone();
        assert!(!seen.is_empty(), "{tool} sent nothing");
        seen
    }

    #[tokio::test]
    async fn only_a_probe_that_sends_the_captured_body_refuses_one_that_was_not_kept_whole() {
        let mut store = TrafficStore::default();
        let none = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiJ9.";
        // Each with its type and what is left of its body.
        for (id, url, content_type, kept) in [
            ("call", "https://a.test/graphql", "application/json", None),
            ("socket", "wss://a.test/live", "text/plain", None),
            ("soap", "https://a.test/soap", "application/soap+xml", None),
            ("start", "https://a.test/a", "text/plain", Some("a,b,c")),
            ("xml", "https://a.test/b", "text/plain", Some("<?xml ")),
        ] {
            let headers = [
                ("Authorization".to_owned(), format!("Bearer {none}")),
                ("Content-Type".to_owned(), content_type.to_owned()),
            ];
            store.upsert(
                RequestPatch {
                    request_id: id.to_owned(),
                    url: Some(url.to_owned()),
                    method: Some("POST".to_owned()),
                    request_headers: Some(headers.into_iter().collect()),
                    request_post_data: kept.map(str::to_owned),
                    request_post_data_truncated: Some(true),
                    ..RequestPatch::default()
                },
                1,
            );
        }
        let ctx = ToolContext::new(
            Arc::new(Mutex::new(store)),
            Arc::new(NoBrowser),
            std::env::temp_dir(),
        );
        let mut registry = ToolRegistry::default();
        super::register(&mut registry);
        // Each with whether it answers. Nothing is sent to the site in any of these.
        for (tool, args, answers) in [
            ("graphql_probe", json!({ "activeConfirm": false }), true),
            // What is left has to say whether the body is XML: its type or its start.
            ("xxe_probe", json!({ "active": false }), false),
            (
                "xxe_probe",
                json!({ "requestId": "soap", "active": false }),
                true,
            ),
            (
                "xxe_probe",
                json!({ "requestId": "start", "active": false }),
                true,
            ),
            (
                "xxe_probe",
                json!({ "requestId": "xml", "active": false }),
                true,
            ),
            ("http_smuggling_probe", json!({ "active": false }), true),
            (
                "websocket_probe",
                json!({ "requestId": "socket", "activeConfirm": false }),
                true,
            ),
            ("cors_probe", json!({ "activeConfirm": false }), true),
            ("cache_poison_probe", json!({ "active": false }), true),
            ("jwt_probe", json!({}), true),
            // The body may have had the token.
            ("jwt_probe", json!({ "location": "body" }), false),
            ("csrf_probe", json!({ "activeConfirm": false }), false),
            ("cors_probe", json!({}), false),
            ("cache_poison_probe", json!({}), false),
            ("sqli_probe", json!({ "param": "q" }), false),
        ] {
            let mut args = args;
            if args.get("requestId").is_none() {
                args["requestId"] = "call".into();
            }
            let result = registry.find(tool).unwrap().call(&ctx, args.clone()).await;
            let text = format!("{:?}", result.content);
            assert_eq!(!result.is_error, answers, "{tool} {args}: {text}");
            assert_eq!(text.contains("was not kept whole"), !answers, "{tool}");
        }
    }

    const FIELD_PROBES: [&str; 6] = [
        "payload_probe",
        "crlf_test",
        "ssti_probe",
        "sqli_probe",
        "nosqli_probe",
        "cmd_probe",
    ];

    /// The bodies `tool` sent, each checked to leave the query and the other fields as
    /// they were captured, with the value at `slot` taken out.
    async fn values_at(
        tool: &str,
        query: &str,
        content_type: &str,
        body: &str,
        (param, slot): (&str, &str),
    ) -> Vec<Value> {
        let mut captured: Value = serde_json::from_str(body).unwrap();
        let before = captured.pointer_mut(slot).unwrap().take();
        let mut values = Vec::new();
        for (target, sent) in sent(tool, query, content_type, body, param).await {
            assert_eq!(target, format!("/search{query}"), "{tool}");
            let mut sent: Value = serde_json::from_str(&sent)
                .unwrap_or_else(|error| panic!("{tool} broke the JSON ({error}): {sent}"));
            let value = sent.pointer_mut(slot).unwrap().take();
            assert_eq!(sent, captured, "{tool} changed another field");
            assert_ne!(value, before, "{tool}");
            values.push(value);
        }
        values
    }

    #[tokio::test]
    async fn a_field_of_a_json_body_carries_the_value_in_the_body() {
        // `seq=` ends in `q=`: a probe that looked for that text put its value for `q`
        // in the address, and the body went out as it was captured.
        let body = r#"{"q":"shoes","page":1}"#;
        for tool in FIELD_PROBES {
            let values = values_at(tool, "?seq=7", "application/json", body, ("q", "/q")).await;
            assert!(!values.is_empty(), "{tool}");
        }
    }

    #[tokio::test]
    async fn a_field_inside_an_object_is_probed_alone() {
        let body = r#"{"filter":{"q":"shoes","lang":"en"},"page":1}"#;
        for tool in FIELD_PROBES {
            let slot = ("/filter/q", "/filter/q");
            let values = values_at(tool, "", "application/json", body, slot).await;
            assert!(!values.is_empty(), "{tool}");
        }
    }

    #[tokio::test]
    async fn a_json_body_stays_json_whatever_type_it_was_sent_as() {
        let body = r#"{"q":"shoes","page":1}"#;
        for tool in FIELD_PROBES {
            for content_type in ["application/vnd.api+json", "text/plain;charset=UTF-8"] {
                let values = values_at(tool, "", content_type, body, ("q", "/q")).await;
                assert!(!values.is_empty(), "{tool}");
            }
        }
    }
}
