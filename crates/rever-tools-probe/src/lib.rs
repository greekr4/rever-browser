//! Active injection / fuzzing probes: send crafted variants of a captured
//! request and report what the server did. Ported from `src/main/mcp/tools/
//! *_probe.ts` and `crlf.ts`.
//!
//! Every probe sends through [`rever_tools_http::send`], so the
//! capture-not-send fence and the session scope are enforced in one place — a
//! probe never opens its own socket.

use rever_tools_api::tool::ToolRegistry;
use serde_json::{Value, json};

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

mod args;
mod cache_poison;
mod cmd;
mod common;
mod cors;
mod crlf;
mod csrf;
mod file_upload;
mod graphql;
mod host_header;
mod http_smuggling;
mod idor;
mod jwt;
mod nosqli;
mod oauth;
mod open_redirect;
mod path;
mod path_write;
mod payload;
mod pickle;
mod race;
mod sqli;
mod ssrf;
mod ssti;
mod websocket;
mod xxe;

/// Registers every tool of this crate, in the order `buildMcpServer` does.
pub fn register(registry: &mut ToolRegistry) {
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

/// The JSON Schema the MCP SDK derives from a zod shape.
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
