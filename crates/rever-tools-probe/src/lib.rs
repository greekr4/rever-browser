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

/// The narrow attach matcher for `http_smuggling_probe`: an endpoint fronted by
/// a proxy / CDN chain (offline signals in the captured response headers). The
/// scan engine attaches the probe only there.
pub use http_smuggling::is_smuggling_candidate;

mod args;
mod cmd;
mod common;
mod cors;
mod crlf;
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
mod ssti;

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
    registry.register(pickle::PickleGadget);
    registry.register(race::RaceProbe);
    registry.register(host_header::HostHeaderProbe);
    registry.register(http_smuggling::HttpSmugglingProbe);
    registry.register(idor::NoauthProbe);
    registry.register(idor::RedteamAltSessionSet);
    registry.register(idor::IdorProbe);
    registry.register(cors::CorsProbe);
    registry.register(jwt::JwtProbe);
    registry.register(graphql::GraphqlProbe);
    registry.register(oauth::OauthProbe);
    registry.register(open_redirect::OpenRedirectProbe);
}

/// Whether a request is an OAuth2 / OIDC endpoint, so the scan attaches
/// `oauth_probe` to it and only it. Narrow by design (see [`oauth`]).
pub use oauth::is_oauth_endpoint;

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
