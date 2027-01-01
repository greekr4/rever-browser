//! Outbound request primitives for tools: `raw_http` (send a raw HTTP/1.1
//! request over a socket) and, later, `grpc_call`. Both are transport, not
//! payloads: `raw_http` is gated to loopback / lab hosts by the fence.

use rever_tools_api::tool::ToolRegistry;
use serde_json::{Value, json};

pub mod fuzz;
pub mod grpc_call;
pub mod raw_http;
pub mod repeater;
pub mod request_spec;
pub mod send;
pub mod site_wait;

pub use fuzz::send_all;
pub use raw_http::{
    RawResponse, build_raw_request, parse_raw_response, raw_request_of, send_raw_over_socket,
    send_raw_until_headers,
};
pub use repeater::page_sends_header;
pub use request_spec::{
    Mods, RequestSpec, build_request_spec, build_spec_ignoring_body, client_owned, replay_spec,
    restore_marker,
};
pub use send::{
    Answers, NoAnswer, SILENCE, STOPPED, SendOutcome, count_answer_of_page, send, send_aside,
    send_fenced, send_once, send_verified, send_verified_passing, send_verified_same_origin,
    send_verified_sign_in, sent_on_this_thread, stop_on, take_held, unanswered_on_this_thread,
    unless_stopped, with_answers,
};
pub use site_wait::{measured, pause_on, tell, turned_away, wait_for_site};

/// Registers the tools in catalog order.
pub fn register(registry: &mut ToolRegistry) {
    raw_http::register(registry);
    grpc_call::register(registry);
    registry.register(fuzz::IntruderRun);
    registry.register(fuzz::BurstSend);
    registry.register(repeater::RepeaterSend);
}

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
