//! `list_websockets`, `get_ws_frames`,
//! `ws_capture_enable`, `ws_capture_list` and `ws_send`.
//!
//! The TypeScript tools call into `src/main/ws-capture.ts`. The part of it that
//! works through a constructor wrapper (install it, send by capture id) is
//! here, over `Browser::add_init_script` and `Browser::evaluate`. The part that
//! reads live sockets out of the page heap (Runtime.queryObjects) has no
//! `Browser` counterpart: a socket that was open before the wrapper is known from
//! its next message on.

use std::borrow::Cow;
use std::sync::Mutex;
use std::time::Duration;

use rever_core::secret_scan::{mask_binary_body, mask_body_secrets};
use rever_core::traffic::ListFilter;
use rever_scope::scope::{get_scope, limit_block, socket_block};
use rever_scope::scope_rules::{ScopeRules, get_rules};
use rever_tools_api::tool::{ToolContext, ToolDef};
use rever_tools_api::utils::{Content, ToolResult, ok};
use serde_json::{Value, json};
use tokio::time::Instant;

use crate::args::{Args, MAX_SAFE_INTEGER, limit_prop, no_input, prop, schema};
use crate::js::{utf16_len, utf16_prefix};
use crate::{held, lock, ok_pretty, store};

const MAX_PAYLOAD_BYTES: usize = 1024;

tool!(
    ListWebsockets,
    ToolDef::new(
        "list_websockets",
        "List captured WebSocket connections.",
        schema(
            json!({
                "host": prop("string", "Substring host filter"),
                "limit": limit_prop("Max items (default 50)", 200)
            }),
            &[],
        ),
    ),
    |ctx, args| list_websockets(ctx, &args)
);

fn list_websockets(ctx: &ToolContext, args: &Args) -> Result<ToolResult, String> {
    let filter = ListFilter {
        host: args.str("host")?.map(str::to_owned),
        method_or_type: Some("WebSocket".to_owned()),
        limit: Some(args.limit(200)?.unwrap_or(50)),
        ..ListFilter::default()
    };
    let store = store(ctx);
    let sockets: Vec<Value> = store
        .list(&filter)
        .into_iter()
        .map(held::for_caller)
        .map(|r| {
            let mut row = json!({
                "requestId": r.request_id,
                "url": r.url,
                "host": r.host,
                "startedAt": r.started_at
            });
            if let (Some(completed_at), Some(row)) = (r.completed_at, row.as_object_mut()) {
                row.insert("completedAt".to_owned(), completed_at.into());
            }
            row
        })
        .collect();
    ok_pretty(&sockets)
}

tool!(
    GetWsFrames,
    ToolDef::new(
        "get_ws_frames",
        "Return WebSocket frames for a given connection. The payload of a binary frame (opcode 2) is base64. Large payloads are truncated at 1KB.",
        schema(
            json!({
                "requestId": { "type": "string", "description": "requestId of the WebSocket connection" },
                "since": prop("number", "Only include frames after this epoch ms"),
                "limit": limit_prop("Max frames (default 100)", 500)
            }),
            &["requestId"],
        ),
    ),
    |ctx, args| get_ws_frames(ctx, &args)
);

/// A frame's payload for a caller outside the app. The payload of a binary frame is base64.
fn masked_payload(opcode: u8, payload: &str) -> Cow<'_, str> {
    if opcode == 2 {
        mask_binary_body(payload)
    } else {
        mask_body_secrets(payload)
    }
}

fn get_ws_frames(ctx: &ToolContext, args: &Args) -> Result<ToolResult, String> {
    let request_id = args.required_str("requestId")?;
    let since = args.since()?;
    let limit = args.limit(500)?.unwrap_or(100);
    // Copied out: masking runs after the store is unlocked.
    let (entry, newest, dropped) = {
        let store = store(ctx);
        // Check the request exists first, so a wrong id gets a clear error
        // instead of an empty list.
        let Some(entry) = store.get(request_id) else {
            return Err(format!(
                "unknown requestId: {request_id} — use list_websockets to find valid IDs"
            ));
        };
        let frames = store.ws_frames(request_id, since);
        let newest = frames
            .get(frames.len().saturating_sub(limit)..)
            .unwrap_or_default()
            .iter()
            .map(|frame| (*frame).clone())
            .collect::<Vec<_>>();
        // Said only with an answer that has every frame there is.
        let whole = newest.len() == store.ws_frames(request_id, None).len();
        let dropped = whole.then(|| store.ws_frames_dropped(request_id));
        (entry.clone(), newest, dropped.unwrap_or_default())
    };
    let entry = &entry;
    let formatted: Vec<Value> = newest
        .iter()
        .map(|f| {
            let payload = held::payload(entry, &f.payload_data);
            let total = utf16_len(payload);
            let truncated = total > MAX_PAYLOAD_BYTES;
            let mut frame = serde_json::Map::new();
            frame.insert("direction".to_owned(), json!(f.direction));
            frame.insert("opcode".to_owned(), f.opcode.into());
            frame.insert("timestamp".to_owned(), f.timestamp.into());
            if let Some(mask) = f.mask {
                frame.insert("mask".to_owned(), mask.into());
            }
            // Masked before the cut: a cut-off JSON frame no longer parses.
            let payload = if rever_tools_api::caller::is_external() {
                masked_payload(f.opcode, payload)
            } else {
                payload.into()
            };
            frame.insert(
                "payload".to_owned(),
                utf16_prefix(&payload, MAX_PAYLOAD_BYTES).into(),
            );
            if truncated {
                frame.insert("truncated".to_owned(), true.into());
                frame.insert("totalBytes".to_owned(), total.into());
            }
            Value::Object(frame)
        })
        .collect();
    let mut result = ok_pretty(&formatted)?;
    if dropped > 0 {
        // An empty list alone would read as a socket that never said anything.
        result.content.push(Content::Text {
            text: format!("Older frames of this socket dropped to save memory: {dropped}."),
        });
    }
    Ok(result)
}

// ── From ws-capture.ts: the constructor wrapper ──────────────────────────────
// A wrapper around the WebSocket constructor keeps every socket the page opens,
// so a frame can be sent on the page's own socket (auth and session are bound
// to it). One that was open before the wrapper is kept once the page reads a message
// of it or sends on it.

/// The constructor wrapper `ws_capture_enable` installs. Public so the app
/// can install it as an init script at startup, which makes the sockets list
/// and url-addressable sends work on every page without an explicit enable.
pub const WS_CAPTURE_SCRIPT: &str = r#"(() => {
  if (window.__revWSCapture) return;
  const list = [];
  window.__revWSCapture = list;
  const OrigWS = window.WebSocket;
  const hold = (ws) => {
    if (!(ws instanceof OrigWS) || list.some((entry) => entry.ws === ws)) return;
    list.push({ id: list.length, url: ws.url, ws, openedAt: Date.now() });
  };
  function Wrapped(url, protocols) {
    const ws = protocols == null ? new OrigWS(url) : new OrigWS(url, protocols);
    hold(ws);
    return ws;
  }
  Wrapped.prototype = OrigWS.prototype;
  Wrapped.CONNECTING = OrigWS.CONNECTING;
  Wrapped.OPEN = OrigWS.OPEN;
  Wrapped.CLOSING = OrigWS.CLOSING;
  Wrapped.CLOSED = OrigWS.CLOSED;
  window.WebSocket = Wrapped;
  const { send } = OrigWS.prototype;
  OrigWS.prototype.send = function () { hold(this); return send.apply(this, arguments); };
  const data = Object.getOwnPropertyDescriptor(MessageEvent.prototype, 'data') || {};
  const read = data.get;
  if (!read) return;
  data.get = function () { hold(this.target); return read.call(this); };
  Reflect.defineProperty(MessageEvent.prototype, 'data', data);
})();"#;

/// The init script registered by ws_capture_enable, so enabling again replaces
/// it instead of stacking a second one. The TypeScript keeps one id per
/// webContents; `Browser` drives a single tab, so there is one slot.
#[derive(Default)]
pub struct WsCaptureState {
    script_id: Mutex<Option<String>>,
}

/// The expression ws_send runs in the page (text and binary paths).
fn build_send_expression(capture_id: i64, payload: &str, as_binary: bool) -> String {
    // JSON.stringify(payload): a JavaScript string literal.
    let payload = Value::from(payload).to_string();
    if as_binary {
        format!(
            "(() => {{
        const e = (window.__revWSCapture || [])[{capture_id}];
        if (!e) return 'no-such-capture';
        if (e.ws.readyState !== 1) return 'not-open:' + e.ws.readyState;
        const raw = atob({payload});
        const buf = new Uint8Array(raw.length);
        for (let i = 0; i < raw.length; i++) buf[i] = raw.charCodeAt(i);
        e.ws.send(buf);
        return 'ok';
      }})()"
        )
    } else {
        format!(
            "(() => {{
        const e = (window.__revWSCapture || [])[{capture_id}];
        if (!e) return 'no-such-capture';
        if (e.ws.readyState !== 1) return 'not-open:' + e.ws.readyState;
        e.ws.send({payload});
        return 'ok';
      }})()"
        )
    }
}

tool!(
    WsCaptureEnable,
    ToolDef::new(
        "ws_capture_enable",
        "Put a wrapper around the page's WebSocket that holds its sockets, in this page and in every one the tab loads later. ws_capture_list and ws_send by captureId need it; ws_send with url puts it in itself. A socket that is open already is held from its next message on.",
        no_input(),
    ),
    |ctx, _args| ws_capture_enable(ctx).await
);

async fn ws_capture_enable(ctx: &ToolContext) -> Result<ToolResult, String> {
    let state = ctx.state::<WsCaptureState>();
    // Remove the script registered before, if any. Taken out of the lock
    // first: the guard cannot be held across an await.
    let previous = lock(&state.script_id).take();
    if let Some(previous) = previous {
        let _ = ctx.browser.remove_init_script(&previous).await;
    }
    let id = ctx.browser.add_init_script(WS_CAPTURE_SCRIPT).await?;
    *lock(&state.script_id) = Some(id);
    // Install into the current document too (a no-op when it is already there).
    ctx.browser.evaluate(WS_CAPTURE_SCRIPT).await?;
    Ok(ok(
        "ws-capture installed; a socket that is open already is held from its next message on, or after a reload",
    ))
}

tool!(
    WsCaptureList,
    ToolDef::new(
        "ws_capture_list",
        "List the page's WebSockets that the ws_capture_enable wrapper holds in window.__revWSCapture: every one opened since the wrapper is in the page, and one that was open before from its next message on. Call ws_capture_enable once first. Use a url from here with ws_send.",
        no_input(),
    ),
    |ctx, _args| ws_capture_list(ctx).await
);

/// The wrapper's entries, as the page sees them, `null` without a wrapper: a page that has
/// none is not a page without sockets. `readyState` is kept so a closed-but-recorded socket
/// is still visible (it explains past frames).
const LIST_EXPRESSION: &str = "window.__revWSCapture?JSON.stringify(window.__revWSCapture.map(e=>\
({id:e.id,url:e.url,readyState:e.ws.readyState,openedAt:e.openedAt,protocols:e.protocols||null}))):null";

/// One evaluate that installs the wrapper when this document does not have it
/// yet, then lists what it holds. What the WebSocket panel polls.
pub fn sockets_expression() -> String {
    format!("{WS_CAPTURE_SCRIPT};{LIST_EXPRESSION}")
}

async fn ws_capture_list(ctx: &ToolContext) -> Result<ToolResult, String> {
    match ctx.browser.evaluate(LIST_EXPRESSION).await? {
        Value::String(json) => {
            let rows: Vec<Value> = serde_json::from_str(&json)
                .map_err(|error| format!("ws_capture_list: unreadable wrapper state: {error}"))?;
            ok_pretty(&rows)
        }
        other => Err(format!(
            "nothing holds the sockets of this page: call ws_capture_enable first (got {other})"
        )),
    }
}

tool!(
    WsSend,
    ToolDef::new(
        "ws_send",
        "Send a frame on the page's own live WebSocket (auth and session preserved). Pass url (from list_websockets or ws_capture_list): no setup is needed, but a socket that was open before anything held it is found only when a message comes in or goes out within 2 s. Payload is sent as a UTF-8 string; for binary, base64-encode the bytes and set asBinary=true. If the socket has closed or none is found, reconnect=true opens a new one from the page (same URL, cookies and origin) and sends on that connection, which shows up in list_websockets under a new requestId. captureId is the legacy path after ws_capture_enable.",
        schema(
            json!({
                "url": prop("string", "Socket URL, e.g. wss://host/socket?room=1"),
                "captureId": {
                    "description": "Legacy: id from the ws_capture_enable wrapper",
                    "type": "integer",
                    "minimum": 0,
                    "maximum": MAX_SAFE_INTEGER
                },
                "payload": {
                    "type": "string",
                    "description": "Message payload (text or base64 when asBinary=true)"
                },
                "asBinary": prop("boolean", "Treat payload as base64-encoded bytes"),
                "reconnect": prop(
                    "boolean",
                    "With url: if the socket has closed or none is found, open a new one from the page and send on that"
                )
            }),
            &["payload"],
        ),
    ),
    |ctx, args| ws_send(ctx, &args).await
);

/// Send on the socket the wrapper holds for `url` — the page's own socket, so
/// auth and session ride with it. `reconnect` reopens (and records) a new one
/// when the old socket closed or the wrapper never saw it.
/// The expression ws_send runs by url — find the wrapper's socket, send on
/// it, reopen when `reconnect` and it closed. Public for the panel's host.
pub fn send_by_url_expression(
    url: &str,
    payload: &str,
    as_binary: bool,
    reconnect: bool,
) -> String {
    // asBinary: base64 → bytes. Text goes as a JSON string literal.
    let payload = if as_binary {
        format!(
            "(()=>{{const raw=atob({});const b=new Uint8Array(raw.length);\
for(let i=0;i<raw.length;i++)b[i]=raw.charCodeAt(i);return b}})()",
            Value::from(payload)
        )
    } else {
        Value::from(payload).to_string()
    };
    let expression = format!(
        "(() => {{\
const list = window.__revWSCapture || [];\
const url = new URL({url}, location.href).href;\
const same = list.filter(x => x.url === url);\
let e = same.find(x => x.ws.readyState === 1) || same[0];\
if (e && e.ws.readyState !== 1) {{ if (!{reconnect}) return 'not-open:' + e.ws.readyState; e = null; }}\
if (!e) {{ if (!{reconnect}) return 'no-such-capture'; \
e = {{ id: list.length, url, ws: new WebSocket(url), openedAt: Date.now() }}; list.push(e); \
e.ws.onopen = () => e.ws.send({payload}); return 'reopened'; }}\
e.ws.send({payload}); return 'ok'; }})()",
        url = Value::from(url),
        reconnect = reconnect,
        payload = payload,
    );
    expression
}

/// How long a send waits for a socket that nothing held to show itself.
const HOLD_WAIT: Duration = Duration::from_secs(2);
/// What [`send_by_url_expression`] answers when the wrapper holds no socket at the url.
const NOT_HELD: &str = "no-such-capture";

/// One try to send, with the wrapper put in first: without it nothing holds a socket.
async fn try_send_by_url(
    ctx: &ToolContext,
    url: &str,
    payload: &str,
    as_binary: bool,
    reconnect: bool,
) -> Result<String, String> {
    let send = send_by_url_expression(url, payload, as_binary, reconnect);
    let script = format!("{WS_CAPTURE_SCRIPT};{send}");
    Ok(match ctx.browser.evaluate(&script).await? {
        Value::String(answer) => answer,
        other => other.to_string(),
    })
}

async fn ws_send_by_url(
    ctx: &ToolContext,
    url: &str,
    payload: &str,
    as_binary: bool,
    reconnect: bool,
) -> Result<ToolResult, String> {
    let started = Instant::now();
    let mut answer = try_send_by_url(ctx, url, payload, as_binary, false).await?;
    while answer == NOT_HELD && started.elapsed() < HOLD_WAIT {
        tokio::time::sleep(Duration::from_millis(100)).await;
        answer = try_send_by_url(ctx, url, payload, as_binary, false).await?;
    }
    let held = answer != NOT_HELD;
    if reconnect && (!held || answer.starts_with("not-open")) {
        answer = try_send_by_url(ctx, url, payload, as_binary, true).await?;
    }
    match answer.as_str() {
        "ok" => Ok(ok("sent on the page socket".to_owned())),
        "reopened" if held => Ok(ok(
            "socket closed — reopened it from the page and sent on the new connection".to_owned(),
        )),
        "reopened" => Ok(ok(
            "no socket of the page showed itself at this url within 2 s, so a new connection was \
             opened from the page and the frame went out on that. A socket the page has open did \
             not get it"
                .to_owned(),
        )),
        NOT_HELD => Err(
            "no socket of the page showed itself at this url within 2 s, and nothing was sent. One \
             that is open is found once a message comes in or goes out on it: try again then. \
             reconnect: true opens a new connection from the page and sends on that, not on a \
             socket the page has open"
                .to_owned(),
        ),
        _ => Err(format!("ws_send failed: {answer}")),
    }
}

async fn ws_send(ctx: &ToolContext, args: &Args<'_>) -> Result<ToolResult, String> {
    let url = args.str("url")?;
    let capture_id = args.int("captureId", 0, MAX_SAFE_INTEGER)?;
    let payload = args.required_str("payload")?;
    let as_binary = args.bool("asBinary")?.unwrap_or(false);
    args.bool("reconnect")?;

    if url.is_none() && capture_id.is_none() {
        return Err("pass url (preferred) or captureId".to_owned());
    }
    if let Some(block) = url.and_then(limit_block) {
        return Err(block);
    }
    // Frames of an open socket pass no request hook. The page says which one it is: an address
    // may be relative to it.
    if get_scope().enabled || get_rules() != ScopeRules::default() {
        let address = match url {
            Some(url) => format!("new URL({}, location.href).href", Value::from(url)),
            None => format!(
                "((window.__revWSCapture || [])[{}] || {{}}).url",
                capture_id.unwrap_or_default()
            ),
        };
        let address = ctx.browser.evaluate(&address).await?;
        if let Some(block) = address.as_str().and_then(socket_block) {
            return Err(block);
        }
    }
    if let Some(url) = url {
        let reconnect = args.bool("reconnect")?.unwrap_or(false);
        return ws_send_by_url(ctx, url, payload, as_binary, reconnect).await;
    }
    let capture_id = capture_id.unwrap_or_default();
    let expression = build_send_expression(capture_id, payload, as_binary);
    match ctx.browser.evaluate(&expression).await? {
        Value::String(answer) if answer == "ok" => Ok(ok(format!("sent to ws#{capture_id}"))),
        Value::String(answer) => Err(format!("ws_send failed: {answer}")),
        other => Err(format!("ws_send failed: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use rever_core::traffic::{WsDirection, WsFrame};
    use rever_tools_api::tool::{ToolContext, unsupported};

    use super::*;
    use crate::test_support::{FakeBrowser, SCOPE, call, call_json, ctx_with, put, request};

    fn frame(direction: WsDirection, payload: &str, timestamp: u64) -> WsFrame {
        WsFrame {
            direction,
            opcode: 1,
            payload_data: payload.to_owned(),
            timestamp,
            mask: None,
        }
    }

    fn socket_ctx() -> ToolContext {
        let ctx = ToolContext::for_tests();
        put(
            &ctx,
            request("ws1", "wss://chat.a.test/socket", "GET", "WebSocket"),
            100,
        );
        ctx
    }

    #[tokio::test]
    async fn shows_only_websocket_connections() {
        let ctx = socket_ctx();
        put(&ctx, request("x", "https://a.test/api", "GET", "XHR"), 200);
        let mut closed = request("ws2", "wss://b.test/live", "GET", "WebSocket");
        closed.completed_at = Some(450);
        put(&ctx, closed, 300);

        assert_eq!(
            call(&ListWebsockets, &ctx, json!({})).await.unwrap(),
            r#"[
  {
    "requestId": "ws2",
    "url": "wss://b.test/live",
    "host": "b.test",
    "startedAt": 300,
    "completedAt": 450
  },
  {
    "requestId": "ws1",
    "url": "wss://chat.a.test/socket",
    "host": "chat.a.test",
    "startedAt": 100
  }
]"#
        );
        let by_host = call_json(&ListWebsockets, &ctx, json!({ "host": "a.test" })).await;
        assert_eq!(by_host.as_array().map(Vec::len), Some(1));
        // The limit counts sockets: another request between two of them takes no place.
        for (limit, listed) in [(1, 1), (2, 2)] {
            let limited = call_json(&ListWebsockets, &ctx, json!({ "limit": limit })).await;
            assert_eq!(limited.as_array().map(Vec::len), Some(listed));
        }
        assert!(
            call(&ListWebsockets, &ctx, json!({ "limit": 201 }))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_socket_older_than_many_requests_is_listed() {
        let ctx = socket_ctx();
        for n in 0..300 {
            put(
                &ctx,
                request(&format!("x{n}"), "https://a.test/api", "GET", "XHR"),
                200 + n,
            );
        }
        let sockets = call_json(&ListWebsockets, &ctx, json!({})).await;
        assert_eq!(sockets[0]["requestId"], "ws1");
    }

    #[tokio::test]
    async fn returns_frames_oldest_first_and_writes_mask_only_when_present() {
        let ctx = socket_ctx();
        {
            let mut store = lock(&ctx.traffic);
            store.append_ws_frame("ws1", frame(WsDirection::Sent, "hello", 110));
            let mut masked = frame(WsDirection::Received, "world", 120);
            masked.mask = Some(false);
            masked.opcode = 2;
            store.append_ws_frame("ws1", masked);
        }
        assert_eq!(
            call(&GetWsFrames, &ctx, json!({ "requestId": "ws1" }))
                .await
                .unwrap(),
            r#"[
  {
    "direction": "sent",
    "opcode": 1,
    "timestamp": 110,
    "payload": "hello"
  },
  {
    "direction": "received",
    "opcode": 2,
    "timestamp": 120,
    "mask": false,
    "payload": "world"
  }
]"#
        );
    }

    #[tokio::test]
    async fn an_outside_caller_gets_no_secret_from_between_the_bytes_of_a_binary_frame() {
        let ctx = socket_ctx();
        let binary = |bytes: &[u8]| WsFrame {
            opcode: 2,
            ..frame(WsDirection::Sent, &BASE64.encode(bytes), 110)
        };
        let login = binary(b"\x10\xff{\"user\":\"kim\",\"password\":\"hunter2\"}\x00");
        let move_to = binary(b"\x10\xff{\"x\":4,\"y\":7}\x00");
        // Nobody can tell what is in a compressed one.
        let packed = binary(b"\x78\x9c\xce\0hunter2");
        {
            let mut store = lock(&ctx.traffic);
            store.append_ws_frame("ws1", login.clone());
            store.append_ws_frame("ws1", move_to.clone());
            store.append_ws_frame("ws1", packed.clone());
        }
        let args = json!({ "requestId": "ws1" });
        let outside = rever_tools_api::caller::as_external;
        let seen = outside(call_json(&GetWsFrames, &ctx, args.clone())).await;
        assert_eq!(seen[0]["payload"], "****");
        assert_eq!(seen[1]["payload"], move_to.payload_data);
        assert_eq!(seen[2]["payload"], "****");
        // The app's own agents get the bytes.
        let seen = call_json(&GetWsFrames, &ctx, args).await;
        assert_eq!(seen[0]["payload"], login.payload_data);
        assert_eq!(seen[2]["payload"], packed.payload_data);
    }

    #[tokio::test]
    async fn truncates_long_payload_at_1kb_and_writes_total_length() {
        let ctx = socket_ctx();
        {
            let mut store = lock(&ctx.traffic);
            store.append_ws_frame("ws1", frame(WsDirection::Sent, &"a".repeat(1024), 110));
            // 1025 UTF-16 units (3075 bytes): the limit counts units.
            store.append_ws_frame("ws1", frame(WsDirection::Sent, &"한".repeat(1025), 120));
        }
        let frames = call_json(&GetWsFrames, &ctx, json!({ "requestId": "ws1" })).await;
        assert_eq!(frames[0].get("truncated"), None);
        assert_eq!(frames[0]["payload"].as_str().map(str::len), Some(1024));
        assert_eq!(frames[1]["truncated"], true);
        assert_eq!(frames[1]["totalBytes"], 1025);
        assert_eq!(frames[1]["payload"], "한".repeat(1024));
    }

    #[tokio::test]
    async fn selects_only_recent_frames_by_since_and_limit() {
        let ctx = socket_ctx();
        {
            let mut store = lock(&ctx.traffic);
            for n in 0..5_u64 {
                store.append_ws_frame("ws1", frame(WsDirection::Received, &n.to_string(), 100 + n));
            }
        }
        let payloads = |frames: Value| -> Vec<String> {
            frames
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|f| f["payload"].as_str().map(str::to_owned))
                .collect()
        };
        let last_two = call_json(
            &GetWsFrames,
            &ctx,
            json!({ "requestId": "ws1", "limit": 2 }),
        )
        .await;
        assert_eq!(payloads(last_two), ["3", "4"]);
        let since = call_json(
            &GetWsFrames,
            &ctx,
            json!({ "requestId": "ws1", "since": 102 }),
        )
        .await;
        assert_eq!(payloads(since), ["2", "3", "4"]);
        assert!(
            call(
                &GetWsFrames,
                &ctx,
                json!({ "requestId": "ws1", "limit": 501 })
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn says_that_older_frames_were_dropped() {
        use rever_tools_api::tool::Tool;
        let ctx = socket_ctx();
        for (n, size) in [(1, 5 * 1024 * 1024), (2, 10)] {
            let payload = "x".repeat(size);
            lock(&ctx.traffic).append_ws_frame("ws1", frame(WsDirection::Sent, &payload, n));
        }
        let texts = async |args: Value| -> Vec<String> {
            let result = GetWsFrames.call(&ctx, args).await;
            let texts = result.content.into_iter();
            texts.map(|Content::Text { text }| text).collect()
        };
        assert_eq!(texts(json!({ "requestId": "ws1" })).await.len(), 1);
        lock(&ctx.traffic).release_bodies();
        let after = texts(json!({ "requestId": "ws1" })).await;
        let note = "Older frames of this socket dropped to save memory: 1.";
        assert_eq!(after[1..], [note]);
        // Not with a part of the frames, which says nothing of the older ones.
        assert_eq!(
            texts(json!({ "requestId": "ws1", "since": 3 })).await.len(),
            1
        );
    }

    #[tokio::test]
    async fn unknown_connection_errors_and_frameless_connection_is_empty_list() {
        let ctx = socket_ctx();
        assert_eq!(
            call(&GetWsFrames, &ctx, json!({ "requestId": "nope" })).await,
            Err("unknown requestId: nope — use list_websockets to find valid IDs".to_owned())
        );
        assert_eq!(
            call(&GetWsFrames, &ctx, json!({ "requestId": "ws1" })).await,
            Ok("[]".to_owned())
        );
    }

    #[tokio::test]
    async fn enabling_capture_registers_init_script_and_installs_in_current_document() {
        let browser = Arc::new(FakeBrowser {
            evaluate: Some(Ok(Value::Null)),
            ..FakeBrowser::default()
        });
        let ctx = ctx_with(browser.clone());
        assert_eq!(
            call(&WsCaptureEnable, &ctx, Value::Null).await,
            Ok("ws-capture installed; a socket that is open already is held from its next message on, or after a reload".to_owned())
        );
        assert_eq!(
            browser.calls(),
            [
                format!("add:{WS_CAPTURE_SCRIPT}"),
                format!("evaluate:{WS_CAPTURE_SCRIPT}")
            ]
        );

        // Enabling again removes the script registered the first time.
        call(&WsCaptureEnable, &ctx, json!({})).await.unwrap();
        let calls = browser.calls();
        assert_eq!(calls.len(), 5);
        assert_eq!(calls[2], "remove:script-1");
        assert!(calls[3].starts_with("add:"));
    }

    #[tokio::test]
    async fn reports_as_is_when_engine_lacks_init_script_support() {
        let ctx = ToolContext::for_tests();
        assert_eq!(
            call(&WsCaptureEnable, &ctx, json!({})).await,
            Err(unsupported("init scripts"))
        );
    }

    #[tokio::test]
    async fn capture_list_parses_and_returns_wrapper_state() {
        let browser = FakeBrowser {
            evaluate: Some(Ok(Value::String(
                r#"[{"id":0,"url":"ws://a.test/ws","readyState":1,"openedAt":123,"protocols":null}]"#
                    .to_owned(),
            ))),
            ..FakeBrowser::default()
        };
        let ctx = ctx_with(Arc::new(browser));
        let text = call(&WsCaptureList, &ctx, json!({})).await.unwrap();
        assert!(text.contains("ws://a.test/ws"));
        // A non-string answer means the wrapper is not installed in this document.
        let browser = FakeBrowser {
            evaluate: Some(Ok(json!({}))),
            ..FakeBrowser::default()
        };
        let ctx = ctx_with(Arc::new(browser));
        assert!(call(&WsCaptureList, &ctx, json!({})).await.is_err());
    }

    #[tokio::test]
    async fn send_by_url_finds_wrapper_socket_sends_and_passes_on_state() {
        let _scope = SCOPE.lock().await;
        let browser = Arc::new(FakeBrowser {
            evaluate: Some(Ok(Value::String("ok".to_owned()))),
            ..FakeBrowser::default()
        });
        let ctx = ctx_with(browser.clone());
        let sent = call(
            &WsSend,
            &ctx,
            json!({ "url": "ws://a.test/ws", "payload": "hi" }),
        )
        .await
        .unwrap();
        assert!(sent.contains("sent on the page socket"));
        let expression = browser.calls()[0]
            .trim_start_matches("evaluate:")
            .to_owned();
        assert!(expression.contains(r#""ws://a.test/ws""#), "{expression}");
        assert!(expression.contains(r#""hi""#), "{expression}");

        // Closed socket without reconnect surfaces the readyState.
        let browser = Arc::new(FakeBrowser {
            evaluate: Some(Ok(Value::String("not-open:3".to_owned()))),
            ..FakeBrowser::default()
        });
        let ctx = ctx_with(browser);
        assert_eq!(
            call(
                &WsSend,
                &ctx,
                json!({ "url": "ws://a.test/ws", "payload": "hi" })
            )
            .await,
            Err("ws_send failed: not-open:3".to_owned())
        );

        // With reconnect the reopened socket reports as such.
        let browser = Arc::new(FakeBrowser {
            evaluate: Some(Ok(Value::String("reopened".to_owned()))),
            ..FakeBrowser::default()
        });
        let ctx = ctx_with(browser);
        let sent = call(
            &WsSend,
            &ctx,
            json!({ "url": "ws://a.test/ws", "payload": "hi", "reconnect": true }),
        )
        .await
        .unwrap();
        assert!(sent.contains("reopened"));
    }

    // It answered at once that nothing holds the socket, or opened a second one and said that
    // the first had closed.
    #[tokio::test(start_paused = true)]
    async fn ws_send_puts_the_wrapper_in_and_waits_for_the_socket() {
        let _scope = SCOPE.lock().await;
        for reconnect in [false, true] {
            let browser = Arc::new(FakeBrowser {
                evaluate: Some(Ok(json!(NOT_HELD))),
                ..FakeBrowser::default()
            });
            let ctx = ctx_with(browser.clone());
            let started = Instant::now();
            let args = json!({ "url": "ws://a.test/ws", "payload": "hi", "reconnect": reconnect });
            let told = call(&WsSend, &ctx, args).await.unwrap_err();
            assert!((HOLD_WAIT..HOLD_WAIT * 2).contains(&started.elapsed()));
            assert!(told.contains("within 2 s"), "{told}");
            assert!(
                told.contains("reconnect: true opens a new connection"),
                "{told}"
            );
            let calls = browser.calls();
            let wrapped = format!("evaluate:{WS_CAPTURE_SCRIPT}");
            assert!(calls.iter().all(|call| call.starts_with(&wrapped)));
            // A second connection only after the wait, and only when it was asked for.
            let opens = |call: &String| call.contains("if (!true) return 'no-such-capture'");
            assert!(!calls[..calls.len() - 1].iter().any(opens));
            assert_eq!(opens(calls.last().unwrap()), reconnect);
        }
    }

    #[tokio::test]
    async fn ws_send_validates_args() {
        let _scope = SCOPE.lock().await;
        let ctx = ToolContext::for_tests();
        assert_eq!(
            call(&WsSend, &ctx, json!({ "payload": "hi" })).await,
            Err("pass url (preferred) or captureId".to_owned())
        );
        assert!(
            call(&WsSend, &ctx, json!({ "captureId": 0 }))
                .await
                .is_err()
        );
        assert!(
            call(&WsSend, &ctx, json!({ "captureId": -1, "payload": "x" }))
                .await
                .is_err()
        );
        assert!(
            call(&WsSend, &ctx, json!({ "captureId": 0.5, "payload": "x" }))
                .await
                .is_err()
        );
        assert!(
            call(
                &WsSend,
                &ctx,
                json!({ "captureId": 0, "payload": "x", "asBinary": "yes" })
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn sending_by_capture_id_runs_expression_in_page() {
        let _scope = SCOPE.lock().await;
        let browser = Arc::new(FakeBrowser {
            evaluate: Some(Ok(json!("ok"))),
            ..FakeBrowser::default()
        });
        let ctx = ctx_with(browser.clone());
        assert_eq!(
            call(&WsSend, &ctx, json!({ "captureId": 3, "payload": "ping" })).await,
            Ok("sent to ws#3".to_owned())
        );
        let sends = format!("evaluate:{}", build_send_expression(3, "ping", false));
        assert_eq!(browser.calls().last(), Some(&sends));
    }

    /// Frames of a socket that is open pass no request hook.
    #[tokio::test]
    async fn no_frame_goes_to_a_socket_the_user_excluded() {
        let _scope = SCOPE.lock().await;
        use rever_scope::scope_rules::{clear_rules, set_rules};
        let url = "wss://ws.kept.example.test/live";
        let browser = Arc::new(FakeBrowser {
            evaluate: Some(Ok(json!(url))),
            ..FakeBrowser::default()
        });
        let ctx = ctx_with(browser.clone());
        set_rules(ScopeRules {
            include: Vec::new(),
            exclude: vec!["ws.kept.example.test".to_owned()],
        });
        let by_url = call(&WsSend, &ctx, json!({ "url": url, "payload": "x" })).await;
        // An address may be relative to the page.
        let relative = call(&WsSend, &ctx, json!({ "url": "/live", "payload": "x" })).await;
        let by_id = call(&WsSend, &ctx, json!({ "captureId": 3, "payload": "x" })).await;
        clear_rules();
        for answer in [by_url, relative, by_id] {
            assert!(answer.is_err_and(|error| error.contains("Out of scope")));
        }
        // The page was only asked where the socket goes.
        assert_eq!(browser.calls().len(), 2);
    }

    /// `scope_set` holds for a frame as for the other senders, however the socket is named.
    #[tokio::test]
    async fn no_frame_goes_to_a_socket_outside_of_the_hosts_that_were_set() {
        let _scope = SCOPE.lock().await;
        let url = "wss://live.other.test/ws";
        let browser = Arc::new(FakeBrowser {
            evaluate: Some(Ok(json!(url))),
            ..FakeBrowser::default()
        });
        let ctx = ctx_with(browser.clone());
        let ways = [
            json!({ "url": url, "payload": "x" }),
            json!({ "url": "/ws", "payload": "x" }),
            json!({ "captureId": 3, "payload": "x" }),
        ];
        rever_scope::scope::set_scope(&["shop.test"]);
        for args in &ways {
            let answer = call(&WsSend, &ctx, args.clone()).await;
            let named = "Out of scope: other.test is not within the allowed scope [shop.test]";
            assert!(answer.unwrap_err().starts_with(named), "{args}");
        }
        // The page was only asked where the socket goes.
        let asked = browser.calls().len();
        rever_scope::scope::set_scope(&["other.test"]);
        let inside = call(&WsSend, &ctx, ways[2].clone()).await;
        rever_scope::scope::clear_scope();
        assert_eq!(asked, ways.len());
        // Its answer is the made-up one above.
        assert!(inside.is_err_and(|error| error.starts_with("ws_send failed")));
        assert_eq!(browser.calls().len(), asked + 2);
    }

    #[tokio::test]
    async fn reports_failure_when_page_answers_other_than_ok() {
        let _scope = SCOPE.lock().await;
        let answer = |value: Result<Value, String>| async move {
            let ctx = ctx_with(Arc::new(FakeBrowser {
                evaluate: Some(value),
                ..FakeBrowser::default()
            }));
            call(
                &WsSend,
                &ctx,
                json!({ "captureId": 0, "payload": "x", "asBinary": true }),
            )
            .await
        };
        assert_eq!(
            answer(Ok(json!("not-open:3"))).await,
            Err("ws_send failed: not-open:3".to_owned())
        );
        assert_eq!(
            answer(Ok(json!("no-such-capture"))).await,
            Err("ws_send failed: no-such-capture".to_owned())
        );
        assert_eq!(
            answer(Err("page crashed".to_owned())).await,
            Err("page crashed".to_owned())
        );
    }

    // ── buildSendExpression, from src/main/ws-capture.test.ts ──

    /// What the expression would return in a page holding these sockets.
    fn eval_result(expr: &str, ready_states: &[u8]) -> String {
        let index = expr
            .split_once("(window.__revWSCapture || [])[")
            .and_then(|(_, rest)| rest.split_once(']'))
            .and_then(|(index, _)| index.parse::<usize>().ok());
        match index.and_then(|index| ready_states.get(index)) {
            None => "no-such-capture".to_owned(),
            Some(1) => "ok".to_owned(),
            Some(state) => format!("not-open:{state}"),
        }
    }

    #[test]
    fn builds_expression_returning_ok_for_open_socket_text() {
        let payload = r#"{"move":[1,2]}"#;
        let expr = build_send_expression(0, payload, false);
        assert!(expr.contains("e.ws.send("));
        assert!(expr.contains(r#""{\"move\":[1,2]}""#));
        assert_eq!(eval_result(&expr, &[1]), "ok");
    }

    #[test]
    fn payload_quotes_and_special_chars_are_escaped_with_json_stringify() {
        let expr = build_send_expression(1, "say \"hi\" \\ & newline\n", false);
        // JSON.stringify('say "hi" \\ & newline\n')
        assert!(expr.contains(r#""say \"hi\" \\ & newline\n""#));
        assert_eq!(eval_result(&expr, &[1, 1]), "ok");
    }

    #[test]
    fn binary_path_includes_code_converting_base64_to_uint8array() {
        let expr = build_send_expression(0, "AAECAwQ=", true);
        assert!(expr.contains(r#"atob("AAECAwQ=")"#));
        assert!(expr.contains("Uint8Array"));
    }

    #[test]
    fn expression_returns_not_open_for_closed_socket() {
        let expr = build_send_expression(0, "x", false);
        assert_eq!(eval_result(&expr, &[3]), "not-open:3");
    }

    #[test]
    fn expression_returns_no_such_capture_for_missing_capture_id() {
        let expr = build_send_expression(5, "x", false);
        assert_eq!(eval_result(&expr, &[1]), "no-such-capture");
    }

    #[test]
    fn expression_matches_typescript_output_character_for_character() {
        // What buildSendExpression(2, 'a"b', false) returns in node.
        assert_eq!(
            build_send_expression(2, "a\"b", false),
            "(() => {\n        const e = (window.__revWSCapture || [])[2];\n        if (!e) return 'no-such-capture';\n        if (e.ws.readyState !== 1) return 'not-open:' + e.ws.readyState;\n        e.ws.send(\"a\\\"b\");\n        return 'ok';\n      })()"
        );
        // What buildSendExpression(7, 'AAEC', true) returns in node.
        assert_eq!(
            build_send_expression(7, "AAEC", true),
            "(() => {\n        const e = (window.__revWSCapture || [])[7];\n        if (!e) return 'no-such-capture';\n        if (e.ws.readyState !== 1) return 'not-open:' + e.ws.readyState;\n        const raw = atob(\"AAEC\");\n        const buf = new Uint8Array(raw.length);\n        for (let i = 0; i < raw.length; i++) buf[i] = raw.charCodeAt(i);\n        e.ws.send(buf);\n        return 'ok';\n      })()"
        );
    }

    #[tokio::test]
    async fn list_websockets_masks_url_credentials_for_external_callers() {
        let ctx = ToolContext::for_tests();
        put(
            &ctx,
            request(
                "1",
                "wss://a.test/ws?token=s3cr3t-ticket",
                "GET",
                "WebSocket",
            ),
            0,
        );
        let inside = call(&ListWebsockets, &ctx, json!({})).await.unwrap();
        assert!(inside.contains("s3cr3t-ticket"), "{inside}");
        let outside = rever_tools_api::caller::as_external(call(&ListWebsockets, &ctx, json!({})))
            .await
            .unwrap();
        assert!(outside.contains("wss://a.test/ws?token=****"), "{outside}");
    }

    #[tokio::test]
    async fn ws_capture_list_masks_url_credentials_for_external_callers() {
        let rows = json!([{ "id": 0, "url": "wss://a.test/ws?token=s3cr3t-token" }]).to_string();
        let ctx = ctx_with(Arc::new(FakeBrowser {
            evaluate: Some(Ok(Value::String(rows))),
            ..FakeBrowser::default()
        }));
        let outside = rever_tools_api::caller::as_external(call(&WsCaptureList, &ctx, json!({})))
            .await
            .unwrap();
        assert!(outside.contains("wss://a.test/ws?token=****"), "{outside}");
    }

    #[tokio::test]
    async fn get_ws_frames_masks_secret_fields_in_frames_for_external_callers() {
        let ctx = socket_ctx();
        let payload = r#"{"type":"auth","password":"s3cr3t-ws","room":"lobby"}"#;
        lock(&ctx.traffic).append_ws_frame("ws1", frame(WsDirection::Sent, payload, 110));
        let args = json!({ "requestId": "ws1" });
        let inside = call(&GetWsFrames, &ctx, args.clone()).await.unwrap();
        assert!(inside.contains("s3cr3t-ws"), "{inside}");
        let outside = rever_tools_api::caller::as_external(call(&GetWsFrames, &ctx, args))
            .await
            .unwrap();
        assert!(!outside.contains("s3cr3t-ws"), "{outside}");
        assert!(outside.contains(r#"\"room\":\"lobby\""#), "{outside}");
    }

    /// A frame longer than the 1KB cut is masked before it is cut.
    #[tokio::test]
    async fn get_ws_frames_masks_a_long_frame_before_cutting_it() {
        let ctx = socket_ctx();
        let payload = format!(
            r#"{{"type":"auth","password":"s3cr3t-long","pad":"{}"}}"#,
            "x".repeat(2_000)
        );
        lock(&ctx.traffic).append_ws_frame("ws1", frame(WsDirection::Sent, &payload, 110));
        let args = json!({ "requestId": "ws1" });
        let inside = call(&GetWsFrames, &ctx, args.clone()).await.unwrap();
        assert!(inside.contains("s3cr3t-long"), "{inside}");
        let outside = rever_tools_api::caller::as_external(call(&GetWsFrames, &ctx, args))
            .await
            .unwrap();
        assert!(!outside.contains("s3cr3t-long"), "{outside}");
        assert!(outside.contains("\"truncated\": true"), "{outside}");
    }
}
