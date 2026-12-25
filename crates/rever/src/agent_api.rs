//! Port of `src/main/providers/chat-completions-provider.ts` and `anthropic-provider.ts`:
//! chat sessions that call a provider's API directly with the user's own key, running
//! the agent loop in this process.
//!
//! One turn is one thread: it streams the model's reply, runs the tools the model asks
//! for against the app's own control server, feeds the results back, and repeats until a
//! reply asks for no tool. The conversation is kept here, since these APIs are
//! stateless.
//!
//! Two wire formats: OpenAI's Chat Completions (OpenAI, xAI Grok, Z.ai GLM and DeepSeek
//! speak it)
//! and Anthropic's Messages.

use std::collections::{BTreeMap, HashSet};
use std::io::{BufRead, BufReader};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use rever_chat_core::acp_permission::RequestPermissionOutcome;
use rever_control_server::ToolProfileState;
use rever_tool_profile::direct_tool_gate::{begin_direct_turn, take_direct_tool};
use rever_tool_profile::openai_tool_cap::cap_tools_for_openai;
use rever_tools_api::utils::parse_image_data_url;
use serde_json::{Value, json};

use crate::agent::{AgentEvent, ChatAgent, PermissionAsk, line_runs_without_asking};
use rever_control::client::ControlClient;

/// The Messages API version this code is written against.
const ANTHROPIC_VERSION: &str = "2026-10-21";
/// Room for a long reply; the request streams, so no timeout is at stake.
const ANTHROPIC_MAX_TOKENS: u64 = 64_000;
/// Lets the API hand a request a safety classifier declined to another model.
const FALLBACK_BETA: &str = "server-side-fallback-2026-07-01";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wire {
    ChatCompletions,
    Anthropic,
}

/// What tells one provider from another.
#[derive(Clone, Debug)]
pub struct ApiConfig {
    /// In error messages: "OpenAI", "Grok".
    pub label: &'static str,
    pub wire: Wire,
    /// Up to, not including, `/chat/completions` or `/messages`.
    pub base_url: &'static str,
    pub default_model: &'static str,
    pub missing_key: &'static str,
}

impl ApiConfig {
    pub const OPENAI: Self = Self {
        label: "OpenAI",
        wire: Wire::ChatCompletions,
        base_url: "https://api.openai.com/v1",
        default_model: "gpt-4o",
        missing_key: "No OpenAI API key set. Add one in the model picker.",
    };
    pub const GROK: Self = Self {
        label: "Grok",
        wire: Wire::ChatCompletions,
        base_url: rever_agent::grok_models::XAI_BASE_URL,
        default_model: rever_agent::grok_models::GROK_DEFAULT_MODEL,
        missing_key: "Not signed in to Grok. Run `grok login`, or add an xAI API key.",
    };
    pub const GLM: Self = Self {
        label: "GLM",
        wire: Wire::ChatCompletions,
        base_url: "https://api.z.ai/api/paas/v4",
        default_model: "glm-5.3",
        missing_key: "No Z.ai API key set. Add one in the model picker.",
    };
    pub const DEEPSEEK: Self = Self {
        label: "DeepSeek",
        wire: Wire::ChatCompletions,
        base_url: "https://api.deepseek.com",
        default_model: "deepseek-chat",
        missing_key: "No DeepSeek API key set. Add one in the model picker.",
    };
    pub const ANTHROPIC: Self = Self {
        label: "Anthropic",
        wire: Wire::Anthropic,
        base_url: "https://api.anthropic.com/v1",
        default_model: "claude-opus-5-5",
        missing_key: "No Anthropic API key set. Add one in the model picker.",
    };
}

/// A tool the model asked for. `input` is `Err` when its JSON did not parse.
#[derive(Debug, PartialEq)]
struct ToolCall {
    id: String,
    name: String,
    input: Result<Value, String>,
}

/// An error unless the reply came to a normal end. A stream that stops without a reason
/// broke off.
fn whole(reason: Option<&str>) -> Result<(), String> {
    match rever_chat_core::format_error::unfinished(reason.unwrap_or("network_error")) {
        Some(why) => Err(why.to_owned()),
        None => Ok(()),
    }
}

fn parse_input(json: &str) -> Result<Value, String> {
    let text = if json.trim().is_empty() { "{}" } else { json };
    match serde_json::from_str::<Value>(text) {
        Ok(value) if value.is_object() => Ok(value),
        Ok(_) => Err("INVALID_JSON: the tool input is not an object".to_owned()),
        Err(error) => Err(format!("INVALID_JSON: {error}")),
    }
}

/// The longest side of a picture for a model, in pixels. The Messages API takes a bigger one
/// only while a request has few of them.
const PICTURE_SIDE: u32 = 2_000;
/// The most characters its base64 has: more is over the limit of a provider.
const PICTURE_SIZE: usize = 5_000_000;

/// Whether the model takes pictures, for the models the picker offers. Z.ai documents it
/// for the Flash models of GLM-5.3 only, DeepSeek for none of these.
fn takes_pictures(model: &str) -> bool {
    !["glm-", "deepseek-"]
        .iter()
        .any(|text_only| model.starts_with(text_only))
        || model.starts_with("glm-5.3-flash")
}

/// The mime type and the base64 of the picture a tool returned, in a size every provider
/// takes. `None` when the output is no picture, or one that cannot be read.
fn picture(output: &str) -> Option<(String, String)> {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    let (mime_type, data) = parse_image_data_url(output)?;
    let image = image::load_from_memory(&BASE64.decode(data).ok()?).ok()?;
    let longest = image.width().max(image.height());
    if longest <= PICTURE_SIDE && data.len() <= PICTURE_SIZE {
        return Some((mime_type.to_owned(), data.to_owned()));
    }
    let mut side = longest.min(PICTURE_SIDE);
    loop {
        let mut png = std::io::Cursor::new(Vec::new());
        let smaller = image.thumbnail(side, side);
        smaller.write_to(&mut png, image::ImageFormat::Png).ok()?;
        let data = BASE64.encode(png.into_inner());
        if data.len() <= PICTURE_SIZE {
            return Some(("image/png".to_owned(), data));
        }
        side /= 2;
    }
}

/// What the model reads in the place of a picture it cannot be shown.
const NO_PICTURE: &str = "The tool returned a picture that this model cannot be shown: read the page with browser_snapshot instead.";

/// The messages that hand the model what its tools returned: (id, output, failed) each. Chat
/// Completions takes one message per result, Messages takes them all in one user turn.
fn result_messages(wire: Wire, pictures: bool, results: Vec<(String, String, bool)>) -> Vec<Value> {
    let results = results.into_iter().map(|(id, output, failed)| {
        if parse_image_data_url(&output).is_none() {
            return (id, output, None, failed);
        }
        match pictures.then(|| picture(&output)).flatten() {
            Some(picture) => (id, "The picture follows.".to_owned(), Some(picture), failed),
            None => (id, NO_PICTURE.to_owned(), None, failed),
        }
    });
    match wire {
        Wire::ChatCompletions => {
            let (mut messages, mut shown) = (Vec::new(), Vec::new());
            for (id, text, picture, _) in results {
                messages.push(json!({ "role": "tool", "tool_call_id": id, "content": text }));
                shown.extend(picture.map(|(mime_type, data)| {
                    json!({ "type": "image_url", "image_url": { "url": format!("data:{mime_type};base64,{data}") } })
                }));
            }
            // A tool message has only text, and nothing may stand between two of them.
            if !shown.is_empty() {
                messages.push(json!({ "role": "user", "content": shown }));
            }
            messages
        }
        Wire::Anthropic => {
            let blocks: Vec<Value> = results
                .map(|(id, text, picture, failed)| {
                    let content = match picture {
                        Some((mime_type, data)) => json!([{ "type": "image", "source": {
                            "type": "base64", "media_type": mime_type, "data": data } }]),
                        None => json!(text),
                    };
                    json!({ "type": "tool_result", "tool_use_id": id, "content": content, "is_error": failed })
                })
                .collect();
            vec![json!({ "role": "user", "content": blocks })]
        }
    }
}

// ---------------------------------------------------------------------------
// Chat Completions
// ---------------------------------------------------------------------------

/// The tools the model may call this round, in the Chat Completions shape and
/// within OpenAI's cap on how many a request may carry.
fn chat_tools(tools: &[Value], allowed: &HashSet<String>) -> Vec<Value> {
    let mapped: Vec<Value> = tools
        .iter()
        .filter(|tool| {
            tool["name"]
                .as_str()
                .is_some_and(|name| allowed.contains(name))
        })
        .map(|tool| {
            json!({ "type": "function", "function": {
                "name": tool["name"],
                "description": tool["description"],
                "parameters": tool["inputSchema"],
            } })
        })
        .collect();
    cap_tools_for_openai(mapped, |tool| {
        tool["function"]["name"].as_str().unwrap_or_default()
    })
    .tools
}

fn chat_request(model: &str, messages: &[Value], tools: Vec<Value>) -> Value {
    let mut body = json!({ "model": model, "messages": messages, "stream": true });
    // An empty tool list is an error on some of these APIs.
    if !tools.is_empty() {
        body["tools"] = Value::Array(tools);
    }
    body
}

/// One streamed Chat Completions reply, assembled from its chunks.
#[derive(Default)]
struct ChatReply {
    text: String,
    /// By the chunk's `index`: (id, name, the argument JSON so far).
    calls: BTreeMap<u64, (String, String, String)>,
    finish_reason: Option<String>,
}

impl ChatReply {
    /// Take one chunk in; the text it added is returned to be shown.
    fn feed(&mut self, chunk: &Value) -> Option<String> {
        let choice = chunk["choices"].get(0)?;
        if let Some(reason) = choice["finish_reason"].as_str() {
            self.finish_reason = Some(reason.to_owned());
        }
        let delta = &choice["delta"];
        for call in delta["tool_calls"].as_array().into_iter().flatten() {
            let entry = self
                .calls
                .entry(call["index"].as_u64().unwrap_or(0))
                .or_default();
            if let Some(id) = call["id"].as_str().filter(|id| !id.is_empty()) {
                entry.0 = id.to_owned();
            }
            if let Some(name) = call["function"]["name"]
                .as_str()
                .filter(|name| !name.is_empty())
            {
                entry.1 = name.to_owned();
            }
            entry
                .2
                .push_str(call["function"]["arguments"].as_str().unwrap_or_default());
        }
        let text = delta["content"].as_str().filter(|text| !text.is_empty())?;
        self.text.push_str(text);
        Some(text.to_owned())
    }

    /// The assistant message to keep in the conversation, and the tools to run. No
    /// tools means the turn is over; a reply that was cut off or declined is an error, and
    /// its tools do not run.
    fn finish(self) -> Result<(Value, Vec<ToolCall>), String> {
        whole(self.finish_reason.as_deref())?;
        if self.finish_reason.as_deref() != Some("tool_calls") || self.calls.is_empty() {
            return Ok((
                json!({ "role": "assistant", "content": self.text }),
                Vec::new(),
            ));
        }
        let wire: Vec<Value> = self
            .calls
            .values()
            .map(|(id, name, arguments)| {
                let arguments = if arguments.is_empty() { "{}" } else { arguments };
                json!({ "id": id, "type": "function", "function": { "name": name, "arguments": arguments } })
            })
            .collect();
        let content = if self.text.is_empty() {
            Value::Null
        } else {
            json!(self.text)
        };
        let message = json!({ "role": "assistant", "content": content, "tool_calls": wire });
        let calls = self
            .calls
            .into_values()
            .map(|(id, name, arguments)| ToolCall {
                id,
                name,
                input: parse_input(&arguments),
            })
            .collect();
        Ok((message, calls))
    }
}

// ---------------------------------------------------------------------------
// Anthropic Messages
// ---------------------------------------------------------------------------

/// The models whose requests can name a fallback for a declined request.
fn takes_fallbacks(model: &str) -> bool {
    [
        "claude-fable-5-2",
        "claude-fable-5-1",
        "claude-opus-5-5",
        "claude-opus-5",
        "claude-sonnet-5-5",
    ]
    .contains(&model)
}

fn anthropic_tools(tools: &[Value], allowed: &HashSet<String>) -> Vec<Value> {
    tools
        .iter()
        .filter(|tool| {
            tool["name"]
                .as_str()
                .is_some_and(|name| allowed.contains(name))
        })
        .map(|tool| {
            json!({
                "name": tool["name"],
                "description": tool["description"],
                "input_schema": tool["inputSchema"],
                // Inputs stream as they are written; a broken one is caught in `parse_input`.
                "eager_input_streaming": true,
            })
        })
        .collect()
}

/// Thinking is left to the model's default (adaptive on every current model), and the
/// stable prefix (tools, then the conversation so far) is cached.
fn anthropic_request(model: &str, messages: &[Value], tools: Vec<Value>) -> Value {
    let mut body = json!({
        "model": model,
        "max_tokens": ANTHROPIC_MAX_TOKENS,
        "stream": true,
        "cache_control": { "type": "ephemeral" },
        "messages": messages,
    });
    if !tools.is_empty() {
        body["tools"] = Value::Array(tools);
    }
    if takes_fallbacks(model) {
        body["fallbacks"] = json!("default");
    }
    body
}

/// One streamed Messages reply, assembled from its events. Every block is kept as it
/// came — thinking blocks with their signatures, fallback blocks — because the API
/// wants the assistant turn handed back unchanged.
#[derive(Default)]
struct AnthropicReply {
    blocks: Vec<Value>,
    /// The input JSON of the tool-use block being streamed, by block index.
    inputs: BTreeMap<u64, String>,
    stop_reason: Option<String>,
    refusal: Option<String>,
}

impl AnthropicReply {
    /// Take one event in; the text it added is returned to be shown. An `error` event
    /// ends the reply.
    fn feed(&mut self, event: &Value) -> Result<Option<String>, String> {
        let index = event["index"].as_u64().unwrap_or(0);
        match event["type"].as_str() {
            Some("content_block_start") => {
                let at = index as usize;
                if self.blocks.len() <= at {
                    self.blocks.resize(at + 1, Value::Null);
                }
                self.blocks[at] = event["content_block"].clone();
            }
            Some("content_block_delta") => {
                let delta = &event["delta"];
                let Some(block) = self.blocks.get_mut(index as usize) else {
                    return Ok(None);
                };
                let append = |block: &mut Value, field: &str, more: &str| {
                    let so_far = block[field].as_str().unwrap_or_default().to_owned();
                    block[field] = json!(so_far + more);
                };
                match delta["type"].as_str() {
                    Some("text_delta") => {
                        let text = delta["text"].as_str().unwrap_or_default();
                        append(block, "text", text);
                        return Ok((!text.is_empty()).then(|| text.to_owned()));
                    }
                    Some("thinking_delta") => append(
                        block,
                        "thinking",
                        delta["thinking"].as_str().unwrap_or_default(),
                    ),
                    Some("signature_delta") => block["signature"] = delta["signature"].clone(),
                    Some("input_json_delta") => self
                        .inputs
                        .entry(index)
                        .or_default()
                        .push_str(delta["partial_json"].as_str().unwrap_or_default()),
                    _ => {}
                }
            }
            Some("message_delta") => {
                if let Some(reason) = event["delta"]["stop_reason"].as_str() {
                    self.stop_reason = Some(reason.to_owned());
                }
                if let Some(category) = event["delta"]["stop_details"]["category"].as_str() {
                    self.refusal = Some(category.to_owned());
                }
            }
            Some("error") => {
                let message = event["error"]["message"]
                    .as_str()
                    .unwrap_or("the stream failed");
                return Err(message.to_owned());
            }
            _ => {}
        }
        Ok(None)
    }

    /// The assistant message to keep, and the tools to run. No tools means the turn is
    /// over; a reply that was declined or cut off is an error, and its tools do not run.
    fn finish(mut self) -> Result<(Value, Vec<ToolCall>), String> {
        if self.stop_reason.as_deref() == Some("refusal") {
            let category = self.refusal.as_deref().unwrap_or("unspecified");
            return Err(format!("the model declined this request ({category})"));
        }
        whole(self.stop_reason.as_deref())?;
        let mut calls = Vec::new();
        for (index, block) in self.blocks.iter_mut().enumerate() {
            if block["type"] != "tool_use" {
                continue;
            }
            let input = parse_input(self.inputs.get(&(index as u64)).map_or("", String::as_str));
            // The block goes back to the API with the input it had; a broken one as
            // an empty object, answered with an error result.
            block["input"] = input.clone().unwrap_or_else(|_| json!({}));
            calls.push(ToolCall {
                id: block["id"].as_str().unwrap_or_default().to_owned(),
                name: block["name"].as_str().unwrap_or_default().to_owned(),
                input,
            });
        }
        let message = json!({ "role": "assistant", "content": self.blocks });
        if self.stop_reason.as_deref() != Some("tool_use") {
            calls.clear();
        }
        Ok((message, calls))
    }
}

// ---------------------------------------------------------------------------
// The session
// ---------------------------------------------------------------------------

/// The option of [`Shared::may_run`] that lets the call run.
const ALLOW: &str = "allow";
/// What the model reads for a call the user did not allow, as with the Claude Code CLI.
const REJECTED: &str = "The user rejected this tool call.";

/// Whether this call runs without asking. The other agents call the same tool with a shell
/// line, so this is the rule for that line.
fn runs_without_asking(tool: &str, input: &Value, auto_approve: bool) -> bool {
    // JSON has a quote only inside its strings, where the escape says the same.
    let input = input.to_string().replace('\'', "\\u0027");
    let line = format!("revb call {tool} '{input}'");
    let ask = json!({ "toolCall": { "rawInput": { "command": line } } });
    line_runs_without_asking(&ask, auto_approve)
}

struct Conversation {
    messages: Vec<Value>,
    /// Names that were handed to the control server; refusals never enter.
    dispatched: HashSet<String>,
    /// Connected at the first turn: the client and the tools it listed.
    control: Option<(ControlClient, Vec<Value>)>,
}

struct Shared {
    config: ApiConfig,
    api_key: Box<dyn Fn() -> Option<String> + Send + Sync>,
    control: Option<(String, String)>,
    profile: Option<Arc<ToolProfileState>>,
    wake: Box<dyn Fn() + Send + Sync>,
    inbox: Mutex<Vec<AgentEvent>>,
    conversation: Mutex<Conversation>,
    model: Mutex<String>,
    busy: AtomicBool,
    stopped: AtomicBool,
    /// The chat's setting. Whoever runs the session answers what is still asked with it on:
    /// the chat says yes, a workflow no.
    auto_approve: AtomicBool,
}

pub struct ApiSession {
    shared: Arc<Shared>,
}

impl Shared {
    fn emit(&self, event: AgentEvent) {
        self.inbox.lock().unwrap().push(event);
        (self.wake)();
    }

    /// An error once the session is gone: its turn ends without another request or tool.
    fn go_on(&self) -> Result<(), String> {
        if self.stopped.load(Ordering::Relaxed) {
            return Err("stopped".to_owned());
        }
        Ok(())
    }

    /// Send one request and read its event stream, handing each `data:` payload to
    /// `each`.
    fn stream(
        &self,
        key: &str,
        body: &Value,
        mut each: impl FnMut(&Value) -> Result<(), String>,
    ) -> Result<(), String> {
        let config = &self.config;
        let http = reqwest::blocking::Client::builder()
            // A model can think for minutes before the first token.
            .timeout(Duration::from_secs(900))
            .build()
            .map_err(|error| error.to_string())?;
        let request = match config.wire {
            Wire::ChatCompletions => http
                .post(format!("{}/chat/completions", config.base_url))
                .header("Authorization", format!("Bearer {key}")),
            Wire::Anthropic => {
                let request = http
                    .post(format!("{}/messages", config.base_url))
                    .header("x-api-key", key)
                    .header("anthropic-version", ANTHROPIC_VERSION);
                match body.get("fallbacks") {
                    Some(_) => request.header("anthropic-beta", FALLBACK_BETA),
                    None => request,
                }
            }
        };
        let response = request
            .header("Content-Type", "application/json")
            .body(body.to_string())
            .send()
            .map_err(|error| format!("{}: {error}", config.label))?;
        let status = response.status();
        if !status.is_success() {
            let text = response.text().unwrap_or_default();
            let detail = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|json| json["error"]["message"].as_str().map(str::to_owned))
                .unwrap_or(text);
            return Err(format!("{} answered {status}: {detail}", config.label));
        }
        for line in BufReader::new(response).lines() {
            self.go_on()?;
            let line = line.map_err(|error| format!("{}: {error}", config.label))?;
            let Some(data) = line.strip_prefix("data:").map(str::trim) else {
                continue;
            };
            if data == "[DONE]" {
                break;
            }
            if let Ok(payload) = serde_json::from_str::<Value>(data) {
                each(&payload)?;
            }
        }
        Ok(())
    }

    /// One request: the assistant message it produced and the tools it asked for.
    fn round(
        &self,
        key: &str,
        model: &str,
        messages: &[Value],
        tools: &[Value],
        allowed: &HashSet<String>,
    ) -> Result<(Value, Vec<ToolCall>), String> {
        match self.config.wire {
            Wire::ChatCompletions => {
                let body = chat_request(model, messages, chat_tools(tools, allowed));
                let mut reply = ChatReply::default();
                self.stream(key, &body, |chunk| {
                    if let Some(error) = chunk["error"]["message"].as_str() {
                        return Err(format!("{}: {error}", self.config.label));
                    }
                    if let Some(text) = reply.feed(chunk) {
                        self.emit(AgentEvent::Text(text));
                    }
                    Ok(())
                })?;
                reply.finish()
            }
            Wire::Anthropic => {
                let body = anthropic_request(model, messages, anthropic_tools(tools, allowed));
                let mut reply = AnthropicReply::default();
                self.stream(key, &body, |event| {
                    if let Some(text) = reply.feed(event)? {
                        self.emit(AgentEvent::Text(text));
                    }
                    Ok(())
                })?;
                reply.finish()
            }
        }
    }

    /// The whole turn: rounds until a reply asks for no tool.
    fn turn(&self, text: &str) -> Result<(), String> {
        let mut conversation = self.conversation.lock().unwrap();
        if conversation.control.is_none()
            && let Some((url, auth)) = &self.control
        {
            let mut client = ControlClient::connect(url, auth)?;
            let tools = client.list_tools()?;
            conversation.control = Some((client, tools));
        }
        conversation
            .messages
            .push(json!({ "role": "user", "content": text }));
        loop {
            self.go_on()?;
            let model = self.model.lock().unwrap().clone();
            // Asked before every request: the token of a login can end in the middle of a turn.
            let key = (self.api_key)().ok_or(self.config.missing_key)?;
            let tools = conversation
                .control
                .as_ref()
                .map(|(_, tools)| tools.clone())
                .unwrap_or_default();
            // Without a profile (no control server) there are no tools to gate.
            let allowed = match &self.profile {
                Some(profile) => begin_direct_turn(profile.get(), &conversation.dispatched),
                None => HashSet::new(),
            };
            let (message, calls) =
                self.round(&key, &model, &conversation.messages, &tools, &allowed)?;
            conversation.messages.push(message);
            if calls.is_empty() {
                return Ok(());
            }
            let mut results = Vec::new();
            for call in calls {
                self.go_on()?;
                let shown = call.input.clone().unwrap_or(Value::Null);
                self.emit(AgentEvent::ToolCall(call.name.clone(), shown));
                let (output, failed) = self.run_tool(&mut conversation, &call, &allowed);
                self.emit(AgentEvent::ToolResult(call.name.clone(), output.clone()));
                results.push((call.id, output, failed));
            }
            conversation.messages.extend(result_messages(
                self.config.wire,
                takes_pictures(&model),
                results,
            ));
        }
    }

    /// Whether this call may run: at once, or after the user said yes. Everything else is a
    /// no, also a stop and a question nobody can answer any more.
    fn may_run(&self, call: &ToolCall, input: &Value) -> bool {
        let auto_approve = self.auto_approve.load(Ordering::Relaxed);
        if runs_without_asking(&call.name, input, auto_approve) {
            return true;
        }
        let (tell, told) = mpsc::channel();
        self.emit(AgentEvent::Permission(PermissionAsk {
            request: json!({
                "sessionId": "api",
                "toolCall": { "toolCallId": call.id, "title": call.name, "rawInput": input },
                "options": [
                    { "optionId": ALLOW, "name": "Allow", "kind": "allow_once" },
                    { "optionId": "reject", "name": "Reject", "kind": "reject_once" },
                ],
            }),
            answer: Box::new(move |answer| {
                let yes = matches!(answer.outcome,
                    RequestPermissionOutcome::Selected { option_id } if option_id == ALLOW);
                let _ = tell.send(yes);
            }),
        }));
        // A session that ended before the question was in its inbox drops no question.
        self.go_on().is_ok() && told.recv().unwrap_or(false) && self.go_on().is_ok()
    }

    /// The tool's output and whether it failed. A refused or broken call is a failed
    /// result the model reads, not an error of the turn.
    fn run_tool(
        &self,
        conversation: &mut Conversation,
        call: &ToolCall,
        allowed: &HashSet<String>,
    ) -> (String, bool) {
        let input = match &call.input {
            Ok(input) => input,
            Err(error) => return (error.clone(), true),
        };
        // A tool outside the profile is refused below without a question.
        if allowed.contains(&call.name) && !self.may_run(call, input) {
            return (REJECTED.to_owned(), true);
        }
        if let Err(refusal) = take_direct_tool(&call.name, allowed, &mut conversation.dispatched) {
            return (refusal, true);
        }
        match conversation.control.as_mut() {
            Some((client, _)) => client
                .call_tool(&call.name, input)
                .unwrap_or_else(|error| (error, true)),
            None => ("no tool server".to_owned(), true),
        }
    }
}

impl ApiSession {
    /// `api_key` is asked at every request, so a key added meanwhile is picked up. `control` is
    /// the app's control server as (url, token), and `profile` its tool
    /// profile, which decides the tools each request offers.
    pub fn new(
        config: ApiConfig,
        model: Option<&str>,
        api_key: impl Fn() -> Option<String> + Send + Sync + 'static,
        control: Option<(&str, &str)>,
        profile: Option<Arc<ToolProfileState>>,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> Self {
        let model = model.unwrap_or(config.default_model).to_owned();
        Self {
            shared: Arc::new(Shared {
                config,
                api_key: Box::new(api_key),
                control: control.map(|(url, auth)| (url.to_owned(), auth.to_owned())),
                profile,
                wake: Box::new(wake),
                inbox: Mutex::new(Vec::new()),
                conversation: Mutex::new(Conversation {
                    messages: Vec::new(),
                    dispatched: HashSet::new(),
                    control: None,
                }),
                model: Mutex::new(model),
                busy: AtomicBool::new(false),
                stopped: AtomicBool::new(false),
                auto_approve: AtomicBool::new(true),
            }),
        }
    }
}

impl ChatAgent for ApiSession {
    fn send(&mut self, text: &str) -> Result<(), String> {
        if self.shared.busy.swap(true, Ordering::SeqCst) {
            return Err("the previous turn is still running".to_owned());
        }
        let (shared, text) = (self.shared.clone(), text.to_owned());
        std::thread::spawn(move || {
            let outcome = shared.turn(&text);
            shared.busy.store(false, Ordering::SeqCst);
            shared.emit(match outcome {
                Ok(()) => AgentEvent::Done,
                Err(error) => AgentEvent::Failed(error),
            });
        });
        Ok(())
    }

    fn drain(&mut self) -> Vec<AgentEvent> {
        std::mem::take(&mut *self.shared.inbox.lock().unwrap())
    }

    fn set_model(&mut self, model: &str) -> Result<(), String> {
        let mut current = self.shared.model.lock().unwrap();
        // The conversation so far can hold pictures.
        if takes_pictures(&current) && !takes_pictures(model) {
            return Err(format!("{model} takes no pictures"));
        }
        *current = model.to_owned();
        Ok(())
    }

    fn set_auto_approve(&mut self, on: bool) {
        self.shared.auto_approve.store(on, Ordering::Relaxed);
    }
}

impl Drop for ApiSession {
    fn drop(&mut self) {
        // The turn thread stops at the next line of its stream, or before its next tool.
        self.shared.stopped.store(true, Ordering::Relaxed);
        // A question nobody took yet is dropped with its answer, which ends the wait for it.
        self.shared.inbox.lock().unwrap().clear();
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU32;
    use std::sync::mpsc;

    use rever_chat_core::acp_permission::RequestPermissionResponse;
    use rever_control::socket::{Access, Call, Client, ControlServer, Reply, serve};
    use rever_control::tool_profile_state::ProfileSource;
    use rever_tool_profile::tool_profile::ToolProfile;
    use rstest::rstest;

    use super::*;

    const LONG: Duration = Duration::from_secs(20);

    /// A provider on this computer. The first request is answered with a reply that asks for
    /// `calls`, every later one with a reply that ends the turn. `requests` gets the bodies.
    fn fake_provider(calls: &[(&str, Value)], requests: Arc<Mutex<Vec<Value>>>) -> ApiConfig {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let calls: Vec<Value> = calls
            .iter()
            .enumerate()
            .map(|(index, (name, input))| {
                json!({ "index": index, "id": format!("c{index}"),
                    "function": { "name": name, "arguments": input.to_string() } })
            })
            .collect();
        let tools = json!({ "delta": { "tool_calls": calls }, "finish_reason": "tool_calls" });
        let end = json!({ "delta": { "content": "end" }, "finish_reason": "stop" });
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = BufReader::new(stream.unwrap());
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    stream.read_line(&mut line).unwrap();
                    let line = line.trim().to_ascii_lowercase();
                    if let Some(bytes) = line.strip_prefix("content-length:") {
                        length = bytes.trim().parse().unwrap();
                    }
                    if line.is_empty() {
                        break;
                    }
                }
                let mut body = vec![0; length];
                stream.read_exact(&mut body).unwrap();
                let mut requests = requests.lock().unwrap();
                let choice = if requests.is_empty() { &tools } else { &end };
                requests.push(serde_json::from_slice(&body).unwrap());
                drop(requests);
                let body = format!("data: {}\n\n", json!({ "choices": [choice] }));
                let head = "HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length:";
                let reply = format!("{head} {}\r\n\r\n{body}", body.len());
                stream.get_mut().write_all(reply.as_bytes()).unwrap();
            }
        });
        ApiConfig {
            base_url: Box::leak(format!("http://{address}").into_boxed_str()),
            ..ApiConfig::OPENAI
        }
    }

    /// A session with a [`fake_provider`], and an app that only notes the tools it is told
    /// to run.
    struct Chat {
        /// `None` once the user stopped it.
        session: Option<ApiSession>,
        events: VecDeque<AgentEvent>,
        requests: Arc<Mutex<Vec<Value>>>,
        ran: Arc<Mutex<Vec<String>>>,
        /// Woken with every event. Ends once the session and the thread of its turn are gone.
        woken: mpsc::Receiver<()>,
        _app: ControlServer,
        folder: PathBuf,
    }

    impl Drop for Chat {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.folder);
        }
    }

    impl Chat {
        /// `on_tool` runs in the app while a tool does.
        fn new(calls: &[(&str, Value)], on_tool: impl Fn() + Send + Sync + 'static) -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let folder = std::env::temp_dir().join(format!(
                "rever-api-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&folder).unwrap();
            let requests = Arc::<Mutex<Vec<Value>>>::default();
            let ran = Arc::<Mutex<Vec<String>>>::default();
            let socket = folder.join("s");
            let app = serve(&socket, "token", None, {
                let ran = ran.clone();
                Arc::new(move |call: Call, _: Access, _: &Client| {
                    if call.tool == "__catalog" {
                        return Reply::result(json!({ "tools": [] }));
                    }
                    ran.lock().unwrap().push(call.tool);
                    on_tool();
                    Reply::result(json!({ "content": [{ "type": "text", "text": "it ran" }] }))
                })
            })
            .unwrap();
            let profile = ToolProfileState::new(&folder);
            profile
                .set(ToolProfile::Probe, ProfileSource::User)
                .unwrap();
            let (wake, woken) = mpsc::channel();
            let session = ApiSession::new(
                fake_provider(calls, requests.clone()),
                None,
                || Some("key".to_owned()),
                Some((socket.to_str().unwrap(), "token")),
                Some(Arc::new(profile)),
                move || {
                    let _ = wake.send(());
                },
            );
            Self {
                session: Some(session),
                events: VecDeque::new(),
                requests,
                ran,
                woken,
                _app: app,
                folder,
            }
        }

        fn session(&mut self) -> &mut ApiSession {
            self.session.as_mut().expect("the session is not stopped")
        }

        /// The next event `pick` takes. The end of the turn is the end of the search.
        fn next<T>(&mut self, mut pick: impl FnMut(AgentEvent) -> Option<T>) -> Option<T> {
            loop {
                while let Some(event) = self.events.pop_front() {
                    let last = matches!(event, AgentEvent::Done | AgentEvent::Failed(_));
                    let picked = pick(event);
                    if picked.is_some() || last {
                        return picked;
                    }
                }
                let drained = self.session().drain();
                self.events.extend(drained);
                if self.events.is_empty() {
                    self.woken.recv_timeout(LONG).expect("the turn goes on");
                }
            }
        }

        /// The question before a tool runs; `None` when the turn ends without one.
        fn ask(&mut self) -> Option<PermissionAsk> {
            self.next(|event| match event {
                AgentEvent::Permission(ask) => Some(ask),
                _ => None,
            })
        }

        /// How the turn ended.
        fn end(&mut self) -> AgentEvent {
            self.next(|event| {
                matches!(event, AgentEvent::Done | AgentEvent::Failed(_)).then_some(event)
            })
            .unwrap()
        }

        /// What the app's Stop does.
        fn stop(&mut self) {
            self.session = None;
        }

        /// Whether the thread of the turn ends once the session is gone.
        fn thread_ends(&self) -> bool {
            loop {
                match self.woken.recv_timeout(LONG) {
                    Ok(()) => {}
                    Err(why) => return why == mpsc::RecvTimeoutError::Disconnected,
                }
            }
        }

        fn ran(&self) -> Vec<String> {
            self.ran.lock().unwrap().clone()
        }

        fn requests(&self) -> Vec<Value> {
            self.requests.lock().unwrap().clone()
        }
    }

    #[test]
    fn a_turn_runs_its_tools_and_hands_the_model_their_results() {
        let calls = [
            ("list_requests", json!({})),
            ("get_request", json!({ "id": "1" })),
        ];
        let mut chat = Chat::new(&calls, || {});
        chat.session().send("go").unwrap();
        assert_eq!(chat.end(), AgentEvent::Done);
        assert_eq!(chat.ran(), ["list_requests", "get_request"]);
        let requests = chat.requests();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1]["messages"][3]["content"], "it ran");
    }

    #[test]
    fn a_stop_ends_the_turn_before_the_next_tool_and_the_next_request() {
        let (begun, begin) = mpsc::channel();
        let (go, goes) = mpsc::channel::<()>();
        let goes = Mutex::new(goes);
        let calls = [("list_requests", json!({})), ("list_requests", json!({}))];
        let mut chat = Chat::new(&calls, move || {
            begun.send(()).unwrap();
            // Closed once the session is stopped, for a second tool too.
            let _ = goes.lock().unwrap().recv();
        });
        chat.session().send("go").unwrap();
        begin.recv_timeout(LONG).expect("the first tool runs");
        chat.stop();
        drop(go);
        assert!(chat.thread_ends());
        assert_eq!(chat.ran(), ["list_requests"]);
        assert_eq!(chat.requests().len(), 1);
    }

    /// A call the other agents ask about, too.
    fn risky() -> [(&'static str, Value); 1] {
        [("intruder_run", json!({ "url": "https://shop.test/login" }))]
    }

    fn answer(option: Option<&str>) -> RequestPermissionResponse {
        let outcome = match option {
            Some(id) => RequestPermissionOutcome::Selected {
                option_id: id.into(),
            },
            None => RequestPermissionOutcome::Cancelled,
        };
        RequestPermissionResponse { outcome }
    }

    #[rstest]
    #[case::yes(Some("allow"), "it ran")]
    #[case::no(Some("reject"), REJECTED)]
    #[case::an_option_that_was_not_offered(Some("allow_always"), REJECTED)]
    #[case::cancelled(None, REJECTED)]
    fn a_risky_tool_runs_only_after_a_yes(#[case] option: Option<&str>, #[case] result: &str) {
        let mut chat = Chat::new(&risky(), || {});
        chat.session().set_auto_approve(false);
        chat.session().send("go").unwrap();
        let ask = chat.ask().expect("the user is asked");
        assert_eq!(ask.request["toolCall"]["title"], "intruder_run");
        assert_eq!(ask.request["toolCall"]["rawInput"], risky()[0].1);
        std::thread::sleep(Duration::from_millis(100));
        assert!(chat.ran().is_empty(), "the tool ran before the answer");
        (ask.answer)(answer(option));
        assert_eq!(chat.end(), AgentEvent::Done);
        assert_eq!(chat.ran().len(), usize::from(result == "it ran"));
        assert_eq!(chat.requests()[1]["messages"][2]["content"], result);
    }

    #[test]
    fn a_question_that_is_dropped_counts_as_no() {
        let mut chat = Chat::new(&risky(), || {});
        chat.session().set_auto_approve(false);
        chat.session().send("go").unwrap();
        drop(chat.ask().expect("the user is asked"));
        assert_eq!(chat.end(), AgentEvent::Done);
        assert!(chat.ran().is_empty());
    }

    #[rstest]
    #[case::the_question_was_not_shown_yet(false)]
    #[case::the_yes_came_after_the_stop(true)]
    fn a_stop_counts_as_no(#[case] shown: bool) {
        let mut chat = Chat::new(&risky(), || {});
        chat.session().set_auto_approve(false);
        chat.session().send("go").unwrap();
        // The session wakes the app for the call and for the question.
        let ask = if shown {
            chat.ask()
        } else {
            chat.woken.recv_timeout(LONG).unwrap();
            chat.woken.recv_timeout(LONG).unwrap();
            None
        };
        chat.stop();
        if let Some(ask) = ask {
            (ask.answer)(answer(Some("allow")));
        }
        assert!(chat.thread_ends());
        assert!(chat.ran().is_empty());
        assert_eq!(chat.requests().len(), 1);
    }

    /// A workflow tells the session nothing and answers its questions with no, as those of
    /// the other agents.
    #[test]
    fn a_step_of_a_workflow_runs_no_risky_tool_on_its_own() {
        let calls = [("list_requests", json!({})), risky()[0].clone()];
        let mut step = Chat::new(&calls, || {});
        step.session().send("go").unwrap();
        let ask = step.ask().expect("whoever runs the step is asked");
        assert_eq!(ask.request["toolCall"]["title"], "intruder_run");
        (ask.answer)(answer(None));
        assert_eq!(step.end(), AgentEvent::Done);
        assert_eq!(step.ran(), ["list_requests"]);
    }

    #[test]
    fn on_ask_every_time_a_tool_that_only_reads_runs_without_a_question() {
        let calls = [
            ("list_requests", json!({})),
            ("browser_click", json!({ "ref": "r3" })),
        ];
        for auto_approve in [true, false] {
            let mut chat = Chat::new(&calls, || {});
            chat.session().set_auto_approve(auto_approve);
            chat.session().send("go").unwrap();
            let ask = chat.ask();
            let title = ask.map(|ask| ask.request["toolCall"]["title"].clone());
            let asked = (!auto_approve).then(|| json!("browser_click"));
            assert_eq!(title, asked);
        }
    }

    #[test]
    fn a_call_asks_when_the_line_of_another_agent_would() {
        // Whether it runs with auto-approve on, and on "Ask every time".
        let cases = [
            ("list_requests", json!({ "limit": 5 }), [true, true]),
            (
                "browser_type",
                json!({ "ref": "r1", "text": "it's 5; ls | wc" }),
                [true, false],
            ),
            ("browser_tabs", json!({ "action": "list" }), [true, true]),
            ("payload_probe", json!({ "id": "1" }), [false, false]),
            (
                "replay_request",
                json!({ "id": "1", "overrides": { "method": "POST" } }),
                [false, false],
            ),
            (
                "run_steps",
                json!({ "steps": [{ "tool": "intruder_run" }] }),
                [false, false],
            ),
        ];
        for (tool, input, runs) in cases {
            let answers = [true, false].map(|on| runs_without_asking(tool, &input, on));
            assert_eq!(answers, runs, "{tool} {input}");
        }
    }

    fn allowed(names: &[&str]) -> HashSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    fn catalog_tools() -> Vec<Value> {
        vec![
            json!({ "name": "list_requests", "description": "List", "inputSchema": { "type": "object" } }),
            json!({ "name": "intruder_run", "description": "Fuzz", "inputSchema": { "type": "object" } }),
        ]
    }

    #[test]
    fn puts_only_allowed_tools_in_request_in_each_api_format() {
        let chat = chat_tools(&catalog_tools(), &allowed(&["list_requests"]));
        assert_eq!(chat.len(), 1);
        assert_eq!(chat[0]["type"], "function");
        assert_eq!(chat[0]["function"]["name"], "list_requests");
        assert_eq!(chat[0]["function"]["parameters"]["type"], "object");

        let anthropic = anthropic_tools(&catalog_tools(), &allowed(&["list_requests"]));
        assert_eq!(anthropic.len(), 1);
        assert_eq!(anthropic[0]["input_schema"]["type"], "object");
        assert_eq!(anthropic[0]["eager_input_streaming"], true);
    }

    #[test]
    fn omits_tools_from_request_when_there_are_none() {
        let body = chat_request("gpt-4o", &[], Vec::new());
        assert!(body.get("tools").is_none());
        assert_eq!(body["stream"], true);
        let body = anthropic_request("claude-haiku-5-5", &[], Vec::new());
        assert!(body.get("tools").is_none());
        // 생각하기 설정은 보내지 않는다: 지금 모델들의 기본값(adaptive)을 쓴다.
        assert!(body.get("thinking").is_none());
        // 거절 대체 모델을 받는 모델에만 fallbacks를 넣는다.
        assert!(body.get("fallbacks").is_none());
        assert_eq!(
            anthropic_request("claude-opus-5-5", &[], Vec::new())["fallbacks"],
            "default"
        );
    }

    #[test]
    fn assembles_chat_completion_chunks_into_text_and_tool_calls() {
        let mut reply = ChatReply::default();
        let chunk = |delta: Value, finish: Value| json!({ "choices": [{ "delta": delta, "finish_reason": finish }] });
        assert_eq!(
            reply.feed(&chunk(json!({ "content": "확인" }), Value::Null)),
            Some("확인".into())
        );
        // 도구 호출은 조각마다 인자 JSON이 이어 붙는다.
        reply.feed(&chunk(
            json!({ "tool_calls": [{ "index": 0, "id": "c1", "function": { "name": "list_requests", "arguments": "{\"li" } }] }),
            Value::Null,
        ));
        reply.feed(&chunk(
            json!({ "tool_calls": [{ "index": 0, "function": { "arguments": "mit\":5}" } }] }),
            json!("tool_calls"),
        ));
        // 사용량만 담은 마지막 조각에는 choices가 없다.
        assert_eq!(reply.feed(&json!({ "choices": [], "usage": {} })), None);
        let (message, calls) = reply.finish().unwrap();
        assert_eq!(message["content"], "확인");
        assert_eq!(
            message["tool_calls"][0]["function"]["arguments"],
            "{\"limit\":5}"
        );
        assert_eq!(
            calls,
            [ToolCall {
                id: "c1".into(),
                name: "list_requests".into(),
                input: Ok(json!({ "limit": 5 }))
            }]
        );
    }

    #[test]
    fn reply_without_tool_call_ends_turn() {
        let mut reply = ChatReply::default();
        reply.feed(
            &json!({ "choices": [{ "delta": { "content": "끝" }, "finish_reason": "stop" }] }),
        );
        let (message, calls) = reply.finish().unwrap();
        assert_eq!(message, json!({ "role": "assistant", "content": "끝" }));
        assert!(calls.is_empty());
    }

    #[test]
    fn collects_messages_api_events_so_blocks_can_be_sent_back_as_is() {
        let mut reply = AnthropicReply::default();
        let events = [
            json!({ "type": "content_block_start", "index": 0, "content_block": { "type": "thinking", "thinking": "", "signature": "" } }),
            json!({ "type": "content_block_delta", "index": 0, "delta": { "type": "signature_delta", "signature": "sig" } }),
            json!({ "type": "content_block_start", "index": 1, "content_block": { "type": "text", "text": "" } }),
            json!({ "type": "content_block_delta", "index": 1, "delta": { "type": "text_delta", "text": "확인" } }),
            json!({ "type": "content_block_start", "index": 2, "content_block": { "type": "tool_use", "id": "t1", "name": "list_requests", "input": {} } }),
            json!({ "type": "content_block_delta", "index": 2, "delta": { "type": "input_json_delta", "partial_json": "{\"limit\"" } }),
            json!({ "type": "content_block_delta", "index": 2, "delta": { "type": "input_json_delta", "partial_json": ":5}" } }),
            json!({ "type": "message_delta", "delta": { "stop_reason": "tool_use" } }),
        ];
        let shown: Vec<String> = events
            .iter()
            .filter_map(|event| reply.feed(event).unwrap())
            .collect();
        assert_eq!(shown, ["확인"]);
        let (message, calls) = reply.finish().unwrap();
        // 생각 블록은 서명과 함께 그대로, 도구 블록은 파싱된 입력으로 남는다.
        assert_eq!(message["content"][0]["signature"], "sig");
        assert_eq!(message["content"][1]["text"], "확인");
        assert_eq!(message["content"][2]["input"], json!({ "limit": 5 }));
        assert_eq!(
            calls,
            [ToolCall {
                id: "t1".into(),
                name: "list_requests".into(),
                input: Ok(json!({ "limit": 5 }))
            }]
        );
    }

    #[test]
    fn refused_or_truncated_reply_is_error_without_running_tools() {
        let mut refused = AnthropicReply::default();
        refused
            .feed(&json!({ "type": "message_delta", "delta": { "stop_reason": "refusal", "stop_details": { "category": "cyber" } } }))
            .unwrap();
        assert_eq!(
            refused.finish().unwrap_err(),
            "the model declined this request (cyber)"
        );

        let mut cut = AnthropicReply::default();
        cut.feed(&json!({ "type": "message_delta", "delta": { "stop_reason": "max_tokens" } }))
            .unwrap();
        assert!(cut.finish().is_err());

        let mut failed = AnthropicReply::default();
        let error = json!({ "type": "error", "error": { "type": "overloaded_error", "message": "Overloaded" } });
        assert_eq!(failed.feed(&error), Err("Overloaded".into()));
    }

    #[test]
    fn broken_tool_input_becomes_empty_object_and_is_marked_error() {
        assert_eq!(parse_input(""), Ok(json!({})));
        assert!(
            parse_input("{\"a\":")
                .unwrap_err()
                .starts_with("INVALID_JSON")
        );
        assert!(parse_input("[1]").unwrap_err().starts_with("INVALID_JSON"));

        let mut reply = AnthropicReply::default();
        for event in [
            json!({ "type": "content_block_start", "index": 0, "content_block": { "type": "tool_use", "id": "t1", "name": "x", "input": {} } }),
            json!({ "type": "content_block_delta", "index": 0, "delta": { "type": "input_json_delta", "partial_json": "{\"a\":" } }),
            json!({ "type": "message_delta", "delta": { "stop_reason": "tool_use" } }),
        ] {
            reply.feed(&event).unwrap();
        }
        let (message, calls) = reply.finish().unwrap();
        assert_eq!(message["content"][0]["input"], json!({}));
        assert!(calls[0].input.is_err());
    }

    #[test]
    fn a_reply_that_was_cut_is_an_error_and_its_tools_do_not_run() {
        for (reason, why) in [
            (json!("length"), "the reply hit the output limit"),
            (json!("content_filter"), "the model declined this request"),
            (
                json!("model_context_window_exceeded"),
                "the conversation is too long for the model",
            ),
            (
                Value::Null,
                "the connection broke before the end of the reply",
            ),
        ] {
            let mut reply = ChatReply::default();
            reply.feed(&json!({ "choices": [{ "finish_reason": reason, "delta": {
                "content": "half", "tool_calls": [{ "index": 0, "id": "c1",
                    "function": { "name": "page_inject", "arguments": "{\"script\":\"let a" } }],
            } }] }));
            assert_eq!(reply.finish().unwrap_err(), why, "{reason}");

            let mut reply = AnthropicReply::default();
            reply
                .feed(&json!({ "type": "message_delta", "delta": { "stop_reason": reason } }))
                .unwrap();
            assert_eq!(reply.finish().unwrap_err(), why, "{reason}");
        }
    }

    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

    /// A PNG of this size as `browser_screenshot` returns it.
    fn screenshot(width: u32, height: u32) -> String {
        let mut png = std::io::Cursor::new(Vec::new());
        image::RgbaImage::new(width, height)
            .write_to(&mut png, image::ImageFormat::Png)
            .unwrap();
        let result =
            rever_tools_api::utils::ok_image("image/png", &BASE64.encode(png.into_inner()));
        let rever_tools_api::utils::Content::Text { text } = &result.content[0];
        text.clone()
    }

    #[test]
    fn a_screenshot_goes_to_the_model_as_a_picture() {
        let shot = screenshot(40, 30);
        let (_, data) = parse_image_data_url(&shot).unwrap();
        let results = || {
            vec![
                ("c1".to_owned(), shot.clone(), false),
                ("c2".to_owned(), "it ran".to_owned(), false),
            ]
        };
        let anthropic = result_messages(Wire::Anthropic, true, results());
        assert_eq!(
            anthropic,
            [json!({ "role": "user", "content": [
                { "type": "tool_result", "tool_use_id": "c1", "is_error": false, "content": [
                    { "type": "image", "source": { "type": "base64", "media_type": "image/png", "data": data } },
                ] },
                { "type": "tool_result", "tool_use_id": "c2", "is_error": false, "content": "it ran" },
            ] })]
        );
        // Every call has its answer before the picture comes.
        let chat = result_messages(Wire::ChatCompletions, true, results());
        let roles: Vec<_> = chat.iter().map(|message| &message["role"]).collect();
        assert_eq!(roles, ["tool", "tool", "user"]);
        assert_eq!(chat[2]["content"][0]["image_url"]["url"], shot);
        assert!(!chat[0]["content"].as_str().unwrap().contains(data));
    }

    #[test]
    fn a_model_without_pictures_reads_one_sentence_instead_of_a_screenshot() {
        for wire in [Wire::Anthropic, Wire::ChatCompletions] {
            let results = vec![("c1".to_owned(), screenshot(40, 30), false)];
            let messages = result_messages(wire, false, results);
            assert_eq!(messages.len(), 1);
            let text = messages[0].to_string();
            assert!(
                text.contains(NO_PICTURE) && !text.contains("base64"),
                "{text}"
            );
        }
        for (model, pictures) in [
            ("claude-opus-5-5", true),
            ("gpt-4o", true),
            ("o4-mini", true),
            ("grok-4.7", true),
            ("glm-5.3-flash", true),
            ("glm-5.3-flashx", true),
            ("glm-5.3", false),
            ("glm-4.6", false),
            ("deepseek-chat", false),
        ] {
            assert_eq!(takes_pictures(model), pictures, "{model}");
        }
    }

    #[test]
    fn a_large_screenshot_is_made_small_enough_for_every_provider() {
        let (mime_type, data) = picture(&screenshot(3_000, 1_500)).unwrap();
        let image = image::load_from_memory(&BASE64.decode(data).unwrap()).unwrap();
        assert_eq!((image.width(), image.height()), (2_000, 1_000));
        assert_eq!(mime_type, "image/png");
        // One whose size is fine goes as it is, and a broken one does not go at all.
        let small = screenshot(40, 30);
        let kept = picture(&small).map(|(_, data)| format!("data:image/png;base64,{data}"));
        assert_eq!(kept, Some(small));
        assert_eq!(picture("data:image/png;base64,AAAA"), None);
    }

    /// Answers one request after the other with a reply that ends for these reasons. What
    /// comes back is each request: its `Authorization` header and its body.
    fn provider(choices: Vec<Value>) -> (ApiConfig, std::sync::mpsc::Receiver<(String, Value)>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let (tell, told) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for choice in choices {
                let mut stream = BufReader::new(listener.accept().unwrap().0);
                let (mut key, mut length) = (String::new(), 0);
                loop {
                    let mut line = String::new();
                    stream.read_line(&mut line).unwrap();
                    let Some((name, value)) = line.trim().split_once(": ") else {
                        if line.trim().is_empty() {
                            break;
                        }
                        continue;
                    };
                    match name.to_ascii_lowercase().as_str() {
                        "authorization" => key = value.to_owned(),
                        "content-length" => length = value.parse().unwrap(),
                        _ => {}
                    }
                }
                let mut body = vec![0; length];
                stream.read_exact(&mut body).unwrap();
                let _ = tell.send((key, serde_json::from_slice(&body).unwrap()));
                let reply = format!("data: {}\n\n", json!({ "choices": [choice] }));
                let head = "HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length:";
                let reply = format!("{head} {}\r\n\r\n{reply}", reply.len());
                stream.get_mut().write_all(reply.as_bytes()).unwrap();
            }
        });
        let config = ApiConfig {
            base_url: Box::leak(base_url.into_boxed_str()),
            ..ApiConfig::OPENAI
        };
        (config, told)
    }

    /// A reply that asks for a tool, and how the last one ends.
    fn one_round_then(reason: &str) -> Vec<Value> {
        let call = json!({ "index": 0, "id": "c1",
            "function": { "name": "list_requests", "arguments": "{}" } });
        vec![
            json!({ "delta": { "tool_calls": [call] }, "finish_reason": "tool_calls" }),
            json!({ "delta": { "content": "half" }, "finish_reason": reason }),
        ]
    }

    fn turn_of(
        config: ApiConfig,
        key: impl Fn() -> Option<String> + Send + Sync + 'static,
    ) -> AgentEvent {
        let (wake, woken) = std::sync::mpsc::channel();
        let mut session = ApiSession::new(config, None, key, None, None, move || {
            let _ = wake.send(());
        });
        session.send("go").unwrap();
        loop {
            woken
                .recv_timeout(Duration::from_secs(20))
                .expect("the turn goes on");
            let end = session.drain().into_iter().find(|event| {
                matches!(
                    event,
                    AgentEvent::Done | AgentEvent::Unfinished(_) | AgentEvent::Failed(_)
                )
            });
            if let Some(end) = end {
                return end;
            }
        }
    }

    #[test]
    fn every_request_of_a_turn_asks_for_the_key_again() {
        let (config, requests) = provider(one_round_then("stop"));
        // The token of a login that is renewed while the turn runs.
        let asked = std::sync::atomic::AtomicU32::new(0);
        let key = move || Some(format!("token-{}", asked.fetch_add(1, Ordering::Relaxed)));
        assert_eq!(turn_of(config, key), AgentEvent::Done);
        let keys: Vec<String> = requests.iter().map(|(key, _)| key).collect();
        assert_eq!(keys, ["Bearer token-0", "Bearer token-1"]);
    }

    #[test]
    fn a_turn_whose_last_reply_was_cut_does_not_end_as_done() {
        let (config, _requests) = provider(one_round_then("length"));
        assert_eq!(
            turn_of(config, || Some("key".to_owned())),
            AgentEvent::Failed("the reply hit the output limit".into())
        );
    }

    #[test]
    fn a_session_with_pictures_is_not_handed_to_a_model_without() {
        let new = |model| ApiSession::new(ApiConfig::GLM, Some(model), || None, None, None, || {});
        assert!(new("glm-5.3-flash").set_model("glm-5.3").is_err());
        assert!(new("glm-5.3-flash").set_model("glm-5.3-flashx").is_ok());
        assert!(new("glm-5.3").set_model("glm-5.3-flash").is_ok());
    }
}
