//! `list_requests`, `list_endpoints`,
//! `get_request` and `get_request_initiator`.

use std::borrow::Cow;
use std::fmt;
use std::sync::{Arc, Mutex};

use rever_analysis::endpoints::{
    EndpointScope, EndpointSummary, SiteSplit, format_endpoints, split_by_site,
    summarize_endpoints, summarize_operations,
};
use rever_analysis::operation::{Shown, label};
use rever_analysis::value_origin::is_usual_header;
use rever_core::traffic::{ListFilter, Source, StoredRequest};
use rever_tools_api::sent::SentLog;
use rever_tools_api::tool::{TabRef, ToolContext, ToolDef};
use rever_tools_api::utils::{ResultStore, ToolResult, ok};
use serde::de::{Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::args::{Args, limit_prop, prop, schema, tab_prop};
use crate::js::{js_key_order, utf16_len};
use crate::{held, lock, ok_pretty, store};

/// The top level of a JSON document: an array's length or an object's keys.
/// Members are skipped, not built: JSON.parse accepts values serde_json cannot
/// hold (a lone surrogate escape, 1e999, nesting past 128 levels), and a body
/// can be megabytes.
enum TopLevel {
    Array(usize),
    Object(Map<String, Value>),
}

impl<'de> Deserialize<'de> for TopLevel {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TopVisitor;

        impl<'de> Visitor<'de> for TopVisitor {
            type Value = TopLevel;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a JSON array or object")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<TopLevel, A::Error> {
                let mut len = 0;
                while seq.next_element::<IgnoredAny>()?.is_some() {
                    len += 1;
                }
                Ok(TopLevel::Array(len))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<TopLevel, A::Error> {
                // A map keeps a repeated key at its first position, as a
                // JavaScript object does.
                let mut keys = Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    map.next_value::<IgnoredAny>()?;
                    keys.insert(key, Value::Null);
                }
                Ok(TopLevel::Object(keys))
            }
        }

        deserializer.deserialize_any(TopVisitor)
    }
}

// Top-level keys of a JSON response body, for the summary view. Returns None
// when the body isn't present/decodable JSON.
fn top_level_json_keys(entry: &StoredRequest) -> Option<Vec<String>> {
    if entry.response_body_base64 == Some(true) {
        return None;
    }
    let body = entry.response_body.as_deref().filter(|b| !b.is_empty())?;
    match serde_json::from_str(body).ok()? {
        TopLevel::Array(len) => Some(vec![format!("(array, length {len})")]),
        TopLevel::Object(keys) => {
            Some(js_key_order(keys).into_iter().map(|(key, _)| key).collect())
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Summary<'a> {
    request_id: &'a str,
    method: &'a str,
    url: Cow<'a, str>,
    /// What the call does where its address takes many operations.
    #[serde(skip_serializing_if = "Option::is_none")]
    operation: Option<String>,
    host: &'a str,
    resource_type: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mime_type: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    encoded_data_length: Option<u64>,
    started_at: u64,
}

/// The URL as a caller may see it: whole inside the app, with credential
/// parameter values masked for a caller outside it.
fn url_for_caller(url: &str) -> Cow<'_, str> {
    if rever_tools_api::caller::is_external() {
        rever_core::secret_scan::mask_url_secrets(url)
    } else {
        Cow::Borrowed(url)
    }
}

pub(crate) fn to_summary<'a>(e: &'a StoredRequest, shown: &Shown) -> Summary<'a> {
    Summary {
        request_id: &e.request_id,
        method: &e.method,
        url: url_for_caller(&e.url),
        operation: label(shown.names(e)),
        host: &e.host,
        resource_type: &e.resource_type,
        status: e.status,
        mime_type: e.mime_type.as_deref(),
        encoded_data_length: e.encoded_data_length,
        started_at: e.started_at,
    }
}

/// What the calls of the store are called, by all of them and not only by those of a page. A
/// call that is hidden from the caller has no say: its word would show in the names of others.
/// Nor has another tab, when a session of a scan `asked` for the calls of one: it may see no
/// more than that. The bodies are read after the store is unlocked, as in [`get_request`].
pub(crate) fn operations(ctx: &ToolContext, source: Source, asked: Option<u64>) -> Shown {
    use rever_tools_api::caller::{is_scans, sender};
    let of_a_scan = is_scans() && sender().is_some();
    let rows = store(ctx).snapshot(&ListFilter {
        limit: Some(usize::MAX),
        source,
        tab_id: asked.filter(|_| of_a_scan),
        ..ListFilter::default()
    });
    let rows = rows.iter().map(Arc::as_ref);
    Shown::read(rows.filter(|row| !held::hidden(row)))
}

// The agent addresses tabs by the index or the `t<number>` it sees in browser_tabs;
// resolve that to the tab's engine id (the `tab_id` stamped on captured requests).
pub(crate) async fn resolve_tab(ctx: &ToolContext, args: &Args<'_>) -> Result<Option<u64>, String> {
    let Some(tab) = TabRef::parse(args.get("tab"))? else {
        return Ok(None);
    };
    let tabs = ctx.browser.tabs().await?;
    Ok(Some(tabs[tab.index_in(&tabs)?].id))
}

tool!(
    ListRequests,
    ToolDef::new(
        "list_requests",
        "List recent network requests captured by the browser, newest first. Filter by host / method / type / operation / since. Response headers and body are NOT included — call get_request for details.",
        schema(
            json!({
                "host": prop("string", "Substring host filter (e.g. \"danawa.com\")"),
                "methodOrType": prop(
                    "string",
                    "Substring match against HTTP method (GET/POST...) or ResourceType (XHR/Fetch/Document...). XHR and Fetch find the same requests"
                ),
                "operation": prop(
                    "string",
                    "Substring of the operation where one address takes many (GraphQL, batchexecute, JSON-RPC, action=). A row shows the first of a batch and how many more: `Chat +2`"
                ),
                "since": prop("number", "Only include requests started after this epoch ms"),
                "tab": tab_prop("Only this tab, by its browser_tabs index or id like t3 (default: all tabs)"),
                "limit": limit_prop("Max items (default 50)", 200),
                "source": {
                    "description": "live = captured in this app (default), import = loaded with import_har, all = both",
                    "type": "string",
                    "enum": ["live", "import", "all"]
                }
            }),
            &[],
        ),
    ),
    |ctx, args| list_requests(ctx, &args).await
);

async fn list_requests(ctx: &ToolContext, args: &Args<'_>) -> Result<ToolResult, String> {
    let filter = ListFilter {
        host: args.str("host")?.map(str::to_owned),
        method_or_type: args.str("methodOrType")?.map(str::to_owned),
        since: args.since()?,
        limit: args.limit(200)?,
        tab_id: resolve_tab(ctx, args).await?,
        source: match args.str("source")? {
            None | Some("live") => Source::Live,
            Some("import") => Source::Import,
            Some("all") => Source::All,
            Some(_) => {
                return Err(
                    "invalid arguments: `source` must be one of live, import, all".to_owned(),
                );
            }
        },
        ..ListFilter::default()
    };
    let operation = args.str("operation")?.unwrap_or_default().to_lowercase();
    let brief = rever_tools_api::caller::is_brief();
    // The limit counts the rows that all filters leave.
    let rows = store(ctx).snapshot(&ListFilter {
        limit: Some(usize::MAX),
        ..filter.clone()
    });
    let names = operations(ctx, filter.source, filter.tab_id);
    let mut shown: Vec<&StoredRequest> = rows.iter().map(Arc::as_ref).collect();
    if !operation.is_empty() {
        let asked = |name: &String| name.to_lowercase().contains(&operation);
        shown.retain(|entry| {
            let own = names.names(entry);
            // Also as a row shows it: `Chat +2`.
            !held::hidden(entry)
                && (own.iter().any(asked) || label(own).as_ref().is_some_and(asked))
        });
    }
    // A picture or a style is asked for by its type.
    if brief && filter.method_or_type.is_none() {
        shown.retain(|entry| !rever_core::traffic::is_static_request(entry));
    }
    shown.truncate(
        filter
            .limit
            .unwrap_or(if brief { BRIEF_ROWS } else { ROWS }),
    );
    let shown: Vec<_> = shown.into_iter().map(held::for_caller).collect();
    if brief {
        let lines: Vec<String> = shown.iter().map(|entry| line_of(entry, &names)).collect();
        return Ok(ok(format!(
            "requestId method address operation, status, type, bytes; newest first, without files\n{}",
            lines.join("\n")
        )));
    }
    let rows: Vec<Summary> = shown
        .iter()
        .map(|entry| to_summary(entry, &names))
        .collect();
    ok_pretty(&rows)
}

/// Requests that a caller gets when it names no number, and those that a session of a scan
/// gets.
const ROWS: usize = 50;
const BRIEF_ROWS: usize = 40;

/// A request in one line.
fn line_of(entry: &StoredRequest, names: &Shown) -> String {
    let status = entry
        .status
        .map_or("no answer".to_owned(), |it| it.to_string());
    let size = entry.response_body.as_ref().map_or(0, String::len);
    let operation = label(names.names(entry)).map_or(String::new(), |it| format!(" {it}"));
    format!(
        "{} {} {}{operation}, {status}, {}, {size}",
        entry.request_id, entry.method, entry.url, entry.resource_type
    )
}

/// The letters of a body that a session sees at once.
const BRIEF_BODY: usize = 4_000;

/// `entry` without what every request has, and with the start of its bodies.
fn brief_of(entry: &StoredRequest) -> serde_json::Value {
    let telling = |headers: &Option<rever_core::traffic::Headers>| {
        let headers = headers.iter().flatten();
        let headers = headers.filter(|(name, _)| !is_usual_header(name));
        let headers = headers.map(|(name, value)| (name.clone(), json!(value)));
        serde_json::Value::Object(headers.collect())
    };
    let cut = |body: &str| match body.char_indices().nth(BRIEF_BODY) {
        Some((at, _)) => format!("{}…", &body[..at]),
        None => body.to_owned(),
    };
    let binary = entry.response_body_base64 == Some(true);
    let answer = entry.response_body.as_deref().filter(|_| !binary);
    let mut brief = json!({
        "requestId": entry.request_id,
        "method": entry.method,
        "url": entry.url,
        "requestHeaders": telling(&entry.request_headers),
        "sent": entry.request_text().map(|body| cut(&body)),
        "status": entry.status,
        "responseHeaders": telling(&entry.response_headers),
        "body": answer.map(cut),
    });
    let chars = answer.map_or(0, |body| body.chars().count());
    if chars > BRIEF_BODY {
        brief["bodyChars"] = json!(chars);
        brief["whole"] = json!("get_request with full=true");
    }
    brief
}

tool!(
    ListEndpoints,
    ToolDef::new(
        "list_endpoints",
        "Map of the API endpoints seen so far: answered requests of scripts, form posts, downloads, event streams and WebSockets grouped by method + origin + path as the Client tab and an export group them (an id such as 7, a UUID or KIT-1 becomes :id), one line each with call count, status codes and the latest requestId. An address that takes many operations (GraphQL, batchexecute, JSON-RPC, action=) has an indented line for each, and a batch counts in the line of each of its operations. Defaults to the current page's site (eTLD+1; other sites visited earlier are counted, not listed). Far smaller than list_requests. Call this first to find the API, then get_request the last=# id.",
        schema(
            json!({
                "host": prop(
                    "string",
                    "Substring host filter (e.g. \"api.example.com\"); replaces the current-site default"
                ),
                "all": prop("boolean", "Include every site in the store, not just the current page's"),
                "tab": tab_prop("Only endpoints captured in this tab, by its browser_tabs index or id like t3"),
                "limit": limit_prop("Max endpoints listed, and max operations of one (default 50)", 200)
            }),
            &[],
        ),
    ),
    |ctx, args| list_endpoints(ctx, &args).await
);

async fn list_endpoints(ctx: &ToolContext, args: &Args<'_>) -> Result<ToolResult, String> {
    let host = args.str("host")?;
    let all = args.bool("all")?.unwrap_or(false);
    let limit = args.limit(200)?.unwrap_or(50);
    let tab_id = resolve_tab(ctx, args).await?;

    let every_site = host.is_some_and(|host| !host.is_empty()) || all;
    // Asked before the store is locked: the guard cannot be held across an await.
    let page_url = if every_site {
        None
    } else {
        ctx.page_url().await
    };

    let rows = store(ctx).snapshot(&ListFilter {
        host: host.map(str::to_owned),
        limit: Some(usize::MAX),
        tab_id,
        ..ListFilter::default()
    });
    let rows = rows.iter().map(Arc::as_ref);
    // What the user did in a tab they held has no name for a caller outside the app.
    let may_name = |row: &StoredRequest| !held::hidden(row);
    let names = operations(ctx, Source::Live, tab_id);
    if every_site {
        return Ok(ok(format_endpoints(
            &shown_endpoints(summarize_operations(rows, &names, may_name)),
            limit,
            None,
        )));
    }
    let SiteSplit { site, same, other } = split_by_site(rows, page_url.as_deref());
    let scope = site.as_deref().map(|site| EndpointScope {
        site,
        other_sites: summarize_endpoints(other).len(),
    });
    Ok(ok(format_endpoints(
        &shown_endpoints(summarize_operations(same, &names, may_name)),
        limit,
        scope.as_ref(),
    )))
}

/// Endpoints as the caller may see them: a token in a path (`/reset/<token>`,
/// a JWT segment) masked for a caller outside the app.
fn shown_endpoints(mut endpoints: Vec<EndpointSummary>) -> Vec<EndpointSummary> {
    if rever_tools_api::caller::is_external() {
        for endpoint in &mut endpoints {
            endpoint.path = rever_core::secret_scan::mask_url_secrets(&endpoint.path).into_owned();
        }
    }
    endpoints
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LargeEntrySummary<'a> {
    request_id: &'a str,
    method: &'a str,
    url: Cow<'a, str>,
    host: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mime_type: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    encoded_data_length: Option<u64>,
    response_body_base64: bool,
    /// The store has only the start of the body, or nothing any more.
    #[serde(skip_serializing_if = "Option::is_none")]
    response_body_truncated: Option<bool>,
    body_chars: usize,
    response_body_top_keys: Option<Vec<String>>,
    hint: &'static str,
}

tool!(
    GetRequest,
    ToolDef::new(
        "get_request",
        "Return a captured request/response incl. headers and body. Small entries come back in full; large ones come back as a compact SUMMARY (method, url, status, content-type, body size, top-level JSON keys) — then pass full=true to page the complete entry via tool_result_more. full=false always returns the summary. If a body is base64-encoded, requestPostDataBase64 or responseBodyBase64 is true.",
        schema(
            json!({
                "requestId": { "type": "string", "description": "requestId returned by list_requests" },
                "full": prop(
                    "boolean",
                    "true = full entry (paged when large), false = summary only, omit = full when small"
                )
            }),
            &["requestId"],
        ),
    ),
    |ctx, args| get_request(ctx, &args)
);

fn get_request(ctx: &ToolContext, args: &Args) -> Result<ToolResult, String> {
    let request_id = args.required_str("requestId")?;
    let full = args.bool("full")?;
    // Copied out: masking runs after the store is unlocked, so a slow body never
    // holds up every tab's capture.
    let captured = store(ctx)
        .get(request_id)
        .map(|entry| held::for_caller(entry).into_owned());
    // What an agent sent itself has an id too, and only its own tools hand that out.
    let sent = || {
        let own = !rever_tools_api::caller::is_external();
        let sent = ctx.state::<SentLog>().get(request_id).filter(|_| own)?;
        Some((*sent).clone())
    };
    let Some(entry) = captured.or_else(sent) else {
        return Err(format!("unknown requestId: {request_id}"));
    };
    let entry = &entry;
    if rever_tools_api::caller::is_brief() && full != Some(true) {
        return ok_pretty(&brief_of(entry));
    }
    let text = if rever_tools_api::caller::is_external() {
        serde_json::to_string_pretty(&masked(entry)?)
    } else {
        serde_json::to_string_pretty(entry)
    }
    .map_err(|error| error.to_string())?;
    let summarize = || LargeEntrySummary {
        request_id: &entry.request_id,
        method: &entry.method,
        url: url_for_caller(&entry.url),
        host: &entry.host,
        status: entry.status,
        mime_type: entry.mime_type.as_deref(),
        encoded_data_length: entry.encoded_data_length,
        response_body_base64: entry.response_body_base64.unwrap_or(false),
        response_body_truncated: entry.response_body_truncated,
        body_chars: entry.response_body.as_deref().map_or(0, utf16_len),
        response_body_top_keys: top_level_json_keys(entry),
        hint: "entry too large for one response — call get_request with full=true to page headers and body",
    };
    // One store per process, shared with tool_result_more: both reach it as
    // this state type.
    let results = ctx.state::<Mutex<ResultStore>>();
    lock(&results)
        .ok_full_or_summary(text, summarize, full)
        .map_err(|error| error.to_string())
}

/// `entry` as a caller outside the app may see it: header names, not session secrets.
pub(crate) fn masked(entry: &StoredRequest) -> Result<Value, String> {
    let mut value = serde_json::to_value(entry).map_err(|error| error.to_string())?;
    rever_core::secret_scan::mask_credential_headers(&mut value);
    // And any other header named like a credential: x-airbnb-api-key.
    for key in ["requestHeaders", "responseHeaders"] {
        if let Some(headers) = value.get_mut(key) {
            rever_core::secret_scan::mask_secret_named_headers(headers);
        }
    }
    if let Some(sent) = rever_core::secret_scan::masked_request_body(entry) {
        value["requestPostData"] = sent.into();
    }
    // `mask_urls_in` reads an answer that is kept as text.
    if entry.response_body_base64 == Some(true)
        && let Some(answer) = rever_core::secret_scan::masked_response_body(entry)
    {
        value["responseBody"] = answer.into();
    }
    // The URL, Referer and Location carry the same credentials in a query,
    // and the request and response bodies their secret fields.
    rever_core::secret_scan::mask_urls_in(&mut value);
    Ok(value)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Frame<'a> {
    function_name: &'a str,
    url: &'a str,
    line: i64,
    column: i64,
    location: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Initiator<'a> {
    request_id: &'a str,
    method: &'a str,
    url: &'a str,
    initiator_type: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    initiator_url: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fired_from: Option<&'a str>,
    stack: &'a [Frame<'a>],
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<&'static str>,
}

tool!(
    GetRequestInitiator,
    ToolDef::new(
        "get_request_initiator",
        "Show what made a request fire: the initiator type (script/parser/preload/other) and the JavaScript call stack (top frame = the code that directly issued it). Only requests loaded with import_har have these: this build records none for a live one, which answers `unknown`. Find the code of a live one with grep_scripts for its path. Line and column are 1-based here: take 1 off both for resolve_source.",
        schema(
            json!({
                "requestId": { "type": "string", "description": "requestId returned by list_requests" }
            }),
            &["requestId"],
        ),
    ),
    |ctx, args| get_request_initiator(ctx, &args)
);

fn get_request_initiator(ctx: &ToolContext, args: &Args) -> Result<ToolResult, String> {
    let request_id = args.required_str("requestId")?;
    let store = store(ctx);
    let Some(entry) = store.get(request_id) else {
        return Err(format!("unknown requestId: {request_id}"));
    };
    let shown = held::for_caller(entry);
    let entry = &*shown;
    let stack: Vec<Frame> = entry
        .initiator_stack
        .iter()
        .flatten()
        .map(|f| {
            let line = f.line_number.saturating_add(1);
            let column = f.column_number.saturating_add(1);
            Frame {
                function_name: if f.function_name.is_empty() {
                    "(anonymous)"
                } else {
                    &f.function_name
                },
                url: &f.url,
                line,
                column,
                location: format!("{}:{line}:{column}", f.url),
            }
        })
        .collect();
    ok_pretty(&Initiator {
        request_id: &entry.request_id,
        method: &entry.method,
        url: &entry.url,
        initiator_type: entry.initiator_type.as_deref().unwrap_or("unknown"),
        initiator_url: entry.initiator_url.as_deref(),
        fired_from: stack.first().map(|top| top.location.as_str()),
        stack: &stack,
        note: stack.is_empty().then_some(
            "No call stack: this build records none for a live request, only a row of import_har can have one. grep_scripts for the path finds the code that sends it.",
        ),
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rever_core::traffic::{CallFrame, RequestPatch};
    use rever_tools_api::tool::ToolContext;

    use super::*;
    use crate::test_support::{FakeBrowser, call, call_json, ctx_with, put, request};

    #[tokio::test]
    async fn get_request_masks_credential_headers_for_external_callers_only() {
        let ctx = ToolContext::for_tests();
        let mut patch = request("1", "https://a.test/api", "GET", "XHR");
        patch.request_headers = Some(
            [
                ("authorization", "Bearer secret-token-value"),
                ("accept", "*/*"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect(),
        );
        patch.response_headers = Some(
            [(
                "set-cookie".to_owned(),
                "sid=s3cr3t-session-value".to_owned(),
            )]
            .into_iter()
            .collect(),
        );
        put(&ctx, patch, 0);
        let args = json!({ "requestId": "1" });
        let inside = call(&GetRequest, &ctx, args.clone()).await.unwrap();
        assert!(inside.contains("Bearer secret-token-value"), "{inside}");
        let outside = rever_tools_api::caller::as_external(call(&GetRequest, &ctx, args))
            .await
            .unwrap();
        assert!(!outside.contains("secret-token-value"), "{outside}");
        assert!(!outside.contains("s3cr3t-session-value"), "{outside}");
        assert!(outside.contains("*/*"), "{outside}");
    }

    /// Every output mode of get_request hides session cookies, any header named
    /// like a key or token, and the secret fields of both bodies from an outside
    /// caller (values are fake, on 127.0.0.1).
    #[tokio::test]
    async fn get_request_masks_every_credential_header_and_body_secret_outside() {
        let ctx = ToolContext::for_tests();
        let mut patch = request("1", "http://127.0.0.1:9/api", "POST", "XHR");
        let pairs = |list: &[(&str, &str)]| {
            list.iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect()
        };
        patch.request_headers = Some(pairs(&[
            ("Cookie", "sid=fake-cookie-value-1"),
            ("Authorization", "Bearer fake-bearer-value-2"),
            ("X-Airbnb-Api-Key", "fake-airbnb-key-value-3"),
            ("x-goog-api-key", "fake-goog-key-value-4"),
            ("X-Access-Token", "fake-access-token-value-5"),
            ("api-key", "fake-plain-key-value-6"),
            ("Accept", "application/json"),
        ]));
        patch.request_post_data = Some(r#"{"user":"kim","password":"fake-pass-value-7"}"#.into());
        patch.response_headers = Some(pairs(&[(
            "Set-Cookie",
            "sid=fake-set-cookie-value-8; Path=/",
        )]));
        patch.response_body = Some(r#"{"ok":true,"api_key":"fake-body-key-value-9"}"#.into());
        put(&ctx, patch, 0);
        let secrets = [
            "fake-cookie-value-1",
            "fake-bearer-value-2",
            "fake-airbnb-key-value-3",
            "fake-goog-key-value-4",
            "fake-access-token-value-5",
            "fake-plain-key-value-6",
            "fake-pass-value-7",
            "fake-set-cookie-value-8",
            "fake-body-key-value-9",
        ];
        for args in [
            json!({ "requestId": "1" }),
            json!({ "requestId": "1", "full": true }),
            json!({ "requestId": "1", "full": false }),
        ] {
            let outside =
                rever_tools_api::caller::as_external(call(&GetRequest, &ctx, args.clone()))
                    .await
                    .unwrap();
            for secret in secrets {
                assert!(
                    !outside.contains(secret),
                    "{args} shows {secret}: {outside}"
                );
            }
        }
        let outside = rever_tools_api::caller::as_external(call(
            &GetRequest,
            &ctx,
            json!({ "requestId": "1", "full": true }),
        ))
        .await
        .unwrap();
        assert!(outside.contains("application/json"), "{outside}");
        assert!(outside.contains(r#"\"user\":\"kim\""#), "{outside}");
        let inside = call(&GetRequest, &ctx, json!({ "requestId": "1" }))
            .await
            .unwrap();
        assert!(inside.contains("fake-airbnb-key-value-3"), "{inside}");
    }

    fn with_body(mut patch: RequestPatch, body: &str) -> RequestPatch {
        patch.response_body = Some(body.to_owned());
        patch
    }

    fn entry_with_body(body: &str, base64: bool) -> StoredRequest {
        StoredRequest {
            response_body: Some(body.to_owned()),
            response_body_base64: base64.then_some(true),
            ..StoredRequest::default()
        }
    }

    #[test]
    fn returns_top_level_json_keys_of_body_in_javascript_order() {
        let keys = |body: &str| top_level_json_keys(&entry_with_body(body, false));
        assert_eq!(
            keys(r#"{"b":1,"a":{"x":1},"2":0,"1":0}"#),
            Some(vec![
                "1".to_owned(),
                "2".to_owned(),
                "b".to_owned(),
                "a".to_owned()
            ])
        );
        assert_eq!(keys("[1,2,3]"), Some(vec!["(array, length 3)".to_owned()]));
        assert_eq!(keys("{}"), Some(Vec::new()));
    }

    #[test]
    fn no_keys_when_body_missing_base64_or_not_json_object() {
        assert_eq!(top_level_json_keys(&StoredRequest::default()), None);
        assert_eq!(top_level_json_keys(&entry_with_body("", false)), None);
        assert_eq!(
            top_level_json_keys(&entry_with_body("{\"a\":1}", true)),
            None
        );
        assert_eq!(top_level_json_keys(&entry_with_body("<html>", false)), None);
        assert_eq!(top_level_json_keys(&entry_with_body("42", false)), None);
        assert_eq!(top_level_json_keys(&entry_with_body("null", false)), None);
    }

    #[test]
    fn reads_top_level_keys_like_json_parse_even_beyond_serde_json() {
        let keys = |body: &str| top_level_json_keys(&entry_with_body(body, false));
        let ab = Some(vec!["a".to_owned(), "b".to_owned()]);
        // What Object.keys(JSON.parse(body)) gives in bun for each of these.
        // A lone surrogate escape in a value.
        assert_eq!(keys(r#"{"a":"\ud83d","b":1}"#), ab);
        // Numbers past the double range parse as Infinity and 0.
        assert_eq!(keys(r#"{"a":1e999,"b":-1E-999}"#), ab);
        // Nesting deeper than serde_json's recursion limit.
        let deep = format!("{}1{}", "{\"a\":".repeat(300), "}".repeat(300));
        assert_eq!(keys(&deep), Some(vec!["a".to_owned()]));
        let nested = format!("{}{}", "[".repeat(5000), "]".repeat(5000));
        assert_eq!(keys(&nested), Some(vec!["(array, length 1)".to_owned()]));
        // A repeated key keeps its first position.
        assert_eq!(
            keys(r#"{"a":1,"b":3,"a":2,"__proto__":4}"#),
            Some(vec!["a".to_owned(), "b".to_owned(), "__proto__".to_owned()])
        );
        assert_eq!(
            keys(r#"[1,[2,3],{"x":1}]"#),
            Some(vec!["(array, length 3)".to_owned()])
        );
        assert_eq!(keys(" \n{\"a\":1,\"b\":2}\t "), ab);
    }

    #[test]
    fn skipped_values_must_still_be_valid_json() {
        let keys = |body: &str| top_level_json_keys(&entry_with_body(body, false));
        // JSON.parse throws on each of these.
        for body in [
            r#"{"a":1}garbage"#,
            r#"{"a":01}"#,
            r#"{"a":"\x41"}"#,
            "{\"a\":\"tab\there\"}",
            "\u{feff}{\"a\":1}",
            r#"{"a":1,}"#,
            r#"{"a":[1,}"#,
            r#"{"a":tru}"#,
            r#"{"a":"\u12"}"#,
            r#"{a:1}"#,
            "[1,2",
        ] {
            assert_eq!(keys(body), None, "{body}");
        }
        assert_eq!(keys("\"str\""), None);
        assert_eq!(keys("true"), None);
        assert_eq!(keys("1e999"), None);
    }

    #[tokio::test]
    async fn list_requests_masks_credential_query_values_for_external_callers_only() {
        let ctx = ToolContext::for_tests();
        let url = "https://a.test/api?q=1&access_token=s3cr3t-token-value";
        put(&ctx, request("1", url, "GET", "XHR"), 0);
        let inside = call(&ListRequests, &ctx, json!({})).await.unwrap();
        assert!(inside.contains("s3cr3t-token-value"), "{inside}");
        let outside = rever_tools_api::caller::as_external(call(&ListRequests, &ctx, json!({})))
            .await
            .unwrap();
        assert!(!outside.contains("s3cr3t-token-value"), "{outside}");
        assert!(
            outside.contains("https://a.test/api?q=1&access_token=****"),
            "{outside}"
        );
    }

    fn sent(id: &str, url: &str, body: &str) -> RequestPatch {
        RequestPatch {
            request_post_data: Some(body.to_owned()),
            ..answered(id, url, "POST", "Fetch")
        }
    }

    const GQL: &str = "https://a.test/gql";

    fn operations_ctx() -> ToolContext {
        let ctx = ToolContext::for_tests();
        let batch = r#"[{"operationName":"Chat"},{"operationName":"Game"}]"#;
        for (at, patch) in [
            sent("1", GQL, r#"{"operationName":"Game"}"#),
            sent("2", GQL, batch),
            sent("3", "https://a.test/v1/looks", r#"{"action":"red-hat"}"#),
            sent("4", "https://a.test/v1/looks", r#"{"action":"old-hat"}"#),
            RequestPatch {
                user_held: Some(true),
                ..sent("5", GQL, r#"{"operationName":"Transfer"}"#)
            },
        ]
        .into_iter()
        .enumerate()
        {
            put(&ctx, patch, at as u64 + 1);
        }
        ctx
    }

    #[tokio::test]
    async fn a_row_names_its_operation_and_the_list_filters_by_it() {
        let ctx = operations_ctx();
        let rows = call_json(&ListRequests, &ctx, json!({})).await;
        let named = |rows: &Value| -> Vec<(String, Value)> {
            let rows = rows.as_array().unwrap().iter();
            rows.map(|row| {
                let id = row["requestId"].as_str().unwrap().to_owned();
                (id, row["operation"].clone())
            })
            .collect()
        };
        let row = |id: &str, name: Value| (id.to_owned(), name);
        assert_eq!(
            named(&rows),
            [
                row("5", json!("Transfer")),
                // A value that is new in every call is no operation.
                row("4", Value::Null),
                row("3", Value::Null),
                row("2", json!("Chat +1")),
                row("1", json!("Game")),
            ]
        );
        // Any name of a batch, in any case, and the limit counts what is left.
        let games = json!({ "operation": "game", "limit": 2 });
        let games = call_json(&ListRequests, &ctx, games).await;
        assert_eq!(
            named(&games),
            [row("2", json!("Chat +1")), row("1", json!("Game"))]
        );
        // And as the row shows it.
        let batch = json!({ "operation": "Chat +1" });
        let batch = call_json(&ListRequests, &ctx, batch).await;
        assert_eq!(named(&batch), [row("2", json!("Chat +1"))]);
        let waited = json!({ "path": "/gql", "since": 0 });
        let waited = call_json(&crate::wait::WaitForRequest, &ctx, waited).await;
        assert_eq!(waited["request"], rows[4]);
    }

    /// What the user did in a tab they held after a hand-off has no name outside.
    #[tokio::test]
    async fn an_outside_caller_gets_no_operation_of_a_held_request() {
        use rever_tools_api::caller::as_external;
        let ctx = operations_ctx();
        let all = json!({ "all": true });
        assert_eq!(
            call(&ListEndpoints, &ctx, all.clone()).await.unwrap(),
            "2 endpoint(s), most-called first. get_request the last=# id for details.\n\
             POST https://a.test/gql ×3 [200] last=#5\n  \
             Game ×2 [200] last=#2\n  \
             Transfer ×1 [200] last=#5\n  \
             Chat ×1 [200] last=#2\n\
             POST https://a.test/v1/looks ×2 [200] last=#4"
        );
        for (tool, args) in [
            (&ListEndpoints as &dyn rever_tools_api::tool::Tool, all),
            (&ListRequests, json!({})),
        ] {
            let outside = as_external(call(tool, &ctx, args)).await.unwrap();
            assert!(outside.contains("Chat"), "{outside}");
            assert!(!outside.contains("Transfer"), "{outside}");
        }
        let asked = json!({ "operation": "Transfer" });
        let outside = as_external(call(&ListRequests, &ctx, asked)).await;
        assert_eq!(outside.unwrap(), "[]");
    }

    /// A word is an operation once it comes again. When it came first in a tab the user held,
    /// an outside caller that sends it too must not learn that.
    #[tokio::test]
    async fn a_held_request_does_not_give_the_call_of_an_outside_caller_a_name() {
        use rever_tools_api::caller::as_external;
        let ctx = ToolContext::for_tests();
        let pay = |id: &str, held: bool| RequestPatch {
            user_held: Some(held),
            ..sent(id, "https://a.test/v1/pay", r#"{"action":"transfer"}"#)
        };
        put(&ctx, pay("1", true), 1);
        put(&ctx, pay("2", false), 2);
        let named = "\"operation\": \"transfer\"";
        let inside = call(&ListRequests, &ctx, json!({})).await.unwrap();
        assert_eq!(inside.matches(named).count(), 2, "{inside}");
        for (tool, args) in [
            (&ListRequests as &dyn rever_tools_api::tool::Tool, json!({})),
            (&ListEndpoints, json!({ "all": true })),
            (
                &crate::wait::WaitForRequest,
                json!({ "path": "/v1/pay", "since": 0 }),
            ),
        ] {
            let outside = as_external(call(tool, &ctx, args)).await.unwrap();
            assert!(outside.contains("/v1/pay"), "{outside}");
            assert!(!outside.contains("transfer"), "{outside}");
        }
    }

    /// Both lists judge a word by all calls, also when they show those of one host.
    #[tokio::test]
    async fn both_lists_name_the_same_operations_when_they_are_narrowed() {
        let ctx = ToolContext::for_tests();
        for (id, tab) in [("1", 7), ("2", 8)] {
            let review = RequestPatch {
                tab_id: Some(tab),
                ..sent(id, "https://a.test/v1/review", r#"{"action":"approve"}"#)
            };
            put(&ctx, review, tab);
        }
        let one = store(&ctx).snapshot(&ListFilter {
            tab_id: Some(7),
            ..ListFilter::default()
        });
        let names = operations(&ctx, Source::Live, Some(7));
        assert_eq!(names.names(&one[0]), ["approve"]);
        let endpoints = summarize_operations(one.iter().map(Arc::as_ref), &names, |_| true);
        assert_eq!(endpoints[0].operations[0].name, "approve");
    }

    /// A session of a scan of a public site may know its own tab only. A name would tell it
    /// that another tab sent the same word.
    #[tokio::test]
    async fn a_session_of_a_scan_learns_no_name_from_another_tab() {
        use rever_tools_api::caller::{AgentId, add_scan_session, as_own_agent};
        use rever_tools_api::tool::TabInfo;
        let tab = |id: u64, number: u32| TabInfo {
            id,
            number,
            ..TabInfo::default()
        };
        let ctx = crate::test_support::ctx_with(Arc::new(crate::test_support::FakeBrowser {
            tabs: vec![tab(7, 3), tab(8, 4)],
            ..Default::default()
        }));
        for (id, tab) in [("1", 7), ("2", 8)] {
            let review = RequestPatch {
                tab_id: Some(tab),
                ..sent(id, "https://a.test/v1/review", r#"{"action":"approve"}"#)
            };
            put(&ctx, review, tab);
        }
        add_scan_session(92, None);
        for (process, named) in [("pid:92:1", false), ("pid:93:1", true)] {
            let own = json!({ "tab": "t3" });
            let list = call(&ListEndpoints, &ctx, own);
            let list = as_own_agent(AgentId::own(process), list).await.unwrap();
            assert!(list.contains("/v1/review"), "{list}");
            assert_eq!(list.contains("approve"), named, "{process}: {list}");
        }
        // A word that comes again in its own tab is a name for it too.
        let again = RequestPatch {
            tab_id: Some(7),
            ..sent("3", "https://a.test/v1/review", r#"{"action":"approve"}"#)
        };
        put(&ctx, again, 9);
        let list = call(&ListEndpoints, &ctx, json!({ "tab": "t3" }));
        let list = as_own_agent(AgentId::own("pid:92:1"), list).await.unwrap();
        assert!(list.contains("approve"), "{list}");
    }

    /// Calls `tool` with many large bodies in the store. Whether another thread got the store
    /// while some of the names were read and some were not.
    async fn is_free_while_names_are_read(
        tool: &dyn rever_tools_api::tool::Tool,
        args: Value,
    ) -> bool {
        use std::sync::atomic::{AtomicBool, Ordering};
        const ROWS: usize = 30;
        let ctx = ToolContext::for_tests();
        let list = "0,".repeat(80_000);
        let body = format!(r#"{{"operationName":"Game","list":[{list}0]}}"#);
        for id in 0..ROWS {
            put(&ctx, sent(&id.to_string(), GQL, &body), id as u64);
        }
        let done = Arc::new(AtomicBool::new(false));
        let watcher = std::thread::spawn({
            let (traffic, done) = (Arc::clone(&ctx.traffic), Arc::clone(&done));
            move || {
                while !done.load(Ordering::Relaxed) {
                    let store = lock(&traffic);
                    let rows = store.live_snapshot().into_iter();
                    let read = rows.filter(|row| row.name.known().is_some()).count();
                    drop(store);
                    if (1..ROWS).contains(&read) {
                        return true;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                false
            }
        });
        let answer = call(tool, &ctx, args).await.unwrap();
        done.store(true, Ordering::Relaxed);
        assert!(answer.contains("Game"), "{answer}");
        watcher.join().unwrap()
    }

    #[tokio::test]
    async fn the_store_is_free_while_the_names_are_read() {
        for (tool, args) in [
            (&ListRequests as &dyn rever_tools_api::tool::Tool, json!({})),
            (&ListEndpoints, json!({ "all": true })),
            (
                &crate::wait::WaitForRequest,
                json!({ "path": "/gql", "since": 0 }),
            ),
        ] {
            // On a busy machine the other thread can miss one whole call.
            let mut free = false;
            for _ in 0..10 {
                free = free || is_free_while_names_are_read(tool, args.clone()).await;
            }
            assert!(free, "{args}");
        }
    }

    /// A session of a scan reads all its earlier answers again at each turn. It gets a line for
    /// each request and none for a file, and of one request what tells it from others.
    #[tokio::test]
    async fn a_session_of_a_scan_gets_short_answers_and_nobody_else_does() {
        use rever_tools_api::caller::{AgentId, add_scan_session, as_own_agent, set_brief};
        let ctx = ToolContext::for_tests();
        let long = "x".repeat(BRIEF_BODY + 50);
        let mut call_row = request("1", "https://a.test/api/x?q=1", "GET", "XHR");
        call_row.status = Some(200);
        call_row.response_body = Some(long);
        let headers = [("accept", "*/*"), ("x-team", "7")];
        let headers = headers.map(|(name, value)| (name.to_owned(), value.to_owned()));
        call_row.request_headers = Some(headers.into_iter().collect());
        put(&ctx, call_row, 0);
        put(
            &ctx,
            request("2", "https://a.test/a.png", "GET", "Image"),
            1,
        );
        put(&ctx, sent("3", GQL, r#"{"operationName":"Game"}"#), 2);
        add_scan_session(88, None);
        set_brief(true);
        let session = || AgentId::own("pid:88:1");
        let list = as_own_agent(session(), call(&ListRequests, &ctx, json!({}))).await;
        let list = list.unwrap();
        assert!(
            list.contains("1 GET https://a.test/api/x?q=1, 200, XHR, 4050"),
            "{list}"
        );
        assert!(!list.contains("a.png"), "{list}");
        assert!(
            list.contains("\n3 POST https://a.test/gql Game, 200, Fetch, 0"),
            "{list}"
        );
        let one = |full: bool| json!({ "requestId": "1", "full": full });
        let brief = as_own_agent(
            session(),
            call(&GetRequest, &ctx, json!({ "requestId": "1" })),
        );
        let brief: Value = serde_json::from_str(&brief.await.unwrap()).unwrap();
        assert_eq!(brief["requestHeaders"], json!({ "x-team": "7" }));
        assert_eq!(brief["bodyChars"], 4050);
        assert_eq!(
            brief["body"].as_str().unwrap().chars().count(),
            BRIEF_BODY + 1
        );
        let whole = as_own_agent(session(), call(&GetRequest, &ctx, one(true))).await;
        assert!(whole.unwrap().contains("responseBody"));
        // What it sent with another tool can be read by its id.
        let row = StoredRequest {
            url: "https://a.test/api/x?q=2".to_owned(),
            method: "GET".to_owned(),
            response_body: Some("of the second".to_owned()),
            ..StoredRequest::default()
        };
        let log = ctx.state::<SentLog>();
        let id = as_own_agent(session(), async { log.keep(row) })
            .await
            .unwrap();
        let args = json!({ "requestId": id });
        let sent = as_own_agent(session(), call(&GetRequest, &ctx, args.clone())).await;
        assert!(sent.unwrap().contains("of the second"));
        let outside = rever_tools_api::caller::as_external(call(&GetRequest, &ctx, args)).await;
        assert!(outside.unwrap_err().contains("unknown requestId"));
        // The agent of the chat asks once and wants all of it.
        let chat = AgentId::own("pid:89:1");
        let list = as_own_agent(chat, call(&ListRequests, &ctx, json!({}))).await;
        set_brief(false);
        assert!(list.unwrap().contains("a.png"));
    }

    #[tokio::test]
    async fn get_request_masks_credential_query_values_for_external_callers_only() {
        let ctx = ToolContext::for_tests();
        let url = "https://a.test/api?apikey=s3cr3t-key-value";
        put(&ctx, request("1", url, "GET", "XHR"), 0);
        let args = json!({ "requestId": "1" });
        let inside = call(&GetRequest, &ctx, args.clone()).await.unwrap();
        assert!(inside.contains("s3cr3t-key-value"), "{inside}");
        let outside = rever_tools_api::caller::as_external(call(&GetRequest, &ctx, args))
            .await
            .unwrap();
        assert!(!outside.contains("s3cr3t-key-value"), "{outside}");
        assert!(outside.contains("apikey=****"), "{outside}");
    }

    #[tokio::test]
    async fn request_list_is_newest_first_summary_omitting_missing_fields() {
        let ctx = ToolContext::for_tests();
        put(
            &ctx,
            request("1", "https://a.test/x", "GET", "Document"),
            100,
        );
        let mut second = request("2", "https://api.b.test/v1?q=1", "POST", "XHR");
        second.status = Some(201);
        second.mime_type = Some("application/json".to_owned());
        second.encoded_data_length = Some(12);
        second.response_body = Some("{}".to_owned());
        put(&ctx, second, 200);

        let text = call(&ListRequests, &ctx, json!({})).await.unwrap();
        assert_eq!(
            text,
            r#"[
  {
    "requestId": "2",
    "method": "POST",
    "url": "https://api.b.test/v1?q=1",
    "host": "api.b.test",
    "resourceType": "XHR",
    "status": 201,
    "mimeType": "application/json",
    "encodedDataLength": 12,
    "startedAt": 200
  },
  {
    "requestId": "1",
    "method": "GET",
    "url": "https://a.test/x",
    "host": "a.test",
    "resourceType": "Document",
    "startedAt": 100
  }
]"#
        );
    }

    #[tokio::test]
    async fn filters_request_list_by_host_method_since_and_limit() {
        let ctx = ToolContext::for_tests();
        put(
            &ctx,
            request("1", "https://a.test/1", "GET", "Document"),
            100,
        );
        put(
            &ctx,
            request("2", "https://api.a.test/2", "POST", "XHR"),
            200,
        );
        put(&ctx, request("3", "https://b.test/3", "GET", "Fetch"), 300);

        let ids = |rows: Value| -> Vec<String> {
            rows.as_array()
                .into_iter()
                .flatten()
                .filter_map(|row| row.get("requestId")?.as_str().map(str::to_owned))
                .collect()
        };
        let by_host = call_json(&ListRequests, &ctx, json!({ "host": "a.test" })).await;
        assert_eq!(ids(by_host), ["2", "1"]);
        for kind in ["Fetch", "XHR"] {
            let by_type = call_json(&ListRequests, &ctx, json!({ "methodOrType": kind })).await;
            assert_eq!(ids(by_type), ["3", "2"], "{kind}");
        }
        let by_method = call_json(&ListRequests, &ctx, json!({ "methodOrType": "post" })).await;
        assert_eq!(ids(by_method), ["2"]);
        let since = call_json(&ListRequests, &ctx, json!({ "since": 199.5 })).await;
        assert_eq!(ids(since), ["3", "2"]);
        let limited = call_json(&ListRequests, &ctx, json!({ "limit": 1 })).await;
        assert_eq!(ids(limited), ["3"]);
    }

    #[tokio::test]
    async fn source_selects_imported_har_or_live_capture() {
        let ctx = ToolContext::for_tests();
        put(&ctx, request("live", "https://a.test/", "GET", "XHR"), 100);
        lock(&ctx.traffic).import_requests(vec![StoredRequest {
            request_id: "har:x:0".to_owned(),
            url: "https://old.test/".to_owned(),
            host: "old.test".to_owned(),
            method: "GET".to_owned(),
            resource_type: "XHR".to_owned(),
            started_at: 50,
            ..StoredRequest::default()
        }]);
        let count = |rows: Value| rows.as_array().map_or(0, Vec::len);
        assert_eq!(count(call_json(&ListRequests, &ctx, json!({})).await), 1);
        let imported = call_json(&ListRequests, &ctx, json!({ "source": "import" })).await;
        assert_eq!(imported[0]["requestId"], "har:x:0");
        let all = call_json(&ListRequests, &ctx, json!({ "source": "all" })).await;
        assert_eq!(count(all), 2);
        assert_eq!(
            call(&ListRequests, &ctx, json!({ "source": "disk" })).await,
            Err("invalid arguments: `source` must be one of live, import, all".to_owned())
        );
    }

    #[tokio::test]
    async fn invalid_args_and_tab_filter_are_error_results() {
        let ctx = ToolContext::for_tests();
        assert!(
            call(&ListRequests, &ctx, json!({ "limit": 201 }))
                .await
                .is_err()
        );
        assert!(
            call(&ListRequests, &ctx, json!({ "host": 3 }))
                .await
                .is_err()
        );
        assert!(
            call(&ListRequests, &ctx, json!({ "tab": 1.5 }))
                .await
                .is_err()
        );
        // A tab filter on a ctx with no tabs can't resolve the index → error.
        assert!(
            call(&ListRequests, &ctx, json!({ "tab": 0 }))
                .await
                .is_err()
        );
        assert!(
            call(&ListEndpoints, &ctx, json!({ "tab": 2 }))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn resolves_tab_index_and_filters_to_that_tabs_requests() {
        use rever_tools_api::tool::TabInfo;
        use std::sync::Arc;

        // browser_tabs index 0 → id 10, index 1 → id 20.
        let ctx = ctx_with(Arc::new(FakeBrowser {
            tabs: vec![
                TabInfo {
                    id: 10,
                    ..TabInfo::default()
                },
                TabInfo {
                    id: 20,
                    number: 2,
                    ..TabInfo::default()
                },
            ],
            ..FakeBrowser::default()
        }));
        let tab_req = |id: &str, tab: u64| {
            let mut patch = request(id, "https://x.test/a", "GET", "XHR");
            patch.tab_id = Some(tab);
            patch
        };
        put(&ctx, tab_req("a", 10), 1);
        put(&ctx, tab_req("b", 20), 2);

        // tab:0 resolves to id 10 → only request "a".
        let rows = call_json(&ListRequests, &ctx, json!({ "tab": 0 })).await;
        let ids: Vec<&str> = rows
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["requestId"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["a"]);
        // tab:1 → id 20 → only "b".
        let rows = call_json(&ListRequests, &ctx, json!({ "tab": 1 })).await;
        assert_eq!(rows[0]["requestId"], "b");
        // A stable id finds its tab by number.
        let rows = call_json(&ListRequests, &ctx, json!({ "tab": "t2" })).await;
        assert_eq!(rows[0]["requestId"], "b");
        // Out-of-range index errors.
        assert!(
            call(&ListRequests, &ctx, json!({ "tab": 9 }))
                .await
                .is_err()
        );
    }

    fn endpoints_ctx(page_url: Option<&str>) -> ToolContext {
        let ctx = ctx_with(Arc::new(FakeBrowser {
            page_url: page_url.map(str::to_owned),
            ..FakeBrowser::default()
        }));
        for (at, (id, url, method, kind)) in [
            ("1", "https://api.shop.test/items/1", "GET", "XHR"),
            ("2", "https://api.shop.test/items/2", "GET", "XHR"),
            ("3", "https://other.test/track", "POST", "Fetch"),
            ("4", "https://www.shop.test/", "GET", "Document"),
        ]
        .into_iter()
        .enumerate()
        {
            put(&ctx, answered(id, url, method, kind), 100 * (at as u64 + 1));
        }
        ctx
    }

    fn answered(id: &str, url: &str, method: &str, kind: &str) -> RequestPatch {
        RequestPatch {
            status: Some(200),
            ..request(id, url, method, kind)
        }
    }

    #[tokio::test]
    async fn endpoints_narrow_to_current_page_site_and_count_the_rest() {
        let ctx = endpoints_ctx(Some("https://www.shop.test/cart"));
        assert_eq!(
            call(&ListEndpoints, &ctx, json!({})).await.unwrap(),
            "1 endpoint(s) on site shop.test, most-called first. get_request the last=# id for details.\n\
             GET https://api.shop.test/items/:id ×2 [200] last=#2\n\
             (1 endpoint(s) on other sites hidden — pass all=true to include them)"
        );
    }

    #[tokio::test]
    async fn all_or_host_skips_narrowing_to_site() {
        let ctx = endpoints_ctx(Some("https://www.shop.test/cart"));
        assert_eq!(
            call(&ListEndpoints, &ctx, json!({ "all": true }))
                .await
                .unwrap(),
            "2 endpoint(s), most-called first. get_request the last=# id for details.\n\
             GET https://api.shop.test/items/:id ×2 [200] last=#2\n\
             POST https://other.test/track ×1 [200] last=#3"
        );
        assert_eq!(
            call(&ListEndpoints, &ctx, json!({ "host": "other" }))
                .await
                .unwrap(),
            "1 endpoint(s), most-called first. get_request the last=# id for details.\n\
             POST https://other.test/track ×1 [200] last=#3"
        );
        // An empty host is falsy in the TypeScript: the site default still applies.
        let scoped = call(&ListEndpoints, &ctx, json!({ "host": "" }))
            .await
            .unwrap();
        assert!(scoped.starts_with("1 endpoint(s) on site shop.test"));
        let limited = call(&ListEndpoints, &ctx, json!({ "all": true, "limit": 1 }))
            .await
            .unwrap();
        assert!(limited.ends_with("last=#2\n… +1 more"), "{limited}");
    }

    #[tokio::test]
    async fn shows_all_sites_when_page_url_unknown() {
        let ctx = endpoints_ctx(None);
        let text = call(&ListEndpoints, &ctx, json!({})).await.unwrap();
        assert!(
            text.starts_with("2 endpoint(s), most-called first."),
            "{text}"
        );

        let empty = ToolContext::for_tests();
        assert_eq!(
            call(&ListEndpoints, &empty, json!({})).await.unwrap(),
            "No API endpoints captured yet."
        );
    }

    #[tokio::test]
    async fn returns_small_request_whole_as_is() {
        let ctx = ToolContext::for_tests();
        let mut patch = with_body(request("1", "https://a.test/x", "GET", "XHR"), "{\"a\":1}");
        patch.status = Some(200);
        put(&ctx, patch, 100);

        let entry = call_json(&GetRequest, &ctx, json!({ "requestId": "1" })).await;
        assert_eq!(
            entry,
            json!({
                "requestId": "1", "url": "https://a.test/x", "host": "a.test", "method": "GET",
                "resourceType": "XHR", "startedAt": 100, "status": 200, "responseBody": "{\"a\":1}"
            })
        );
        assert_eq!(
            call(&GetRequest, &ctx, json!({ "requestId": "nope" })).await,
            Err("unknown requestId: nope".to_owned())
        );
        assert!(call(&GetRequest, &ctx, json!({})).await.is_err());
        assert!(
            call(&GetRequest, &ctx, json!({ "requestId": "1", "full": 1 }))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn large_request_returns_summary_and_full_reads_it_in_chunks() {
        let ctx = ToolContext::for_tests();
        // 한 is one UTF-16 unit and three bytes: bodyChars counts units.
        let body = format!("{{\"items\":\"{}\",\"total\":1}}", "한".repeat(13_000));
        let mut patch = with_body(request("big", "https://a.test/list", "GET", "Fetch"), &body);
        patch.status = Some(200);
        patch.mime_type = Some("application/json".to_owned());
        put(&ctx, patch, 100);

        let expected = json!({
            "requestId": "big",
            "method": "GET",
            "url": "https://a.test/list",
            "host": "a.test",
            "status": 200,
            "mimeType": "application/json",
            "responseBodyBase64": false,
            "bodyChars": 13_022,
            "responseBodyTopKeys": ["items", "total"],
            "hint": "entry too large for one response — call get_request with full=true to page headers and body"
        });
        let summary = call_json(&GetRequest, &ctx, json!({ "requestId": "big" })).await;
        assert_eq!(summary, expected);
        // The key order is the TypeScript's, not alphabetical.
        let keys: Vec<&String> = summary.as_object().unwrap().keys().collect();
        assert_eq!(keys[..3], ["requestId", "method", "url"]);

        let paged = call(
            &GetRequest,
            &ctx,
            json!({ "requestId": "big", "full": true }),
        )
        .await
        .unwrap();
        assert!(
            paged.starts_with("{\n  \"url\": \"https://a.test/list\","),
            "{}",
            &paged[..40]
        );
        assert!(paged.contains("Call tool_result_more with resultId=\"res_1\""));
        // The parked text is in the state tool_result_more reads.
        let results = ctx.state::<Mutex<ResultStore>>();
        assert!(
            lock(&results)
                .get_result_slice("res_1", 0, Some(10))
                .is_some()
        );
    }

    #[tokio::test]
    async fn full_false_summarizes_small_request_and_non_json_body_keys_are_null() {
        let ctx = ToolContext::for_tests();
        put(
            &ctx,
            with_body(request("1", "https://a.test/x", "GET", "XHR"), "<html>"),
            100,
        );
        let summary = call_json(
            &GetRequest,
            &ctx,
            json!({ "requestId": "1", "full": false }),
        )
        .await;
        assert_eq!(summary["bodyChars"], 6);
        assert_eq!(summary["responseBodyTopKeys"], Value::Null);
        assert_eq!(summary.get("status"), None);
        assert_eq!(summary.get("responseBodyTruncated"), None);
    }

    #[tokio::test]
    async fn the_summary_says_that_only_a_part_of_the_body_was_kept() {
        let ctx = ToolContext::for_tests();
        let mut patch = with_body(request("1", "https://a.test/x", "GET", "XHR"), "AAAA");
        patch.response_body_truncated = Some(true);
        put(&ctx, patch, 100);
        let asked = json!({ "requestId": "1", "full": false });
        let summary = call_json(&GetRequest, &ctx, asked).await;
        assert_eq!(summary["responseBodyTruncated"], true);
    }

    #[tokio::test]
    async fn shows_call_stack_with_one_based_lines_and_columns() {
        let ctx = ToolContext::for_tests();
        let mut patch = request("1", "https://a.test/api", "POST", "Fetch");
        patch.initiator_type = Some("script".to_owned());
        patch.initiator_url = Some("https://a.test/app.js".to_owned());
        patch.initiator_stack = Some(vec![
            CallFrame {
                function_name: "send".to_owned(),
                url: "https://a.test/app.js".to_owned(),
                line_number: 9,
                column_number: 4,
            },
            CallFrame {
                function_name: String::new(),
                url: "https://a.test/app.js".to_owned(),
                line_number: 0,
                column_number: 0,
            },
        ]);
        put(&ctx, patch, 100);

        let text = call(&GetRequestInitiator, &ctx, json!({ "requestId": "1" }))
            .await
            .unwrap();
        assert_eq!(
            text,
            r#"{
  "requestId": "1",
  "method": "POST",
  "url": "https://a.test/api",
  "initiatorType": "script",
  "initiatorUrl": "https://a.test/app.js",
  "firedFrom": "https://a.test/app.js:10:5",
  "stack": [
    {
      "functionName": "send",
      "url": "https://a.test/app.js",
      "line": 10,
      "column": 5,
      "location": "https://a.test/app.js:10:5"
    },
    {
      "functionName": "(anonymous)",
      "url": "https://a.test/app.js",
      "line": 1,
      "column": 1,
      "location": "https://a.test/app.js:1:1"
    }
  ]
}"#
        );
    }

    #[tokio::test]
    async fn adds_note_with_reason_when_stack_missing() {
        let ctx = ToolContext::for_tests();
        put(
            &ctx,
            request("1", "https://a.test/", "GET", "Document"),
            100,
        );
        let out = call_json(&GetRequestInitiator, &ctx, json!({ "requestId": "1" })).await;
        assert_eq!(
            out,
            json!({
                "requestId": "1", "method": "GET", "url": "https://a.test/",
                "initiatorType": "unknown", "stack": [],
                "note": "No call stack: this build records none for a live request, only a row of import_har can have one. grep_scripts for the path finds the code that sends it."
            })
        );
        assert_eq!(
            call(&GetRequestInitiator, &ctx, json!({ "requestId": "x" })).await,
            Err("unknown requestId: x".to_owned())
        );
    }

    /// The secret is in the text for the agent inside Rever and gone for a
    /// caller outside it, which sees `****` instead.
    async fn assert_masked_outside(
        tool: &dyn rever_tools_api::tool::Tool,
        ctx: &ToolContext,
        args: serde_json::Value,
        secrets: &[&str],
    ) -> String {
        let inside = call(tool, ctx, args.clone()).await.unwrap();
        let outside = rever_tools_api::caller::as_external(call(tool, ctx, args))
            .await
            .unwrap();
        for secret in secrets {
            assert!(inside.contains(secret), "{secret} {inside}");
            assert!(!outside.contains(secret), "{secret} {outside}");
        }
        assert!(outside.contains("****"), "{outside}");
        outside
    }

    #[tokio::test]
    async fn get_request_initiator_masks_url_credentials_for_external_callers() {
        let ctx = ToolContext::for_tests();
        let mut patch = request(
            "1",
            "https://a.test/api?access_token=s3cr3t-a",
            "GET",
            "XHR",
        );
        patch.initiator_url = Some("https://a.test/page?sid=s3cr3t-b".to_owned());
        put(&ctx, patch, 0);
        let args = json!({ "requestId": "1" });
        assert_masked_outside(&GetRequestInitiator, &ctx, args, &["s3cr3t-a", "s3cr3t-b"]).await;
    }

    #[tokio::test]
    async fn get_request_masks_referer_location_and_userinfo_for_external_callers() {
        let ctx = ToolContext::for_tests();
        let mut patch = request(
            "1",
            "https://bob:s3cr3t-pass@a.test/login",
            "GET",
            "Document",
        );
        patch.request_headers = Some(
            [
                ("Referer", "https://a.test/r?token=s3cr3t-ref"),
                // A JWT under a header name no list knows.
                (
                    "x-app-session",
                    "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln",
                ),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect(),
        );
        patch.response_headers = Some(
            [("location", "/cb?code=s3cr3t-code&state=s1")]
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
        );
        put(&ctx, patch, 0);
        let args = json!({ "requestId": "1" });
        let outside = assert_masked_outside(
            &GetRequest,
            &ctx,
            args,
            &[
                "s3cr3t-pass",
                "s3cr3t-ref",
                "s3cr3t-code",
                "eyJzdWIiOiIxIn0",
            ],
        )
        .await;
        assert!(outside.contains("https://****@a.test/login"), "{outside}");
        assert!(outside.contains("/cb?code=****&state=s1"), "{outside}");
    }

    #[tokio::test]
    async fn list_endpoints_masks_path_tokens_for_external_callers() {
        let ctx = ToolContext::for_tests();
        let url = "https://a.test/api/reset-password/k3j9x2m8q7w1e5r6t4y0";
        put(&ctx, answered("1", url, "POST", "XHR"), 0);
        let outside = assert_masked_outside(
            &ListEndpoints,
            &ctx,
            json!({ "all": true }),
            &["k3j9x2m8q7w1e5r6t4y0"],
        )
        .await;
        assert!(outside.contains("/api/reset-password/****"), "{outside}");
    }

    /// A form login with a token response and a JSON login with a nested token:
    /// an outside caller reads the shape, not the secrets; the app reads all.
    #[tokio::test]
    async fn get_request_masks_secret_body_fields_for_external_callers() {
        let ctx = ToolContext::for_tests();
        let mut form = request("1", "https://a.test/login", "POST", "Document");
        form.request_post_data = Some("username=kim&password=s3cr3t-pw&otp_code=s3cr3t-otp".into());
        form.response_body = Some(
            r#"{"access_token":"s3cr3t-at","refresh_token":"s3cr3t-rt","expires_in":3600}"#.into(),
        );
        put(&ctx, form, 0);
        let mut json_login = request("2", "https://a.test/api/login", "POST", "XHR");
        json_login.request_post_data =
            Some(r#"{"user":{"email":"a@b.test","credentials":{"password":"s3cr3t-pw2"}}}"#.into());
        json_login.response_body =
            Some(r#"{"data":{"session":{"token":"s3cr3t-tok"}},"ok":true}"#.into());
        put(&ctx, json_login, 1);
        let outside = assert_masked_outside(
            &GetRequest,
            &ctx,
            json!({ "requestId": "1" }),
            &["s3cr3t-pw", "s3cr3t-otp", "s3cr3t-at", "s3cr3t-rt"],
        )
        .await;
        assert!(outside.contains("username=kim&password=****"), "{outside}");
        assert!(outside.contains(r#"\"expires_in\":3600"#), "{outside}");
        let outside = assert_masked_outside(
            &GetRequest,
            &ctx,
            json!({ "requestId": "2" }),
            &["s3cr3t-pw2", "s3cr3t-tok"],
        )
        .await;
        assert!(outside.contains("a@b.test"), "{outside}");
        assert!(outside.contains(r#"\"ok\":true"#), "{outside}");
        let har = assert_masked_outside(
            &crate::har::HarExport,
            &ctx,
            json!({}),
            &["s3cr3t-pw", "s3cr3t-at", "s3cr3t-tok"],
        )
        .await;
        assert!(har.contains("username"), "{har}");
    }

    /// base64 would carry the password between the parts of an upload past the mask.
    #[tokio::test]
    async fn a_binary_upload_with_a_password_is_hidden_from_external_callers() {
        let ctx = ToolContext::for_tests();
        let part = "--b\r\nContent-Disposition: form-data; name=";
        let upload = |name: &str, value: &str| {
            let text = format!("{part}\"{name}\"\r\n\r\n{value}\r\n{part}\"f\"\r\n\r\n");
            let body = [text.as_bytes(), b"\x89PNG\0\xff\r\n--b--"].concat();
            rever_core::traffic::encode_request_body(body).text
        };
        let other_ctx = ToolContext::for_tests();
        let (secret, plain) = (upload("password", "s3cr3t-pw"), upload("note", "hello"));
        let typed = |kind: &str| ("Content-Type".to_owned(), kind.to_owned());
        for (id, body) in [("secret", &secret), ("plain", &plain)] {
            let mut patch = request(id, "https://a.test/up", "POST", "XHR");
            patch.request_post_data = Some(body.clone());
            patch.request_post_data_base64 = Some(true);
            patch.request_headers = Some([typed("multipart/form-data; boundary=b")].into());
            put(&ctx, patch, 1);
        }
        let shown = json!({ "requestId": "secret" });
        assert_masked_outside(&GetRequest, &ctx, shown, &[&secret]).await;
        // What nobody can judge by its names: zlib that says it is text, a body in brotli.
        let packed = rever_core::traffic::encode_request_body(b"\x78\x9c\xce\0s3cr3t".to_vec());
        let mut patch = request("packed", "https://a.test/up", "POST", "XHR");
        patch.request_post_data = Some(packed.text.clone());
        patch.request_post_data_base64 = Some(true);
        patch.request_headers = Some([typed("text/plain")].into());
        put(&ctx, patch.clone(), 1);
        let other = rever_core::traffic::encode_request_body(b"\xceother packing".to_vec());
        patch.request_id = "encoded".to_owned();
        patch.request_post_data = Some(other.text.clone());
        let encoding = ("Content-Encoding".to_owned(), "br".to_owned());
        patch.request_headers = Some([typed("application/json"), encoding].into());
        put(&ctx, patch, 1);
        let hidden = [secret.as_str(), &packed.text, &other.text];
        let har = assert_masked_outside(&crate::har::HarExport, &ctx, json!({}), &hidden).await;
        assert!(har.contains(&plain), "{har}");
        // A type without names is no reason to hide one. A token in it is, and a gRPC
        // message that says that it is compressed.
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.c2lnbmF0dXJlLWZha2U";
        for (kind, body, shown) in [
            (
                "application/x-protobuf",
                b"\x08\x96\x01\x12\x03abc\xff".to_vec(),
                true,
            ),
            ("", b"\x82\xa4name\xff".to_vec(), true),
            (
                "application/grpc-web+proto",
                b"\0\0\0\0\x02\x08\x96".to_vec(),
                true,
            ),
            (
                "application/grpc-web+proto",
                b"\x01\0\0\0\x02\x08\x96".to_vec(),
                false,
            ),
            (
                "application/x-protobuf",
                [&b"\x0a\xff"[..], jwt.as_bytes()].concat(),
                false,
            ),
        ] {
            let sent = rever_core::traffic::encode_request_body(body);
            let mut patch = request("typed", "https://a.test/up", "POST", "XHR");
            patch.request_post_data = Some(sent.text.clone());
            patch.request_post_data_base64 = Some(true);
            patch.request_headers = Some([typed(kind)].into());
            put(&other_ctx, patch, 1);
            let args = json!({ "requestId": "typed" });
            let outside = rever_tools_api::caller::as_external(call(&GetRequest, &other_ctx, args));
            let outside = outside.await.unwrap();
            assert_eq!(outside.contains(&sent.text), shown, "{kind}: {outside}");
        }
        // What is hidden is not taken over as the body.
        let har: serde_json::Value = serde_json::from_str(&har).unwrap();
        let rows = rever_core::har_import::har_to_entries(&har, "a").unwrap();
        let whole = rows
            .entries
            .iter()
            .map(|row| row.check_body_is_whole().is_ok());
        assert_eq!(whole.collect::<Vec<_>>(), [false, false, true, false]);
    }

    /// An answer is kept as base64 when its type names no text or one byte of it is no UTF-8.
    #[tokio::test]
    async fn a_binary_answer_with_a_token_is_hidden_from_external_callers() {
        let ctx = ToolContext::for_tests();
        let kept = |body: &[u8]| rever_core::traffic::encode_body(body.to_vec(), "").text;
        let utf8 = kept(br#"{"access_token":"s3cr3t-at"}"#);
        // A Korean name as EUC-KR has it.
        let korean = kept(b"{\"name\":\"\xc8\xab\xb1\xe6\",\"access_token\":\"s3cr3t-at\"}");
        let packed = kept(b"\x1f\x8b\x08\0s3cr3t-at");
        // The HAR has its start only, which ends inside a letter.
        let text = "한".repeat(70_000);
        let long = kept(format!(r#"{{"access_token":"s3cr3t-at","texts":"{text}"}}"#).as_bytes());
        let picture = kept(b"\x89PNG\r\n\x1a\n\0\xff");
        let bodies = [&utf8, &korean, &packed, &long, &picture];
        for (n, body) in bodies.into_iter().enumerate() {
            let mut patch = request(&n.to_string(), "https://a.test/api", "GET", "XHR");
            patch.response_body = Some(body.clone());
            patch.response_body_base64 = Some(true);
            put(&ctx, patch, n as u64);
        }
        let hidden = [&utf8[..], &korean, &packed, &long[..400]];
        for (n, body) in hidden.iter().enumerate() {
            let args = json!({ "requestId": n.to_string(), "full": true });
            assert_masked_outside(&GetRequest, &ctx, args, &[body]).await;
        }
        let har = assert_masked_outside(&crate::har::HarExport, &ctx, json!({}), &hidden).await;
        assert!(har.contains(&picture), "{har}");
        // An import takes what is hidden for a part, as it does for a request.
        let har: serde_json::Value = serde_json::from_str(&har).unwrap();
        let rows = rever_core::har_import::har_to_entries(&har, "a").unwrap();
        let cut = rows.entries.iter().map(|row| row.response_body_truncated);
        let cut: Vec<_> = cut.map(|cut| cut == Some(true)).collect();
        assert_eq!(cut, [false, true, true, true, true]);
        let bare = json!({ "includeBodies": false });
        let bare = rever_tools_api::caller::as_external(call(&crate::har::HarExport, &ctx, bare));
        assert!(!bare.await.unwrap().contains("****"));
    }
}
