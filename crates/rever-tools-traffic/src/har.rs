//! `har_export` and `import_har`.

use std::borrow::Cow;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rever_analysis::har_build::to_headers;
use rever_core::har_import::{CUT_BODY, MAX_HAR_BYTES, har_text, har_to_entries};
use rever_core::paths::is_on_a_drive;
use rever_core::secret_scan::{masked_request_body, masked_response_body};
use rever_core::traffic::{ListFilter, MAX_IMPORTED_BODY_BYTES, StoredRequest};
use rever_tools_api::tool::{ToolContext, ToolDef};
use rever_tools_api::utils::{ToolResult, ok};
use serde::Serialize;
use serde_json::{Map, Value, json};
use url::Url;

use crate::args::{Args, limit_prop, prop, schema};
use crate::js::{INVALID_TIME, js_key_order, to_iso_string, utf16_len, utf16_prefix};
use crate::{held, ok_pretty, store};

// At most 256KB of body per entry, and 50MB for the whole JSON response.
const BODY_TRUNCATE_BYTES: usize = 256 * 1024;
const HAR_RESPONSE_SIZE_LIMIT: usize = 50 * 1024 * 1024;
// Keep pages bounded. The cursor lets the caller fetch older entries.
const HAR_PAGE_BYTES: usize = 900 * 1024;
/// Room on a page for the cursor to the next one.
const CURSOR_BYTES: usize = 2 * 1024;

/// Why a row has no response body, when it had one that was not kept.
fn body_not_kept(row: &StoredRequest) -> Option<String> {
    row.response_body_error
        .clone()
        .or_else(|| (row.response_body_truncated == Some(true)).then(|| "body not kept".to_owned()))
}

/// The comment of a body the capture itself has only a part of.
fn cut_note() -> String {
    format!("{CUT_BODY} (the capture does not hold the whole body)")
}

/// Cuts the request body and the answer of `entry` to `units` UTF-16 units each. One that
/// is cut says how long it was, and an import takes it for a part.
fn cut_bodies(entry: &mut Value, units: usize) {
    for at in ["/request/postData", "/response/content"] {
        let Some(Value::Object(part)) = entry.pointer_mut(at) else {
            continue;
        };
        let Some(text) = part.get("text").and_then(Value::as_str) else {
            continue;
        };
        let whole = utf16_len(text);
        if whole > units {
            // Four characters of base64 are three bytes.
            let kept = utf16_prefix(text, units / 4 * 4).to_owned();
            part.insert("text".to_owned(), kept.into());
            part.entry("comment")
                .or_insert_with(|| format!("{CUT_BODY} (original {whole} bytes)").into());
        }
    }
}

/// Hides the bodies of `full` in its `entry` of which a caller outside the app may see nothing:
/// those that are no text. `mask_urls_in` reads the other ones.
fn hide_binary_bodies(full: &StoredRequest, entry: &mut Value) {
    type Shown = fn(&StoredRequest) -> Option<Cow<'_, str>>;
    let answer = full.response_body_base64 == Some(true);
    for (at, judged, shown) in [
        // The base64 of a grpc-web-text call is kept as the text that it is.
        ("/request/postData", true, masked_request_body as Shown),
        ("/response/content", answer, masked_response_body),
    ] {
        if judged
            && let Some(part) = entry.pointer_mut(at)
            && part.get("text").is_some()
            && shown(full).as_deref() == Some("****")
        {
            set(part, "text", "****");
            set(part, "comment", cut_note());
        }
    }
}

fn set(object: &mut Value, key: &str, value: impl Into<Value>) {
    if let Some(map) = object.as_object_mut() {
        map.insert(key.to_owned(), value.into());
    }
}

/// One HAR entry, or `Ok(None)` for a request that cannot be exported.
fn har_entry(full: &StoredRequest, include_bodies: bool) -> Result<Option<Value>, String> {
    let started_date_time = to_iso_string(full.started_at).ok_or(INVALID_TIME)?;
    let time_ms = match full.completed_at {
        // Within toISOString's range, so the subtraction cannot overflow.
        Some(completed) if completed != 0 => i64::try_from(completed)
            .unwrap_or(i64::MAX)
            .saturating_sub(i64::try_from(full.started_at).unwrap_or(i64::MAX)),
        _ => -1,
    };

    // A single entry whose URL won't parse (devtools://, empty) used to kill
    // the whole export with "Invalid URL" — skip it per-entry and surface the
    // count on the log instead.
    let Ok(req_url) = Url::parse(&full.url) else {
        return Ok(None);
    };
    let query_string: Vec<Value> = req_url
        .query_pairs()
        .map(|(name, value)| json!({ "name": name, "value": value }))
        .collect();

    let post_data = full.request_post_data.as_deref().filter(|p| !p.is_empty());
    let binary = full.request_post_data_base64 == Some(true);
    let sent_whole = full.check_body_is_whole().is_ok();
    let mut request = json!({
        "method": full.method,
        "url": full.url,
        "httpVersion": "HTTP/1.1",
        "cookies": [],
        "headers": to_headers(full.request_headers.as_ref()),
        "queryString": query_string,
        "headersSize": -1,
        "bodySize": match full.request_bytes() {
            Some(bytes) if binary => bytes.len(),
            _ => post_data.map_or(0, utf16_len),
        }
    });
    if post_data.is_some() || !sent_whole {
        let headers = full.request_headers.as_ref();
        let mime_type = headers
            .and_then(|h| h.get("content-type").or_else(|| h.get("Content-Type")))
            .map_or("application/octet-stream", String::as_str);
        let mut sent = json!({ "mimeType": mime_type, "text": post_data.unwrap_or_default() });
        // HAR 1.2 has this field for an answer only. import_har reads it here too.
        if binary && post_data.is_some() {
            set(&mut sent, "encoding", "base64");
        }
        if !sent_whole {
            set(&mut sent, "comment", cut_note());
        }
        set(&mut request, "postData", sent);
    }

    let body = full.response_body.as_deref().unwrap_or("");
    let body_units = utf16_len(body);
    let mut content = json!({
        "size": body_units,
        "mimeType": full.mime_type.as_deref().unwrap_or("")
    });
    if include_bodies && !body.is_empty() {
        let truncated = body_units > BODY_TRUNCATE_BYTES;
        set(
            &mut content,
            "text",
            utf16_prefix(body, BODY_TRUNCATE_BYTES),
        );
        if full.response_body_base64 == Some(true) {
            set(&mut content, "encoding", "base64");
        }
        if truncated {
            set(
                &mut content,
                "comment",
                format!("{CUT_BODY} (original {body_units} bytes)"),
            );
        } else if full.response_body_truncated == Some(true) {
            set(&mut content, "comment", cut_note());
        }
    }
    // A body the app let go of says so, as the drawer and get_request do: an empty
    // `content` alone reads as an empty answer.
    if full.response_body.is_none()
        && let Some(note) = body_not_kept(full)
    {
        set(&mut content, "comment", note);
    }

    Ok(Some(json!({
        "startedDateTime": started_date_time,
        "time": time_ms,
        "request": request,
        "response": {
            "status": full.status.unwrap_or(0),
            "statusText": "",
            "httpVersion": "HTTP/1.1",
            "cookies": [],
            "headers": to_headers(full.response_headers.as_ref()),
            "content": content,
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": full.encoded_data_length.map_or(json!(-1), Value::from)
        },
        "cache": {},
        "timings": {
            "send": 0,
            "wait": if time_ms > 0 { time_ms } else { -1 },
            "receive": 0
        }
    })))
}

#[derive(Serialize)]
struct Har<'a> {
    log: Log<'a>,
}

#[derive(Serialize)]
struct Log<'a> {
    version: &'static str,
    creator: Value,
    entries: &'a [Value],
    // _skippedEntries and the truncation fields, in the order they were set.
    #[serde(flatten)]
    extra: &'a Map<String, Value>,
}

fn serialize(entries: &[Value], extra: &Map<String, Value>) -> Result<String, String> {
    serde_json::to_string_pretty(&Har {
        log: Log {
            version: "1.2",
            creator: json!({ "name": "rever-browser", "version": "0.1.0" }),
            entries,
            extra,
        },
    })
    .map_err(|error| error.to_string())
}

tool!(
    HarExport,
    ToolDef::new(
        "har_export",
        "Export captured traffic as HAR 1.2 JSON. Suitable for loading into Burp Suite, Caido, or any HAR-compatible analyzer. \
         If the output would exceed the HAR page size it is automatically truncated to the newest entries — \
         the response then contains log._nextBefore/_nextBeforeId: re-call with before/beforeId set to those values \
         to continue fetching the older remainder.",
        schema(
            json!({
                "host": prop("string", "Substring host filter"),
                "limit": limit_prop("Max entries (default 500)", 2000),
                "includeBodies": prop("boolean", "Include response bodies (default true, may be large)"),
                "before": prop(
                    "number",
                    "Boundary cursor: only include entries strictly older than the entry with this startedAt (epoch-ms). \
                     Page through large captures with log._nextBefore/_nextBeforeId, which \
                     carry exactly the values to pass here. Pair with beforeId to disambiguate entries sharing the \
                     same millisecond."
                ),
                "beforeId": prop(
                    "string",
                    "requestId of the boundary entry, paired with `before`. Excludes the boundary entry itself and \
                     newer siblings sharing its startedAt so every page is guaranteed to make progress."
                )
            }),
            &[],
        ),
    ),
    |ctx, args| har_export(ctx, &args)
);

fn har_export(ctx: &ToolContext, args: &Args) -> Result<ToolResult, String> {
    let host = args.str("host")?;
    let limit = args.limit(2000)?.unwrap_or(500);
    let include_bodies = args.bool("includeBodies")?.unwrap_or(true);
    let before = args.number("before")?;
    let before_id = args.str("beforeId")?;

    // The rows are read and masked with the store unlocked.
    let entries = match before {
        // Every startedAt is newer than a negative boundary.
        Some(before) if before < 0.0 => Vec::new(),
        _ => store(ctx).snapshot(&ListFilter {
            host: host.map(str::to_owned),
            limit: Some(limit),
            before: before.map(|before| before.floor() as u64),
            // No startedAt equals a fractional boundary, so the TypeScript's
            // same-millisecond rule, and with it beforeId, never applies to one.
            before_id: before_id
                .filter(|_| before.is_some_and(|before| before.fract() == 0.0))
                .map(str::to_owned),
            ..ListFilter::default()
        }),
    };

    // An inline script of a page is a store entry of its own for the script tools, but
    // it never went over the network, so a HAR file does not carry it.
    let entries: Vec<_> = entries
        .iter()
        .filter(|full| !full.url.contains("#inline-script-"))
        .map(|full| held::for_caller(full))
        .collect();
    let mut har_entries: Vec<Value> = Vec::new();
    // Boundary candidates for the next page — pushed only for entries that
    // actually make it into har_entries, so the two stay aligned even when an
    // entry is skipped.
    let mut cursors: Vec<(u64, String)> = Vec::new();
    let mut skipped_entries = 0_u64;
    let external = rever_tools_api::caller::is_external();
    for full in entries.iter().map(|full| &**full) {
        match har_entry(full, include_bodies)? {
            Some(mut entry) => {
                if external {
                    hide_binary_bodies(full, &mut entry);
                }
                har_entries.push(entry);
                cursors.push((full.started_at, full.request_id.clone()));
            }
            None => skipped_entries += 1,
        }
    }

    // A caller outside the app gets header names, not session secrets.
    if external {
        for entry in &mut har_entries {
            rever_core::secret_scan::mask_credential_headers(entry);
            for side in ["request", "response"] {
                if let Some(headers) = entry.get_mut(side).and_then(|side| side.get_mut("headers"))
                {
                    rever_core::secret_scan::mask_secret_named_headers(headers);
                }
            }
            // request.url, queryString pairs, Referer and Location values, and
            // `postData.text` and `content.text` by the body rule of get_request.
            rever_core::secret_scan::mask_urls_in(entry);
        }
    }

    let mut extra = Map::new();
    if skipped_entries > 0 {
        extra.insert("_skippedEntries".to_owned(), skipped_entries.into());
    }

    // All size checks measure BYTES, not UTF-16 code units: one Korean char is
    // 3 UTF-8 bytes, and counting units would let an over-limit response
    // reach the stream.
    let mut serialized = serialize(&har_entries, &extra)?;

    // Over the HAR page bound, keep the newest entries that fit the byte
    // budget in a single pass — halving drops more than needed and
    // re-stringifies the whole document each round.
    if serialized.len() > HAR_PAGE_BYTES {
        let empty = serialize(&[], &extra)?.len();
        let size = |entry: &Value| {
            let alone = serialize(std::slice::from_ref(entry), &extra)?;
            Ok::<_, String>(alone.len() - empty)
        };
        // The newest entry goes out whatever its size, with its bodies cut when it fills a
        // page alone: the next page starts behind an entry the caller was given.
        let mut units = BODY_TRUNCATE_BYTES;
        while let Some(newest) = har_entries.first_mut()
            && units > 0
            && empty + size(newest)? > HAR_PAGE_BYTES - CURSOR_BYTES
        {
            cut_bodies(newest, units);
            units /= 4;
        }
        let mut kept = 0;
        let mut used = empty;
        while let Some(entry) = har_entries.get(kept) {
            used += size(entry)?;
            if used > HAR_PAGE_BYTES {
                break;
            }
            kept += 1;
        }
        // The separators and the truncation fields come on top, so verify the
        // assembled document and trim the oldest if it ran low.
        while kept >= 1 {
            if kept < har_entries.len()
                && let Some((started_at, request_id)) = cursors.get(kept - 1)
            {
                extra.insert("_truncated".to_owned(), true.into());
                extra.insert(
                    "_droppedEntries".to_owned(),
                    (har_entries.len() - kept).into(),
                );
                extra.insert("_nextBefore".to_owned(), (*started_at).into());
                extra.insert("_nextBeforeId".to_owned(), request_id.as_str().into());
                extra.insert(
                    "_continuationHint".to_owned(),
                    "Response was cut to fit the HAR page size limit. Re-call har_export \
                     with before=_nextBefore and beforeId=_nextBeforeId to fetch the older remainder."
                        .into(),
                );
            }
            serialized = serialize(har_entries.get(..kept).unwrap_or_default(), &extra)?;
            if serialized.len() <= HAR_PAGE_BYTES {
                break;
            }
            kept -= 1;
        }
    }
    let byte_length = serialized.len();
    if byte_length > HAR_PAGE_BYTES {
        // Only headers or an address can be that long.
        let (at, id) = cursors.first().cloned().unwrap_or_default();
        return Err(format!(
            "Request {id} alone exceeds the HAR page size. Read it with get_request, and \
             re-call har_export with before={at} and beforeId={id} to export the older ones."
        ));
    }
    if byte_length > HAR_RESPONSE_SIZE_LIMIT {
        return Err(format!(
            "HAR output too large ({byte_length} bytes). Reduce limit or use host filter."
        ));
    }
    Ok(ok(serialized))
}

/// `Number.prototype.toString(36)` of a non-negative integer.
fn to_base36(mut n: u64) -> String {
    let mut digits = Vec::new();
    loop {
        digits.push(char::from_digit((n % 36) as u32, 36).unwrap_or('0'));
        n /= 36;
        if n == 0 {
            break;
        }
    }
    digits.iter().rev().collect()
}

fn import_id(label: Option<&str>, now_ms: u64) -> String {
    let raw = label.map_or_else(|| to_base36(now_ms), str::to_owned);
    let id: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .take(24)
        .collect();
    if id.is_empty() { "imp".to_owned() } else { id }
}

/// Node's text for a failed fs call ("ENOENT: no such file or directory, stat
/// '/x'") for the failures a wrong path causes; the OS text for the rest.
fn node_fs_error(error: &std::io::Error, syscall: &str, path: &str) -> String {
    use std::io::ErrorKind;
    let (code, text) = match error.kind() {
        ErrorKind::NotFound => ("ENOENT", "no such file or directory"),
        ErrorKind::PermissionDenied => ("EACCES", "permission denied"),
        ErrorKind::NotADirectory => ("ENOTDIR", "not a directory"),
        // A directory opens fine and fails on read(), which names no path.
        ErrorKind::IsADirectory => {
            return "EISDIR: illegal operation on a directory, read".to_owned();
        }
        _ => return error.to_string(),
    };
    format!("{code}: {text}, {syscall} '{path}'")
}

fn bump(counts: &mut Map<String, Value>, key: &str) {
    let count = counts.get(key).and_then(Value::as_u64).unwrap_or(0);
    counts.insert(key.to_owned(), (count + 1).into());
}

tool!(
    ImportHar,
    ToolDef::new(
        "import_har",
        "Load a HAR file captured elsewhere (Chrome DevTools, Burp, Charles, mitmproxy hardump) so the traffic tools work on it offline — nothing is fetched. Entries get ids `har:<importId>:<n>`; find them with list_requests source=\"import\", then get_request / request_diff / export_client as usual. Imports live apart from live capture (up to 5,000 entries). clear=true drops all imports.",
        schema(
            json!({
                "path": prop("string", "Absolute path to a .har file"),
                "label": prop(
                    "string",
                    "Short id for this import (letters/digits); default is generated"
                ),
                "clear": prop("boolean", "Remove every imported entry instead of loading")
            }),
            &[],
        ),
    ),
    |ctx, args| import_har(ctx, &args)
);

fn import_har(ctx: &ToolContext, args: &Args) -> Result<ToolResult, String> {
    let file = args.str("path")?;
    let label = args.str("label")?;
    let clear = args.bool("clear")?.unwrap_or(false);

    if clear {
        let mut store = store(ctx);
        let cleared = store.import_count();
        store.clear_imports();
        return Ok(ok(json!({ "cleared": cleared }).to_string()));
    }
    let Some(file) = file.filter(|file| !file.is_empty()) else {
        return Err("pass path (absolute .har file) or clear=true".to_owned());
    };
    if !Path::new(file).is_absolute() {
        return Err("path must be absolute".to_owned());
    }
    if !is_on_a_drive(Path::new(file)) {
        return Err("path must be on a drive of this computer".to_owned());
    }
    let size = std::fs::metadata(file)
        .map_err(|e| node_fs_error(&e, "stat", file))?
        .len();
    if size > MAX_HAR_BYTES {
        return Err(format!(
            "HAR is {size} bytes — over the {MAX_HAR_BYTES}-byte import limit"
        ));
    }
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as u64);
    let import_id = import_id(label, now_ms);
    // The TypeScript reads inside the same try block as JSON.parse, so a file
    // that cannot be read is reported as invalid JSON too.
    let bytes = std::fs::read(file)
        .map_err(|e| format!("not valid JSON: {}", node_fs_error(&e, "open", file)))?;
    // Lossy, like Node's 'utf8' decoding: a stray byte must not refuse the file.
    let parsed: Value =
        serde_json::from_str(&har_text(bytes)).map_err(|e| format!("not valid JSON: {e}"))?;
    let result = har_to_entries(&parsed, &import_id).map_err(|e| e.to_string())?;

    let mut by_type = Map::new();
    let mut by_host = Map::new();
    for e in &result.entries {
        bump(&mut by_type, &e.resource_type);
        bump(&mut by_host, &e.host);
    }
    let by_type: Map<String, Value> = js_key_order(by_type).into_iter().collect();
    let mut top_hosts = js_key_order(by_host);
    // Stable, like Array.prototype.sort: ties keep first-seen order.
    top_hosts.sort_by_key(|(_, count)| std::cmp::Reverse(count.as_u64()));
    top_hosts.truncate(8);
    let times = || {
        result
            .entries
            .iter()
            .map(|e| e.started_at)
            .filter(|t| *t > 0)
    };
    let range = times().min().zip(times().max());
    let imported = result.entries.len();

    let left_out = store(ctx).import_requests(result.entries);

    let time_range = match range {
        Some((first, last)) => json!([
            to_iso_string(first).ok_or(INVALID_TIME)?,
            to_iso_string(last).ok_or(INVALID_TIME)?
        ]),
        None => Value::Null,
    };
    let mut reply = json!({
        "importId": import_id,
        "creator": result.creator,
        "imported": imported,
        "skipped": result.skipped.len(),
        "skippedExamples": result.skipped.iter().take(5).collect::<Vec<_>>(),
        "byType": by_type,
        "topHosts": top_hosts,
        "timeRange": time_range,
        "next": "list_requests source=\"import\" (filter by host / methodOrType), then get_request etc.",
        "limitations": [
            "Only what the HAR recorded: bodies the exporter dropped or truncated stay missing.",
            "grep_scripts / list_scripts search live capture only; get_request-based tools (resolve_source, request_diff, export_client) work on imports."
        ]
    });
    if left_out > 0 {
        let limit = MAX_IMPORTED_BODY_BYTES / (1024 * 1024);
        let note = format!(
            "{left_out} (all imports together keep {limit} MB of bodies: this one had its turn first, in the order of the file)"
        );
        set(&mut reply, "bodiesLeftOut", note);
    }
    ok_pretty(&reply)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use rever_core::traffic::RequestPatch;
    use rever_tools_api::tool::ToolContext;

    use super::*;
    use crate::lock;
    use crate::test_support::{call, call_json, put, request};

    #[tokio::test]
    async fn masks_credential_headers_for_external_callers_only() {
        let ctx = ToolContext::for_tests();
        let mut patch = request("1", "https://a.test/api", "GET", "XHR");
        patch.request_headers = Some(
            [("cookie", "sid=s3cr3t-session-value"), ("accept", "*/*")]
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
        );
        put(&ctx, patch, 0);
        let inside = call(&HarExport, &ctx, json!({})).await.unwrap();
        assert!(inside.contains("sid=s3cr3t-session-value"), "{inside}");
        let outside = rever_tools_api::caller::as_external(call(&HarExport, &ctx, json!({})))
            .await
            .unwrap();
        assert!(!outside.contains("s3cr3t-session-value"), "{outside}");
        assert!(outside.contains("*/*"), "{outside}");
    }

    fn entries(har: &Value) -> &[Value] {
        har["log"]["entries"].as_array().map_or(&[], Vec::as_slice)
    }

    fn urls(har: &Value) -> Vec<&str> {
        entries(har)
            .iter()
            .filter_map(|e| e["request"]["url"].as_str())
            .collect()
    }

    #[tokio::test]
    async fn returns_empty_har_when_nothing_captured() {
        let ctx = ToolContext::for_tests();
        assert_eq!(
            call(&HarExport, &ctx, json!({})).await.unwrap(),
            r#"{
  "log": {
    "version": "1.2",
    "creator": {
      "name": "rever-browser",
      "version": "0.1.0"
    },
    "entries": []
  }
}"#
        );
    }

    #[tokio::test]
    async fn a_released_body_is_marked_in_the_har_and_read_back_marked() {
        use rever_core::traffic::RELEASED_BODY;
        let ctx = ToolContext::for_tests();
        let mut patch = request("1", "https://a.test/api", "GET", "XHR");
        patch.status = Some(200);
        patch.response_body_truncated = Some(true);
        patch.response_body_error = Some(RELEASED_BODY.to_owned());
        put(&ctx, patch, 0);
        let har = call_json(&HarExport, &ctx, json!({})).await;
        let content = &entries(&har)[0]["response"]["content"];
        assert_eq!(content["comment"], RELEASED_BODY, "{content}");
        assert!(content.get("text").is_none(), "{content}");
        let rows = har_to_entries(&har, "t").unwrap().entries;
        assert_eq!(rows[0].response_body, None);
        assert_eq!(rows[0].response_body_error.as_deref(), Some(RELEASED_BODY));
    }

    #[tokio::test]
    async fn leaves_the_inline_scripts_of_a_page_out() {
        let ctx = ToolContext::for_tests();
        put(&ctx, request("1", "https://a.test/", "GET", "Document"), 0);
        put(
            &ctx,
            request(
                "1.inline-1",
                "https://a.test/#inline-script-1-L3",
                "GET",
                "Script",
            ),
            0,
        );
        let har = call_json(&HarExport, &ctx, json!({})).await;
        assert_eq!(urls(&har), ["https://a.test/"]);
    }

    #[tokio::test]
    async fn exports_one_request_as_a_har_1_2_entry() {
        let ctx = ToolContext::for_tests();
        let mut patch = request(
            "1",
            "https://api.a.test/v1/items?q=a+b&q=%ED%95%9C&x",
            "POST",
            "XHR",
        );
        patch.started_at = Some(1_700_000_000_123);
        patch.completed_at = Some(1_700_000_000_173);
        patch.status = Some(201);
        patch.mime_type = Some("application/json".to_owned());
        patch.encoded_data_length = Some(321);
        patch.request_headers = Some(
            [("content-type", "application/json"), ("x-token", "t")]
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
        );
        patch.request_post_data = Some("{\"한\":1}".to_owned());
        patch.response_headers = Some(
            [("set-cookie".to_owned(), "a=1\nb=2".to_owned())]
                .into_iter()
                .collect(),
        );
        patch.response_body = Some("{\"ok\":true}".to_owned());
        put(&ctx, patch, 0);

        let har = call_json(&HarExport, &ctx, json!({})).await;
        assert_eq!(
            har,
            json!({ "log": {
                "version": "1.2",
                "creator": { "name": "rever-browser", "version": "0.1.0" },
                "entries": [{
                    "startedDateTime": "2023-11-14T22:13:20.123Z",
                    "time": 50,
                    "request": {
                        "method": "POST",
                        "url": "https://api.a.test/v1/items?q=a+b&q=%ED%95%9C&x",
                        "httpVersion": "HTTP/1.1",
                        "cookies": [],
                        "headers": [
                            { "name": "content-type", "value": "application/json" },
                            { "name": "x-token", "value": "t" }
                        ],
                        "queryString": [
                            { "name": "q", "value": "a b" },
                            { "name": "q", "value": "한" },
                            { "name": "x", "value": "" }
                        ],
                        "headersSize": -1,
                        "bodySize": 7,
                        "postData": { "mimeType": "application/json", "text": "{\"한\":1}" }
                    },
                    "response": {
                        "status": 201,
                        "statusText": "",
                        "httpVersion": "HTTP/1.1",
                        "cookies": [],
                        "headers": [
                            { "name": "set-cookie", "value": "a=1" },
                            { "name": "set-cookie", "value": "b=2" }
                        ],
                        "content": { "size": 11, "mimeType": "application/json", "text": "{\"ok\":true}" },
                        "redirectURL": "",
                        "headersSize": -1,
                        "bodySize": 321
                    },
                    "cache": {},
                    "timings": { "send": 0, "wait": 50, "receive": 0 }
                }]
            }})
        );
        // Key order is part of the output: it is the TypeScript's.
        let entry_keys: Vec<&String> = entries(&har)[0].as_object().unwrap().keys().collect();
        assert_eq!(
            entry_keys,
            [
                "startedDateTime",
                "time",
                "request",
                "response",
                "cache",
                "timings"
            ]
        );
    }

    #[tokio::test]
    async fn fills_unfinished_requests_and_empty_fields_with_har_defaults() {
        let ctx = ToolContext::for_tests();
        put(
            &ctx,
            request("1", "https://a.test/", "GET", "Document"),
            1000,
        );
        let har = call_json(&HarExport, &ctx, json!({})).await;
        let entry = &entries(&har)[0];
        assert_eq!(entry["time"], -1);
        assert_eq!(entry["timings"]["wait"], -1);
        assert_eq!(entry["request"]["bodySize"], 0);
        assert_eq!(entry["request"].get("postData"), None);
        assert_eq!(entry["request"]["queryString"], json!([]));
        assert_eq!(
            entry["response"],
            json!({
                "status": 0, "statusText": "", "httpVersion": "HTTP/1.1", "cookies": [],
                "headers": [], "content": { "size": 0, "mimeType": "" },
                "redirectURL": "", "headersSize": -1, "bodySize": -1
            })
        );
    }

    #[tokio::test]
    async fn writes_post_body_as_octet_stream_without_content_type() {
        let ctx = ToolContext::for_tests();
        let mut patch = request("1", "https://a.test/", "POST", "XHR");
        patch.request_post_data = Some("a=1".to_owned());
        put(&ctx, patch.clone(), 1000);
        patch.request_id = "2".to_owned();
        patch.request_headers = Some(
            [("Content-Type".to_owned(), "text/plain".to_owned())]
                .into_iter()
                .collect(),
        );
        put(&ctx, patch, 2000);

        let har = call_json(&HarExport, &ctx, json!({})).await;
        assert_eq!(
            entries(&har)[0]["request"]["postData"],
            json!({ "mimeType": "text/plain", "text": "a=1" })
        );
        assert_eq!(
            entries(&har)[1]["request"]["postData"],
            json!({ "mimeType": "application/octet-stream", "text": "a=1" })
        );
    }

    #[tokio::test]
    async fn skips_entries_with_unparsable_urls_and_writes_the_count() {
        let ctx = ToolContext::for_tests();
        put(&ctx, request("1", "https://a.test/ok", "GET", "XHR"), 1000);
        put(&ctx, request("2", "", "GET", "Other"), 2000);
        put(&ctx, request("3", "not a url", "GET", "Other"), 3000);

        let text = call(&HarExport, &ctx, json!({})).await.unwrap();
        assert!(
            text.ends_with("    ],\n    \"_skippedEntries\": 2\n  }\n}"),
            "{text}"
        );
        let har: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(urls(&har), ["https://a.test/ok"]);
    }

    #[tokio::test]
    async fn omits_bodies_per_option_and_marks_base64_and_truncation() {
        let ctx = ToolContext::for_tests();
        let mut binary = request("bin", "https://a.test/img", "GET", "Image");
        binary.response_body = Some("iVBORw==".to_owned());
        binary.response_body_base64 = Some(true);
        put(&ctx, binary, 1000);
        let mut long = request("long", "https://a.test/long", "GET", "XHR");
        // 한 is one UTF-16 unit: the cut and both sizes count units, as the TypeScript does.
        long.response_body = Some("한".repeat(BODY_TRUNCATE_BYTES + 10));
        put(&ctx, long, 2000);

        let har = call_json(&HarExport, &ctx, json!({})).await;
        let long = &entries(&har)[0]["response"]["content"];
        assert_eq!(long["size"], BODY_TRUNCATE_BYTES + 10);
        assert_eq!(
            long["text"].as_str().map(utf16_len),
            Some(BODY_TRUNCATE_BYTES)
        );
        assert_eq!(long["comment"], "truncated (original 262154 bytes)");
        assert_eq!(long.get("encoding"), None);
        assert_eq!(
            entries(&har)[1]["response"]["content"],
            json!({ "size": 8, "mimeType": "", "text": "iVBORw==", "encoding": "base64" })
        );

        let bare = call_json(&HarExport, &ctx, json!({ "includeBodies": false })).await;
        assert_eq!(
            entries(&bare)[1]["response"]["content"],
            json!({ "size": 8, "mimeType": "" })
        );
    }

    #[tokio::test]
    async fn selects_entries_to_export_by_host_and_limit() {
        let ctx = ToolContext::for_tests();
        put(&ctx, request("1", "https://a.test/1", "GET", "XHR"), 1000);
        put(&ctx, request("2", "https://b.test/2", "GET", "XHR"), 2000);
        put(&ctx, request("3", "https://a.test/3", "GET", "XHR"), 3000);

        let by_host = call_json(&HarExport, &ctx, json!({ "host": "a.test" })).await;
        assert_eq!(urls(&by_host), ["https://a.test/3", "https://a.test/1"]);
        let limited = call_json(&HarExport, &ctx, json!({ "limit": 1 })).await;
        assert_eq!(urls(&limited), ["https://a.test/3"]);
        assert!(
            call(&HarExport, &ctx, json!({ "limit": 2001 }))
                .await
                .is_err()
        );
        assert!(
            call(&HarExport, &ctx, json!({ "before": "x" }))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn before_cursor_excludes_boundary_and_newer_entries_in_same_ms() {
        let ctx = ToolContext::for_tests();
        put(
            &ctx,
            request("old", "https://a.test/old", "GET", "XHR"),
            1000,
        );
        put(&ctx, request("s1", "https://a.test/s1", "GET", "XHR"), 2000);
        put(&ctx, request("s2", "https://a.test/s2", "GET", "XHR"), 2000);
        put(
            &ctx,
            request("new", "https://a.test/new", "GET", "XHR"),
            3000,
        );

        let page = call_json(
            &HarExport,
            &ctx,
            json!({ "before": 2000, "beforeId": "s2" }),
        )
        .await;
        assert_eq!(urls(&page), ["https://a.test/s1", "https://a.test/old"]);
        // Without beforeId the boundary millisecond stays inclusive.
        let inclusive = call_json(&HarExport, &ctx, json!({ "before": 2000 })).await;
        assert_eq!(urls(&inclusive).len(), 3);
        // A fractional boundary equals no startedAt: beforeId is not consulted.
        let fractional = call_json(
            &HarExport,
            &ctx,
            json!({ "before": 2000.5, "beforeId": "s2" }),
        )
        .await;
        assert_eq!(urls(&fractional).len(), 3);
        let negative = call_json(&HarExport, &ctx, json!({ "before": -1 })).await;
        assert!(urls(&negative).is_empty());
    }

    #[tokio::test]
    async fn over_sse_limit_keeps_newest_entries_and_pages_rest_by_cursor() {
        let ctx = ToolContext::for_tests();
        // 8 entries of ~200KB each: 1.6MB against the 900KB bound. Two share a
        // millisecond, so paging needs the id half of the cursor too.
        for n in 0..8_u64 {
            let mut patch = request(
                &format!("r{n}"),
                &format!("https://a.test/{n}"),
                "GET",
                "XHR",
            );
            patch.response_body = Some("x".repeat(200 * 1024));
            put(&ctx, patch, 1000 + n / 2);
        }

        let mut seen: Vec<String> = Vec::new();
        let mut args = json!({});
        for _ in 0..8 {
            let text = call(&HarExport, &ctx, args.clone()).await.unwrap();
            assert!(text.len() <= HAR_PAGE_BYTES, "{} bytes", text.len());
            let har: Value = serde_json::from_str(&text).unwrap();
            let page = urls(&har);
            assert!(!page.is_empty());
            seen.extend(page.iter().map(|url| (*url).to_owned()));

            let log = &har["log"];
            if log.get("_truncated").is_none() {
                assert_eq!(log.get("_nextBefore"), None);
                break;
            }
            assert_eq!(log["_truncated"], true);
            assert_eq!(log["_droppedEntries"], 8 - seen.len());
            assert_eq!(
                log["_continuationHint"],
                "Response was cut to fit the HAR page size limit. Re-call har_export \
                 with before=_nextBefore and beforeId=_nextBeforeId to fetch the older remainder."
            );
            // The cursor names the oldest entry of this page.
            let last = seen.last().and_then(|url| url.rsplit('/').next()).unwrap();
            assert_eq!(log["_nextBeforeId"], format!("r{last}"));
            args = json!({ "before": log["_nextBefore"], "beforeId": log["_nextBeforeId"] });
        }
        let expected: Vec<String> = (0..8)
            .rev()
            .map(|n| format!("https://a.test/{n}"))
            .collect();
        assert_eq!(seen, expected);
    }

    #[tokio::test]
    async fn truncated_response_puts_cursor_fields_after_entries() {
        let ctx = ToolContext::for_tests();
        for n in 0..6_u64 {
            let mut patch = request(
                &format!("r{n}"),
                &format!("https://a.test/{n}"),
                "GET",
                "XHR",
            );
            patch.response_body = Some("x".repeat(200 * 1024));
            put(&ctx, patch, 1000 + n);
        }
        put(&ctx, request("bad", "", "GET", "Other"), 5000);
        let har = call_json(&HarExport, &ctx, json!({})).await;
        let keys: Vec<&String> = har["log"].as_object().unwrap().keys().collect();
        assert_eq!(
            keys,
            [
                "version",
                "creator",
                "entries",
                "_skippedEntries",
                "_truncated",
                "_droppedEntries",
                "_nextBefore",
                "_nextBeforeId",
                "_continuationHint"
            ]
        );
    }

    fn huge_request() -> RequestPatch {
        let mut huge = request("huge", "https://a.test/upload", "POST", "XHR");
        // This entry alone is over the bound.
        huge.request_post_data = Some("a".repeat(1024 * 1024));
        huge
    }

    #[tokio::test]
    async fn a_single_entry_over_the_limit_goes_out_with_its_body_cut() {
        let ctx = ToolContext::for_tests();
        put(&ctx, huge_request(), 2000);
        let har = call_json(&HarExport, &ctx, json!({})).await;
        let sent = &entries(&har)[0]["request"];
        assert_eq!(sent["bodySize"], 1024 * 1024);
        assert_eq!(
            sent["postData"]["comment"],
            "truncated (original 1048576 bytes)"
        );
        let text = sent["postData"]["text"].as_str().unwrap();
        assert_eq!(text.len(), BODY_TRUNCATE_BYTES);
        assert_eq!(har["log"].get("_truncated"), None);
        // A part is not sent again as the whole.
        let import = har_to_entries(&har, "again").unwrap();
        assert!(import.entries[0].check_body_is_whole().is_err());
    }

    #[tokio::test]
    async fn an_entry_whose_headers_fill_a_page_is_named_to_step_over_it() {
        let ctx = ToolContext::for_tests();
        let mut huge = request("huge", "https://a.test/x", "GET", "XHR");
        huge.request_headers = Some([("x-big".to_owned(), "a".repeat(1024 * 1024))].into());
        put(&ctx, huge, 2000);
        let error = call(&HarExport, &ctx, json!({})).await.unwrap_err();
        assert!(error.contains("before=2000 and beforeId=huge "), "{error}");
    }

    #[tokio::test]
    async fn many_small_entries_with_many_headers_fill_a_page() {
        let ctx = ToolContext::for_tests();
        for n in 0..400 {
            let mut patch = request(&format!("r{n}"), "https://a.test/x", "GET", "XHR");
            let headers = (0..40).map(|h| (format!("x-{h}"), "1".to_owned()));
            patch.request_headers = Some(headers.collect());
            put(&ctx, patch, 1000 + n);
        }
        // The indentation of all of them alone is more than a page.
        let har = call_json(&HarExport, &ctx, json!({})).await;
        assert!(entries(&har).len() > 100, "{}", entries(&har).len());
        assert_eq!(har["log"]["_truncated"], true);
    }

    #[tokio::test]
    async fn a_binary_request_body_comes_back_from_a_har_as_it_was() {
        let ctx = ToolContext::for_tests();
        let bytes = b"--b\r\nname=\"password\"\r\n\r\nfake-pass-1\r\n--b\r\n\r\n\x89PNG\0\xff";
        let kept = rever_core::traffic::encode_request_body(bytes.to_vec());
        let mut patch = request("up", "https://a.test/up", "POST", "XHR");
        patch.request_post_data = Some(kept.text);
        patch.request_post_data_base64 = Some(kept.base64);
        put(&ctx, patch, 1000);
        let mut part = request("part", "https://a.test/up", "POST", "XHR");
        part.request_post_data_truncated = Some(true);
        put(&ctx, part, 2000);

        let har = call_json(&HarExport, &ctx, json!({})).await;
        assert_eq!(entries(&har)[1]["request"]["bodySize"], bytes.len());
        let import = har_to_entries(&har, "again").unwrap();
        let [part, up] = &import.entries[..] else {
            panic!("{har}");
        };
        assert_eq!(up.request_bytes().as_deref(), Some(&bytes[..]));
        assert!(up.check_body_is_whole().is_ok());
        assert!(part.check_body_is_whole().is_err());
    }

    #[tokio::test]
    async fn newest_entry_over_limit_is_given_and_its_cursor_fetches_the_rest() {
        let ctx = ToolContext::for_tests();
        put(
            &ctx,
            request("small", "https://a.test/s", "GET", "XHR"),
            1000,
        );
        put(&ctx, huge_request(), 2000);
        // Older again than a page, twice: every page has one more.
        let mut second = huge_request();
        second.request_id = "huge2".to_owned();
        put(&ctx, second, 3000);
        let (mut seen, mut next) = (Vec::new(), json!({}));
        for _ in 0..3 {
            let har = call_json(&HarExport, &ctx, next.clone()).await;
            seen.extend(urls(&har).iter().map(|url| (*url).to_owned()));
            let log = &har["log"];
            if log.get("_nextBefore").is_none() {
                break;
            }
            next = json!({ "before": log["_nextBefore"], "beforeId": log["_nextBeforeId"] });
        }
        let upload = "https://a.test/upload";
        assert_eq!(seen, [upload, upload, "https://a.test/s"]);
    }

    #[tokio::test]
    async fn old_entry_over_limit_exports_up_to_it_and_gives_cursor() {
        let ctx = ToolContext::for_tests();
        put(&ctx, huge_request(), 1000);
        put(
            &ctx,
            request("small", "https://a.test/s", "GET", "XHR"),
            2000,
        );
        let har = call_json(&HarExport, &ctx, json!({})).await;
        assert_eq!(urls(&har), ["https://a.test/s"]);
        assert_eq!(har["log"]["_droppedEntries"], 1);
        assert_eq!(har["log"]["_nextBefore"], 2000);
        assert_eq!(har["log"]["_nextBeforeId"], "small");
    }

    #[tokio::test]
    async fn time_beyond_date_range_gives_same_error_as_javascript() {
        let ctx = ToolContext::for_tests();
        put(
            &ctx,
            request("1", "https://a.test/", "GET", "XHR"),
            8_640_000_000_000_001,
        );
        assert_eq!(
            call(&HarExport, &ctx, json!({})).await,
            Err("Invalid time value".to_owned())
        );
    }

    #[test]
    fn import_id_uses_up_to_24_allowed_chars_from_label() {
        assert_eq!(import_id(Some("my import/01!"), 0), "myimport01");
        assert_eq!(import_id(Some("a_b-C"), 0), "a_b-C");
        assert_eq!(import_id(Some(&"x".repeat(40)), 0), "x".repeat(24));
        assert_eq!(import_id(Some("한글 !!"), 0), "imp");
        assert_eq!(import_id(Some(""), 0), "imp");
        // No label: Date.now().toString(36).
        assert_eq!(import_id(None, 1_700_000_000_123), "loyw3v5n");
    }

    #[test]
    fn writes_numbers_in_base_36() {
        assert_eq!(to_base36(0), "0");
        assert_eq!(to_base36(35), "z");
        assert_eq!(to_base36(36), "10");
        assert_eq!(to_base36(1_700_000_000_123), "loyw3v5n");
    }

    /// A file in the temp folder, removed when dropped.
    struct TempFile(PathBuf);

    impl TempFile {
        fn new(name: &str, contents: &[u8]) -> Self {
            let path = std::env::temp_dir()
                .join(format!("rever-tools-traffic-{}-{name}", std::process::id()));
            std::fs::write(&path, contents).expect("write temp file");
            Self(path)
        }

        fn path(&self) -> &str {
            self.0.to_str().expect("utf-8 temp path")
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// Windows signs this user in at the computer such a path names.
    #[cfg(windows)]
    #[tokio::test]
    async fn a_path_to_a_computer_is_refused_and_not_opened() {
        let ctx = ToolContext::for_tests();
        let file = TempFile::new("shared.har", br#"{"log":{"entries":[]}}"#);
        let shared = file.path().replacen(':', "$", 1);
        // The drives of this computer, as an administrator reaches them over the network.
        let shared = format!(r"\\localhost\{shared}");
        assert_eq!(
            call(&ImportHar, &ctx, json!({ "path": shared })).await,
            Err("path must be on a drive of this computer".to_owned())
        );
    }

    #[tokio::test]
    #[cfg_attr(windows, ignore = "Windows does not say that a folder is a file")]
    async fn missing_relative_or_nonexistent_path_is_an_error() {
        let ctx = ToolContext::for_tests();
        let no_path = Err("pass path (absolute .har file) or clear=true".to_owned());
        assert_eq!(call(&ImportHar, &ctx, json!({})).await, no_path);
        assert_eq!(call(&ImportHar, &ctx, json!({ "path": "" })).await, no_path);
        assert_eq!(
            call(&ImportHar, &ctx, json!({ "clear": false })).await,
            no_path
        );
        assert_eq!(
            call(&ImportHar, &ctx, json!({ "path": "captures/a.har" })).await,
            Err("path must be absolute".to_owned())
        );
        // The errors below are worded as Node words them.
        let missing = std::env::temp_dir().join("rever-tools-traffic-no-such-file.har");
        let missing = missing.to_str().expect("utf-8 temp path");
        assert_eq!(
            call(&ImportHar, &ctx, json!({ "path": missing })).await,
            Err(format!(
                "ENOENT: no such file or directory, stat '{missing}'"
            ))
        );
        let file = TempFile::new("plain-file.har", b"{}");
        let under_file = format!("{}/x.har", file.path());
        assert_eq!(
            call(&ImportHar, &ctx, json!({ "path": under_file })).await,
            Err(format!("ENOTDIR: not a directory, stat '{under_file}'"))
        );
        // A directory passes stat and fails in the read, inside the TypeScript's
        // JSON try block.
        let dir = std::env::temp_dir();
        assert_eq!(
            call(&ImportHar, &ctx, json!({ "path": dir })).await,
            Err("not valid JSON: EISDIR: illegal operation on a directory, read".to_owned())
        );
        assert!(call(&ImportHar, &ctx, json!({ "path": 1 })).await.is_err());
    }

    #[tokio::test]
    async fn reports_reason_when_not_json_or_not_har() {
        let ctx = ToolContext::for_tests();
        let text = TempFile::new("not-json.har", b"<html>");
        let error = call(&ImportHar, &ctx, json!({ "path": text.path() }))
            .await
            .unwrap_err();
        assert!(error.starts_with("not valid JSON: "), "{error}");

        let json_file = TempFile::new("not-har.har", br#"{"log":{"pages":[]}}"#);
        assert_eq!(
            call(&ImportHar, &ctx, json!({ "path": json_file.path() })).await,
            Err("not a HAR file (missing log.entries)".to_owned())
        );
        assert_eq!(lock(&ctx.traffic).import_count(), 0);
    }

    #[tokio::test]
    async fn imports_har_with_lone_surrogates_like_json_parse() {
        let ctx = ToolContext::for_tests();
        // What Python's json.dumps writes for text decoded with surrogateescape.
        let file = TempFile::new(
            "lone-surrogate.har",
            br#"{"log":{"entries":[{"request":{"method":"POST","url":"https://m.test/a",
                "postData":{"text":"p\udc80q\\ud83d"}},
                "response":{"status":200,"content":{"mimeType":"text/plain","text":"a\udcffb\ud83d\ude00"}}}]}}"#,
        );
        let out = call_json(
            &ImportHar,
            &ctx,
            json!({ "path": file.path(), "label": "m" }),
        )
        .await;
        assert_eq!(out["imported"], 1);
        let store = lock(&ctx.traffic);
        let entry = store.get("har:m:0").expect("imported entry");
        // Same UTF-16 length as the JavaScript string: 5 units.
        assert_eq!(entry.response_body.as_deref(), Some("a\u{fffd}b😀"));
        assert_eq!(
            entry.request_post_data.as_deref(),
            Some("p\u{fffd}q\\ud83d")
        );
    }

    #[tokio::test]
    async fn rejects_file_over_limit_without_reading_it() {
        let ctx = ToolContext::for_tests();
        let big = TempFile::new("big.har", b"");
        // Sparse: only the length matters, the file is never read.
        std::fs::File::options()
            .write(true)
            .open(&big.0)
            .and_then(|file| file.set_len(MAX_HAR_BYTES + 1))
            .expect("grow temp file");
        assert_eq!(
            call(&ImportHar, &ctx, json!({ "path": big.path() })).await,
            Err("HAR is 314572801 bytes — over the 314572800-byte import limit".to_owned())
        );
    }

    const SAMPLE_HAR: &str = r#"{ "log": {
        "creator": { "name": "WebInspector", "version": "537.36" },
        "entries": [
            { "startedDateTime": "2024-01-02T03:04:05.000Z", "time": 12, "_resourceType": "xhr",
              "request": { "method": "GET", "url": "https://api.a.test/v1/items" },
              "response": { "status": 200, "content": { "mimeType": "application/json", "text": "{}" } } },
            { "startedDateTime": "2024-01-02T03:04:06.500Z", "_resourceType": "xhr",
              "request": { "method": "POST", "url": "https://api.a.test/v1/items" },
              "response": { "status": 201, "content": { "mimeType": "application/json" } } },
            { "startedDateTime": "2024-01-02T03:04:04.000Z", "_resourceType": "script",
              "request": { "method": "GET", "url": "https://cdn.b.test/app.js" },
              "response": { "status": 200, "content": { "mimeType": "application/javascript" } } },
            { "request": { "url": "not a url" } }
        ]
    } }"#;

    #[tokio::test]
    async fn imports_har_returns_summary_and_imported_entries_are_queryable() {
        let ctx = ToolContext::for_tests();
        let file = TempFile::new("sample.har", SAMPLE_HAR.as_bytes());
        let text = call(
            &ImportHar,
            &ctx,
            json!({ "path": file.path(), "label": "t 1" }),
        )
        .await
        .unwrap();
        assert_eq!(
            text,
            r#"{
  "importId": "t1",
  "creator": "WebInspector 537.36",
  "imported": 3,
  "skipped": 1,
  "skippedExamples": [
    {
      "index": 3,
      "reason": "invalid request.url"
    }
  ],
  "byType": {
    "XHR": 2,
    "Script": 1
  },
  "topHosts": [
    [
      "api.a.test",
      2
    ],
    [
      "cdn.b.test",
      1
    ]
  ],
  "timeRange": [
    "2024-01-02T03:04:04.000Z",
    "2024-01-02T03:04:06.500Z"
  ],
  "next": "list_requests source=\"import\" (filter by host / methodOrType), then get_request etc.",
  "limitations": [
    "Only what the HAR recorded: bodies the exporter dropped or truncated stay missing.",
    "grep_scripts / list_scripts search live capture only; get_request-based tools (resolve_source, request_diff, export_client) work on imports."
  ]
}"#
        );
        let store = lock(&ctx.traffic);
        assert_eq!(store.import_count(), 3);
        assert_eq!(
            store.get("har:t1:0").map(|e| e.url.as_str()),
            Some("https://api.a.test/v1/items")
        );
        // Imports stay out of the live capture.
        assert!(store.is_empty());
    }

    #[tokio::test]
    async fn writes_null_for_har_without_times_and_creator() {
        let ctx = ToolContext::for_tests();
        let file = TempFile::new(
            "bare.har",
            br#"{"log":{"entries":[{"request":{"url":"https://a.test/"}}]}}"#,
        );
        let out = call_json(&ImportHar, &ctx, json!({ "path": file.path() })).await;
        assert_eq!(out["creator"], Value::Null);
        assert_eq!(out["timeRange"], Value::Null);
        assert_eq!(out["imported"], 1);
        assert_eq!(out["skippedExamples"], json!([]));
        // Without a label the id is the clock in base 36.
        let id = out["importId"].as_str().unwrap();
        assert!(
            !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric()),
            "{id}"
        );
    }

    #[tokio::test]
    async fn an_import_says_how_many_bodies_were_left_out() {
        let ctx = ToolContext::for_tests();
        lock(&ctx.traffic).import_requests(vec![StoredRequest {
            request_id: "har:old:0".to_owned(),
            request_post_data: Some("x".repeat(MAX_IMPORTED_BODY_BYTES)),
            ..StoredRequest::default()
        }]);
        let file = TempFile::new(
            "new.har",
            br#"{"log":{"entries":[{"request":{"url":"https://a.test/","postData":{"text":"a=1"}}}]}}"#,
        );
        let out = call_json(
            &ImportHar,
            &ctx,
            json!({ "path": file.path(), "label": "n" }),
        )
        .await;
        let note = out["bodiesLeftOut"].as_str().unwrap();
        assert!(
            note.starts_with("1 (all imports together keep 128 MB"),
            "{note}"
        );
        let store = lock(&ctx.traffic);
        let body = |id| store.get(id).unwrap().request_post_data.clone();
        assert_eq!(body("har:n:0").as_deref(), Some("a=1"));
        assert_eq!(body("har:old:0"), None);
    }

    #[tokio::test]
    async fn clear_removes_all_imported_entries_and_reports_count() {
        let ctx = ToolContext::for_tests();
        let file = TempFile::new("clear.har", SAMPLE_HAR.as_bytes());
        call(&ImportHar, &ctx, json!({ "path": file.path() }))
            .await
            .unwrap();
        put(
            &ctx,
            RequestPatch {
                request_id: "live".to_owned(),
                ..RequestPatch::default()
            },
            1,
        );

        // clear wins over path.
        assert_eq!(
            call(
                &ImportHar,
                &ctx,
                json!({ "clear": true, "path": file.path() })
            )
            .await
            .unwrap(),
            r#"{"cleared":3}"#
        );
        let store = lock(&ctx.traffic);
        assert_eq!(store.import_count(), 0);
        assert_eq!(store.len(), 1);
    }

    #[tokio::test]
    async fn masks_url_and_query_string_credentials_for_external_callers() {
        let ctx = ToolContext::for_tests();
        put(
            &ctx,
            request(
                "1",
                "https://a.test/api?page=2&api_key=s3cr3t-key",
                "GET",
                "XHR",
            ),
            0,
        );
        let inside = call(&HarExport, &ctx, json!({})).await.unwrap();
        assert!(inside.contains("s3cr3t-key"), "{inside}");
        let outside = rever_tools_api::caller::as_external(call(&HarExport, &ctx, json!({})))
            .await
            .unwrap();
        assert!(!outside.contains("s3cr3t-key"), "{outside}");
        let har: Value = serde_json::from_str(&outside).unwrap();
        let request = &entries(&har)[0]["request"];
        assert_eq!(request["url"], "https://a.test/api?page=2&api_key=****");
        let pairs = request["queryString"].as_array().unwrap();
        assert!(
            pairs.contains(&json!({ "name": "api_key", "value": "****" })),
            "{pairs:?}"
        );
        assert!(
            pairs.contains(&json!({ "name": "page", "value": "2" })),
            "{pairs:?}"
        );
    }

    #[tokio::test]
    async fn masks_login_and_token_bodies_for_external_callers_only() {
        let ctx = ToolContext::for_tests();
        let mut login = request("1", "https://a.test/login", "POST", "XHR");
        login.request_headers = Some(
            [("content-type", "application/x-www-form-urlencoded")]
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
        );
        login.request_post_data = Some("user=kim&password=s3cr3t-pass\n".to_owned());
        login.mime_type = Some("application/json".to_owned());
        login.response_body = Some(r#"{"access_token":"s3cr3t-token","user":"kim"}"#.to_owned());
        put(&ctx, login, 0);
        let mut page = request("2", "https://a.test/tokens.html", "GET", "Document");
        page.mime_type = Some("text/html".to_owned());
        page.response_body = Some(
            "<meta name='csrf-token' content='s3cr3t-csrf'><a href='/welcome?token=s3cr3t-link&amp;page=1'>Go</a>"
                .to_owned(),
        );
        put(&ctx, page, 1);
        let inside = call(&HarExport, &ctx, json!({})).await.unwrap();
        for secret in ["s3cr3t-pass", "s3cr3t-token", "s3cr3t-csrf", "s3cr3t-link"] {
            assert!(inside.contains(secret), "{inside}");
        }
        let outside = rever_tools_api::caller::as_external(call(&HarExport, &ctx, json!({})))
            .await
            .unwrap();
        assert!(!outside.contains("s3cr3t"), "{outside}");
        let har: Value = serde_json::from_str(&outside).unwrap();
        let login = entries(&har)
            .iter()
            .find(|entry| entry["request"]["url"] == "https://a.test/login")
            .unwrap();
        assert_eq!(
            login["request"]["postData"]["text"],
            "user=kim&password=****\n"
        );
        assert_eq!(
            login["response"]["content"]["text"],
            r#"{"access_token":"****","user":"kim"}"#
        );
    }

    /// A header named like a key or token beyond the fixed credential list is
    /// masked for an outside caller, as get_request masks it (fake values).
    #[tokio::test]
    async fn har_export_masks_secret_named_headers_for_external_callers() {
        let ctx = ToolContext::for_tests();
        let mut patch = request("1", "http://127.0.0.1:9/api", "GET", "XHR");
        patch.request_headers = Some(
            [
                ("X-Goog-Api-Key", "fake-goog-key-value-1"),
                ("Accept", "application/json"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect(),
        );
        patch.response_headers = Some(
            [("X-Access-Token", "fake-access-token-2")]
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
        );
        put(&ctx, patch, 0);
        let inside = call(&HarExport, &ctx, json!({})).await.unwrap();
        assert!(inside.contains("fake-goog-key-value-1"), "{inside}");
        let outside = rever_tools_api::caller::as_external(call(&HarExport, &ctx, json!({})))
            .await
            .unwrap();
        assert!(!outside.contains("fake-goog-key-value-1"), "{outside}");
        assert!(!outside.contains("fake-access-token-2"), "{outside}");
        assert!(outside.contains("application/json"), "{outside}");
    }

    /// The body is base64 by its type and kept as the text that it is.
    #[tokio::test]
    async fn har_export_judges_the_message_in_a_grpc_web_text_call() {
        use base64::Engine as _;
        let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let ctx = ToolContext::for_tests();
        let secret = encode(b"\0\0\0\0\x18\n\x15{\"password\":\"s3cr3t\"}\xff");
        let plain = encode(b"\0\0\0\0\x07\n\x05hello");
        let headers = [("Content-Type", "application/grpc-web-text")];
        for (id, sent) in [("1", &secret), ("2", &plain)] {
            let mut patch = request(id, "https://a.test/Login", "POST", "XHR");
            let headers = headers
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()));
            patch.request_headers = Some(headers.collect());
            patch.request_post_data = Some(sent.clone());
            put(&ctx, patch, 0);
        }
        let outside = rever_tools_api::caller::as_external(call(&HarExport, &ctx, json!({})))
            .await
            .unwrap();
        assert!(!outside.contains(&secret), "{outside}");
        assert!(outside.contains(&plain), "{outside}");
    }

    /// `queryString` names are decoded (`query_pairs`), so an encoded `c%6Fde`
    /// beside `st%61te` is still an OAuth code to the pair rule.
    #[tokio::test]
    async fn query_string_names_are_decoded_before_the_pair_rule() {
        let ctx = ToolContext::for_tests();
        let url = "https://a.test/cb?c%6Fde=s3cr3t-c&st%61te=s";
        put(&ctx, request("1", url, "GET", "Document"), 0);
        let outside = rever_tools_api::caller::as_external(call(&HarExport, &ctx, json!({})))
            .await
            .unwrap();
        assert!(!outside.contains("s3cr3t-c"), "{outside}");
        let har: Value = serde_json::from_str(&outside).unwrap();
        let pairs = entries(&har)[0]["request"]["queryString"]
            .as_array()
            .unwrap();
        assert!(
            pairs.contains(&json!({ "name": "code", "value": "****" })),
            "{pairs:?}"
        );
        assert!(
            pairs.contains(&json!({ "name": "state", "value": "s" })),
            "{pairs:?}"
        );
    }
}
