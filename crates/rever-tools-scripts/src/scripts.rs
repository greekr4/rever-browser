//! The bundle-analysis tools:
//! list_scripts, grep_script, grep_scripts, extract_context, detect_bundler and
//! deobfuscate_script, over the script bodies already in the traffic store.
//!
//! Sizes and offsets are UTF-16 code units, the TypeScript's string indices
//! (the tools call them bytes). A custom pattern is a JavaScript regex source;
//! it is translated for the `regex` crate, and what that engine cannot express
//! (lookaround, backreferences) is reported as an invalid regex.

use std::sync::{LazyLock, Mutex};

use regex::Regex;
use rever_analysis::script_analysis::{
    Category, Found, GrepMatch, GrepOptions, ScriptFilter, detect_bundler, grep_body_safe, is_cut,
    list_scripts, pattern_for_category, run_webcrack, scripts_without_text,
};
use rever_core::secret_scan::mask_body_secrets;
use rever_core::traffic::{ListFilter, MAX_ENTRIES, TrafficStore};
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef, ToolRegistry};
use rever_tools_api::utils::{ToolResult, err, ok};
use serde::Serialize;
use serde_json::{Value, json};

use crate::args::{Args, MAX_SAFE_INTEGER};
use crate::js::{js_trim, utf16_len, utf16_slice};
use crate::js_regex::js_regex;
use crate::{CUT, for_caller, is_script, mark_cut, ok_pretty, traffic, with_note};

const CATEGORIES: [&str; 11] = [
    "api",
    "urls",
    "env",
    "secrets",
    "auth",
    "hooks",
    "fetch",
    "ai",
    "baas",
    "function-calling",
    "rpc",
];

/// The text of a script and whether it is only its start.
fn get_script_body(ctx: &ToolContext, request_id: &str) -> Result<(String, bool), String> {
    let store = traffic(ctx);
    let Some(entry) = store.get(request_id) else {
        return Err(format!("unknown requestId: {request_id}"));
    };
    let Some(body) = entry.response_body.as_deref().filter(|b| !b.is_empty()) else {
        return Err(format!(
            "requestId {request_id} has no captured body (still loading or skipped)"
        ));
    };
    if entry.response_body_base64 == Some(true) {
        return Err(format!(
            "requestId {request_id} body is base64 (binary) — not a text script"
        ));
    }
    let (script, body, cut) = (is_script(entry), body.to_owned(), is_cut(entry));
    drop(store);
    Ok((for_caller(script, body), cut))
}

enum Pattern {
    // The preset itself, not a copy: grep recognises the urls preset by
    // identity to filter its noise.
    Category(&'static Regex),
    Custom(Regex),
}

impl Pattern {
    fn regex(&self) -> &Regex {
        match self {
            Self::Category(regex) => regex,
            Self::Custom(regex) => regex,
        }
    }
}

fn build_pattern(category: Option<&str>, pattern: Option<&str>) -> Result<Pattern, String> {
    if let Some(pattern) = pattern.filter(|p| !p.is_empty()) {
        return js_regex(pattern, "g")
            .map(Pattern::Custom)
            .map_err(|e| format!("invalid regex: {e}"));
    }
    let Some(category) = category else {
        return Err("either pattern or category is required".into());
    };
    let category: Category =
        serde_json::from_value(Value::from(category)).map_err(|e| e.to_string())?;
    Ok(Pattern::Category(pattern_for_category(category)))
}

/// Runs a search that may block for seconds off the async runtime's threads.
async fn blocking<T: Send + 'static>(
    job: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(job)
        .await
        .map_err(|e| e.to_string())?
}

pub struct ListScripts;

impl Tool for ListScripts {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "list_scripts",
            "List JavaScript bundles captured from the browser (Script resourceType), largest body first. Use these requestIds with grep_script / extract_context / detect_bundler / deobfuscate_script.",
            json!({
                "type": "object",
                "properties": {
                    "host": { "type": "string", "description": "Substring host filter (e.g. \"vercel.app\")" },
                    "limit": { "type": "integer", "exclusiveMinimum": 0, "maximum": 200, "description": "Max items (default 30)" },
                    "minSize": { "type": "integer", "minimum": 0, "maximum": MAX_SAFE_INTEGER, "description": "Minimum body size in bytes" }
                }
            }),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move { list(ctx, &args).unwrap_or_else(err) })
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScriptRow<'a> {
    request_id: &'a str,
    url: &'a str,
    host: &'a str,
    size: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    mime_type: Option<&'a str>,
    bundler: &'static str,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    truncated: bool,
}

fn list(ctx: &ToolContext, args: &Value) -> Result<ToolResult, String> {
    let args = Args::new("list_scripts", args)?;
    let filter = ScriptFilter {
        host: args.opt_str("host")?.map(str::to_owned),
        min_size: args.opt_int("minSize", 0, None)?.map(|size| size as u64),
        show_held: !rever_tools_api::caller::is_external(),
    };
    let limit = args.opt_int("limit", 1, Some(200))?.unwrap_or(30);
    let store = traffic(ctx);
    let scripts = list_scripts(&store, &filter);
    let mut notes = Vec::new();
    if scripts.len() > limit {
        notes.push(format!(
            "{} smaller scripts are not listed: raise limit (up to 200) or narrow with host.",
            scripts.len() - limit
        ));
    }
    match scripts_without_text(&store, &filter) {
        0 => {}
        gone => notes.push(format!(
            "{gone} scripts are not listed because the store has no text of them (still loading, not kept or binary)."
        )),
    }
    let rows: Vec<ScriptRow<'_>> = scripts
        .into_iter()
        .take(limit)
        .map(|r| {
            let body = r.response_body.as_deref().unwrap_or("");
            ScriptRow {
                request_id: &r.request_id,
                url: &r.url,
                host: &r.host,
                size: utf16_len(body),
                mime_type: r.mime_type.as_deref(),
                bundler: detect_bundler(body).name,
                truncated: is_cut(r),
            }
        })
        .collect();
    let note = (!notes.is_empty()).then(|| notes.join(" "));
    Ok(with_note(ok_pretty(&rows), note))
}

pub struct GrepScript;

impl Tool for GrepScript {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "grep_script",
            "Grep a single captured script for a regex or a preset category. Returns matches with byte offsets and a small surrounding snippet — works on minified files where line-based grep fails.",
            json!({
                "type": "object",
                "properties": {
                    "requestId": { "type": "string", "description": "From list_scripts" },
                    "category": {
                        "type": "string",
                        "enum": CATEGORIES,
                        "description": "Preset pattern: api | urls | env | secrets | auth | hooks | fetch | ai | baas | function-calling | rpc"
                    },
                    "pattern": { "type": "string", "description": "Custom JS regex (overrides category). Always treated as global." },
                    "maxMatches": { "type": "integer", "exclusiveMinimum": 0, "maximum": 200, "description": "Default 20" },
                    "contextBefore": { "type": "integer", "minimum": 0, "maximum": 5000, "description": "Bytes before match (default 200)" },
                    "contextAfter": { "type": "integer", "minimum": 0, "maximum": 5000, "description": "Bytes after match (default 400)" }
                },
                "required": ["requestId"]
            }),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move { grep_one(ctx, &args).await.unwrap_or_else(err) })
    }
}

async fn grep_one(ctx: &ToolContext, args: &Value) -> Result<ToolResult, String> {
    let args = Args::new("grep_script", args)?;
    let request_id = args.str("requestId")?;
    let category = args.opt_enum("category", &CATEGORIES)?;
    let pattern = args.opt_str("pattern")?;
    let opts = GrepOptions {
        max: args.opt_int("maxMatches", 1, Some(200))?.unwrap_or(20),
        before: args.opt_int("contextBefore", 0, Some(5000))?.unwrap_or(200),
        after: args.opt_int("contextAfter", 0, Some(5000))?.unwrap_or(400),
    };
    let (body, cut) = get_script_body(ctx, request_id)?;
    let pattern = build_pattern(category, pattern)?;
    let Found { matches, more } =
        blocking(move || grep_body_safe(&body, pattern.regex(), &opts).map_err(|e| e.to_string()))
            .await?;
    let mut answer = json!({
        "requestId": request_id,
        "totalShown": matches.len(),
        "matches": matches,
    });
    if more > 0 {
        answer["moreMatches"] = more.into();
    }
    if cut {
        mark_cut(&mut answer);
    }
    Ok(ok_pretty(&answer))
}

pub struct GrepScripts;

impl Tool for GrepScripts {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "grep_scripts",
            "Grep across ALL captured scripts. Use to locate a symbol/string when you do not yet know which bundle holds it. Returns match per script with byte offsets.",
            json!({
                "type": "object",
                "properties": {
                    "category": { "type": "string", "enum": CATEGORIES },
                    "pattern": { "type": "string", "description": "Custom JS regex (overrides category)" },
                    "host": { "type": "string", "description": "Restrict to scripts from this host substring" },
                    "maxMatchesPerScript": { "type": "integer", "exclusiveMinimum": 0, "maximum": 50, "description": "Default 5" },
                    "maxScripts": { "type": "integer", "exclusiveMinimum": 0, "maximum": 100, "description": "Max matching scripts shown (default 30). All scripts are searched either way" }
                }
            }),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move { grep_all(ctx, &args).await.unwrap_or_else(err) })
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScriptMatches {
    request_id: String,
    url: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    truncated: bool,
    matches: Vec<GrepMatch>,
    #[serde(skip)]
    length: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    more_matches: Option<usize>,
}

/// Add what an answer over all scripts leaves out, where it does: how many matches there is
/// no room for, how many scripts have no text to search and how many are cut.
fn add_left_out(answer: &mut Value, counts: [(&str, usize); 3]) {
    for (name, count) in counts.into_iter().filter(|(_, count)| *count > 0) {
        answer[name] = count.into();
    }
}

/// The ids and addresses of the scripts to look into, and how many have no text.
fn scripts_to_search(ctx: &ToolContext, host: Option<&str>) -> (Vec<(String, String)>, usize) {
    let filter = ScriptFilter {
        host: host.map(str::to_owned),
        min_size: None,
        show_held: !rever_tools_api::caller::is_external(),
    };
    let store = traffic(ctx);
    let scripts = list_scripts(&store, &filter).into_iter();
    let scripts = scripts.map(|s| (s.request_id.clone(), s.url.clone()));
    (scripts.collect(), scripts_without_text(&store, &filter))
}

/// The text of one script and whether it is cut. One at a time: a search over all of them
/// neither holds the store nor has a second copy of the whole capture. The user can have
/// taken the tab since the list was made, so `show_held` counts here too. A caller that may not
/// see that is one outside the app, and reads what [`for_caller`] shows. The thread of a search
/// does not know who calls.
fn text_of(
    traffic: &Mutex<TrafficStore>,
    request_id: &str,
    show_held: bool,
) -> Option<(String, bool)> {
    let store = traffic.lock().unwrap_or_else(|p| p.into_inner());
    let script = store.get(request_id)?;
    if script.user_held && !show_held {
        return None;
    }
    let (body, cut) = (script.response_body.clone()?, is_cut(script));
    if show_held || is_script(script) {
        return Some((body, cut));
    }
    drop(store);
    Some((mask_body_secrets(&body).into_owned(), cut))
}

async fn grep_all(ctx: &ToolContext, args: &Value) -> Result<ToolResult, String> {
    let args = Args::new("grep_scripts", args)?;
    let category = args.opt_enum("category", &CATEGORIES)?;
    let pattern = args.opt_str("pattern")?;
    let host = args.opt_str("host")?;
    let shown = args.opt_int("maxScripts", 1, Some(100))?.unwrap_or(30);
    // Asked here, as `show_held` below: the thread does not know who calls.
    let brief = rever_tools_api::caller::is_brief();
    let opts = GrepOptions {
        max: args
            .opt_int("maxMatchesPerScript", 1, Some(50))?
            .unwrap_or(5),
        before: if brief { 80 } else { 120 },
        after: if brief { 120 } else { 200 },
    };
    let pattern = build_pattern(category, pattern)?;
    let (scripts, mut without_text) = scripts_to_search(ctx, host);
    let traffic = ctx.traffic.clone();
    let show_held = !rever_tools_api::caller::is_external();
    blocking(move || {
        let mut results = Vec::new();
        let (mut scanned, mut matching, mut cut) = (0, 0, 0);
        for (request_id, url) in scripts {
            // One that left the capture since is as good as one without a text.
            let Some((body, truncated)) = text_of(&traffic, &request_id, show_held) else {
                without_text += 1;
                continue;
            };
            scanned += 1;
            cut += usize::from(truncated);
            let Found { matches, more } =
                grep_body_safe(&body, pattern.regex(), &opts).map_err(|e| e.to_string())?;
            if matches.is_empty() {
                continue;
            }
            matching += 1;
            if results.len() < shown {
                results.push(ScriptMatches {
                    request_id,
                    url,
                    truncated,
                    matches,
                    length: body.chars().count(),
                    more_matches: (more > 0).then_some(more),
                });
            }
        }
        let counts = [
            ("matchingScriptsNotShown", matching - results.len()),
            ("scriptsWithoutText", without_text),
            ("scriptsCutAt8MiB", cut),
        ];
        if brief {
            return Ok(ok(brief_hits(scanned, &results, counts)));
        }
        let mut answer = json!({
            "scriptsScanned": scanned,
            "scriptsWithMatches": matching,
        });
        add_left_out(&mut answer, counts);
        answer["results"] = json!(results);
        Ok(ok_pretty(&answer))
    })
    .await
}

/// Hits that a session of a scan gets of one search.
const HITS: usize = 40;

/// The hits of a search in all scripts, a line for each, and what is left out.
fn brief_hits(scanned: usize, results: &[ScriptMatches], left_out: [(&str, usize); 3]) -> String {
    let all: usize = results.iter().map(|script| script.matches.len()).sum();
    let mut text = format!(
        "{all} hits in {} of {scanned} scripts. extract_context({{requestId, byteOffset}}) shows more around one\n",
        results.len()
    );
    let mut left = HITS;
    for script in results {
        let shown = &script.matches[..script.matches.len().min(left)];
        if shown.is_empty() {
            break;
        }
        left -= shown.len();
        text.push_str(&format!("{} {}\n", script.request_id, script.url));
        for hit in shown {
            let line = hit.snippet.split_whitespace().collect::<Vec<_>>().join(" ");
            text.push_str(&format!("  @{}: {line}\n", hit.offset));
        }
    }
    for script in results {
        text.push_str(&format!(
            "{} has {} letters. All of it: extract_context({{requestId: \"{}\", byteOffset: 0, after: 20000}})\n",
            script.request_id, script.length, script.request_id
        ));
    }
    let more: usize = results
        .iter()
        .filter_map(|script| script.more_matches)
        .sum();
    let more = more + all.saturating_sub(HITS);
    if more > 0 {
        text.push_str(&format!("{more} more. Search for something narrower\n"));
    }
    for (name, count) in left_out.into_iter().filter(|(_, count)| *count > 0) {
        text.push_str(&format!("{name}: {count}\n"));
    }
    text
}

pub struct ExtractContext;

impl Tool for ExtractContext {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "extract_context",
            "Return a byte-range slice from a captured script. Use after grep_script to read the function body around a hit (the dd-style trick for minified bundles).",
            json!({
                "type": "object",
                "properties": {
                    "requestId": { "type": "string" },
                    "byteOffset": { "type": "integer", "minimum": 0, "maximum": MAX_SAFE_INTEGER },
                    "before": { "type": "integer", "minimum": 0, "maximum": 50000, "description": "Default 500" },
                    "after": { "type": "integer", "minimum": 0, "maximum": 50000, "description": "Default 4000" }
                },
                "required": ["requestId", "byteOffset"]
            }),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move { extract(ctx, &args).unwrap_or_else(err) })
    }
}

fn extract(ctx: &ToolContext, args: &Value) -> Result<ToolResult, String> {
    let args = Args::new("extract_context", args)?;
    let request_id = args.str("requestId")?;
    let byte_offset = args.int("byteOffset", 0, None)?;
    let before = args.opt_int("before", 0, Some(50_000))?.unwrap_or(500);
    let after = args.opt_int("after", 0, Some(50_000))?.unwrap_or(4000);
    let (body, cut) = get_script_body(ctx, request_id)?;
    let size = utf16_len(&body);
    let cut = if cut {
        format!(", {CUT}")
    } else {
        String::new()
    };
    let start = byte_offset.saturating_sub(before);
    let end = size.min(byte_offset.saturating_add(after));
    Ok(ok(format!(
        "# bytes {start}..{end} of requestId {request_id} (size {size}{cut})\n\n{}",
        utf16_slice(&body, start, end)
    )))
}

pub struct DetectBundler;

impl Tool for DetectBundler {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "detect_bundler",
            "Heuristically identify the bundler used to produce a captured script. Useful to decide whether deobfuscate_script will help (Webpack/Browserify yes, Vite/Rollup no).",
            json!({
                "type": "object",
                "properties": { "requestId": { "type": "string" } },
                "required": ["requestId"]
            }),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move { bundler(ctx, &args).unwrap_or_else(err) })
    }
}

fn bundler(ctx: &ToolContext, args: &Value) -> Result<ToolResult, String> {
    let args = Args::new("detect_bundler", args)?;
    let (body, cut) = get_script_body(ctx, args.str("requestId")?)?;
    let mut answer = json!(detect_bundler(&body));
    if cut {
        mark_cut(&mut answer);
    }
    Ok(ok_pretty(&answer))
}

pub struct DeobfuscateScript;

impl Tool for DeobfuscateScript {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "deobfuscate_script",
            "Run the external `webcrack` CLI on a captured script and return the deobfuscated/unminified source. Only useful for Webpack/Browserify bundles — Vite/Rollup ESM output returns empty. Requires `webcrack` on PATH (npm i -g webcrack on Node 22).",
            json!({
                "type": "object",
                "properties": { "requestId": { "type": "string" } },
                "required": ["requestId"]
            }),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move { deobfuscate(ctx, &args).await.unwrap_or_else(err) })
    }
}

async fn deobfuscate(ctx: &ToolContext, args: &Value) -> Result<ToolResult, String> {
    let args = Args::new("deobfuscate_script", args)?;
    let (body, cut) = get_script_body(ctx, args.str("requestId")?)?;
    let note = cut.then(|| format!("[{CUT}]"));
    let out = blocking(move || run_webcrack(&body))
        .await
        .map_err(|error| match &note {
            Some(note) => format!("{error}\n\n{note}"),
            None => error,
        })?;
    if js_trim(&out).is_empty() {
        let empty = "(webcrack returned empty output — likely a Vite/Rollup bundle)";
        return Ok(with_note(ok(empty), note));
    }
    Ok(with_note(ok(out), note))
}

/// `/assets/…` paths a bundle spells out, deduped in source order.
static ASSET_REF_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"/assets/[A-Za-z0-9_@][A-Za-z0-9_@./~-]{1,120}"#).expect("static asset pattern")
});

/// `import("…")` specifiers, static or dynamic — the lazy-chunk references.
static IMPORT_REF_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"import\(\s*["']([^"']{1,200})["']"#).expect("dynamic import pattern")
});

/// An address without its query and fragment: the same file whatever its cache mark says.
fn without_query(address: &str) -> &str {
    address.split(['?', '#']).next().unwrap_or(address)
}

/// How the address of a reference ends. For `./` and `../` it is the whole address, seen
/// from the script it stands in.
fn wanted(reference: &str, script_url: &str) -> String {
    let reference = without_query(reference);
    let resolved = reference
        .starts_with('.')
        .then(|| reqwest::Url::parse(script_url).ok()?.join(reference).ok())
        .flatten();
    resolved.map_or_else(|| reference.to_owned(), String::from)
}

/// What a bundle references but the traffic store has never seen: the
/// lazy-loaded surface of a code-split app (hashed chunks behind routes, auth
/// or scroll that the current session did not trigger).
pub struct BundleAssets;

impl Tool for BundleAssets {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "bundle_assets",
            "List asset URLs that captured bundles reference but were never fetched — the lazy-loaded surface of a code-split app (hashed chunks behind routes, auth or scroll). Scans captured script bodies for static /assets/… paths and import() specifiers, deduped, with the referencing script. Fetch the returned URLs with browser_navigate to capture them, then re-run to see the next layer.",
            json!({
                "type": "object",
                "properties": {
                    "host": { "type": "string", "description": "Substring host filter (e.g. \"vercel.app\")" },
                    "limit": { "type": "integer", "exclusiveMinimum": 0, "maximum": 200, "description": "Max refs returned (default 50)" }
                }
            }),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move { bundle_assets(ctx, &args).unwrap_or_else(err) })
    }
}

fn bundle_assets(ctx: &ToolContext, args: &Value) -> Result<ToolResult, String> {
    let args = Args::new("bundle_assets", args)?;
    let host = args.opt_str("host")?;
    let limit = args.opt_int("limit", 1, Some(200))?.unwrap_or(50);
    let (scripts, mut without_text) = scripts_to_search(ctx, host);
    // A ref that matches any URL the store already holds (by suffix) is not
    // uncaptured: the chunk may have been fetched another way.
    let captured: Vec<String> = traffic(ctx)
        .list(&ListFilter {
            limit: Some(MAX_ENTRIES),
            ..ListFilter::default()
        })
        .into_iter()
        .map(|row| without_query(&row.url).to_owned())
        .collect();
    let (mut scanned, mut cut) = (0, 0);
    let mut refs: Vec<Value> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let show_held = !rever_tools_api::caller::is_external();
    for (request_id, url) in scripts {
        let Some((body, truncated)) = text_of(&ctx.traffic, &request_id, show_held) else {
            without_text += 1;
            continue;
        };
        scanned += 1;
        cut += usize::from(truncated);
        let mut found: Vec<(&str, &'static str)> = Vec::new();
        for caps in IMPORT_REF_RE.captures_iter(&body) {
            let Some(spec) = caps.get(1) else { continue };
            let spec = spec.as_str();
            if spec.starts_with('/') || spec.starts_with("./") || spec.starts_with("../") {
                found.push((spec, "import"));
            }
        }
        for m in ASSET_REF_RE.find_iter(&body) {
            found.push((m.as_str(), "asset"));
        }
        for (reference, kind) in found {
            let wanted = wanted(reference, &url);
            if captured.iter().any(|url| url.ends_with(&wanted)) || !seen.insert(wanted) {
                continue;
            }
            if refs.len() < limit {
                refs.push(json!({
                    "ref": reference,
                    "kind": kind,
                    "referencedBy": url,
                }));
            }
        }
    }
    let mut answer = json!({
        "scriptsScanned": scanned,
        "uncapturedRefs": seen.len(),
    });
    let counts = [
        ("refsNotShown", seen.len() - refs.len()),
        ("scriptsWithoutText", without_text),
        ("scriptsCutAt8MiB", cut),
    ];
    add_left_out(&mut answer, counts);
    answer["refs"] = json!(refs);
    Ok(ok_pretty(&answer))
}

pub fn register(registry: &mut ToolRegistry) {
    registry.register(ListScripts);
    registry.register(BundleAssets);
    registry.register(GrepScript);
    registry.register(GrepScripts);
    registry.register(ExtractContext);
    registry.register(DetectBundler);
    registry.register(DeobfuscateScript);
}

#[cfg(test)]
mod tests {
    use rever_core::traffic::RequestPatch;
    use rever_tools_api::utils::Content;

    #[tokio::test]
    async fn lists_referenced_but_uncaptured_chunks() {
        let ctx = context(vec![
            script(
                "main",
                "http://a.test/assets/main.js",
                r#"import x from "/assets/known.js"; import("/assets/lazy-B.js"); "/assets/chunk-C.js""#,
            ),
            script("known", "http://a.test/assets/known.js", "// already here"),
        ]);
        let out = json_of(BundleAssets, &ctx, json!({})).await;
        assert_eq!(out["scriptsScanned"], 2);
        let refs: Vec<&str> = out["refs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["ref"].as_str().unwrap())
            .collect();
        assert!(refs.contains(&"/assets/lazy-B.js"), "{refs:?}");
        assert!(refs.contains(&"/assets/chunk-C.js"), "{refs:?}");
        assert!(!refs.contains(&"/assets/known.js"), "captured ref leaked");
    }

    #[tokio::test]
    async fn resolves_relative_import_specifiers() {
        let ctx = context(vec![script(
            "main",
            "http://a.test/assets/main.js",
            r#"import("./chunk-L.js")"#,
        )]);
        let out = json_of(BundleAssets, &ctx, json!({})).await;
        let refs: Vec<&str> = out["refs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["ref"].as_str().unwrap())
            .collect();
        assert!(refs.contains(&"./chunk-L.js"), "{refs:?}");
    }

    #[tokio::test]
    async fn filters_by_host() {
        let ctx = context(vec![
            script("a", "http://a.test/assets/a.js", r#""/assets/a-lazy.js""#),
            script("b", "http://b.test/assets/b.js", r#""/assets/b-lazy.js""#),
        ]);
        let out = json_of(BundleAssets, &ctx, json!({ "host": "a.test" })).await;
        assert_eq!(out["scriptsScanned"], 1);
        let refs: Vec<&str> = out["refs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["ref"].as_str().unwrap())
            .collect();
        assert_eq!(refs, ["/assets/a-lazy.js"]);
    }

    use super::*;

    fn script(id: &str, url: &str, body: &str) -> RequestPatch {
        RequestPatch {
            request_id: id.into(),
            url: Some(url.into()),
            resource_type: Some("Script".into()),
            mime_type: Some("application/javascript".into()),
            response_body: Some(body.into()),
            ..RequestPatch::default()
        }
    }

    fn context(patches: Vec<RequestPatch>) -> ToolContext {
        let ctx = ToolContext::for_tests();
        for (at, patch) in patches.into_iter().enumerate() {
            traffic(&ctx).upsert(patch, at as u64);
        }
        ctx
    }

    async fn call(tool: impl Tool, ctx: &ToolContext, args: Value) -> (bool, String) {
        let result = tool.call(ctx, args).await;
        let text = match result.content.first() {
            Some(Content::Text { text }) => text.clone(),
            None => String::new(),
        };
        (result.is_error, text)
    }

    async fn json_of(tool: impl Tool, ctx: &ToolContext, args: Value) -> Value {
        let (is_error, text) = call(tool, ctx, args).await;
        assert!(!is_error, "{text}");
        serde_json::from_str(&text).unwrap()
    }

    #[tokio::test]
    async fn lists_scripts_by_body_size_descending_with_bundler() {
        let ctx = context(vec![
            script("small", "http://a.test/s.js", "var a = 1;"),
            script(
                "big",
                "http://b.test/b.js",
                "__webpack_require__(1); var 한글 = '😀';",
            ),
            RequestPatch {
                resource_type: Some("Document".into()),
                ..script("doc", "http://a.test/", "<html>")
            },
        ]);
        let (is_error, text) = call(ListScripts, &ctx, json!({})).await;
        assert!(!is_error);
        // `size` is the UTF-16 length: the emoji counts two.
        assert_eq!(
            text,
            r#"[
  {
    "requestId": "big",
    "url": "http://b.test/b.js",
    "host": "b.test",
    "size": 38,
    "mimeType": "application/javascript",
    "bundler": "webpack"
  },
  {
    "requestId": "small",
    "url": "http://a.test/s.js",
    "host": "a.test",
    "size": 10,
    "mimeType": "application/javascript",
    "bundler": "unknown"
  }
]"#
        );
    }

    #[tokio::test]
    async fn script_list_filters_by_host_limit_and_min_size() {
        let ctx = context(vec![
            script("s1", "http://a.test/1.js", "var a = 1;"),
            script("s2", "http://a.test/2.js", "var bb = 22;"),
            script("s3", "http://b.test/3.js", "var ccc = 333;"),
            RequestPatch {
                mime_type: None,
                ..script("s4", "http://c.test/4.js", "x")
            },
        ]);
        let ids = |rows: Value| -> Vec<String> {
            rows.as_array()
                .unwrap()
                .iter()
                .map(|row| row["requestId"].as_str().unwrap().to_owned())
                .collect()
        };
        let rows = json_of(ListScripts, &ctx, json!({ "host": "a.test" })).await;
        assert_eq!(ids(rows), ["s2", "s1"]);
        let rows = json_of(ListScripts, &ctx, json!({ "limit": 1 })).await;
        assert_eq!(ids(rows), ["s3"]);
        let rows = json_of(ListScripts, &ctx, json!({ "minSize": 12 })).await;
        assert_eq!(ids(rows), ["s3", "s2"]);
        // A script without a MIME type has no mimeType key at all.
        let rows = json_of(ListScripts, &ctx, json!({ "host": "c.test" })).await;
        assert_eq!(
            rows,
            json!([{ "requestId": "s4", "url": "http://c.test/4.js", "host": "c.test", "size": 1, "bundler": "unknown" }])
        );
        let (_, text) = call(ListScripts, &context(vec![]), Value::Null).await;
        assert_eq!(text, "[]");
    }

    #[tokio::test]
    async fn rejects_out_of_range_numeric_args() {
        let ctx = context(vec![script("s1", "http://a.test/1.js", "var a = 1;")]);
        for args in [
            json!({ "limit": 0 }),
            json!({ "limit": 201 }),
            json!({ "limit": 1.5 }),
            json!({ "minSize": -1 }),
            json!({ "host": 3 }),
        ] {
            let (is_error, text) = call(ListScripts, &ctx, args).await;
            assert!(is_error);
            assert!(
                text.starts_with(
                    "Input validation error: Invalid arguments for tool list_scripts: "
                ),
                "{text}"
            );
        }
        for args in [
            json!({ "requestId": "s1", "pattern": "a", "maxMatches": 201 }),
            json!({ "requestId": "s1", "pattern": "a", "contextBefore": 5001 }),
            json!({ "requestId": "s1", "category": "nope" }),
            json!({ "pattern": "a" }),
        ] {
            assert!(call(GrepScript, &ctx, args).await.0);
        }
        assert!(
            call(
                GrepScripts,
                &ctx,
                json!({ "pattern": "a", "maxScripts": 101 })
            )
            .await
            .0
        );
        assert!(
            call(
                GrepScripts,
                &ctx,
                json!({ "pattern": "a", "maxMatchesPerScript": 51 })
            )
            .await
            .0
        );
        assert!(
            call(ExtractContext, &ctx, json!({ "requestId": "s1" }))
                .await
                .0
        );
        assert!(
            call(
                ExtractContext,
                &ctx,
                json!({ "requestId": "s1", "byteOffset": 0, "after": 50001 })
            )
            .await
            .0
        );
    }

    #[tokio::test]
    async fn greps_one_script_with_user_regex() {
        let ctx = context(vec![script(
            "s1",
            "http://a.test/1.js",
            "한글; const key = sign(payload); other();",
        )]);
        let (is_error, text) = call(
            GrepScript,
            &ctx,
            json!({ "requestId": "s1", "pattern": r"sign\(\w+\)", "contextBefore": 6, "contextAfter": 2 }),
        )
        .await;
        assert!(!is_error);
        // The offset is in UTF-16 units: "한글" counts two, not six.
        assert_eq!(
            text,
            r#"{
  "requestId": "s1",
  "totalShown": 1,
  "matches": [
    {
      "offset": 16,
      "match": "sign(payload)",
      "snippet": "key = sign(payload); "
    }
  ]
}"#
        );
    }

    #[tokio::test]
    async fn greps_one_script_by_preset_category_and_caps_count() {
        let body = (0..30)
            .map(|i| format!("fetch('/api/v{i}/items-{i}');{}", " ".repeat(300)))
            .collect::<String>();
        let ctx = context(vec![script("s1", "http://a.test/1.js", &body)]);
        let found = json_of(
            GrepScript,
            &ctx,
            json!({ "requestId": "s1", "category": "fetch" }),
        )
        .await;
        assert_eq!(found["totalShown"], 20);
        assert_eq!(found["matches"][0]["match"], "fetch('/api/v0/items-0')");
        let found = json_of(
            GrepScript,
            &ctx,
            json!({ "requestId": "s1", "category": "fetch", "maxMatches": 3 }),
        )
        .await;
        assert_eq!(found["matches"].as_array().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn user_pattern_beats_category_and_empty_pattern_counts_as_none() {
        let ctx = context(vec![script(
            "s1",
            "http://a.test/1.js",
            "useState(); fetch('/api/items');",
        )]);
        let found = json_of(
            GrepScript,
            &ctx,
            json!({ "requestId": "s1", "category": "fetch", "pattern": "useState" }),
        )
        .await;
        assert_eq!(found["matches"][0]["match"], "useState");
        let found = json_of(
            GrepScript,
            &ctx,
            json!({ "requestId": "s1", "category": "hooks", "pattern": "" }),
        )
        .await;
        assert_eq!(found["matches"][0]["match"], "useState");
    }

    #[tokio::test]
    async fn urls_preset_filters_out_noise_urls() {
        let ctx = context(vec![script(
            "s1",
            "http://a.test/1.js",
            r#"a="http://www.w3.org/2000/svg" b="https://api.example.com/v1/sign""#,
        )]);
        let found = json_of(
            GrepScript,
            &ctx,
            json!({ "requestId": "s1", "category": "urls" }),
        )
        .await;
        assert_eq!(found["totalShown"], 1);
        assert_eq!(
            found["matches"][0]["match"],
            "https://api.example.com/v1/sign"
        );
    }

    #[tokio::test]
    async fn reports_reason_for_requests_with_unreadable_body() {
        let ctx = context(vec![
            RequestPatch {
                response_body: None,
                ..script("pending", "http://a.test/p.js", "")
            },
            RequestPatch {
                response_body_base64: Some(true),
                ..script("binary", "http://a.test/b.js", "AAAA")
            },
        ]);
        let expected = [
            ("nope", "unknown requestId: nope"),
            (
                "pending",
                "requestId pending has no captured body (still loading or skipped)",
            ),
            (
                "binary",
                "requestId binary body is base64 (binary) — not a text script",
            ),
        ];
        for (id, message) in expected {
            let args = json!({ "requestId": id, "pattern": "a", "byteOffset": 0 });
            assert_eq!(
                call(GrepScript, &ctx, args.clone()).await,
                (true, message.to_owned())
            );
            assert_eq!(
                call(ExtractContext, &ctx, args.clone()).await,
                (true, message.to_owned())
            );
            assert_eq!(
                call(DetectBundler, &ctx, args.clone()).await,
                (true, message.to_owned())
            );
            assert_eq!(
                call(DeobfuscateScript, &ctx, args).await,
                (true, message.to_owned())
            );
        }
    }

    #[tokio::test]
    async fn errors_without_pattern_or_category_or_on_bad_regex() {
        let ctx = context(vec![script("s1", "http://a.test/1.js", "var a = 1;")]);
        assert_eq!(
            call(GrepScript, &ctx, json!({ "requestId": "s1" })).await,
            (true, "either pattern or category is required".to_owned())
        );
        assert_eq!(
            call(GrepScripts, &ctx, json!({})).await,
            (true, "either pattern or category is required".to_owned())
        );
        let (is_error, text) = call(
            GrepScript,
            &ctx,
            json!({ "requestId": "s1", "pattern": "(" }),
        )
        .await;
        assert!(is_error);
        assert!(
            text.starts_with("invalid regex: Invalid regular expression: /(/g: "),
            "{text}"
        );
        assert_eq!(
            call(GrepScripts, &ctx, json!({ "pattern": "a(?=b)" })).await,
            (
                true,
                "invalid regex: Invalid regular expression: /a(?=b)/g: lookahead is not supported by this regex engine"
                    .to_owned()
            )
        );
        assert_eq!(
            call(GrepScript, &ctx, json!({ "requestId": "s1", "pattern": r"(a)\1" })).await,
            (
                true,
                r"invalid regex: Invalid regular expression: /(a)\1/g: backreferences are not supported by this regex engine"
                    .to_owned()
            )
        );
        // The body is looked up before the pattern is compiled.
        assert_eq!(
            call(
                GrepScript,
                &ctx,
                json!({ "requestId": "nope", "pattern": "(" })
            )
            .await,
            (true, "unknown requestId: nope".to_owned())
        );
    }

    #[tokio::test]
    async fn greps_all_scripts_and_returns_only_matching_ones() {
        let ctx = context(vec![
            script("s1", "http://a.test/1.js", "const a = hmacSign(x);"),
            script("s2", "http://a.test/2.js", "nothing to see here at all"),
            script("s3", "http://b.test/3.js", "hmacSign(1);hmacSign(2)"),
        ]);
        let (is_error, text) = call(GrepScripts, &ctx, json!({ "pattern": "hmacSign" })).await;
        assert!(!is_error);
        assert_eq!(
            text,
            r#"{
  "scriptsScanned": 3,
  "scriptsWithMatches": 2,
  "results": [
    {
      "requestId": "s3",
      "url": "http://b.test/3.js",
      "matches": [
        {
          "offset": 0,
          "match": "hmacSign",
          "snippet": "hmacSign(1);hmacSign(2)"
        }
      ]
    },
    {
      "requestId": "s1",
      "url": "http://a.test/1.js",
      "matches": [
        {
          "offset": 10,
          "match": "hmacSign",
          "snippet": "const a = hmacSign(x);"
        }
      ]
    }
  ]
}"#
        );
        // The limit is for what is shown, not for what is searched.
        let found = json_of(
            GrepScripts,
            &ctx,
            json!({ "pattern": "hmacSign", "maxScripts": 1 }),
        )
        .await;
        assert_eq!(found["scriptsScanned"], 3);
        assert_eq!(found["scriptsWithMatches"], 2);
        assert_eq!(found["matchingScriptsNotShown"], 1);
        assert_eq!(found["results"].as_array().unwrap().len(), 1);
        let found = json_of(GrepScripts, &ctx, json!({ "category": "hooks" })).await;
        assert_eq!(
            found,
            json!({ "scriptsScanned": 3, "scriptsWithMatches": 0, "results": [] })
        );
    }

    /// `count` rows of their own type that come after what is in the store.
    fn add_later(ctx: &ToolContext, count: usize, resource_type: &str) {
        for n in 0..count {
            let url = format!("http://a.test/later/{n}");
            let row = RequestPatch {
                resource_type: Some(resource_type.into()),
                ..script(&format!("later-{n}"), &url, "x")
            };
            traffic(ctx).upsert(row, 1000);
        }
    }

    /// The line after the answer, if there is one.
    async fn note_of(tool: impl Tool, ctx: &ToolContext, args: Value) -> Option<String> {
        let result = tool.call(ctx, args).await;
        let note = result.content.into_iter().nth(1);
        note.map(|Content::Text { text }| text)
    }

    #[tokio::test]
    async fn the_first_bundle_of_the_page_is_searched_after_hundreds_of_scripts() {
        let ctx = context(vec![script(
            "main",
            "http://a.test/main.js",
            "function signRequest(){}",
        )]);
        add_later(&ctx, 200, "Script");
        let args = json!({ "pattern": "signRequest" });
        let found = json_of(GrepScripts, &ctx, args).await;
        assert_eq!(found["scriptsScanned"], 201);
        assert_eq!(found["results"][0]["requestId"], "main");
        // The largest is listed first, and the answer says how many are not listed.
        let rows = json_of(ListScripts, &ctx, json!({})).await;
        assert_eq!(rows[0]["requestId"], "main");
        let note = note_of(ListScripts, &ctx, json!({})).await.unwrap();
        assert!(
            note.starts_with("171 smaller scripts are not listed"),
            "{note}"
        );
    }

    #[tokio::test]
    async fn a_chunk_that_was_fetched_is_never_called_missing() {
        let main = r#"import("./chunk-L.js"); import("../lib/x.js?v=2"); import("./gone.js");
            "/assets/first.js" "/assets/more-1.js" import("/assets/more-2.js")"#;
        let ctx = context(vec![
            script("main", "http://a.test/assets/main.js", main),
            script("first", "http://a.test/assets/first.js?h=1", "1"),
            script("chunk", "http://a.test/assets/chunk-L.js", "1"),
            script("lib", "http://a.test/lib/x.js", "1"),
            // The same path on another host is another file.
            script("other", "http://b.test/assets/gone.js", "1"),
        ]);
        add_later(&ctx, 120, "Fetch");
        let out = json_of(BundleAssets, &ctx, json!({ "limit": 1 })).await;
        // Only what no row of the capture has, and all of it is counted.
        assert_eq!(out["uncapturedRefs"], 3);
        assert_eq!(out["refsNotShown"], 2);
        let out = json_of(BundleAssets, &ctx, json!({})).await;
        assert_eq!(out["refsNotShown"], Value::Null);
        let mut refs: Vec<&str> = out["refs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["ref"].as_str().unwrap())
            .collect();
        refs.sort_unstable();
        assert_eq!(
            refs,
            ["./gone.js", "/assets/more-1.js", "/assets/more-2.js"]
        );
    }

    #[tokio::test]
    async fn says_what_it_could_not_search() {
        let ctx = context(vec![
            RequestPatch {
                response_body_truncated: Some(true),
                ..script(
                    "cut",
                    "http://a.test/cut.js",
                    "var a = 1; import('/assets/a.js')",
                )
            },
            RequestPatch {
                response_body: None,
                response_body_truncated: Some(true),
                ..script("gone", "http://a.test/gone.js", "")
            },
        ]);
        let found = json_of(GrepScripts, &ctx, json!({ "pattern": "var" })).await;
        let assets = json_of(BundleAssets, &ctx, json!({})).await;
        for answer in [&found, &assets] {
            assert_eq!(answer["scriptsWithoutText"], 1, "{answer}");
            assert_eq!(answer["scriptsCutAt8MiB"], 1, "{answer}");
        }
        assert_eq!(found["results"][0]["truncated"], true);
        let rows = json_of(ListScripts, &ctx, json!({})).await;
        assert_eq!(rows[0]["truncated"], true);
        let note = note_of(ListScripts, &ctx, json!({})).await.unwrap();
        assert!(
            note.starts_with("1 scripts are not listed because"),
            "{note}"
        );
        // About one script: no match in the start of it is not "no match".
        let args = json!({ "requestId": "cut", "pattern": "nope" });
        let one = json_of(GrepScript, &ctx, args).await;
        let bundler = json_of(DetectBundler, &ctx, json!({ "requestId": "cut" })).await;
        for answer in [one, bundler] {
            assert_eq!(answer["truncated"], true);
            assert_eq!(answer["note"], CUT);
        }
        let args = json!({ "requestId": "cut", "byteOffset": 0 });
        let (_, text) = call(ExtractContext, &ctx, args).await;
        assert!(
            text.starts_with(&format!("# bytes 0..33 of requestId cut (size 33, {CUT})")),
            "{text}"
        );
        let args = json!({ "requestId": "cut" });
        let (_, text) = call(crate::sourcemap::ListSources, &ctx, args).await;
        assert!(text.contains(&format!("in cut: {CUT}")), "{text}");
    }

    #[tokio::test]
    async fn says_when_there_are_more_matches_than_it_shows() {
        let body = format!("sign(1);{}", " ".repeat(300)).repeat(6);
        let ctx = context(vec![script("s1", "http://a.test/1.js", &body)]);
        for (max, more) in [(4, json!(2)), (6, Value::Null)] {
            let args = json!({ "requestId": "s1", "pattern": "sign", "maxMatches": max });
            let one = json_of(GrepScript, &ctx, args).await;
            assert_eq!(one["totalShown"], max);
            assert_eq!(one["moreMatches"], more);
            let args = json!({ "pattern": "sign", "maxMatchesPerScript": max });
            let all = json_of(GrepScripts, &ctx, args).await;
            let script = &all["results"][0];
            assert_eq!(script["matches"].as_array().unwrap().len(), max);
            assert_eq!(script["moreMatches"], more);
        }
    }

    #[tokio::test]
    async fn returns_body_around_offset_sliced_in_utf16_units() {
        let ctx = context(vec![script(
            "s1",
            "http://a.test/1.js",
            "가나다라0123456789",
        )]);
        let slice = |args: Value| {
            let ctx = &ctx;
            async move { call(ExtractContext, ctx, args).await.1 }
        };
        assert_eq!(
            slice(json!({ "requestId": "s1", "byteOffset": 4, "before": 2, "after": 3 })).await,
            "# bytes 2..7 of requestId s1 (size 14)\n\n다라012"
        );
        // Defaults reach past both ends and are clamped.
        assert_eq!(
            slice(json!({ "requestId": "s1", "byteOffset": 4 })).await,
            "# bytes 0..14 of requestId s1 (size 14)\n\n가나다라0123456789"
        );
        // Past the end: an empty slice, with the range as computed.
        assert_eq!(
            slice(json!({ "requestId": "s1", "byteOffset": 100, "before": 10 })).await,
            "# bytes 90..14 of requestId s1 (size 14)\n\n"
        );
    }

    #[tokio::test]
    async fn reports_bundler_with_name_and_signature() {
        let ctx = context(vec![
            script("v", "http://a.test/v.js", "import.meta.env.MODE"),
            script("u", "http://a.test/u.js", "var a = 1;"),
        ]);
        assert_eq!(
            call(DetectBundler, &ctx, json!({ "requestId": "v" })).await,
            (
                false,
                "{\n  \"name\": \"vite\",\n  \"signature\": \"import.meta / __vite__\"\n}"
                    .to_owned()
            )
        );
        assert_eq!(
            json_of(DetectBundler, &ctx, json!({ "requestId": "u" })).await,
            json!({ "name": "unknown", "signature": "" })
        );
    }

    #[tokio::test]
    async fn returns_install_hint_without_webcrack_or_result_with_it() {
        let ctx = context(vec![script("s1", "http://a.test/1.js", "var a = 1;")]);
        let (is_error, text) = call(DeobfuscateScript, &ctx, json!({ "requestId": "s1" })).await;
        // Whether the CLI is installed is the machine's business; either way
        // the tool answers with text and does not panic.
        if is_error {
            assert!(text.contains("webcrack"), "{text}");
        } else {
            assert!(!text.is_empty());
        }
    }

    #[tokio::test]
    async fn script_tools_hide_a_script_captured_while_the_user_held_the_tab_from_outside_callers_only()
     {
        use rever_tools_api::caller::as_external;

        let ctx = context(vec![
            RequestPatch {
                user_held: Some(true),
                ..script(
                    "held",
                    "http://bank.test/login.js?otp=123456",
                    r#"var HELD_MARK = 1; import("/assets/held-lazy.js")"#,
                )
            },
            script("free", "http://bank.test/app.js", "var FREE_MARK = 2;"),
        ]);
        async fn run(name: &str, ctx: &ToolContext, args: Value) -> (bool, String) {
            match name {
                "list_scripts" => call(ListScripts, ctx, args).await,
                "grep_scripts" => call(GrepScripts, ctx, args).await,
                "bundle_assets" => call(BundleAssets, ctx, args).await,
                _ => call(crate::deob::DeobDetect, ctx, args).await,
            }
        }
        let tools = [
            ("list_scripts", json!({})),
            ("grep_scripts", json!({ "pattern": "HELD_MARK|FREE_MARK" })),
            ("bundle_assets", json!({})),
            ("deob_detect", json!({ "requestId": "held" })),
        ];
        for (name, args) in tools {
            let (_, outside) = as_external(run(name, &ctx, args.clone())).await;
            assert!(!outside.contains("123456"), "{name} {outside}");
            assert!(!outside.contains("HELD_MARK"), "{name} {outside}");
            assert!(!outside.contains("held-lazy"), "{name} {outside}");
            let (is_error, inside) = run(name, &ctx, args).await;
            assert!(!is_error, "{name} {inside}");
            assert!(
                inside.contains("login.js") || inside.contains("held-lazy"),
                "{name} {inside}"
            );
        }
        let (refused, text) = as_external(call(
            crate::deob::DeobDetect,
            &ctx,
            json!({ "requestId": "held" }),
        ))
        .await;
        assert!(refused, "{text}");
        assert_eq!(text, rever_tools_api::handoff::HELD_REQUEST_REFUSAL);
        let (_, free) = as_external(call(ListScripts, &ctx, json!({}))).await;
        assert!(free.contains("app.js"), "{free}");
        // Also for one that was not held yet when the list of scripts was made.
        assert_eq!(text_of(&ctx.traffic, "held", false), None);
        assert!(text_of(&ctx.traffic, "held", true).is_some());
    }

    /// A place that one tool names is the same place in the next one, and no secret of an
    /// answer gets out through a tool for scripts.
    #[tokio::test]
    async fn an_outside_caller_searches_the_text_that_get_request_shows() {
        let bodies = [
            (
                "json",
                "XHR",
                r#"{ "access_token": "fake-token-1", "next": "MARK" }"#,
            ),
            (
                "page",
                "Document",
                r#"<html><input name="csrf_token" value="fake-token-1"><script>MARK()</script>"#,
            ),
            (
                "code",
                "Script",
                r#"go({ access_token: "fake-token-1" }); MARK();"#,
            ),
            (
                "jsonp",
                "Script",
                r#"go({ "access_token": "fake-token-1", "next": "MARK" });"#,
            ),
            // What a script tag on `/api/me.json` gets, whatever type the server gives it.
            (
                "me",
                "Script",
                r#"{ "access_token": "fake-token-1", "next": "MARK" }"#,
            ),
            (
                "typed",
                "Script",
                ")]}'\n{ \"access_token\": \"fake-token-1\", \"next\": \"MARK\" }",
            ),
            (
                "cut",
                "Script",
                r#"{ "next": "MARK", "access_token": "fake-token-1", "cu"#,
            ),
        ];
        let rows = bodies.map(|(id, kind, body)| RequestPatch {
            resource_type: Some(kind.into()),
            mime_type: Some(match id {
                "typed" => "application/json; charset=utf-8".into(),
                _ => "application/javascript".into(),
            }),
            ..script(id, "http://a.test/x", body)
        });
        let ctx = context(rows.into());
        for (id, _, body) in bodies {
            let masked = rever_core::secret_scan::mask_body_secrets(body);
            assert!(!masked.contains("fake-token-1"), "{masked}");
            let read = async || {
                let find = async |pattern: &str| {
                    let args = json!({ "requestId": id, "pattern": pattern });
                    json_of(GrepScript, &ctx, args).await
                };
                let (mark, secret) = (find("MARK").await, find("fake-token-1").await);
                let at = &mark["matches"][0]["offset"];
                let args = json!({ "requestId": id, "byteOffset": at, "before": 0, "after": 4 });
                let (_, place) = call(ExtractContext, &ctx, args).await;
                let args = json!({ "requestId": id, "byteOffset": 0 });
                let (_, whole) = call(ExtractContext, &ctx, args).await;
                (mark, secret, place, whole)
            };
            for outside in [false, true] {
                let (mark, secret, place, whole) = if outside {
                    rever_tools_api::caller::as_external(read()).await
                } else {
                    read().await
                };
                let hidden = outside && !["code", "jsonp"].contains(&id);
                let shown = if hidden { &*masked } else { body };
                assert!(whole.ends_with(&format!("\n\n{shown}")), "{whole}");
                assert!(place.ends_with("\n\nMARK"), "{id} {outside}: {place}");
                assert_eq!(secret["totalShown"], usize::from(!hidden), "{secret}");
                if hidden {
                    assert!(!mark.to_string().contains("fake-token-1"), "{mark}");
                }
            }
        }
        // The search over all of them reads what came for a script tag alone.
        let all = ["code", "cut", "jsonp", "me", "typed"];
        let plain = ["code", "jsonp"];
        for (pattern, seen) in [("MARK", &all[..]), ("fake-token-1", &plain[..])] {
            let found = json_of(GrepScripts, &ctx, json!({ "pattern": pattern }));
            let found = rever_tools_api::caller::as_external(found).await;
            assert_eq!(found["scriptsScanned"], all.len(), "{found}");
            let mut ids = Vec::new();
            for row in found["results"].as_array().unwrap() {
                let id = row["requestId"].as_str().unwrap();
                let secret = row.to_string().contains("fake-token-1");
                assert_eq!(secret, plain.contains(&id), "{row}");
                ids.push(id);
            }
            ids.sort_unstable();
            assert_eq!(ids, seen, "{found}");
        }
    }
}
