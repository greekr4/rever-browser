//! `list_wasm`, `wasm_decompile`,
//! `wasm_info`, `grep_wasm` and `wasm_xref` over the `.wasm` bodies already in the
//! traffic store.

use rever_analysis::script_analysis::{ScriptFilter, is_cut, list_scripts, scripts_without_text};
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef, ToolRegistry};
use rever_tools_api::utils::{ToolResult, err, ok};
use serde_json::{Value, json};

use crate::args::Args;
use crate::wasm_analysis::{
    StringsOptions, WasmFormat, body_byte_length, decompile_request, extract_wasm_strings,
    get_wasm_buffer, list_wasm, wasm_objdump, xref_exports,
};
use crate::{ok_pretty, traffic, with_note};

pub struct ListWasm;

impl Tool for ListWasm {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "list_wasm",
            "List captured WebAssembly modules (application/wasm bodies or .wasm URLs) from the traffic store, largest first. Use this to find the requestId to pass to the other wasm_* tools.",
            json!({
                "type": "object",
                "properties": {
                    "host": { "type": "string", "description": "Only modules whose host contains this" }
                }
            }),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move { list(ctx, &args).unwrap_or_else(err) })
    }
}

fn list(ctx: &ToolContext, args: &Value) -> Result<ToolResult, String> {
    let args = Args::new("list_wasm", args)?;
    let host = args.opt_str("host")?;
    let store = traffic(ctx);
    let rows: Vec<Value> = list_wasm(&store, host)
        .into_iter()
        .map(|r| {
            json!({
                "requestId": r.request_id,
                "url": r.url,
                "bytes": body_byte_length(r),
                "captured": r.response_body.as_deref().is_some_and(|b| !b.is_empty()),
                "truncated": r.response_body_truncated == Some(true),
            })
        })
        .collect();
    if rows.is_empty() {
        return Ok(ok(
            "No WASM modules captured yet. Load the page that fetches the .wasm, then retry.",
        ));
    }
    Ok(ok_pretty(&rows))
}

pub struct WasmDecompile;

impl Tool for WasmDecompile {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "wasm_decompile",
            "Disassemble a captured WebAssembly module to text. `format:\"wat\"` (default) is the guaranteed in-process baseline; `\"decompile\"` is a higher-level C-like view (wasm-decompile); `\"c\"` is full C source (wasm2c), the most readable for complex crypto/signing routines. Non-WAT formats degrade to WAT if unavailable. Get the requestId from list_wasm.",
            json!({
                "type": "object",
                "properties": {
                    "requestId": { "type": "string", "description": "requestId of a captured WASM module (from list_wasm)" },
                    "format": {
                        "type": "string",
                        "enum": ["wat", "decompile", "c"],
                        "description": "wat (default) | decompile (C-like) | c (full C source via wasm2c)"
                    },
                    "full": { "type": "boolean", "description": "deprecated alias: full:true == format:\"decompile\"" }
                },
                "required": ["requestId"]
            }),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move { decompile(ctx, &args).await.unwrap_or_else(err) })
    }
}

async fn decompile(ctx: &ToolContext, args: &Value) -> Result<ToolResult, String> {
    let args = Args::new("wasm_decompile", args)?;
    let request_id = args.str("requestId")?;
    let format = args.opt_enum("format", &["wat", "decompile", "c"])?;
    let full = args.opt_bool("full")?.unwrap_or(false);
    let format = match format {
        Some("c") => WasmFormat::C,
        Some("decompile") => WasmFormat::Decompile,
        Some(_) => WasmFormat::Wat,
        None if full => WasmFormat::Decompile,
        None => WasmFormat::Wat,
    };
    Ok(decompile_request(&ctx.traffic, request_id, format).await)
}

pub struct WasmInfo;

impl Tool for WasmInfo {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "wasm_info",
            "Summarize a captured WASM module (wasm-objdump -x): its types, imports, exports, and — when a name section is present — the real function/symbol names. Use this first to see the export surface and pick which function to decompile.",
            json!({
                "type": "object",
                "properties": {
                    "requestId": { "type": "string", "description": "requestId of a captured WASM module (from list_wasm)" }
                },
                "required": ["requestId"]
            }),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move { info(ctx, &args).unwrap_or_else(err) })
    }
}

fn info(ctx: &ToolContext, args: &Value) -> Result<ToolResult, String> {
    let args = Args::new("wasm_info", args)?;
    let bytes = get_wasm_buffer(&traffic(ctx), args.str("requestId")?)?;
    wasm_objdump(&bytes).map(ok)
}

pub struct GrepWasm;

impl Tool for GrepWasm {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "grep_wasm",
            "Extract printable strings/constants from a captured WASM body (a `strings`-style scan of the data section): algorithm ids, embedded keys, URLs, symbol names. Optionally filter by a regex. Fast way to spot signing logic without reading the whole disassembly.",
            json!({
                "type": "object",
                "properties": {
                    "requestId": { "type": "string", "description": "requestId of a captured WASM module (from list_wasm)" },
                    "pattern": { "type": "string", "description": "Only strings matching this JS regex source" },
                    "min": { "type": "number", "description": "Minimum run length (default 4)" }
                },
                "required": ["requestId"]
            }),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move { grep(ctx, &args).unwrap_or_else(err) })
    }
}

fn grep(ctx: &ToolContext, args: &Value) -> Result<ToolResult, String> {
    let args = Args::new("grep_wasm", args)?;
    let request_id = args.str("requestId")?;
    let opts = StringsOptions {
        pattern: args.opt_str("pattern")?,
        min: args.opt_number("min")?,
    };
    let (bytes, cut) = {
        let store = traffic(ctx);
        let cut = store.get(request_id).is_some_and(is_cut);
        (get_wasm_buffer(&store, request_id)?, cut)
    };
    let strings = extract_wasm_strings(&bytes, opts)?;
    let note = cut.then(|| {
        let kept = bytes.len();
        format!("[the store kept only the first {kept} bytes of this module]")
    });
    let answer = if strings.is_empty() {
        ok("No matching strings found.")
    } else {
        ok_pretty(&strings)
    };
    Ok(with_note(answer, note))
}

pub struct WasmXref;

impl Tool for WasmXref {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "wasm_xref",
            "Cross-reference a WASM module's exported functions against captured JS: for each export, grep the script bodies for its name and show where it is called (5 places per script, `moreHits` when there are more). Bridges the WASM ↔ JS gap — e.g. finding the JS call site that invokes a WASM signing export.",
            json!({
                "type": "object",
                "properties": {
                    "requestId": { "type": "string", "description": "requestId of a captured WASM module (from list_wasm)" }
                },
                "required": ["requestId"]
            }),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move { xref(ctx, &args).unwrap_or_else(err) })
    }
}

fn xref(ctx: &ToolContext, args: &Value) -> Result<ToolResult, String> {
    let args = Args::new("wasm_xref", args)?;
    let store = traffic(ctx);
    let res = xref_exports(&store, args.str("requestId")?)?;
    // "Not referenced" holds only for the text that was there to search.
    let filter = ScriptFilter {
        show_held: !rever_tools_api::caller::is_external(),
        ..ScriptFilter::default()
    };
    let gone = scripts_without_text(&store, &filter);
    let cut = list_scripts(&store, &filter)
        .into_iter()
        .filter(|script| is_cut(script))
        .count();
    let note = (gone + cut > 0).then(|| {
        format!(
            "{gone} captured scripts have no text in the store and {cut} are cut at 8 MiB: a call in what is missing is not seen here."
        )
    });
    Ok(with_note(ok_pretty(&res), note))
}

pub fn register(registry: &mut ToolRegistry) {
    registry.register(ListWasm);
    registry.register(WasmDecompile);
    registry.register(WasmInfo);
    registry.register(GrepWasm);
    registry.register(WasmXref);
}

#[cfg(test)]
mod tests {
    use rever_core::traffic::RequestPatch;
    use rever_tools_api::utils::Content;

    use super::*;

    // The 46-byte module exporting "checksum" from wasm-analysis.test.ts.
    const CHECKSUM_WASM_B64: &str =
        "AGFzbQEAAAABBwFgAn9/AX8DAgEABwwBCGNoZWNrc3VtAAAKCQEHACAAIAFqCw==";

    fn wasm(id: &str, url: &str, body: Option<&str>) -> RequestPatch {
        RequestPatch {
            request_id: id.into(),
            url: Some(url.into()),
            mime_type: Some("application/wasm".into()),
            response_body: body.map(str::to_owned),
            response_body_base64: body.map(|_| true),
            ..RequestPatch::default()
        }
    }

    fn context(patches: Vec<RequestPatch>) -> ToolContext {
        let ctx = ToolContext::for_tests();
        for patch in patches {
            traffic(&ctx).upsert(patch, 1);
        }
        ctx
    }

    fn checksum_context() -> ToolContext {
        context(vec![
            wasm("w1", "http://h/sign.wasm", Some(CHECKSUM_WASM_B64)),
            RequestPatch {
                request_id: "app".into(),
                url: Some("http://h/app.js".into()),
                resource_type: Some("Script".into()),
                response_body: Some("const r = instance.exports.checksum(2, 3)".into()),
                ..RequestPatch::default()
            },
        ])
    }

    async fn call(tool: impl Tool, ctx: &ToolContext, args: Value) -> (bool, String) {
        let result = tool.call(ctx, args).await;
        let text = match result.content.first() {
            Some(Content::Text { text }) => text.clone(),
            None => String::new(),
        };
        (result.is_error, text)
    }

    #[tokio::test]
    async fn lists_captured_modules_with_size_and_state() {
        let ctx = context(vec![
            wasm("w1", "http://a.test/sign.wasm", Some(CHECKSUM_WASM_B64)),
            wasm("pending", "http://b.test/later.wasm", None),
            RequestPatch {
                response_body_truncated: Some(true),
                ..wasm("cut", "http://b.test/big.wasm", Some("AGFzbQEAAAA="))
            },
        ]);
        assert_eq!(
            call(ListWasm, &ctx, json!({})).await,
            (
                false,
                r#"[
  {
    "requestId": "w1",
    "url": "http://a.test/sign.wasm",
    "bytes": 48,
    "captured": true,
    "truncated": false
  },
  {
    "requestId": "cut",
    "url": "http://b.test/big.wasm",
    "bytes": 9,
    "captured": true,
    "truncated": true
  },
  {
    "requestId": "pending",
    "url": "http://b.test/later.wasm",
    "bytes": 0,
    "captured": false,
    "truncated": false
  }
]"#
                .to_owned()
            )
        );
        let (_, text) = call(ListWasm, &ctx, json!({ "host": "a.test" })).await;
        let rows: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(rows.as_array().map(Vec::len), Some(1));
    }

    #[tokio::test]
    async fn the_cross_reference_says_which_scripts_it_could_not_see() {
        let ctx = checksum_context();
        let args = json!({ "requestId": "w1" });
        let result = WasmXref.call(&ctx, args.clone()).await;
        assert_eq!(result.content.len(), 1);
        for (id, body) in [("gone", None), ("cut", Some("var a = 1;".to_owned()))] {
            traffic(&ctx).upsert(
                RequestPatch {
                    request_id: id.into(),
                    url: Some(format!("http://h/{id}.js")),
                    resource_type: Some("Script".into()),
                    response_body: body,
                    response_body_truncated: Some(true),
                    ..RequestPatch::default()
                },
                2,
            );
        }
        let result = WasmXref.call(&ctx, args).await;
        let Some(Content::Text { text: note }) = result.content.get(1) else {
            panic!("no note");
        };
        assert!(
            note.starts_with("1 captured scripts have no text in the store and 1 are cut"),
            "{note}"
        );
    }

    #[tokio::test]
    async fn the_cross_reference_reads_no_json_behind_a_script_tag() {
        let ctx = checksum_context();
        traffic(&ctx).upsert(
            RequestPatch {
                request_id: "me".into(),
                url: Some("http://h/api/me.json".into()),
                resource_type: Some("Script".into()),
                response_body: Some(r#"{ "checksum": 1, "access_token": "fake-token-1" }"#.into()),
                ..RequestPatch::default()
            },
            2,
        );
        let args = json!({ "requestId": "w1" });
        let outside = call(WasmXref, &ctx, args.clone());
        let (_, outside) = rever_tools_api::caller::as_external(outside).await;
        let (_, inside) = call(WasmXref, &ctx, args).await;
        for text in [outside, inside] {
            assert!(text.contains("exports.checksum(2, 3)"), "{text}");
            assert!(!text.contains("fake-token-1"), "{text}");
        }
    }

    #[tokio::test]
    async fn returns_hint_when_no_modules_are_captured() {
        let expected = (
            false,
            "No WASM modules captured yet. Load the page that fetches the .wasm, then retry."
                .to_owned(),
        );
        assert_eq!(call(ListWasm, &context(vec![]), json!({})).await, expected);
        assert_eq!(
            call(ListWasm, &checksum_context(), json!({ "host": "nowhere" })).await,
            expected
        );
        assert!(
            call(ListWasm, &context(vec![]), json!({ "host": 1 }))
                .await
                .0
        );
    }

    #[tokio::test]
    async fn decompiles_module_to_wat_by_default() {
        let ctx = checksum_context();
        let (is_error, wat) = call(WasmDecompile, &ctx, json!({ "requestId": "w1" })).await;
        assert!(!is_error);
        assert!(wat.starts_with("(module"), "{wat}");
        assert!(wat.contains(r#"(export "checksum" (func 0))"#), "{wat}");
        assert_eq!(
            call(
                WasmDecompile,
                &ctx,
                json!({ "requestId": "w1", "format": "wat", "full": true })
            )
            .await
            .1,
            wat
        );
    }

    #[tokio::test]
    async fn an_outside_caller_gets_wat_without_starting_wabt() {
        let ctx = checksum_context();
        for format in ["c", "decompile"] {
            let args = json!({ "requestId": "w1", "format": format });
            let (is_error, text) =
                rever_tools_api::caller::as_external(call(WasmDecompile, &ctx, args)).await;
            assert!(!is_error, "{text}");
            assert!(text.starts_with("(module"), "{format}: {text}");
        }
    }

    #[tokio::test]
    async fn an_outside_caller_gets_no_strings_of_an_answer_that_is_no_module() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        use rever_tools_api::caller::as_external;

        let secret = r#"{"access_token":"s3cr3t-at"}"#;
        let answer = |id: &str, body: &str, base64: bool| RequestPatch {
            response_body_base64: Some(base64),
            ..wasm(id, "http://h/api/me", Some(body))
        };
        let ctx = context(vec![
            answer("bytes", &STANDARD.encode(secret), true),
            answer("text", secret, false),
            wasm("w1", "http://h/sign.wasm", Some(CHECKSUM_WASM_B64)),
        ]);
        for id in ["bytes", "text"] {
            let args = json!({ "requestId": id });
            let refused = (true, format!("requestId {id} is no WebAssembly module"));
            assert_eq!(
                as_external(call(GrepWasm, &ctx, args.clone())).await,
                refused
            );
            let (_, inside) = call(GrepWasm, &ctx, args).await;
            assert!(inside.contains("s3cr3t-at"), "{inside}");
        }
        let (_, module) = as_external(call(GrepWasm, &ctx, json!({ "requestId": "w1" }))).await;
        assert!(module.contains("checksum"), "{module}");
    }

    #[tokio::test]
    async fn non_wat_format_is_not_an_error_even_if_unavailable() {
        let ctx = checksum_context();
        for args in [
            json!({ "requestId": "w1", "format": "decompile" }),
            json!({ "requestId": "w1", "format": "c" }),
            json!({ "requestId": "w1", "full": true }),
        ] {
            let (is_error, text) = call(WasmDecompile, &ctx, args).await;
            assert!(!is_error, "{text}");
            assert!(!text.is_empty());
        }
    }

    #[tokio::test]
    async fn bad_args_and_unknown_requests_are_errors() {
        let ctx = checksum_context();
        assert!(
            call(
                WasmDecompile,
                &ctx,
                json!({ "requestId": "w1", "format": "asm" })
            )
            .await
            .0
        );
        assert!(
            call(
                WasmDecompile,
                &ctx,
                json!({ "requestId": "w1", "full": "yes" })
            )
            .await
            .0
        );
        assert!(
            call(GrepWasm, &ctx, json!({ "requestId": "w1", "min": "4" }))
                .await
                .0
        );
        for tool in [&WasmDecompile as &dyn Tool, &WasmInfo, &GrepWasm, &WasmXref] {
            assert!(tool.call(&ctx, json!({})).await.is_error);
            let result = tool.call(&ctx, json!({ "requestId": "nope" })).await;
            assert_eq!(result, err("unknown requestId: nope"));
        }
    }

    #[tokio::test]
    async fn module_summary_shows_types_and_exports_and_broken_module_errors() {
        let ctx = context(vec![
            wasm("w1", "http://h/sign.wasm", Some(CHECKSUM_WASM_B64)),
            wasm("bad", "http://h/bad.wasm", Some("AAAA")),
        ]);
        let (is_error, text) = call(WasmInfo, &ctx, json!({ "requestId": "w1" })).await;
        assert!(!is_error);
        assert!(text.contains(" - type[0] (i32, i32) -> i32\n"), "{text}");
        assert!(
            text.contains(" - func[0] <checksum> -> \"checksum\"\n"),
            "{text}"
        );
        assert!(call(WasmInfo, &ctx, json!({ "requestId": "bad" })).await.0);
    }

    #[tokio::test]
    async fn finds_body_strings_filtered_by_pattern_and_min_length() {
        let ctx = checksum_context();
        assert_eq!(
            call(GrepWasm, &ctx, json!({ "requestId": "w1" })).await,
            (false, "[\n  \"checksum\"\n]".to_owned())
        );
        assert_eq!(
            call(
                GrepWasm,
                &ctx,
                json!({ "requestId": "w1", "pattern": "^check", "min": 8 })
            )
            .await,
            (false, "[\n  \"checksum\"\n]".to_owned())
        );
        for args in [
            json!({ "requestId": "w1", "pattern": "hmac" }),
            json!({ "requestId": "w1", "min": 9 }),
        ] {
            assert_eq!(
                call(GrepWasm, &ctx, args).await,
                (false, "No matching strings found.".to_owned())
            );
        }
        let (is_error, text) =
            call(GrepWasm, &ctx, json!({ "requestId": "w1", "pattern": "(" })).await;
        assert!(is_error);
        assert!(
            text.starts_with("Invalid regular expression: /(/: "),
            "{text}"
        );
    }

    #[tokio::test]
    async fn a_search_in_a_cut_module_says_how_much_of_it_there_is() {
        let ctx = checksum_context();
        let args = json!({ "requestId": "w1", "pattern": "hmac" });
        assert_eq!(GrepWasm.call(&ctx, args.clone()).await.content.len(), 1);
        let cut = RequestPatch {
            request_id: "w1".into(),
            response_body_truncated: Some(true),
            ..RequestPatch::default()
        };
        traffic(&ctx).upsert(cut, 2);
        let result = GrepWasm.call(&ctx, args).await;
        let Some(Content::Text { text: note }) = result.content.get(1) else {
            panic!("no note");
        };
        assert!(note.contains("only the first 46 bytes"), "{note}");
    }

    #[tokio::test]
    async fn returns_js_locations_that_call_exports() {
        assert_eq!(
            call(WasmXref, &checksum_context(), json!({ "requestId": "w1" })).await,
            (
                false,
                r#"[
  {
    "export": "checksum",
    "referenced": true,
    "hits": [
      {
        "requestId": "app",
        "url": "http://h/app.js",
        "snippet": "const r = instance.exports.checksum(2, 3)"
      }
    ]
  }
]"#
                .to_owned()
            )
        );
        let ctx = context(vec![wasm("bad", "http://h/bad.wasm", Some("AAAA"))]);
        assert!(call(WasmXref, &ctx, json!({ "requestId": "bad" })).await.0);
    }

    #[tokio::test]
    async fn wasm_tools_hide_what_was_captured_while_the_user_held_the_tab_from_outside_callers_only()
     {
        use rever_tools_api::caller::as_external;

        let ctx = context(vec![
            RequestPatch {
                user_held: Some(true),
                ..wasm(
                    "held",
                    "http://bank.test/otp.wasm?otp=123456",
                    Some(CHECKSUM_WASM_B64),
                )
            },
            wasm("w1", "http://h/sign.wasm", Some(CHECKSUM_WASM_B64)),
            RequestPatch {
                request_id: "login".into(),
                url: Some("http://bank.test/login.js".into()),
                resource_type: Some("Script".into()),
                response_body: Some("HELD_MARK; instance.exports.checksum(2, 3)".into()),
                user_held: Some(true),
                ..RequestPatch::default()
            },
        ]);
        let (_, outside) = as_external(call(ListWasm, &ctx, json!({}))).await;
        assert!(!outside.contains("otp.wasm"), "{outside}");
        assert!(outside.contains("sign.wasm"), "{outside}");
        let (_, inside) = call(ListWasm, &ctx, json!({})).await;
        assert!(inside.contains("otp.wasm?otp=123456"), "{inside}");

        let args = json!({ "requestId": "w1" });
        let (_, outside) = as_external(call(WasmXref, &ctx, args.clone())).await;
        assert!(!outside.contains("HELD_MARK"), "{outside}");
        assert!(outside.contains("\"referenced\": false"), "{outside}");
        let (_, inside) = call(WasmXref, &ctx, args).await;
        assert!(inside.contains("HELD_MARK"), "{inside}");
    }
}
