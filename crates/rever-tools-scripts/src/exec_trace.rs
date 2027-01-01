//! `exec_trace`: record which
//! JavaScript functions run during an action, via V8 precise coverage.
//!
//! The recording itself needs the Chrome DevTools Protocol's Profiler domain,
//! which the `Browser` trait does not offer: `start` (and a `stop` that would
//! have to sample) report that as unsupported. Argument validation and the
//! per-tab state are ported.

use std::sync::Mutex;

use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef, ToolRegistry, unsupported};
use rever_tools_api::utils::{ResultStore, ToolResult, err, ok};
use serde_json::{Value, json};

use crate::args::Args;
use crate::now_ms;

/// A recording in progress.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trace {
    /// Epoch milliseconds.
    pub started_at: u64,
}

/// The TypeScript keeps one trace per tab, by webContents id; the `Browser`
/// trait addresses a single tab, so one slot of each is all there is. A
/// finished auto-stop parks its result until the next `stop` so it isn't lost.
#[derive(Default)]
pub struct ExecTraceState {
    pub trace: Mutex<Option<Trace>>,
    pub auto_stopped: Mutex<Option<String>>,
}

pub struct ExecTrace;

impl Tool for ExecTrace {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "exec_trace",
            "[NOT SUPPORTED IN THIS BUILD] Recording needs V8 precise coverage, which the engine does not expose: start and stop both answer that it is not supported. Record which JS functions run during an action, via V8 precise coverage. action=start → perform the action (browser_click, or ask the user to click) → action=stop returns every function called in that window (url:line:col, call count), the requests made, and onRequestStack marking functions a request's initiator stack passed through — the fastest way to find request-signing code in a large bundle. Feed a function's resolveSource to resolve_source. The page runs slower while recording; always stop (auto-stops after maxSeconds).",
            json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["start", "stop", "status"] },
                    "maxSeconds": { "type": "integer", "exclusiveMinimum": 0, "maximum": 600, "description": "start: auto-stop after this many seconds (default 120)" },
                    "limit": { "type": "integer", "exclusiveMinimum": 0, "maximum": 2000, "description": "start: max functions returned (default 150)" },
                    "urlFilter": { "type": "string", "description": "start: only scripts whose URL contains this" },
                    "includeAnonymous": { "type": "boolean", "description": "start: also include URL-less scripts (eval / new Function) — default false, they are mostly rever's own helpers" }
                },
                "required": ["action"]
            }),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move { exec_trace(ctx, &args).unwrap_or_else(err) })
    }
}

fn exec_trace(ctx: &ToolContext, args: &Value) -> Result<ToolResult, String> {
    let args = Args::new("exec_trace", args)?;
    let action = args.enumeration("action", &["start", "stop", "status"])?;
    // Checked like the TypeScript's schema does; with no Profiler to start,
    // nothing reads the values yet (defaults: 120 s, 150 functions, false).
    args.opt_int("maxSeconds", 1, Some(600))?;
    args.opt_int("limit", 1, Some(2_000))?;
    args.opt_str("urlFilter")?;
    args.opt_bool("includeAnonymous")?;

    let state = ctx.state::<ExecTraceState>();
    let mut trace = state.trace.lock().unwrap_or_else(|p| p.into_inner());
    let mut auto_stopped = state.auto_stopped.lock().unwrap_or_else(|p| p.into_inner());

    if action == "status" {
        let elapsed = trace
            .as_ref()
            .map(|t| now_ms().saturating_sub(t.started_at));
        return Ok(ok(json!({
            "running": trace.is_some(),
            "elapsedMs": elapsed,
            "autoStoppedResultWaiting": auto_stopped.is_some(),
        })
        .to_string()));
    }

    if action == "stop" {
        if let Some(parked) = auto_stopped.take() {
            let results = ctx.state::<Mutex<ResultStore>>();
            let mut results = results.lock().unwrap_or_else(|p| p.into_inner());
            return Ok(results.ok_budgeted(parked, None));
        }
        // As in the TypeScript's finish(), the trace is over once stop is asked
        // for, whether or not its sample could be taken.
        if trace.take().is_none() {
            return Err("no exec_trace running — call exec_trace action=start first".into());
        }
        return Err(unsupported("Profiler.takePreciseCoverage"));
    }

    if trace.is_some() {
        return Err("exec_trace already running on this tab — call action=stop first".into());
    }
    *auto_stopped = None;
    Err(unsupported("Profiler.startPreciseCoverage"))
}

pub fn register(registry: &mut ToolRegistry) {
    registry.register(ExecTrace);
}

#[cfg(test)]
mod tests {
    use rever_tools_api::utils::Content;

    use super::*;

    async fn call(ctx: &ToolContext, args: Value) -> (bool, String) {
        let result = ExecTrace.call(ctx, args).await;
        let text = match result.content.first() {
            Some(Content::Text { text }) => text.clone(),
            None => String::new(),
        };
        (result.is_error, text)
    }

    fn running(started_at: u64) -> Trace {
        Trace { started_at }
    }

    #[tokio::test]
    async fn status_is_all_empty_when_not_recording() {
        let ctx = ToolContext::for_tests();
        assert_eq!(
            call(&ctx, json!({ "action": "status" })).await,
            (
                false,
                r#"{"running":false,"elapsedMs":null,"autoStoppedResultWaiting":false}"#.to_owned()
            )
        );
    }

    #[tokio::test]
    async fn status_reports_recording_time_and_waiting_result() {
        let ctx = ToolContext::for_tests();
        let state = ctx.state::<ExecTraceState>();
        *state.trace.lock().unwrap() = Some(running(now_ms() - 1_500));
        *state.auto_stopped.lock().unwrap() = Some("{}".into());
        let (is_error, text) = call(&ctx, json!({ "action": "status" })).await;
        assert!(!is_error);
        let status: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(status["running"], true);
        assert_eq!(status["autoStoppedResultWaiting"], true);
        let elapsed = status["elapsedMs"].as_u64().unwrap();
        assert!((1_500..60_000).contains(&elapsed), "{elapsed}");
    }

    #[tokio::test]
    async fn stop_without_start_is_an_error() {
        let ctx = ToolContext::for_tests();
        assert_eq!(
            call(&ctx, json!({ "action": "stop" })).await,
            (
                true,
                "no exec_trace running — call exec_trace action=start first".to_owned()
            )
        );
    }

    #[tokio::test]
    async fn start_reports_unsupported_without_profiler() {
        let ctx = ToolContext::for_tests();
        let state = ctx.state::<ExecTraceState>();
        *state.auto_stopped.lock().unwrap() = Some("old".into());
        assert_eq!(
            call(&ctx, json!({ "action": "start", "maxSeconds": 5 })).await,
            (true, unsupported("Profiler.startPreciseCoverage"))
        );
        // Starting drops a result parked by an earlier auto-stop.
        assert_eq!(*state.auto_stopped.lock().unwrap(), None);
        assert_eq!(*state.trace.lock().unwrap(), None);
    }

    #[tokio::test]
    async fn rejects_start_when_already_recording() {
        let ctx = ToolContext::for_tests();
        let state = ctx.state::<ExecTraceState>();
        *state.trace.lock().unwrap() = Some(running(1));
        assert_eq!(
            call(&ctx, json!({ "action": "start" })).await,
            (
                true,
                "exec_trace already running on this tab — call action=stop first".to_owned()
            )
        );
        assert!(state.trace.lock().unwrap().is_some());
    }

    #[tokio::test]
    async fn stop_returns_auto_stopped_result_once() {
        let ctx = ToolContext::for_tests();
        let state = ctx.state::<ExecTraceState>();
        *state.auto_stopped.lock().unwrap() = Some("{\n  \"windowMs\": 5\n}".into());
        assert_eq!(
            call(&ctx, json!({ "action": "stop" })).await,
            (false, "{\n  \"windowMs\": 5\n}".to_owned())
        );
        assert!(call(&ctx, json!({ "action": "stop" })).await.0);
    }

    #[tokio::test]
    async fn cuts_large_result_to_budget_and_keeps_rest_readable() {
        let ctx = ToolContext::for_tests();
        let state = ctx.state::<ExecTraceState>();
        *state.auto_stopped.lock().unwrap() = Some("x".repeat(12_001));
        let (is_error, text) = call(&ctx, json!({ "action": "stop" })).await;
        assert!(!is_error);
        assert!(
            text.ends_with(
                "[truncated: showing 12000 of 12001 chars. Call tool_result_more with resultId=\"res_1\", offset=12000 for the rest.]"
            ),
            "{}",
            text.get(12_000..).unwrap_or("")
        );
        let results = ctx.state::<Mutex<ResultStore>>();
        let rest = results
            .lock()
            .unwrap()
            .get_result_slice("res_1", 12_000, None);
        assert_eq!(rest.map(|page| page.slice), Some("x".to_owned()));
    }

    #[tokio::test]
    async fn stop_while_recording_ends_trace_and_reports_unsupported() {
        let ctx = ToolContext::for_tests();
        let state = ctx.state::<ExecTraceState>();
        *state.trace.lock().unwrap() = Some(running(1));
        assert_eq!(
            call(&ctx, json!({ "action": "stop" })).await,
            (true, unsupported("Profiler.takePreciseCoverage"))
        );
        assert_eq!(*state.trace.lock().unwrap(), None);
    }

    #[tokio::test]
    async fn validates_args_against_schema() {
        let ctx = ToolContext::for_tests();
        for args in [
            json!({}),
            json!({ "action": "pause" }),
            json!({ "action": "status", "maxSeconds": 0 }),
            json!({ "action": "status", "maxSeconds": 601 }),
            json!({ "action": "status", "limit": 2001 }),
            json!({ "action": "status", "limit": 1.5 }),
            json!({ "action": "status", "urlFilter": 1 }),
            json!({ "action": "status", "includeAnonymous": "yes" }),
        ] {
            let (is_error, text) = call(&ctx, args.clone()).await;
            assert!(is_error, "{args}");
            assert!(
                text.starts_with("Input validation error: Invalid arguments for tool exec_trace: "),
                "{text}"
            );
        }
        let ok_args = json!({ "action": "status", "maxSeconds": 600, "limit": 2000, "urlFilter": "app", "includeAnonymous": true });
        assert!(!call(&ctx, ok_args).await.0);
    }
}
