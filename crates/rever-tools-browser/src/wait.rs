//! `browser_wait_for`: poll the page until a selector is visible, a text
//! appears, the tab URL matches or the document reaches a load state.
//!
//! Every check is a fixed script of this file. The caller's values only ever
//! enter it as string literals, so the tool stays READ for outside agents.

use rever_tools_api::tool::{ToolDef, ToolRegistry};
use serde_json::{Value, json};
use tokio::time::Instant;

use crate::cdp_eval::{eval_in_page, js_literal};
use crate::{Args, schema, sleep_ms, truthy};

pub fn register(registry: &mut ToolRegistry) {
    registry.register(BrowserWaitFor);
}

const CONDITIONS: [&str; 4] = ["selector", "text", "url", "loadState"];

/// What was waited for: `{ selector, text, url, loadState }` without the ones
/// not given, as `JSON.stringify` drops undefined.
fn waited_for(args: &Args) -> Value {
    let mut waited = serde_json::Map::new();
    for key in CONDITIONS {
        if let Some(value) = args.opt_str(key) {
            waited.insert(key.to_owned(), value.into());
        }
    }
    Value::Object(waited)
}

/// A `*` glob as an anchored regular expression source: `*` is any run of
/// characters and everything else matches itself.
fn glob_regex(glob: &str) -> String {
    let escaped: Vec<String> = glob.split('*').map(regex_escape).collect();
    format!("^{}$", escaped.join(".*"))
}

fn regex_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if "\\^$.|?*+()[]{}/-".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// The check for the tab URL: a substring, or a whole-URL glob when the
/// pattern has a `*`.
fn url_check(pattern: &str) -> String {
    if pattern.contains('*') {
        format!(
            "new RegExp({}).test(location.href)",
            js_literal(&glob_regex(pattern))
        )
    } else {
        format!("location.href.includes({})", js_literal(pattern))
    }
}

/// The check for a load state: `domcontentloaded` holds once the document is
/// parsed and `load` once every subresource is in too. The schema enum has
/// already refused any other value.
fn load_state_check(state: &str) -> &'static str {
    if state == "load" {
        "document.readyState === 'complete'"
    } else {
        "document.readyState !== 'loading'"
    }
}

tool!(
    BrowserWaitFor,
    ToolDef::new(
        "browser_wait_for",
        "Wait until the page settles before you read it. Polls until a CSS selector is present and visible, a piece of text appears, the tab URL matches, or the document reaches a load state. Use it after a click that navigates or on JS-rendered pages whose first snapshot shows a spinner, instead of snapshotting again and again. Give at least one condition. When you give several, all of them must hold.",
        schema(
            json!({
                "selector": {
                    "description": "CSS selector to wait for (must exist and be visible)",
                    "type": "string",
                },
                "text": {
                    "description": "Substring to wait for anywhere in the page text",
                    "type": "string",
                },
                "url": {
                    "description": "Text the tab URL must contain. With a `*` it is a glob over the whole URL, for example `https://shop.test/order/*`",
                    "type": "string",
                },
                "loadState": {
                    "description": "Document load state to reach",
                    "type": "string",
                    "enum": ["domcontentloaded", "load"],
                },
                "timeoutMs": {
                    "description": "Give up after this many ms (default 8000)",
                    "type": "integer",
                    "exclusiveMinimum": 0,
                    "maximum": 30000,
                },
            }),
            &[]
        )
    ),
    |ctx, args| {
        let timeout_ms = args.opt_number("timeoutMs").unwrap_or(8000.0);
        // An empty string asks for nothing, like the absent argument.
        let wanted = |key| args.opt_str(key).filter(|value| !value.is_empty());
        if CONDITIONS.iter().all(|key| wanted(key).is_none()) {
            return Err("give at least one of `selector`, `text`, `url` or `loadState`".to_owned());
        }
        let mut checks: Vec<String> = Vec::new();
        if let Some(selector) = wanted("selector") {
            // present AND visible (has layout boxes)
            checks.push(format!(
                "(() => {{ const el = document.querySelector({}); return !!el && el.getClientRects().length > 0; }})()",
                js_literal(selector)
            ));
        }
        if let Some(text) = wanted("text") {
            checks.push(format!(
                "(document.body ? document.body.innerText : '').includes({})",
                js_literal(text)
            ));
        }
        if let Some(url) = wanted("url") {
            checks.push(url_check(url));
        }
        if let Some(state) = wanted("loadState") {
            checks.push(load_state_check(state).to_owned());
        }
        let expr = checks.join(" && ");
        let start = Instant::now();
        let waited_ms = || u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut polls = 0u64;
        while (waited_ms() as f64) < timeout_ms {
            polls += 1;
            let satisfied = eval_in_page(ctx.browser.as_ref(), &expr)
                .await
                .map_err(|e| format!("wait failed: {e}"))?;
            if truthy(&satisfied) {
                return Ok(json!({
                    "ready": true,
                    "waitedMs": waited_ms(),
                    "polls": polls,
                    "waitedFor": waited_for(args),
                })
                .to_string());
            }
            sleep_ms(250.0).await;
        }
        Ok(json!({
            "ready": false,
            "timedOut": true,
            "waitedMs": waited_ms(),
            "waitedFor": waited_for(args),
            "note": "Condition never became true within timeoutMs. The content may not load, a condition may be wrong, or it needs longer.",
        })
        .to_string())
    }
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{FakeBrowser, call, context};

    const SELECTOR_CHECK: &str = "(() => { const el = document.querySelector(\"#list li\"); return !!el && el.getClientRects().length > 0; })()";

    #[tokio::test(start_paused = true)]
    async fn rejects_without_asking_page_when_no_condition() {
        let (browser, ctx) = context(FakeBrowser::new());
        for args in [
            json!({}),
            json!({ "selector": "", "text": "", "url": "" }),
            json!({ "timeoutMs": 100 }),
        ] {
            assert_eq!(
                call(&BrowserWaitFor, &ctx, args).await,
                Err("give at least one of `selector`, `text`, `url` or `loadState`".to_owned())
            );
        }
        assert!(browser.calls().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn answers_ready_at_once_when_selector_visible() {
        let (browser, ctx) = context(FakeBrowser::answering([Ok(json!(true))]));
        assert_eq!(
            call(&BrowserWaitFor, &ctx, json!({ "selector": "#list li" })).await,
            Ok("{\"ready\":true,\"waitedMs\":0,\"polls\":1,\"waitedFor\":{\"selector\":\"#list li\"}}".to_owned())
        );
        assert_eq!(browser.calls(), [format!("evaluate:{SELECTOR_CHECK}")]);
    }

    #[tokio::test(start_paused = true)]
    async fn selector_and_text_together_must_both_hold() {
        let (browser, ctx) = context(FakeBrowser::answering([
            Ok(json!(false)),
            Ok(json!(false)),
            Ok(json!(true)),
        ]));
        let args = json!({ "selector": "#list li", "text": "완료 \"3\"" });
        assert_eq!(
            call(&BrowserWaitFor, &ctx, args).await,
            // Two failed polls, 250ms apart.
            Ok("{\"ready\":true,\"waitedMs\":500,\"polls\":3,\"waitedFor\":{\"selector\":\"#list li\",\"text\":\"완료 \\\"3\\\"\"}}".to_owned())
        );
        assert_eq!(
            browser.calls()[0],
            format!(
                "evaluate:{SELECTOR_CHECK} && (document.body ? document.body.innerText : '').includes(\"완료 \\\"3\\\"\")"
            )
        );
        assert_eq!(browser.calls().len(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn reports_timeout_when_condition_not_met_in_time() {
        let (browser, ctx) = context(FakeBrowser::new());
        let args = json!({ "text": "never", "timeoutMs": 600 });
        assert_eq!(
            call(&BrowserWaitFor, &ctx, args).await,
            Ok("{\"ready\":false,\"timedOut\":true,\"waitedMs\":750,\"waitedFor\":{\"text\":\"never\"},\"note\":\"Condition never became true within timeoutMs. The content may not load, a condition may be wrong, or it needs longer.\"}".to_owned())
        );
        // Polled at 0, 250 and 500ms.
        assert_eq!(browser.calls().len(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn default_timeout_is_8_seconds() {
        let (browser, ctx) = context(FakeBrowser::new());
        let text = call(&BrowserWaitFor, &ctx, json!({ "text": "never" }))
            .await
            .unwrap();
        assert!(text.starts_with("{\"ready\":false,\"timedOut\":true,\"waitedMs\":8000,"));
        assert_eq!(browser.calls().len(), 32);
    }

    #[tokio::test(start_paused = true)]
    async fn page_error_stops_waiting_and_reports_error() {
        let (_, ctx) = context(FakeBrowser::answering([
            Ok(json!(false)),
            Err("SyntaxError: '[' is not a valid selector".to_owned()),
        ]));
        assert_eq!(
            call(&BrowserWaitFor, &ctx, json!({ "selector": "[" })).await,
            Err("wait failed: SyntaxError: '[' is not a valid selector".to_owned())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn truthy_value_counts_as_met() {
        let (_, ctx) = context(FakeBrowser::answering([Ok(json!(0)), Ok(json!("yes"))]));
        let text = call(&BrowserWaitFor, &ctx, json!({ "text": "x" }))
            .await
            .unwrap();
        assert!(text.starts_with("{\"ready\":true,\"waitedMs\":250,\"polls\":2,"));
    }

    #[test]
    fn glob_becomes_anchored_regex_with_everything_else_literal() {
        assert_eq!(
            glob_regex("https://shop.test/order/*"),
            r"^https:\/\/shop\.test\/order\/.*$"
        );
        assert_eq!(glob_regex("*?id=(1)*"), r"^.*\?id=\(1\).*$");
    }

    #[tokio::test(start_paused = true)]
    async fn url_without_star_waits_for_substring() {
        let (browser, ctx) = context(FakeBrowser::answering([Ok(json!(false)), Ok(json!(true))]));
        assert_eq!(
            call(&BrowserWaitFor, &ctx, json!({ "url": "/order/\"7\"" })).await,
            Ok("{\"ready\":true,\"waitedMs\":250,\"polls\":2,\"waitedFor\":{\"url\":\"/order/\\\"7\\\"\"}}".to_owned())
        );
        assert_eq!(
            browser.calls()[0],
            "evaluate:location.href.includes(\"/order/\\\"7\\\"\")"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn url_with_star_is_a_whole_url_glob() {
        let (browser, ctx) = context(FakeBrowser::answering([Ok(json!(true))]));
        call(&BrowserWaitFor, &ctx, json!({ "url": "*/order/*" }))
            .await
            .unwrap();
        assert_eq!(
            browser.calls(),
            ["evaluate:new RegExp(\"^.*\\\\/order\\\\/.*$\").test(location.href)"]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn load_states_read_ready_state() {
        for (state, check) in [
            ("domcontentloaded", "document.readyState !== 'loading'"),
            ("load", "document.readyState === 'complete'"),
        ] {
            let (browser, ctx) = context(FakeBrowser::answering([Ok(json!(true))]));
            assert_eq!(
                call(&BrowserWaitFor, &ctx, json!({ "loadState": state })).await,
                Ok(format!(
                    "{{\"ready\":true,\"waitedMs\":0,\"polls\":1,\"waitedFor\":{{\"loadState\":\"{state}\"}}}}"
                ))
            );
            assert_eq!(browser.calls(), [format!("evaluate:{check}")]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn unknown_load_state_is_refused_before_the_page() {
        let (browser, ctx) = context(FakeBrowser::new());
        let refused = call(&BrowserWaitFor, &ctx, json!({ "loadState": "networkidle" })).await;
        assert!(refused.unwrap_err().contains("domcontentloaded"));
        assert!(browser.calls().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn url_and_selector_must_both_hold() {
        let (browser, ctx) = context(FakeBrowser::answering([Ok(json!(false)), Ok(json!(true))]));
        let args = json!({ "selector": "#list li", "url": "/done", "loadState": "load" });
        let text = call(&BrowserWaitFor, &ctx, args).await.unwrap();
        assert!(text.contains(
            "\"waitedFor\":{\"selector\":\"#list li\",\"url\":\"/done\",\"loadState\":\"load\"}"
        ));
        assert_eq!(
            browser.calls()[0],
            format!(
                "evaluate:{SELECTOR_CHECK} && location.href.includes(\"/done\") && document.readyState === 'complete'"
            )
        );
    }

    #[tokio::test(start_paused = true)]
    async fn url_timeout_says_what_was_waited_for() {
        let (_, ctx) = context(FakeBrowser::new());
        let text = call(
            &BrowserWaitFor,
            &ctx,
            json!({ "url": "/never", "timeoutMs": 300 }),
        )
        .await
        .unwrap();
        assert!(text.starts_with(
            "{\"ready\":false,\"timedOut\":true,\"waitedMs\":500,\"waitedFor\":{\"url\":\"/never\"},"
        ));
    }
}
