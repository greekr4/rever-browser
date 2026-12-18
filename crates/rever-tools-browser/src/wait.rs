//! `browser_wait_for`: poll the page until a selector is visible, a text
//! appears, the tab URL matches or the document reaches a load state.
//!
//! Every check is a fixed script of this file. The caller's values only ever
//! enter it as JSON literals, so the tool stays READ for outside agents.

use std::time::Duration;

use rever_tools_api::tool::{ToolDef, ToolRegistry};
use serde_json::{Value, json};
use tokio::time::Instant;

use crate::cdp_eval::{eval_in_page, js_literal};
use crate::{schema, truthy};

pub fn register(registry: &mut ToolRegistry) {
    registry.register(BrowserWaitFor);
}

const CONDITIONS: [&str; 4] = ["selector", "text", "url", "loadState"];
const POLL: Duration = Duration::from_millis(250);
/// Longer than any address a person types, short enough to match in no time.
const MAX_URL_PATTERN_CHARS: usize = 2048;

/// Engine answers that mean the document is being swapped, not that a check
/// failed: the page is between two documents, so the next poll may hold.
const ENGINE_BUSY: [&str; 3] = ["InternalError", "DocumentNotFound", "WebViewNotReady"];

/// The pieces of a `url` pattern between its `*`s. One piece is a substring
/// match; more are a glob over the whole URL. Repeated stars count as one.
fn url_pieces(pattern: &str) -> Vec<&str> {
    let pieces: Vec<&str> = pattern.split('*').collect();
    if pieces.len() == 1 {
        return pieces;
    }
    let last = pieces.len() - 1;
    pieces
        .iter()
        .enumerate()
        .filter(|(index, piece)| *index == 0 || *index == last || !piece.is_empty())
        .map(|(_, piece)| *piece)
        .collect()
}

/// The check for the tab URL, in linear time: the first piece starts the URL,
/// the middle ones follow in order and the last one ends it. It is tried on
/// the URL as the page has it and decoded, so Korean text or spaces match.
fn url_check(pattern: &str) -> String {
    let pieces = Value::from(url_pieces(pattern)).to_string();
    format!(
        "((p, h) => {{ const m = u => {{ if (p.length === 1) return u.includes(p[0]); \
if (!u.startsWith(p[0])) return false; let i = p[0].length; \
for (let k = 1; k < p.length - 1; k++) {{ const j = u.indexOf(p[k], i); if (j < 0) return false; i = j + p[k].length; }} \
const end = p[p.length - 1]; return u.length - i >= end.length && u.endsWith(end); }}; \
let d = h; try {{ d = decodeURI(h); }} catch (e) {{}} return m(h) || m(d); }})({pieces}, location.href)"
    )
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

/// Whether a selector tests an attribute that can hold a secret the page does
/// not show: `value` (a hidden CSRF field) or `content` (a CSRF meta tag).
/// Waiting on `[value^="ab"]` would read such a value one guess at a time. A
/// backslash escape could spell the name another way and a comment
/// (`[/**/value^=a]`) could hide it from this scan, so both count too.
fn tests_hidden_attribute(selector: &str) -> bool {
    if selector.contains('\\') || selector.contains("/*") {
        return true;
    }
    let ident = |text: &str| -> String {
        text.chars()
            .take_while(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '*'))
            .collect()
    };
    selector.split('[').skip(1).any(|inside| {
        let inside = inside.trim_start();
        let first = ident(inside);
        let rest = &inside[first.len()..];
        // `ns|name` names an attribute in a namespace; `name|=x` is an operator.
        let name = if rest.starts_with('|') && !rest.starts_with("|=") {
            ident(&rest[1..])
        } else {
            first
        };
        name.eq_ignore_ascii_case("value") || name.eq_ignore_ascii_case("content")
    })
}

tool!(
    BrowserWaitFor,
    ToolDef::new(
        "browser_wait_for",
        "Wait until the page settles before you read it. Polls until a CSS selector is present and visible, a piece of text appears, the tab URL matches, or the document reaches a load state. Use it after a click that navigates or on JS-rendered pages whose first snapshot shows a spinner, instead of snapshotting again and again. Give at least one condition. When you give several, all of them must hold. After a click that navigates, give `loadState` together with a `url` of the new page: right after the click the old page is still loaded, so `loadState` alone holds at once. A timeout is not an error: read `ready`, and `unmet` names the conditions that did not hold.",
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
                    "description": "Text the tab URL must contain, encoded or decoded. With a `*` it is a glob over the whole URL, for example `https://shop.test/order/*`",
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
        let given: Vec<(&str, &str)> = CONDITIONS
            .iter()
            .filter_map(|key| wanted(key).map(|value| (*key, value)))
            .collect();
        if given.is_empty() {
            return Err("give at least one of `selector`, `text`, `url` or `loadState`".to_owned());
        }
        let mut checks: Vec<String> = Vec::new();
        for (key, value) in &given {
            checks.push(match *key {
                "selector" => {
                    if rever_tools_api::caller::is_external() && tests_hidden_attribute(value) {
                        return Err("outside Rever a `selector` may not test the `value` or `content` attribute or use a backslash escape or a comment, since that reads a hidden value. Wait for the element without it".to_owned());
                    }
                    // present AND visible (has layout boxes)
                    format!(
                        "(() => {{ const el = document.querySelector({}); return !!el && el.getClientRects().length > 0; }})()",
                        js_literal(value)
                    )
                }
                "text" => format!(
                    "(document.body ? document.body.innerText : '').includes({})",
                    js_literal(value)
                ),
                "url" => {
                    if value.chars().count() > MAX_URL_PATTERN_CHARS {
                        return Err(format!("`url` is longer than {MAX_URL_PATTERN_CHARS} characters"));
                    }
                    url_check(value)
                }
                _ => load_state_check(value).to_owned(),
            });
        }
        // One answer per condition, so a timeout can name the ones that failed.
        let expr = format!("[{}]", checks.join(", "));
        let waited_for: serde_json::Map<String, Value> = given
            .iter()
            .map(|(key, value)| ((*key).to_owned(), Value::from(*value)))
            .collect();
        let timeout = Duration::from_secs_f64(timeout_ms / 1000.0);
        let start = Instant::now();
        let waited_ms = || u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut polls = 0u64;
        let mut met: Option<Vec<bool>> = None;
        let mut engine_busy: Option<String> = None;
        loop {
            polls += 1;
            match eval_in_page(ctx.browser.as_ref(), &expr).await {
                Ok(Value::Array(answers)) => {
                    let answers: Vec<bool> = answers.iter().map(truthy).collect();
                    if answers.len() == given.len() && answers.iter().all(|held| *held) {
                        return Ok(json!({
                            "ready": true,
                            "waitedMs": waited_ms(),
                            "polls": polls,
                            "waitedFor": waited_for,
                        })
                        .to_string());
                    }
                    met = Some(answers);
                }
                Ok(_) => met = None,
                Err(error) if ENGINE_BUSY.contains(&error.as_str()) => engine_busy = Some(error),
                // Thrown by the page, like a selector it cannot parse: waiting longer cannot help.
                Err(error) => return Err(format!("wait failed: {error}")),
            }
            let left = timeout.saturating_sub(start.elapsed());
            if left.is_zero() {
                break;
            }
            tokio::time::sleep(left.min(POLL)).await;
        }
        let unmet: Vec<&str> = given
            .iter()
            .enumerate()
            .filter(|(index, _)| {
                !met.as_ref()
                    .is_some_and(|met| met.get(*index) == Some(&true))
            })
            .map(|(_, (key, _))| *key)
            .collect();
        let mut note = "Not every condition held within timeoutMs. The content may not load, a condition may be wrong, or it needs longer.".to_owned();
        if let Some(error) = engine_busy {
            note.push_str(&format!(
                " The engine last answered {error} while the page was changing."
            ));
        }
        Ok(json!({
            "ready": false,
            "timedOut": true,
            "waitedMs": waited_ms(),
            "waitedFor": waited_for,
            "unmet": unmet,
            "note": note,
        })
        .to_string())
    }
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{FakeBrowser, call, context};

    const SELECTOR_CHECK: &str = "(() => { const el = document.querySelector(\"#list li\"); return !!el && el.getClientRects().length > 0; })()";
    const TEXT_PREFIX: &str = "(document.body ? document.body.innerText : '').includes(";
    const NOTE: &str = "Not every condition held within timeoutMs. The content may not load, a condition may be wrong, or it needs longer.";

    fn url_call(pieces: &str) -> String {
        url_check("x").replace("[\"x\"]", pieces)
    }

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
        let (browser, ctx) = context(FakeBrowser::answering([Ok(json!([true]))]));
        assert_eq!(
            call(&BrowserWaitFor, &ctx, json!({ "selector": "#list li" })).await,
            Ok("{\"ready\":true,\"waitedMs\":0,\"polls\":1,\"waitedFor\":{\"selector\":\"#list li\"}}".to_owned())
        );
        assert_eq!(browser.calls(), [format!("evaluate:[{SELECTOR_CHECK}]")]);
    }

    #[tokio::test(start_paused = true)]
    async fn selector_and_text_together_must_both_hold() {
        let (browser, ctx) = context(FakeBrowser::answering([
            Ok(json!([true, false])),
            Ok(json!([false, true])),
            Ok(json!([true, true])),
        ]));
        let args = json!({ "selector": "#list li", "text": "완료 \"3\"" });
        assert_eq!(
            call(&BrowserWaitFor, &ctx, args).await,
            // Two failed polls, 250ms apart.
            Ok("{\"ready\":true,\"waitedMs\":500,\"polls\":3,\"waitedFor\":{\"selector\":\"#list li\",\"text\":\"완료 \\\"3\\\"\"}}".to_owned())
        );
        assert_eq!(
            browser.calls()[0],
            format!("evaluate:[{SELECTOR_CHECK}, {TEXT_PREFIX}\"완료 \\\"3\\\"\")]")
        );
        assert_eq!(browser.calls().len(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn reports_timeout_when_condition_not_met_in_time() {
        let (browser, ctx) = context(FakeBrowser::new());
        let args = json!({ "text": "never", "timeoutMs": 600 });
        assert_eq!(
            call(&BrowserWaitFor, &ctx, args).await,
            Ok(format!(
                "{{\"ready\":false,\"timedOut\":true,\"waitedMs\":600,\"waitedFor\":{{\"text\":\"never\"}},\"unmet\":[\"text\"],\"note\":\"{NOTE}\"}}"
            ))
        );
        // Polled at 0, 250, 500 and at the deadline, not rounded up to 750.
        assert_eq!(browser.calls().len(), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn default_timeout_is_8_seconds() {
        let (browser, ctx) = context(FakeBrowser::new());
        let text = call(&BrowserWaitFor, &ctx, json!({ "text": "never" }))
            .await
            .unwrap();
        assert!(text.starts_with("{\"ready\":false,\"timedOut\":true,\"waitedMs\":8000,"));
        assert_eq!(browser.calls().len(), 33);
    }

    #[tokio::test(start_paused = true)]
    async fn page_error_stops_waiting_and_reports_error() {
        let (_, ctx) = context(FakeBrowser::answering([
            Ok(json!([false])),
            Err("SyntaxError: '[' is not a valid selector".to_owned()),
        ]));
        assert_eq!(
            call(&BrowserWaitFor, &ctx, json!({ "selector": "[" })).await,
            Err("wait failed: SyntaxError: '[' is not a valid selector".to_owned())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn engine_busy_while_the_document_changes_means_not_yet() {
        let (_, ctx) = context(FakeBrowser::answering([
            Err("InternalError".to_owned()),
            Err("DocumentNotFound".to_owned()),
            Err("WebViewNotReady".to_owned()),
            Ok(json!([true])),
        ]));
        let text = call(&BrowserWaitFor, &ctx, json!({ "url": "/done" }))
            .await
            .unwrap();
        assert!(text.starts_with("{\"ready\":true,\"waitedMs\":750,\"polls\":4,"));
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_note_names_the_last_engine_answer() {
        let (_, ctx) = context(FakeBrowser::answering([
            Ok(json!([false])),
            Err("DocumentNotFound".to_owned()),
        ]));
        let text = call(
            &BrowserWaitFor,
            &ctx,
            json!({ "url": "/done", "timeoutMs": 300 }),
        )
        .await
        .unwrap();
        assert!(text.contains("\"unmet\":[\"url\"]"), "{text}");
        assert!(
            text.contains("The engine last answered DocumentNotFound while the page was changing."),
            "{text}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn truthy_value_counts_as_met() {
        let (_, ctx) = context(FakeBrowser::answering([Ok(json!([0])), Ok(json!(["yes"]))]));
        let text = call(&BrowserWaitFor, &ctx, json!({ "text": "x" }))
            .await
            .unwrap();
        assert!(text.starts_with("{\"ready\":true,\"waitedMs\":250,\"polls\":2,"));
    }

    #[test]
    fn url_pattern_splits_on_stars_and_collapses_repeated_ones() {
        assert_eq!(url_pieces("/order/"), ["/order/"]);
        assert_eq!(
            url_pieces("https://shop.test/order/*"),
            ["https://shop.test/order/", ""]
        );
        assert_eq!(url_pieces("*/a/**/b/***"), ["", "/a/", "/b/", ""]);
        assert_eq!(
            url_pieces("*a*a*a*a*a*a*a*a*a*a*!"),
            ["", "a", "a", "a", "a", "a", "a", "a", "a", "a", "a", "!"]
        );
        assert_eq!(url_pieces("**"), ["", ""]);
    }

    #[tokio::test(start_paused = true)]
    async fn url_without_star_waits_for_substring() {
        let (browser, ctx) = context(FakeBrowser::answering([
            Ok(json!([false])),
            Ok(json!([true])),
        ]));
        assert_eq!(
            call(&BrowserWaitFor, &ctx, json!({ "url": "/order/\"7\"" })).await,
            Ok("{\"ready\":true,\"waitedMs\":250,\"polls\":2,\"waitedFor\":{\"url\":\"/order/\\\"7\\\"\"}}".to_owned())
        );
        assert_eq!(
            browser.calls()[0],
            format!("evaluate:[{}]", url_call("[\"/order/\\\"7\\\"\"]"))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn url_with_stars_passes_pieces_not_a_regular_expression() {
        let (browser, ctx) = context(FakeBrowser::answering([Ok(json!([true]))]));
        call(&BrowserWaitFor, &ctx, json!({ "url": "*/order/**.json" }))
            .await
            .unwrap();
        assert_eq!(
            browser.calls(),
            [format!(
                "evaluate:[{}]",
                url_call("[\"\",\"/order/\",\".json\"]")
            )]
        );
        assert!(!browser.calls()[0].contains("RegExp"));
    }

    #[tokio::test(start_paused = true)]
    async fn url_value_stays_a_string_literal() {
        let (browser, ctx) = context(FakeBrowser::answering([Ok(json!([true]))]));
        let url = "/a\\b\u{2028}</script>\"";
        call(&BrowserWaitFor, &ctx, json!({ "url": url }))
            .await
            .unwrap();
        // serde_json escapes the backslash and the quote; U+2028 is legal
        // inside a JavaScript string literal.
        assert_eq!(
            browser.calls(),
            [format!(
                "evaluate:[{}]",
                url_call("[\"/a\\\\b\u{2028}</script>\\\"\"]")
            )]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn too_long_url_pattern_is_refused_before_the_page() {
        let (browser, ctx) = context(FakeBrowser::new());
        let long = "a".repeat(MAX_URL_PATTERN_CHARS + 1);
        let refused = call(&BrowserWaitFor, &ctx, json!({ "url": long })).await;
        assert_eq!(
            refused,
            Err("`url` is longer than 2048 characters".to_owned())
        );
        assert!(browser.calls().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn load_states_read_ready_state() {
        for (state, check) in [
            ("domcontentloaded", "document.readyState !== 'loading'"),
            ("load", "document.readyState === 'complete'"),
        ] {
            let (browser, ctx) = context(FakeBrowser::answering([Ok(json!([true]))]));
            assert_eq!(
                call(&BrowserWaitFor, &ctx, json!({ "loadState": state })).await,
                Ok(format!(
                    "{{\"ready\":true,\"waitedMs\":0,\"polls\":1,\"waitedFor\":{{\"loadState\":\"{state}\"}}}}"
                ))
            );
            assert_eq!(browser.calls(), [format!("evaluate:[{check}]")]);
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
    async fn all_four_conditions_must_hold_and_timeout_names_the_unmet() {
        let (browser, ctx) = context(FakeBrowser::answering([
            Ok(json!([true, true, true, true, true])),
            Ok(json!([true, false, true, false])),
        ]));
        let args = json!({
            "selector": "#list li",
            "text": "done",
            "url": "/done",
            "loadState": "load",
            "timeoutMs": 250,
        });
        let text = call(&BrowserWaitFor, &ctx, args).await.unwrap();
        // A wrong-length answer is not ready; the last answer names the unmet.
        assert!(text.contains(
            "\"waitedFor\":{\"selector\":\"#list li\",\"text\":\"done\",\"url\":\"/done\",\"loadState\":\"load\"},\"unmet\":[\"text\",\"loadState\"]"
        ), "{text}");
        assert_eq!(
            browser.calls()[0],
            format!(
                "evaluate:[{SELECTOR_CHECK}, {TEXT_PREFIX}\"done\"), {}, document.readyState === 'complete']",
                url_call("[\"/done\"]")
            )
        );
    }

    #[tokio::test(start_paused = true)]
    async fn empty_condition_is_left_out_of_checks_and_waited_for() {
        let (browser, ctx) = context(FakeBrowser::answering([Ok(json!([true]))]));
        let text = call(
            &BrowserWaitFor,
            &ctx,
            json!({ "selector": "", "text": "hi" }),
        )
        .await
        .unwrap();
        assert!(text.ends_with("\"waitedFor\":{\"text\":\"hi\"}}"), "{text}");
        assert_eq!(
            browser.calls(),
            [format!("evaluate:[{TEXT_PREFIX}\"hi\")]")]
        );
    }

    #[test]
    fn hidden_attribute_tests_are_recognised() {
        for selector in [
            "input[name=csrf][value^=\"ab\"]",
            "input[ VALUE ]",
            "[*|value$=z]",
            "meta[name=csrf-token][content^=a]",
            "input[v\\61lue^=a]",
            "[value|=en]",
            "input[/**/value^=ab]",
            "input[value/**/^=ab]",
            "[ VALUE ^= \"ab\"]",
            "[\n\tValue]",
            "META[ Content ~= a ]",
        ] {
            assert!(tests_hidden_attribute(selector), "{selector}");
        }
        for selector in [
            "#list li",
            "input[name=q]",
            "[data-value=1]",
            "a[href*=value]",
            "a[href=\"/order/1\"]",
        ] {
            assert!(!tests_hidden_attribute(selector), "{selector}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn outside_caller_may_not_test_a_hidden_value() {
        let (browser, ctx) = context(FakeBrowser::answering([Ok(json!([true]))]));
        let args = json!({ "selector": "input[name=csrf][value^=\"ab\"]" });
        let refused =
            rever_tools_api::caller::as_external(call(&BrowserWaitFor, &ctx, args.clone())).await;
        assert!(refused.unwrap_err().contains("hidden value"));
        assert!(browser.calls().is_empty());
        // The agent inside Rever may.
        assert!(call(&BrowserWaitFor, &ctx, args).await.is_ok());
    }
}
