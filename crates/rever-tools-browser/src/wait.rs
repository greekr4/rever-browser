//! `browser_wait_for`: poll the page until a selector is visible, a text
//! appears, the tab URL matches or the document reaches a load state.
//!
//! Every check is a fixed script of this file or the page script's selector
//! check. The caller's values only ever enter them as JSON literals, so the tool
//! stays READ for outside agents.

use std::time::Duration;

use rever_tools_api::tool::{ToolDef, ToolRegistry};
use serde_json::{Value, json};
use tokio::time::Instant;

use rever_snapshot::snapshot::Presence;

use crate::cdp_eval::{eval_in_page, js_literal};
use crate::{schema, tab_ref_schema, truthy};

pub fn register(registry: &mut ToolRegistry) {
    registry.register(BrowserWaitFor);
}

const CONDITIONS: [&str; 4] = ["selector", "text", "url", "loadState"];
const POLL: Duration = Duration::from_millis(250);
/// Longer than any address a person types, short enough to match in no time.
const MAX_URL_PATTERN_CHARS: usize = 2048;

/// Engine answers that mean the document is being swapped, not that a check
/// failed: the page is between two documents, so the next poll may hold.
pub(crate) const ENGINE_BUSY: [&str; 3] = ["InternalError", "DocumentNotFound", "WebViewNotReady"];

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

/// [`url_check`] in Rust, for an outside caller: the page hands over its address
/// and the pattern is matched against it with credential values masked, as every
/// address an outside caller reads is. Tried encoded and decoded.
fn url_matches(pattern: &str, href: &str) -> bool {
    let pieces = url_pieces(pattern);
    let matches = |u: &str| {
        if pieces.len() == 1 {
            return u.contains(pieces[0]);
        }
        let Some(mut rest) = u.strip_prefix(pieces[0]) else {
            return false;
        };
        for piece in &pieces[1..pieces.len() - 1] {
            let Some(at) = rest.find(piece) else {
                return false;
            };
            rest = &rest[at + piece.len()..];
        }
        rest.ends_with(pieces[pieces.len() - 1])
    };
    let masked = rever_core::secret_scan::mask_url_secrets(href);
    let decoded = percent_decode(&masked);
    matches(&masked) || decoded.as_deref().is_some_and(matches)
}

/// `decodeURI` near enough: `%XX` sequences that make UTF-8. `None` when they do not.
fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(byte) = text
                .get(i + 1..i + 3)
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
        {
            out.push(byte);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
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

const URL_SECRET_REFUSAL: &str = "Refused: `url` may not name a credential value such as token=ab from outside Rever. Addresses show those values as ****. Wait for the path instead.";

/// What the engine answers for a tab that closed while a wait polled it.
const TAB_CLOSED: &str = "the tab is closed";

tool!(
    BrowserWaitFor,
    ToolDef::new(
        "browser_wait_for",
        "Wait until the page settles before you read it. Polls until a selector names exactly one shown element, a piece of text appears, the tab URL matches, or the document reaches a load state. Use it after a click that navigates or on JS-rendered pages whose first snapshot shows a spinner, instead of snapshotting again and again. Give at least one condition. When you give several, all of them must hold. `loadState` never holds for a page that is being left: while a navigation goes on it waits for the next page. For a navigation that may start later, give the `url` of the new page too. The wait stays on one tab (`tab`, or the tab selected when it starts) and ends when that tab closes. A new tab a click opened shows in the [popup] note, not here. A timeout is not an error: read `ready`, and `unmet` names the conditions that did not hold.",
        schema(
            json!({
                "selector": {
                    "description": "Selector to wait for, in the grammar of the *_selector tools (css, text=, role=, xpath= or a ref). It holds once it names exactly one shown element; several are \"not yet\" and the timeout note lists them",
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
                "tab": tab_ref_schema("Wait in this tab, by its browser_tabs index or id like t3 (default: the selected tab)"),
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
        // The selector goes through the one selector check of every tool, here so a
        // refused selector never reaches the page.
        let selector = wanted("selector");
        if let Some(selector) = selector {
            rever_snapshot::check_selector(selector)?;
        }
        // Script checks for the other conditions, one answer each.
        let outside = rever_tools_api::caller::is_external();
        let url_pattern = wanted("url");
        let mut checks: Vec<String> = Vec::new();
        for (key, value) in &given {
            checks.push(match *key {
                "selector" => continue,
                "text" => format!(
                    "(document.body ? document.body.innerText : '').includes({})",
                    js_literal(value)
                ),
                "url" => {
                    if value.chars().count() > MAX_URL_PATTERN_CHARS {
                        return Err(format!(
                            "`url` is longer than {MAX_URL_PATTERN_CHARS} characters"
                        ));
                    }
                    if outside {
                        if rever_core::secret_scan::names_secret_value(value) {
                            return Err(URL_SECRET_REFUSAL.to_owned());
                        }
                        // Matched here against the masked address.
                        "location.href".to_owned()
                    } else {
                        url_check(value)
                    }
                }
                _ => load_state_check(value).to_owned(),
            });
        }
        // Resolved once: every poll asks this tab, whichever tab is selected later.
        let (browser, page) = crate::pinned_browser(ctx, args).await?;
        // The navigations of the page so far, or `None` while one goes on.
        let stays = || match page.and_then(|page| browser.load_state(page)) {
            Some(state) => (!state.pending).then_some(state.navigations),
            None => Some(0),
        };
        let expr = format!("[{}]", checks.join(", "));
        let waited_for: serde_json::Map<String, Value> = given
            .iter()
            .map(|(key, value)| ((*key).to_owned(), Value::from(*value)))
            .collect();
        let timeout = Duration::from_secs_f64(timeout_ms / 1000.0);
        let start = Instant::now();
        let waited_ms = || u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut polls = 0u64;
        let mut met = vec![false; given.len()];
        let mut engine_busy: Option<String> = None;
        let mut not_unique: Option<String> = None;
        // A page answer that ends the wait: the tab closed, or a check cannot work.
        let fail = |error: String| {
            if error == TAB_CLOSED {
                TAB_CLOSED.to_owned()
            } else {
                format!("wait failed: {error}")
            }
        };
        loop {
            polls += 1;
            let stayed = stays();
            let mut answers: Option<Vec<bool>> = None;
            if !checks.is_empty() {
                match eval_in_page(browser.as_ref(), &expr).await {
                    Ok(Value::Array(found)) if found.len() == checks.len() => {
                        let script_keys = given.iter().filter(|(key, _)| *key != "selector");
                        answers = Some(
                            found
                                .iter()
                                .zip(script_keys)
                                .map(|(answer, (key, _))| match (*key, url_pattern) {
                                    ("url", Some(pattern)) if outside => answer
                                        .as_str()
                                        .is_some_and(|href| url_matches(pattern, href)),
                                    _ => truthy(answer),
                                })
                                .collect(),
                        );
                    }
                    Ok(_) => {}
                    Err(error) if ENGINE_BUSY.contains(&error.as_str()) => {
                        engine_busy = Some(error)
                    }
                    // Thrown by the page: waiting longer cannot help.
                    Err(error) => return Err(fail(error)),
                }
            }
            let mut found_one = None;
            if let Some(selector) = selector {
                match rever_snapshot::snapshot::selector_presence(browser.as_ref(), selector).await
                {
                    Ok(Presence::One) => found_one = Some(true),
                    Ok(Presence::NotYet(why)) => {
                        found_one = Some(false);
                        not_unique = Some(why);
                    }
                    Err(error) if ENGINE_BUSY.contains(&error.as_str()) => {
                        engine_busy = Some(error)
                    }
                    // Refused, not understood or too costly: waiting cannot help.
                    Err(error) => return Err(fail(error)),
                }
            }
            let mut others = answers.into_iter().flatten();
            for (held, (key, _)) in met.iter_mut().zip(&given) {
                *held = if *key == "selector" {
                    found_one == Some(true)
                } else {
                    others.next() == Some(true)
                };
                // The answer is that of a page being left.
                if *key == "loadState" && (stayed.is_none() || stays() != stayed) {
                    *held = false;
                }
            }
            if met.iter().all(|held| *held) {
                return Ok(json!({
                    "ready": true,
                    "waitedMs": waited_ms(),
                    "polls": polls,
                    "waitedFor": waited_for,
                })
                .to_string());
            }
            let left = timeout.saturating_sub(start.elapsed());
            if left.is_zero() {
                break;
            }
            tokio::time::sleep(left.min(POLL)).await;
        }
        let unmet: Vec<&str> = given
            .iter()
            .zip(&met)
            .filter(|(_, held)| !**held)
            .map(|((key, _), _)| *key)
            .collect();
        let mut note = "Not every condition held within timeoutMs. The content may not load, a condition may be wrong, or it needs longer.".to_owned();
        if let Some(error) = engine_busy {
            note.push_str(&format!(
                " The engine last answered {error} while the page was changing."
            ));
        }
        if let Some(why) = not_unique.filter(|_| unmet.contains(&"selector")) {
            note.push_str(&format!(" The selector last said: {why}"));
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
    use std::sync::Arc;

    use rever_tools_api::caller::as_external;
    use rever_tools_api::tool::{Browser, LoadState, TabInfo};

    use super::*;
    use crate::test_support::{FakeBrowser, call, context};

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

    /// An outside caller's pattern is matched against the address with credential
    /// values masked, so a wait cannot read them one guess at a time.
    #[tokio::test(start_paused = true)]
    async fn an_outside_url_wait_sees_the_masked_address() {
        let href = || Ok(json!(["https://a.test/cb?code=abc&state=s&q=%ED%95%9C"]));
        let (browser, ctx) = context(FakeBrowser::answering((0..6).map(|_| href())));
        let ready = |out: Result<String, String>| {
            serde_json::from_str::<Value>(&out.unwrap()).unwrap()["ready"] == true
        };
        let guess = json!({ "url": "*code=a*", "timeoutMs": 100 });
        assert!(!ready(
            as_external(call(&BrowserWaitFor, &ctx, guess)).await
        ));
        assert_eq!(browser.calls()[0], "evaluate:[location.href]");
        let path = json!({ "url": "*/cb?code=****&state=s*" });
        assert!(ready(as_external(call(&BrowserWaitFor, &ctx, path)).await));
        let decoded = json!({ "url": "q=\u{d55c}" });
        assert!(ready(
            as_external(call(&BrowserWaitFor, &ctx, decoded)).await
        ));
        // A pattern naming a credential value is refused before the page.
        let calls = browser.calls().len();
        let named = json!({ "url": "*?token=ab*" });
        let refused = as_external(call(&BrowserWaitFor, &ctx, named)).await;
        assert_eq!(refused, Err(URL_SECRET_REFUSAL.to_owned()));
        assert_eq!(browser.calls().len(), calls);
    }

    /// The app's own agents match the page's own address, credentials and all.
    #[tokio::test(start_paused = true)]
    async fn an_in_app_url_wait_matches_in_the_page() {
        let (browser, ctx) = context(FakeBrowser::answering([Ok(json!([true]))]));
        call(&BrowserWaitFor, &ctx, json!({ "url": "*?token=ab*" }))
            .await
            .unwrap();
        assert_eq!(
            browser.calls(),
            [format!(
                "evaluate:[{}]",
                url_call("[\"\",\"?token=ab\",\"\"]")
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
    async fn a_load_state_does_not_hold_for_a_page_being_left() {
        let state = |navigations, pending| LoadState {
            navigations,
            pending,
            ..LoadState::default()
        };
        let page = FakeBrowser {
            story: std::sync::Mutex::new(vec![
                (0, state(2, true), Value::Null),
                (600, state(2, false), Value::Null),
            ]),
            acted: std::sync::Mutex::new(Some(Instant::now())),
            ..FakeBrowser::answering((0..4).map(|_| Ok(json!([true]))))
        };
        let browser = FakeBrowser {
            tab_pages: vec![Arc::new(page)],
            ..FakeBrowser::new()
        };
        *browser.tabs.lock().unwrap() = vec![TabInfo {
            id: 7,
            number: 1,
            active: true,
            ..TabInfo::default()
        }];
        let (_, ctx) = context(browser);
        assert_eq!(
            call(&BrowserWaitFor, &ctx, json!({ "loadState": "load" })).await,
            Ok(
                "{\"ready\":true,\"waitedMs\":750,\"polls\":4,\"waitedFor\":{\"loadState\":\"load\"}}"
                    .to_owned()
            )
        );
    }

    #[tokio::test(start_paused = true)]
    async fn unknown_load_state_is_refused_before_the_page() {
        let (browser, ctx) = context(FakeBrowser::new());
        let refused = call(&BrowserWaitFor, &ctx, json!({ "loadState": "networkidle" })).await;
        assert!(refused.unwrap_err().contains("domcontentloaded"));
        assert!(browser.calls().is_empty());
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

    /// The page script's answer when nothing or several match yet.
    fn pending(error: &str) -> Value {
        json!({ "error": error, "pending": true })
    }

    fn finds(browser: &FakeBrowser) -> usize {
        browser
            .calls()
            .iter()
            .filter(|call| call.starts_with("script:") && call.contains("\"action\":\"find\""))
            .count()
    }

    #[tokio::test(start_paused = true)]
    async fn answers_ready_at_once_when_the_selector_names_one_element() {
        let (browser, ctx) = context(FakeBrowser::new());
        assert_eq!(
            call(&BrowserWaitFor, &ctx, json!({ "selector": "#list li" })).await,
            Ok("{\"ready\":true,\"waitedMs\":0,\"polls\":1,\"waitedFor\":{\"selector\":\"#list li\"}}".to_owned())
        );
        // The one selector check of the page script, the selector as a JSON literal.
        assert_eq!(browser.calls().len(), 1);
        assert_eq!(finds(&browser), 1);
        assert!(browser.calls()[0].contains("\"selector\":\"#list li\""));
    }

    #[tokio::test(start_paused = true)]
    async fn selector_and_text_together_must_both_hold() {
        let browser =
            FakeBrowser::answering([Ok(json!([true])), Ok(json!([false])), Ok(json!([true]))])
                .with_actions([pending("no element matches selector: #list li")]);
        let (browser, ctx) = context(browser);
        let args = json!({ "selector": "#list li", "text": "완료 \"3\"" });
        assert_eq!(
            call(&BrowserWaitFor, &ctx, args).await,
            // Two failed polls, 250ms apart.
            Ok("{\"ready\":true,\"waitedMs\":500,\"polls\":3,\"waitedFor\":{\"selector\":\"#list li\",\"text\":\"완료 \\\"3\\\"\"}}".to_owned())
        );
        assert_eq!(
            browser.calls()[0],
            format!("evaluate:[{TEXT_PREFIX}\"완료 \\\"3\\\"\")]")
        );
        assert_eq!(finds(&browser), 3);
    }

    /// Several matches are "not yet unique", not an error: the wait goes on and the
    /// timeout note lists what matched.
    #[tokio::test(start_paused = true)]
    async fn several_matches_wait_and_the_timeout_names_them() {
        let many = "2 elements match selector: li. It must match exactly one.\nr1 listitem \"a\"";
        let browser =
            FakeBrowser::new().with_actions([pending(many), pending(many), pending(many)]);
        let (_, ctx) = context(browser);
        let text = call(
            &BrowserWaitFor,
            &ctx,
            json!({ "selector": "li", "timeoutMs": 500 }),
        )
        .await
        .unwrap();
        let reply: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(reply["unmet"], json!(["selector"]));
        assert!(
            reply["note"]
                .as_str()
                .unwrap()
                .ends_with(&format!("The selector last said: {many}"))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_selector_the_page_cannot_run_stops_the_wait() {
        let browser = FakeBrowser::new()
            .with_actions([json!({ "error": "the selector is not valid css: [" })]);
        let (_, ctx) = context(browser);
        assert_eq!(
            call(&BrowserWaitFor, &ctx, json!({ "selector": "[" })).await,
            Err("wait failed: the selector is not valid css: [".to_owned())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn all_four_conditions_must_hold_and_timeout_names_the_unmet() {
        let (browser, ctx) = context(FakeBrowser::answering([
            Ok(json!([true, true, true, true, true])),
            Ok(json!([false, true, false])),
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
                "evaluate:[{TEXT_PREFIX}\"done\"), {}, document.readyState === 'complete']",
                url_call("[\"/done\"]")
            )
        );
    }

    /// One selector check for every tool: an outside caller's prefix test of a hidden
    /// value (a typed value, a hidden token or a CSRF meta tag) never reaches the page.
    #[tokio::test(start_paused = true)]
    async fn an_outside_caller_gets_the_shared_selector_check() {
        let (browser, ctx) = context(FakeBrowser::new());
        for selector in [
            "input[name=csrf][value^=\"ab\"]",
            "meta[name=csrf-token][content^=a]",
            "input[v\\61lue^=a]",
        ] {
            let args = json!({ "selector": selector });
            let refused = as_external(call(&BrowserWaitFor, &ctx, args)).await;
            assert!(
                refused.unwrap_err().contains("value or content attribute"),
                "{selector}"
            );
        }
        assert!(browser.calls().is_empty());
        // The page guard answers through the same call: a refusal ends the wait.
        let guard = "Refused: on this page a selector from outside Rever may not test the data-v attribute, because a password, one-time code or card field carries it. Use text=, role= or a ref.";
        let (browser, ctx) = context(FakeBrowser::new().with_actions([json!({ "error": guard })]));
        let args = json!({ "selector": "[data-v=\"1\"]" });
        let refused = as_external(call(&BrowserWaitFor, &ctx, args)).await;
        assert_eq!(refused, Err(format!("wait failed: {guard}")));
        assert!(browser.calls()[0].contains("\"guardAttrs\":[\"data-v\"]"));
        // The agent inside Rever may.
        let args = json!({ "selector": "input[name=csrf][value^=\"ab\"]" });
        let (_, ctx) = context(FakeBrowser::new());
        assert!(call(&BrowserWaitFor, &ctx, args).await.is_ok());
    }

    fn tab(number: u32, active: bool) -> TabInfo {
        TabInfo {
            number,
            active,
            ..TabInfo::default()
        }
    }

    /// The wait keeps to the tab selected when it started, by its stable number, when
    /// the user selects another tab.
    #[tokio::test(start_paused = true)]
    async fn a_wait_stays_on_its_tab_when_another_is_selected() {
        let first = Arc::new(FakeBrowser::answering([
            Ok(json!([false])),
            Ok(json!([false])),
            Ok(json!([true])),
        ]));
        let second = Arc::new(FakeBrowser::answering([Ok(json!([true]))]));
        let browser = FakeBrowser {
            tab_pages: vec![first.clone(), second.clone()],
            ..FakeBrowser::new()
        };
        *browser.tabs.lock().unwrap() = vec![tab(3, true), tab(8, false)];
        let (browser, ctx) = context(browser);
        let switch = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            browser.select_tab(1).await.unwrap();
        };
        let (text, ()) = tokio::join!(
            call(&BrowserWaitFor, &ctx, json!({ "text": "done" })),
            switch
        );
        assert!(
            text.unwrap()
                .starts_with("{\"ready\":true,\"waitedMs\":500,\"polls\":3,")
        );
        assert_eq!(first.calls().len(), 3);
        assert!(second.calls().is_empty() && browser.calls().is_empty());
    }

    /// `tab` names the tab to wait in, by index or id; a tab that closes ends the wait.
    #[tokio::test(start_paused = true)]
    async fn a_wait_in_a_closed_tab_ends_with_the_tab_is_closed() {
        let closed = Arc::new(FakeBrowser::answering([
            Ok(json!([false])),
            Err("the tab is closed".to_owned()),
        ]));
        let browser = FakeBrowser {
            tab_pages: vec![Arc::new(FakeBrowser::new()), closed.clone()],
            ..FakeBrowser::new()
        };
        *browser.tabs.lock().unwrap() = vec![tab(3, true), tab(8, false)];
        let (_, ctx) = context(browser);
        let args = json!({ "text": "done", "tab": "t8" });
        assert_eq!(
            call(&BrowserWaitFor, &ctx, args).await,
            Err("the tab is closed".to_owned())
        );
        assert_eq!(closed.calls().len(), 2);
        let missing = call(
            &BrowserWaitFor,
            &ctx,
            json!({ "text": "done", "tab": "t5" }),
        )
        .await;
        assert!(missing.unwrap_err().contains("no open tab t5"));
    }
}
