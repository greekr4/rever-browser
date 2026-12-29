//! browser_insert_text, and the commit browser_paste shares with it: the whole text
//! goes into a field or editor in one step, the way an IME commit does. No key
//! events, and the system clipboard is never read or written.

use rever_snapshot::snapshot::{Insert, insert_text_selector};
use rever_tools_api::caller::is_external;
use rever_tools_api::tool::{ToolContext, ToolDef, ToolRegistry};
use rever_tools_api::utils::named_ref;
use serde_json::json;

use crate::browser::{scan_refusal, snapshot_after_in};
use crate::gestures::snapshotter_for;
use crate::page_wait::Expect;
use crate::{Args, schema, tab_ref_schema, tab_target};

pub fn register(registry: &mut ToolRegistry) {
    registry.register(BrowserInsertText);
}

/// The most text one call commits. It goes to the page in one script call.
const MAX_TEXT_BYTES: usize = 1_000_000;

/// The arguments browser_insert_text and browser_paste share.
pub(crate) fn def(name: &str, description: &str, text: &str) -> ToolDef {
    ToolDef::new(
        name,
        description,
        schema(
            json!({
                "ref": {
                    "description": "Ref of the field or editor from browser_snapshot, e.g. \"r22\". Give ref or selector",
                    "type": "string",
                },
                "selector": {
                    "description": "Selector of the field or editor instead of a ref: #id, css=, text=, role= or xpath=",
                    "type": "string",
                },
                "text": { "type": "string", "description": text },
                "whole": crate::browser::whole_arg(),
                "tab": tab_ref_schema("Tab the ref belongs to, by its browser_tabs index or id like t3 (default: the selected tab)"),
            }),
            &["text"],
        ),
    )
}

/// Commit `args.text` into the ref or selector `args` names, then take a snapshot.
/// `verb` starts the line the snapshot is headed with.
pub(crate) async fn commit(
    ctx: &ToolContext,
    args: &Args,
    paste: bool,
    verb: &str,
) -> Result<String, String> {
    let text = args.str("text");
    if text.is_empty() {
        return Err("Give some text.".into());
    }
    if text.len() > MAX_TEXT_BYTES {
        return Err("The text is too long. Keep it under 1,000,000 bytes.".into());
    }
    let tab = tab_target(ctx, args).await?;
    let target = match (args.opt_str("ref"), args.opt_str("selector")) {
        (None, Some(selector)) if named_ref(selector).is_some() => (named_ref(selector), None),
        given => given,
    };
    // While a scan explores, text goes into its worker tabs only, as a typed text does.
    if let Some(refusal) = scan_refusal(ctx, tab.as_ref(), target.0) {
        return Ok(refusal);
    }
    let held = crate::gestures::hold_tab(ctx, tab.as_ref().map(|tab| tab.key)).await?;
    let browser = tab.as_ref().map_or(&ctx.browser, |tab| &tab.browser);
    let insert = Insert {
        text,
        paste,
        guard: is_external(),
    };
    let (refused, into) = match target {
        (Some(r), None) => {
            let snapshotter = snapshotter_for(ctx, tab.as_ref().map(|tab| tab.number));
            snapshotter.ref_to_use(browser.as_ref(), r).await?;
            let refused = snapshotter
                .insert_text_ref(browser.as_ref(), r, insert)
                .await?;
            (refused, r.to_owned())
        }
        (None, Some(selector)) => {
            let refused = insert_text_selector(browser.as_ref(), selector, insert).await?;
            (refused, format!("selector {selector}"))
        }
        (Some(_), Some(_)) => return Err("Give ref or selector, not both.".into()),
        (None, None) => return Err("Give ref or selector.".into()),
    };
    if let Some(field) = refused {
        return Err(field.refusal().into());
    }
    let done = format!("{verb} {} char(s) into {into}", text.chars().count());
    // The next gesture does not wait for this snapshot.
    let before = held.done();
    snapshot_after_in(ctx, tab.as_ref(), &before, Expect::DELAYED, &done).await
}

gesture_tool!(
    BrowserInsertText,
    def(
        "browser_insert_text",
        "Put the whole text into the field or editor identified by ref or selector in one step, the way an IME commit does. No key events and no clipboard. Use it for Korean and other composed text, for long text, and for rich editors (contenteditable) that break on key by key typing. The page gets beforeinput and input events. Use browser_type when the page must see each key. Returns a fresh snapshot. DO NOT call browser_snapshot afterwards.",
        "Text to put in, new lines included",
    ),
    |ctx, args| { commit(ctx, args, false, "inserted").await }
);

#[cfg(test)]
mod tests {
    use rever_tools_api::caller::as_external;
    use serde_json::{Value, json};

    use super::*;
    use crate::browser::{BrowserPaste, BrowserSnapshot};
    use crate::test_support::{FakeBrowser, call, context};

    async fn ready(
        actions: impl IntoIterator<Item = Value>,
    ) -> (std::sync::Arc<FakeBrowser>, ToolContext) {
        let (browser, ctx) = context(FakeBrowser::new());
        call(&BrowserSnapshot, &ctx, json!({})).await.unwrap();
        browser.calls.lock().unwrap().clear();
        *browser.actions.lock().unwrap() = actions.into_iter().collect();
        (browser, ctx)
    }

    /// The `act` calls that did something, each as its JSON argument.
    fn acts(browser: &FakeBrowser) -> Vec<Value> {
        browser
            .calls()
            .iter()
            .filter_map(|call| call.strip_prefix("script:(\"act\", "))
            .map(|rest| serde_json::from_str::<Value>(rest.strip_suffix(')').unwrap()).unwrap())
            .filter(|act| act["action"] != "look")
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn korean_and_an_emoji_go_in_with_one_page_call_and_no_keys() {
        let (browser, ctx) = ready([json!({ "ok": "" })]).await;
        let text = "안녕하세요 👋\n둘째 줄";
        let args = json!({ "ref": "r1", "text": text });
        let out = call(&BrowserInsertText, &ctx, args).await.unwrap();
        assert!(out.starts_with("inserted 12 char(s) into r1"), "{out}");
        let acts = acts(&browser);
        assert_eq!(acts.len(), 1);
        assert_eq!(acts[0]["action"], "insertText");
        assert_eq!(
            acts[0]["value"],
            json!({ "text": text, "paste": false, "guard": false })
        );
        assert!(browser.inputs().is_empty(), "{:?}", browser.inputs());
    }

    #[tokio::test(start_paused = true)]
    async fn outside_callers_are_refused_a_secret_field_by_ref_and_by_selector() {
        for (target, kind, refusal) in [
            (json!({ "ref": "r1" }), "password", "password field"),
            (json!({ "selector": "#pw" }), "password", "password field"),
            (json!({ "selector": "#code" }), "otp", "one-time code field"),
            (json!({ "ref": "r1" }), "card", "payment card field"),
        ] {
            let (browser, ctx) = as_external(ready([json!({ "ok": kind })])).await;
            let mut args = target.clone();
            args["text"] = json!("hunter2");
            let out = as_external(call(&BrowserInsertText, &ctx, args.clone())).await;
            let error = out.unwrap_err();
            assert!(error.contains(refusal), "{target} {error}");
            // The page was told to guard, and nothing but the refusal came back.
            assert_eq!(acts(&browser)[0]["value"]["guard"], true);
            assert!(!error.contains("hunter2"));
            assert!(browser.inputs().is_empty());
        }
    }

    /// `tab` takes the stable id `t2` and an index, like the other gesture tools.
    #[tokio::test(start_paused = true)]
    async fn both_tools_take_a_tab_id_or_an_index() {
        use std::sync::Arc;

        use rever_tools_api::tool::{TabInfo, Tool};
        let second = Arc::new(FakeBrowser::new().with_actions((0..4).map(|_| json!({ "ok": "" }))));
        let browser = FakeBrowser {
            tab_pages: vec![Arc::new(FakeBrowser::new()), second.clone()],
            ..FakeBrowser::new()
        };
        *browser.tabs.lock().unwrap() = vec![
            TabInfo {
                number: 1,
                active: true,
                ..TabInfo::default()
            },
            TabInfo {
                number: 2,
                ..TabInfo::default()
            },
        ];
        let (first, ctx) = context(browser);
        let tools: [&dyn Tool; 2] = [&BrowserInsertText, &BrowserPaste];
        for tool in tools {
            for tab in [json!("t2"), json!(1)] {
                let args = json!({ "selector": "#box", "text": "x", "tab": tab });
                call(tool, &ctx, args).await.unwrap();
            }
        }
        assert_eq!(acts(&second).len(), 4);
        assert!(acts(&first).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn outside_selectors_keep_the_selector_rules() {
        let (browser, ctx) = ready([]).await;
        let args = json!({ "selector": "input[value^=a]", "text": "x" });
        let out = as_external(call(&BrowserInsertText, &ctx, args)).await;
        assert!(out.unwrap_err().starts_with("Refused: a css selector"));
        assert!(acts(&browser).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn ref_and_selector_are_one_or_the_other() {
        let (browser, ctx) = ready([]).await;
        let both = json!({ "ref": "r1", "selector": "#q", "text": "x" });
        assert_eq!(
            call(&BrowserInsertText, &ctx, both).await,
            Err("Give ref or selector, not both.".to_owned())
        );
        let neither = json!({ "text": "x" });
        assert_eq!(
            call(&BrowserInsertText, &ctx, neither).await,
            Err("Give ref or selector.".to_owned())
        );
        assert!(acts(&browser).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn empty_and_oversized_text_never_reach_the_page() {
        let (browser, ctx) = ready([]).await;
        let empty = json!({ "ref": "r1", "text": "" });
        assert_eq!(
            call(&BrowserInsertText, &ctx, empty).await,
            Err("Give some text.".to_owned())
        );
        let huge = json!({ "ref": "r1", "text": "a".repeat(MAX_TEXT_BYTES + 1) });
        assert_eq!(
            call(&BrowserPaste, &ctx, huge).await,
            Err("The text is too long. Keep it under 1,000,000 bytes.".to_owned())
        );
        assert!(acts(&browser).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn paste_never_touches_the_clipboard() {
        // The fake has no clipboard: writing it would fail the call.
        let (browser, ctx) = ready([json!({ "ok": "" })]).await;
        let args = json!({ "selector": "#q", "text": "붙여넣기 ✂️" });
        let out = as_external(call(&BrowserPaste, &ctx, args)).await.unwrap();
        assert!(
            out.starts_with("pasted 7 char(s) into selector #q"),
            "{out}"
        );
        assert_eq!(
            acts(&browser)[0]["value"],
            json!({ "text": "붙여넣기 ✂️", "paste": true, "guard": true })
        );
        assert!(!out.to_lowercase().contains("clipboard"));
        assert!(browser.inputs().is_empty(), "{:?}", browser.inputs());
    }

    #[tokio::test(start_paused = true)]
    async fn paste_refuses_a_secret_field_for_outside_callers() {
        let (_, ctx) = as_external(ready([json!({ "ok": "password" })])).await;
        let args = json!({ "ref": "r1", "text": "x" });
        let out = as_external(call(&BrowserPaste, &ctx, args)).await;
        assert!(out.unwrap_err().contains("password field"));
    }
}
