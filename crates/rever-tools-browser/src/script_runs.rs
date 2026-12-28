//! `script_runs`: whether a page runs a script that came with its address, with a message to
//! its window, or out of what the site keeps.
//!
//! No answer of the server shows it: what stands behind the `#` never leaves the browser, and
//! only the page knows what it does with a message. So Rever opens the page with a text of its
//! own in that place, another one each time, and asks the page whether the text ran. All the
//! text does is to write a number into `window`: `__rvOwn` is the one of Rever's texts, and
//! `__rvRan` that of a text which a session stored, so none hides the other. What Rever saw is
//! kept with an id, so a finding can name it as its proof.

use std::time::Duration;

use rever_core::traffic::StoredRequest;
use rever_scope::fence::{beyond_a_yes, is_lab_host, is_loopback_host};
use rever_scope::scope::scope_block_for_url;
use rever_tools_api::caller::is_stopped;
use rever_tools_api::sent::{SEEN_IN_PAGE, SentLog};
use rever_tools_api::tool::{Browser, ToolContext, ToolDef, ToolRegistry};
use serde_json::{Value, json};
use tokio::time::{Instant, sleep};

use crate::browser::scan_tab_refusal;
use crate::cdp_eval::{eval_in_page, js_literal};
use crate::gestures::{bounded, hold_tab};
use crate::{schema, tab_ref_schema, tab_target};

pub fn register(registry: &mut ToolRegistry) {
    registry.register(ScriptRuns);
}

/// Where the text of Rever goes.
const HERE: &str = "§";
/// How long a page may load, how long its scripts get after that, and how often it is asked.
const LOADS: Duration = Duration::from_secs(5);
const SETTLES: Duration = Duration::from_millis(700);
const ASKS: Duration = Duration::from_millis(60);

/// What the page says: whether it is loaded, its address, the numbers that a text of Rever and
/// a stored one wrote, and where the last message came from.
const STATE: &str = "[document.readyState, String(location.href), window.__rvOwn ?? null, window.__rvRan ?? null, window.__rvFrom ?? null]";

/// The texts that run a script, each for another way in which a page uses a value: as markup,
/// inside an attribute, as an address, inside a string of a script, and as a script.
fn texts(number: u64) -> Vec<(u64, String)> {
    let kinds: [fn(&str) -> String; 8] = [
        |run| format!("<img src=x onerror={run}>"),
        |run| format!("\"><img src=x onerror={run}>"),
        |run| format!("'><img src=x onerror={run}>"),
        |run| format!("javascript:{run}"),
        |run| format!("<script>{run}</script>"),
        |run| format!("';{run};//"),
        |run| format!("\";{run};//"),
        str::to_owned,
    ];
    let numbered = (number..).zip(kinds);
    numbered
        .map(|(number, kind)| (number, kind(&format!("window.__rvOwn={number}"))))
        .collect()
}

/// `text` as a part of an address: a page reads it back with `decodeURIComponent` and with
/// `URLSearchParams`.
fn coded(text: &str) -> String {
    let coded: String = url::form_urlencoded::byte_serialize(text.as_bytes()).collect();
    coded.replace('+', "%20")
}

/// `message` with `text` in it. In a message that is JSON the text is a part of a string.
fn filled(message: &str, text: &str) -> String {
    let as_json = serde_json::from_str::<Value>(message).is_ok();
    let text = match as_json {
        true => js_literal(text).trim_matches('"').to_owned(),
        false => text.to_owned(),
    };
    message.replace(HERE, &text)
}

/// Sends `message` to the window of the page from a frame that has no origin of its own, as a
/// text and, when it is JSON, as an object.
fn post(message: &str) -> String {
    let safe = |text: String| text.replace('<', "\\u003c");
    let mut sends = format!("parent.postMessage({}, '*');", safe(js_literal(message)));
    if let Ok(object) = serde_json::from_str::<Value>(message)
        && !object.is_string()
    {
        sends.push_str(&format!(
            "parent.postMessage({}, '*');",
            safe(object.to_string())
        ));
    }
    let page = js_literal(&format!("<script>{sends}</script>"));
    format!(
        "(() => {{ window.addEventListener('message', event => {{ window.__rvFrom = event.origin }}); const frame = document.createElement('iframe'); frame.style.display = 'none'; frame.src = 'data:text/html;charset=utf-8,' + encodeURIComponent({page}); document.documentElement.append(frame); return true }})()"
    )
}

/// What a page did with one text.
#[derive(Debug, Default, PartialEq)]
struct Seen {
    loaded: bool,
    /// The address it ended at: a page can send the browser on.
    at: String,
    ran: Option<u64>,
    /// The origin that the page saw at a message.
    from: Option<String>,
}

/// Opens `url`, sends `message` to it when there is one, and waits for a script that writes the
/// number `own` of a text of Rever, or any number of a stored text. The blank page in between
/// has a second address with another `#` load again.
async fn open(
    browser: &dyn Browser,
    url: &str,
    message: Option<&str>,
    own: Option<u64>,
) -> Result<Seen, String> {
    browser.navigate("about:blank").await?;
    let blank = Instant::now();
    while blank.elapsed() < Duration::from_secs(1) {
        let href = eval_in_page(browser, "String(location.href)").await;
        if href.is_ok_and(|href| href == "about:blank") {
            break;
        }
        sleep(ASKS).await;
    }
    browser.navigate(url).await?;
    let (started, mut loaded_at) = (Instant::now(), None);
    let mut seen = Seen::default();
    loop {
        sleep(ASKS).await;
        // A page that is being left has no answer.
        let state = eval_in_page(browser, STATE).await.unwrap_or_default();
        let number = |at: usize| state[at].as_f64().map(|number| number as u64);
        seen.ran = match own {
            Some(own) => number(2).filter(|ran| *ran == own),
            None => number(3),
        };
        seen.from = state[4].as_str().map(str::to_owned).or(seen.from);
        if let Some(href) = state[1].as_str().filter(|href| *href != "about:blank") {
            seen.at = href.to_owned();
        }
        if seen.ran.is_some() {
            seen.loaded = true;
            return Ok(seen);
        }
        let there = state[1].as_str().is_some_and(|href| href != "about:blank");
        if state[0] == "complete" && there && loaded_at.is_none() {
            (seen.loaded, loaded_at) = (true, Some(Instant::now()));
            if let Some(message) = message {
                eval_in_page(browser, &post(message)).await?;
            }
        }
        let done = loaded_at.is_some_and(|at: Instant| at.elapsed() >= SETTLES);
        if done || loaded_at.is_none() && started.elapsed() >= LOADS {
            return Ok(seen);
        }
    }
}

/// Keeps what Rever saw, for a session that has to name its proof.
fn keep(ctx: &ToolContext, url: &str, message: Option<String>, shows: &str) -> Option<String> {
    ctx.state::<SentLog>().keep(StoredRequest {
        method: "GET".to_owned(),
        url: url.to_owned(),
        resource_type: SEEN_IN_PAGE.to_owned(),
        request_post_data: message,
        status: Some(200),
        mime_type: Some("text/plain".to_owned()),
        response_body: Some(shows.to_owned()),
        ..StoredRequest::default()
    })
}

tool!(
    ScriptRuns,
    ToolDef::new(
        "script_runs",
        "Say whether a page runs a script that came with its address, with a window message, or out of a stored text. Put § where a value goes (`/start#§`, `/find?q=§`, or a message like {\"kind\":\"note\",\"html\":\"§\"}): Rever opens the page in your tab with about eight texts of its own there, one after the other (markup, an attribute, a javascript: address, a string of a script), and looks whether one ran. A message comes from a frame without an origin, so a page that checks the sender refuses it. Without § it opens the page as it is: store `<img src=x onerror=window.__rvRan=7001>` first, with a number of your own. When a script ran, the answer has the `requestId` and the `shows` that prove the finding. Only for loopback / lab hosts.",
        schema(
            json!({
                "url": { "type": "string", "description": "The address of the page, whole, with § for the value when the address carries it" },
                "message": { "type": "string", "description": "What to send to the window of the page, with § for the value" },
                "tab": tab_ref_schema("Your tab (index or id from browser_tabs)"),
            }),
            &["url", "tab"]
        )
    ),
    |ctx, args| {
        let (url, message) = (args.str("url"), args.opt_str("message"));
        if !is_loopback_host(url) && !is_lab_host(url) {
            return Err("script_runs is gated to loopback / lab hosts. Mark the host as a lab target if you own it.".to_owned());
        }
        if let Some(block) = scope_block_for_url(Some(url)) {
            return Err(block);
        }
        if beyond_a_yes("GET", url).is_some() {
            return Err("This address signs out or deletes, so it is not opened.".to_owned());
        }
        let tab = tab_target(ctx, args).await?;
        if let Some(refusal) = scan_tab_refusal(ctx, tab.as_ref()) {
            return Ok(refusal);
        }
        let browser = tab.as_ref().map_or(&ctx.browser, |tab| &tab.browser);
        let own = url.contains(HERE) || message.is_some_and(|message| message.contains(HERE));
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |at| u64::from(at.subsec_nanos()));
        let mut texts = texts(10_000_000 + nanos % 1_000_000 * 10);
        if !own {
            texts = vec![(0, String::new())];
        }
        let tab_key = tab.as_ref().map(|tab| tab.key);
        let (mut opened, mut from) = (0, None);
        for (number, text) in &texts {
            if is_stopped() {
                return Err("The scan was stopped.".to_owned());
            }
            let address = url.replace(HERE, &coded(text));
            let message = message.map(|message| filled(message, text));
            let seen = bounded(ctx, async {
                let held = hold_tab(ctx, tab_key).await?;
                let seen = open(
                    browser.as_ref(),
                    &address,
                    message.as_deref(),
                    own.then_some(*number),
                )
                .await?;
                let _ = held.done();
                Ok(seen)
            })
            .await?;
            opened += usize::from(seen.loaded);
            from = seen.from.or(from);
            let Some(ran) = seen.ran else { continue };
            let name = if own { "__rvOwn" } else { "__rvRan" };
            let shows =
                format!("Rever opened the page and a script in it ran \"window.{name}={ran}\"");
            // The address that was asked for shows the text in it. A page that sent the browser
            // to another one ran nothing.
            let path = |url: &str| url::Url::parse(url).map(|url| url.path().to_owned());
            let here = path(&address) == path(&seen.at);
            let address = if here { address } else { seen.at };
            let id = keep(ctx, &address, message.clone(), &shows);
            return Ok(crate::pretty(&json!({
                "ran": true,
                "requestId": id,
                "shows": shows,
                "url": address,
                "text": text,
                "message": message,
            })));
        }
        let own_origin = url::Url::parse(url).map(|url| url.origin().ascii_serialization());
        let unsent = message.is_some() && from.is_none_or(|from| own_origin == Ok(from));
        let why = match (opened, unsent) {
            (0, _) => "the page did not load",
            (_, true) => {
                "no message from another origin reached the page, so this says nothing about it"
            }
            _ => "no text ran in the page",
        };
        Ok(crate::pretty(
            &json!({ "ran": false, "why": why, "opened": opened }),
        ))
    }
);

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use rever_tools_api::caller::{AgentId, as_own_agent};
    use rever_tools_api::tool::BoxFuture;

    use super::*;
    use crate::test_support::{SCOPE, call};

    /// What a page does with its address and with a message: the number that a script wrote.
    type Does = fn(&url::Url, Option<&str>) -> Option<u64>;

    #[derive(Clone)]
    struct Page(Arc<State>);

    struct State {
        does: Does,
        /// The number of a text that somebody stored in every page.
        stored: fn() -> Option<u64>,
        url: Mutex<String>,
        message: Mutex<Option<String>>,
        opened: Mutex<usize>,
    }

    impl Browser for Page {
        fn for_tab(&self, _: usize) -> Option<Arc<dyn Browser>> {
            Some(Arc::new(self.clone()))
        }

        fn navigate<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async move {
                *self.0.url.lock().unwrap() = url.to_owned();
                *self.0.message.lock().unwrap() = None;
                *self.0.opened.lock().unwrap() += usize::from(url != "about:blank");
                Ok(())
            })
        }

        fn evaluate<'a>(&'a self, expression: &'a str) -> BoxFuture<'a, Result<Value, String>> {
            Box::pin(async move {
                let url = self.0.url.lock().unwrap().clone();
                if expression.contains("postMessage") {
                    *self.0.message.lock().unwrap() = Some(expression.to_owned());
                    return Ok(json!(true));
                }
                if expression != STATE {
                    return Ok(json!(url));
                }
                let message = self.0.message.lock().unwrap().clone();
                let ran = (self.0.does)(&url::Url::parse(&url).unwrap(), message.as_deref());
                let from = message.map(|_| "null");
                let stored = (self.0.stored)();
                Ok(json!(["complete", url, ran, stored, from]))
            })
        }
    }

    async fn ask(does: Does, args: Value) -> (Value, usize, ToolContext) {
        let page = Page(Arc::new(State {
            does,
            stored: || Some(7001),
            url: Mutex::default(),
            message: Mutex::default(),
            opened: Mutex::default(),
        }));
        let ctx = ToolContext::new(Arc::default(), Arc::new(page.clone()), std::env::temp_dir());
        let session = AgentId::own("pid:1:2");
        let said = as_own_agent(session, call(&ScriptRuns, &ctx, args)).await;
        let opened = *page.0.opened.lock().unwrap();
        (serde_json::from_str(&said.unwrap()).unwrap(), opened, ctx)
    }

    /// The number in `text` when `start` stands in front of what writes it.
    fn runs(text: &str, start: &str) -> Option<u64> {
        let (_, rest) = text.split_once(&format!("{start}window.__rvOwn="))?;
        let end = rest.find(|c: char| !c.is_ascii_digit());
        rest[..end.unwrap_or(rest.len())].parse().ok()
    }

    fn decoded(text: &str) -> String {
        let form = format!("x={text}");
        let pair = url::form_urlencoded::parse(form.as_bytes()).next();
        pair.map_or(String::new(), |(_, value)| value.into_owned())
    }

    #[tokio::test(start_paused = true)]
    async fn a_script_from_the_address_is_seen_and_can_be_cited() {
        let _scope = SCOPE.lock().await;
        // It writes what stands behind the `#` into an attribute.
        let attribute: Does = |url, _| {
            let hash = decoded(url.fragment().unwrap_or_default());
            runs(hash.strip_prefix("to=\">")?, "onerror=")
        };
        let args = json!({ "tab": 0, "url": "http://127.0.0.1:8099/start#to=§" });
        let (said, opened, ctx) = ask(attribute, args.clone()).await;
        assert_eq!((&said["ran"], opened), (&json!(true), 2), "{said}");
        let id = said["requestId"].as_str().unwrap();
        let row = ctx.state::<SentLog>().get(id).unwrap();
        let shows = said["shows"].as_str().unwrap();
        assert_eq!(row.response_body.as_deref(), Some(shows));
        assert!(
            row.url
                .starts_with("http://127.0.0.1:8099/start#to=%22%3E%3Cimg%20src")
        );
        assert_eq!(row.resource_type, SEEN_IN_PAGE);
        // A page that writes it as text runs none of them, and each was tried. What somebody
        // stored there says nothing about it.
        let (said, opened, _) = ask(|_, _| None, args).await;
        assert_eq!((&said["ran"], opened), (&json!(false), 8));
        assert_eq!(said["why"], "no text ran in the page");
    }

    #[tokio::test(start_paused = true)]
    async fn a_message_and_a_stored_text_are_looked_at_too() {
        let _scope = SCOPE.lock().await;
        let as_markup: Does = |_, message| runs(message?, "onerror=");
        let args = json!({
            "tab": 0,
            "url": "http://127.0.0.1:8099/desk",
            "message": r#"{"kind":"note","html":"§"}"#,
        });
        let (said, opened, _) = ask(as_markup, args).await;
        assert_eq!((&said["ran"], opened), (&json!(true), 1), "{said}");
        // What somebody stored has its own number.
        let args = json!({ "tab": 0, "url": "http://127.0.0.1:8099/desk" });
        let (said, opened, _) = ask(|_, _| None, args).await;
        assert_eq!((&said["ran"], opened), (&json!(true), 1));
        assert!(
            said["shows"]
                .as_str()
                .unwrap()
                .contains("window.__rvRan=7001")
        );
    }

    #[test]
    fn a_text_stays_a_part_of_the_message() {
        let filled = |message: &str| filled(message, "\"><b>");
        assert_eq!(filled("note:§"), "note:\"><b>");
        assert_eq!(
            serde_json::from_str::<Value>(&filled(r#"{"html":"§"}"#)).unwrap(),
            json!({ "html": "\"><b>" })
        );
        // Nor does it end the script that sends it.
        let sent = post(r#"{"html":"</script>"}"#);
        assert_eq!(sent.matches("</script>").count(), 1, "{sent}");
    }

    #[tokio::test]
    async fn no_other_site_is_opened_and_none_that_signs_out() {
        let ctx = ToolContext::new(
            Arc::default(),
            Arc::new(rever_tools_api::tool::NoBrowser),
            std::env::temp_dir(),
        );
        for url in ["https://a.test/#§", "http://127.0.0.1:8099/logout?to=§"] {
            assert!(
                call(&ScriptRuns, &ctx, json!({ "tab": 0, "url": url }))
                    .await
                    .is_err()
            );
        }
    }
}
