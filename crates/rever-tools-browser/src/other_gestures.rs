//! What the presser of a scan does on a page beside a press: a right press on an item of a
//! list, a double press, a stay of the pointer, a drag, the keys that open a search. No tool, since a model has no use
//! for it: a page does not show that it listens for one.

use std::time::Duration;

use rever_tools_api::tool::ToolContext;
use serde_json::{Value, json};

use crate::cdp_eval::{eval_in_page, everywhere};
use crate::explore_ledger::role_of;
use crate::explore_share::ExploreShare;
use crate::{Args, tab_target};

const SCRIPT: &str = include_str!("other_gestures.js");

/// The gestures, each as the label of a control: what it is and on which list of the page.
pub const GESTURES: [&str; 29] = [
    "surface \"0\"",
    "surface \"1\"",
    "surface \"2\"",
    "surface \"3\"",
    "surface \"4\"",
    "keys \"0\"",
    "contextmenu \"0\"",
    "hover \"0\"",
    "dblclick \"0\"",
    "dblclick \"1\"",
    "dblclick \"2\"",
    "dblclick \"3\"",
    "dblclick \"4\"",
    "dblclick \"5\"",
    "dblclick \"6\"",
    "dblclick \"7\"",
    "drag \"0\"",
    "pull \"0\"",
    "slide \"0\"",
    "filedrop \"0\"",
    "stroke \"0\"",
    "shortcut \"0\"",
    "shortcut \"1\"",
    "shortcut \"2\"",
    "hold \"0\"",
    "swipe \"0\"",
    "media \"0\"",
    "paste \"0\"",
    "wake \"0\"",
];

/// How long a page has to react to the gesture `label`. The pointer rests on five points of a
/// drawn surface, one after the other.
pub fn time_of(label: &str) -> Duration {
    match role_of(label) {
        "surface" | "keys" => Duration::from_millis(2_300),
        "stroke" => Duration::from_millis(1_000),
        _ => Duration::from_millis(400),
    }
}

/// Whether `label` is one of the [`GESTURES`], or a stroke after a press: these have a number each.
pub fn is_gesture(label: &str) -> bool {
    GESTURES.contains(&label) || role_of(label) == "stroke"
}

/// What a page looks like, to tell whether something changed it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PageState {
    /// Something is drawn on it that a pointer works on.
    pub surface: bool,
    /// Another one when anything on the page is another.
    pub mark: i64,
}

/// How the page of the scan's tab `tab` looks now.
pub async fn page_state(ctx: &ToolContext, tab: usize) -> Option<PageState> {
    const SCRIPT: &str = include_str!("page_state.js");
    let tab = scan_tab(ctx, tab).await?;
    let state = eval_in_page(tab.browser.as_ref(), &everywhere(SCRIPT, "")).await;
    let state = state.ok()?;
    Some(PageState {
        surface: state["surface"].as_bool()?,
        // A number of the page is no whole one here.
        mark: state["mark"].as_f64()? as i64,
    })
}

/// The scan's tab `tab`. `None` for any other: the presser of a scan never works in a tab of the
/// user.
async fn scan_tab(ctx: &ToolContext, tab: usize) -> Option<crate::Tab> {
    let args = Args(json!({ "tab": format!("t{tab}") }));
    let tab = tab_target(ctx, &args).await.ok()??;
    ctx.state::<ExploreShare>()
        .is_worker(tab.number)
        .then_some(tab)
}

/// Do the gesture `label` in the scan's tab `tab`. `None` when the page had nothing for it, and
/// whether something came of it. What shows next comes after it, as after a press.
pub async fn gesture(ctx: &ToolContext, tab: usize, label: &str) -> Result<Option<bool>, String> {
    let Some(tab) = scan_tab(ctx, tab).await else {
        return Ok(None);
    };
    let share = ctx.state::<ExploreShare>();
    let kind = Value::from(role_of(label));
    let nth: String = label.chars().filter(char::is_ascii_digit).collect();
    let before = share.does(tab.number, label);
    let does = everywhere(SCRIPT, &format!("{kind}, {nth}"));
    let done = eval_in_page(tab.browser.as_ref(), &does).await?;
    if done.is_null() || done == Value::Bool(false) {
        share.undo(tab.number, before);
        return Ok(done.as_bool());
    }
    Ok(Some(true))
}

/// The text of the page in the scan's tab `tab`.
pub async fn page_text(ctx: &ToolContext, tab: usize) -> Option<String> {
    const TEXT: &str = "(document.body ? document.body.innerText : '').slice(0, 20000)";
    let tab = scan_tab(ctx, tab).await?;
    let text = eval_in_page(tab.browser.as_ref(), TEXT).await.ok()?;
    text.as_str().map(str::to_owned)
}

/// A word that the page of the scan's tab `tab` shows in one of its lists. A search for it finds
/// something, which a made up one does not.
pub async fn word_shown(ctx: &ToolContext, tab: usize) -> Option<String> {
    const WORD: &str = r"() => {
  const items = everywhere('tbody td,main li,[role=row],[role=listitem],article,main h2,main h3,li');
  for (const item of items.slice(0, 200)) {
    if (item.closest('nav,header,footer') || !item.getClientRects().length) continue;
    const word = (item.innerText || '').match(/[\p{L}]{3,20}/u);
    if (word) return word[0];
  }
  return null;
}";
    let tab = scan_tab(ctx, tab).await?;
    let word = eval_in_page(tab.browser.as_ref(), &everywhere(WORD, "")).await;
    let word = word.ok()?;
    word.as_str().map(str::to_owned)
}

/// The text for the field `r` of the scan's tab `tab` in place of `text`, when the field says
/// itself what it takes: a number, a pattern, a length.
pub async fn text_for_field(ctx: &ToolContext, tab: usize, r: &str, text: &str) -> Option<String> {
    const SCRIPT: &str = include_str!("field_value.js");
    let tab = scan_tab(ctx, tab).await?;
    let (r, text) = (Value::from(r), Value::from(text));
    let expression = format!("({SCRIPT})({r}, {text})");
    let fits = eval_in_page(tab.browser.as_ref(), &expression).await.ok()?;
    fits.as_str().map(str::to_owned)
}

/// The Escape key in the scan's tab `tab`: it closes the layer that is open.
pub async fn escape(ctx: &ToolContext, tab: usize) {
    const ESCAPE: &str = r"() => {
  const at = document.activeElement || document.body
  for (const type of ['keydown', 'keyup']) {
    const event = new KeyboardEvent(type, { key: 'Escape', code: 'Escape', bubbles: true, cancelable: true, composed: true })
    for (const name of ['keyCode', 'which']) Object.defineProperty(event, name, { value: 27 })
    at.dispatchEvent(event)
  }
  for (const layer of everywhere('dialog[open]')) if (layer.close) layer.close()
  return true
}";
    if let Some(tab) = scan_tab(ctx, tab).await {
        let _ = eval_in_page(tab.browser.as_ref(), &everywhere(ESCAPE, "")).await;
    }
}

/// The scan's tab `tab` leaves the field it is in: some save only then.
pub async fn leave_field(ctx: &ToolContext, tab: usize) {
    const LEAVE: &str = "document.activeElement && document.activeElement.blur()";
    if let Some(tab) = scan_tab(ctx, tab).await {
        let _ = eval_in_page(tab.browser.as_ref(), LEAVE).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_gesture_is_known_by_its_label() {
        assert!(GESTURES.iter().all(|label| is_gesture(label)));
        assert!(!is_gesture("button \"0\""));
        let kinds =
            GESTURES.map(|label| SCRIPT.contains(&format!("kind === '{}'", role_of(label))));
        assert_eq!(kinds, [true; 29]);
        assert!(is_gesture("stroke \"7\""));
    }
}
