//! The gestures the tools are built from: click, hover, type, draw, drag, history
//! moves and the settle wait.
//!
//! In the TypeScript these are the tail of snapshot.ts (clickRef, typeRef,
//! dragRef, …) and `waitForSettle` of chrome-cdp.ts, written against the Chrome
//! DevTools Protocol. Here they are composed from what the port already has:
//! `rever_snapshot::Snapshotter` finds the element and its point, and
//! [`HumanInput`] moves, presses and types through `Browser::input`.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rever_core::paths::is_on_a_drive;
use rever_core::traffic::ListFilter;
use rever_snapshot::snapshot::{
    RefAction, RefEntry, RefPoint, SecretField, Snapshotter, focus_secret, focus_selector,
    focus_selector_secret, point_for_selector, point_to_type_into,
};
use rever_tools_api::caller::is_external;
use rever_tools_api::tool::{Browser, LoadState, ToolContext};
use rever_tools_api::utils::named_ref;
use serde_json::Value;
use tokio::time::Instant;

use crate::action_marks::{ActionMark, ActionMarks, MarkKind};
use crate::cdp_eval::{eval_in_page, fire};
use crate::enter_key::{By, enter_refusal};
use crate::human_input::{
    HumanInput, Mouse, Point, Pointer, TabHold, TabKey, outside_typing_limit, selected_tab,
};
use crate::page_wait::{Before, CALL_END};
use crate::wait::ENGINE_BUSY;
use crate::{Tab, js_str, lock, now_ms, sleep_ms, utf16_len, utf16_prefix};

pub(crate) fn snapshotter(ctx: &ToolContext) -> Arc<Snapshotter> {
    ctx.state::<Snapshotter>()
}

/// The snapshotter that holds the refs of `tab`. Without a tab it is the active
/// tab's one. Refs are per tab ([`Tab::number`]) so workers on different tabs do not
/// overwrite them, and a tab that moves keeps its own.
pub(crate) fn snapshotter_for(ctx: &ToolContext, tab: Option<usize>) -> Arc<Snapshotter> {
    let Some(number) = tab else {
        return snapshotter(ctx);
    };
    snapshotter(ctx).read_another_tab();
    lock(&ctx.state::<TabRefs>())
        .entry(number)
        .or_default()
        .clone()
}

/// The refs of each tab, by its number.
type TabRefs = Mutex<HashMap<usize, Arc<Snapshotter>>>;

/// The tab `number` closed: its refs go, and what an agent saw in it.
pub fn tab_closed(ctx: &ToolContext, number: usize) {
    lock(&ctx.state::<TabRefs>()).remove(&number);
    crate::short_answer::forget(ctx, number);
}

fn human(ctx: &ToolContext) -> Arc<HumanInput> {
    ctx.state::<HumanInput>()
}

/// How long an outside agent's call may hold the gesture locks, its wait included.
const OUTSIDE_CALL: Duration = Duration::from_secs(30);

/// The same for the app's own agent.
const APP_CALL: Duration = Duration::from_secs(120);

/// Lets go of the button of a call that is dropped halfway: its client hung up.
struct LetGo(Option<(Arc<HumanInput>, Arc<dyn Browser>)>, u64);

impl Drop for LetGo {
    fn drop(&mut self) {
        if let (Some((human, browser)), Ok(runtime)) =
            (self.0.take(), tokio::runtime::Handle::try_current())
        {
            let id = self.1;
            // shortcut: the locks of the call are free before this release goes out, so a
            // gesture that starts in between presses with the button still down.
            runtime.spawn(async move { human.let_go(&browser, Some(id)).await });
        }
    }
}

/// Run a call that takes the gesture locks within a time limit. A page that never
/// answers would keep them, and the input lock is shared by every tab. When the
/// limit cuts the call, a button it held down is let go while it still holds its
/// locks, then the locks drop.
pub(crate) async fn bounded<T>(
    ctx: &ToolContext,
    call: impl std::future::Future<Output = Result<T, String>>,
) -> Result<T, String> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let limit = if is_external() {
        OUTSIDE_CALL
    } else {
        APP_CALL
    };
    let human = human(ctx);
    let call = CALL_END.scope(Instant::now() + limit, call);
    let mut call = std::pin::pin!(crate::human_input::CALL.scope(id, call));
    let mut dropped = LetGo(Some((human.clone(), ctx.browser.clone())), id);
    let result = match tokio::time::timeout(limit, &mut call).await {
        Ok(result) => result,
        Err(_) => {
            // `call`, and the locks it holds, drop only after the release went out.
            human.let_go(&ctx.browser, Some(id)).await;
            Err(format!(
                "Stopped after {} seconds: the page may not answer. The action may already have happened, so take a snapshot before you try again.",
                limit.as_secs()
            ))
        }
    };
    dropped.0 = None;
    // Every exit: a release this call left behind is not for a later call to send.
    human.forget(Some(id));
    result
}

/// Resolve the tab a gesture acts in and take its locks ([`HumanInput::hold_tab`]).
pub(crate) async fn hold_tab(ctx: &ToolContext, tab: Option<TabKey>) -> Result<TabHold, String> {
    human(ctx).hold_tab(ctx.browser.as_ref(), tab).await
}

/// What an outside agent is told when the selected tab changed under its keys.
pub(crate) const TAB_CHANGED: &str =
    "Refused: the selected tab changed during the action. Select the tab again and retry.";

/// Input goes to whichever tab is selected, so before a key of an outside agent the
/// selected tab must still be the one the gesture resolved at its start.
pub(crate) async fn still_selected(
    browser: &dyn Browser,
    tab: Option<TabKey>,
) -> Result<(), String> {
    if !is_external() || tab.is_none() || selected_tab(browser).await == tab {
        return Ok(());
    }
    Err(TAB_CHANGED.to_owned())
}

/// The element behind a ref, as a page expression. The snapshot script keeps the
/// elements of the current snapshot in `window.__reverSnapshot.refs`; the few
/// things it has no action for (the overlay flash, the drag fallbacks) read them
/// from there.
pub(crate) fn ref_element(r: &str) -> String {
    format!(
        "(window.__reverSnapshot && window.__reverSnapshot.refs.get({}))",
        js_str(r)
    )
}

/// The element the last selector named, for the overlay flash only. The page
/// script keeps it in `picked` when `point_for_selector` resolves the selector;
/// this reads it once and lets it go. Querying the selector again here would throw
/// on `text=`, `role=` and the other forms that are not CSS.
/// shortcut: two selector tools on one tab at once can swap `picked`, so a flash
/// can mark the other call's element. It is cosmetic; keys never go by `picked`.
const SELECTOR_ELEMENT: &str = "(() => { const s = window.__reverSnapshot; const el = s && s.picked; if (s) s.picked = null; return el })()";

/// The element of a ref of the selected tab, for an action that is about to use it.
pub(crate) async fn entry(ctx: &ToolContext, r: &str) -> Result<RefEntry, String> {
    snapshotter(ctx).ref_to_use(ctx.browser.as_ref(), r).await
}

/// `button "Save"`: what a ref is, for the result line of a background tab action.
pub(crate) fn described(entry: &RefEntry) -> String {
    if entry.name.is_empty() {
        entry.role.clone()
    } else {
        format!("{} \"{}\"", entry.role, utf16_prefix(&entry.name, 32))
    }
}

/// Click a ref of a background tab from script, with the events and the move of the focus
/// a mouse makes. `Browser::input` reaches only the active tab. Returns what was clicked.
pub(crate) async fn click_ref_in(
    ctx: &ToolContext,
    tab: &Tab,
    r: &str,
) -> Result<(String, Before), String> {
    let held = hold_tab(ctx, Some(tab.key)).await?;
    let snapshotter = snapshotter_for(ctx, Some(tab.number));
    let entry = snapshotter.ref_to_use(tab.browser.as_ref(), r).await?;
    mark(ctx, tab, &snapshotter, r, MarkKind::Click, &entry).await;
    both_halves(tab, &snapshotter, r, [RefAction::Press, RefAction::Click]).await?;
    Ok((described(&entry), held.done()))
}

/// Press a ref of a background tab from script with the right button (`right`), or stay on it for a
/// moment (`hold`).
pub(crate) async fn press_ref_in(
    ctx: &ToolContext,
    tab: &Tab,
    r: &str,
    how: &str,
) -> Result<(String, Before), String> {
    const PRESS: &str = include_str!("press_ref.js");
    let held = hold_tab(ctx, Some(tab.key)).await?;
    let snapshotter = snapshotter_for(ctx, Some(tab.number));
    let entry = snapshotter.ref_to_use(tab.browser.as_ref(), r).await?;
    mark(ctx, tab, &snapshotter, r, MarkKind::Click, &entry).await;
    let (r, how) = (Value::from(r), Value::from(how));
    let pressed = eval_in_page(tab.browser.as_ref(), &format!("({PRESS})({r}, {how})")).await?;
    if pressed != Value::Bool(true) {
        return Err(format!(
            "{r} is not on the page any more. Call browser_snapshot."
        ));
    }
    Ok((described(&entry), held.done()))
}

/// A press or a key from script: down in one call and up in the next one.
async fn both_halves(
    tab: &Tab,
    snapshotter: &Snapshotter,
    r: &str,
    [down, up]: [RefAction; 2],
) -> Result<(), String> {
    let browser = tab.browser.as_ref();
    snapshotter.act_on_ref(browser, r, down).await?;
    match snapshotter.act_on_ref(browser, r, up).await {
        // The first half led to another page, and there is nothing left to do on this one.
        Err(error) if ENGINE_BUSY.contains(&error.as_str()) => Ok(()),
        done => done.map(drop),
    }
}

/// Move the pointer onto a ref of a background tab from script. Returns what it is on.
pub(crate) async fn hover_ref_in(
    ctx: &ToolContext,
    tab: &Tab,
    r: &str,
) -> Result<(String, Before), String> {
    let held = hold_tab(ctx, Some(tab.key)).await?;
    let snapshotter = snapshotter_for(ctx, Some(tab.number));
    let entry = snapshotter.ref_to_use(tab.browser.as_ref(), r).await?;
    snapshotter
        .act_on_ref(tab.browser.as_ref(), r, RefAction::Hover)
        .await?;
    Ok((described(&entry), held.done()))
}

/// What [`type_ref_in`] did.
pub(crate) struct Typed {
    /// The field, as [`described`] words it.
    pub what: String,
    pub before: Before,
    /// Why no Enter followed the text, when one was asked for.
    pub refused: Option<&'static str>,
}

/// Take the locks of a tab and judge a ref in it.
pub(crate) async fn hold_ref(
    ctx: &ToolContext,
    tab: &Tab,
    r: &str,
) -> Result<(TabHold, RefEntry), String> {
    let held = hold_tab(ctx, Some(tab.key)).await?;
    let snapshotter = snapshotter_for(ctx, Some(tab.number));
    let entry = snapshotter.ref_to_use(tab.browser.as_ref(), r).await?;
    Ok((held, entry))
}

/// Put text into a ref of a background tab from script, which [`hold_ref`] judged. `submit`
/// names who sends it: with an Enter key, or with its form where Enter is a new line.
pub(crate) async fn type_ref_in(
    ctx: &ToolContext,
    tab: &Tab,
    (held, entry): (TabHold, RefEntry),
    r: &str,
    text: &str,
    submit: Option<By>,
) -> Result<Typed, String> {
    let snapshotter = snapshotter_for(ctx, Some(tab.number));
    mark(ctx, tab, &snapshotter, r, MarkKind::Type, &entry).await;
    let browser = tab.browser.as_ref();
    snapshotter
        .act_on_ref(browser, r, RefAction::SetValue(text.to_owned()))
        .await?;
    let mut refused = None;
    if let Some(by) = submit {
        // Submitting immediately cancels a search field's debounced suggestions.
        if entry.role == "searchbox" && ctx.state::<crate::explore_share::ExploreShare>().active() {
            sleep_ms(350.0).await;
        }
        // Judged again: a page can show its send button once there is a text to send.
        let field = snapshotter.enter_field(browser, r).await?;
        refused = enter_refusal(&field, &entry.role, by);
        if refused.is_none() && field.line {
            both_halves(tab, &snapshotter, r, [RefAction::KeyDown, RefAction::Enter]).await?;
        } else if refused.is_none() {
            snapshotter
                .act_on_ref(browser, r, RefAction::Submit)
                .await?;
        }
    }
    Ok(Typed {
        what: described(&entry),
        before: held.done(),
        refused,
    })
}

/// Note where a scan worker acts on its own tab, for the scan view to mark. Only a
/// scan agent's tab: the user's agent or another client acting meanwhile is not
/// marked. The element's box costs one more call into the page.
async fn mark(
    ctx: &ToolContext,
    tab: &Tab,
    snapshotter: &Snapshotter,
    r: &str,
    kind: MarkKind,
    entry: &RefEntry,
) {
    let marks = ctx.state::<ActionMarks>();
    let measured_at = std::time::Instant::now();
    let watching = marks.watching(tab.number);
    let point = if watching {
        snapshotter
            .display_point_for_ref(tab.browser.as_ref(), r)
            .await
    } else if ctx
        .state::<crate::explore_share::ExploreShare>()
        .is_worker(tab.number)
    {
        snapshotter
            .marked_point_for_ref(tab.browser.as_ref(), r)
            .await
    } else {
        return;
    };
    if let Ok(point) = point
        && (!watching || marks.watching(tab.number))
    {
        marks.push(ActionMark {
            tab: tab.number,
            kind,
            point,
            at_ms: now_ms(),
            measured_at,
            scroll_delta_y: 0.,
            // A field's name cannot tell us whether its value is safe to show.
            label: if kind == MarkKind::Type {
                crate::action_marks::TYPE_MASK.to_owned()
            } else {
                described(entry)
            },
        });
    }
}

/// `AI click "Save"`: the action and the start of the element's name.
fn named(action: &str, entry: &RefEntry, max: usize) -> String {
    if entry.name.is_empty() {
        action.to_owned()
    } else {
        format!("{action} \"{}\"", utf16_prefix(&entry.name, max))
    }
}

fn short(selector: &str, max: usize) -> String {
    if utf16_len(selector) > max {
        format!("{}…", utf16_prefix(selector, max))
    } else {
        selector.to_owned()
    }
}

/// Longest wait for the frame that follows a scroll: only an element of a frame needs
/// it, since the engine finds the frame under a point in what was painted last.
const SCROLLED_FRAME: Duration = Duration::from_millis(100);

/// Longest wait for the first frame of a page that dropped a press.
const FIRST_FRAME: Duration = Duration::from_millis(500);

/// What a press the engine dropped twice says.
const DROPPED: &str = "The page dropped the press because it had not painted anything there yet. Nothing was pressed. Take a snapshot, then try again.";

/// What a double click says when the engine dropped one of its presses. The other one may
/// have done anything, so the gesture is not done again.
const HALF_PRESSED: &str = "Part of the gesture reached the page: it took one press of the double click and dropped the other. Take a snapshot to see what that did, then decide.";

/// What a dropped press says when its page is gone.
const ANOTHER_PAGE: &str = "The page went on to another one before the press. Nothing was pressed. Take a snapshot, then try again.";

/// The shared start of every pointer gesture: the cursor goes to the point, after a
/// thinking pause and along a path for [`Pointer::Human`], then the overlay flash.
/// Returns where the cursor is.
async fn approach(
    ctx: &ToolContext,
    held: &TabHold,
    point: RefPoint,
    element: &str,
    (action, label): (&str, &str),
    pointer: Pointer,
) -> Result<Point, String> {
    let human = human(ctx);
    let to = Point {
        x: point.x,
        y: point.y,
    };
    let at = match pointer {
        Pointer::Human => {
            human.thinking_pause().await;
            human.mouse_move(&ctx.browser, to.x, to.y).await?;
            to
        }
        Pointer::Direct => {
            if point.scrolled {
                let page = ctx.browser.as_ref();
                held.before.next_frame(page, SCROLLED_FRAME).await;
            }
            human.point_at(&ctx.browser, to).await?
        }
    };
    fire(
        &ctx.browser,
        format!(
            "(() => {{ const el = {element}; if (el && window.__reverAi) window.__reverAi.flashElement(el, {}, '{action}') }})()",
            js_str(label)
        ),
    );
    Ok(at)
}

/// A gesture with a button.
#[derive(Clone, Copy)]
enum Pressing<'a> {
    /// A click at the point the pointer is on.
    Click(Point, Mouse<'a>),
    Drag(Point, Point),
}

impl Pressing<'_> {
    /// How many times the button goes down.
    fn presses(&self) -> u64 {
        match self {
            Self::Click(_, mouse) => mouse.presses(),
            Self::Drag(..) => 1,
        }
    }
}

/// Do a gesture with a button and wait until the page handled it. A page that was just
/// opened may have painted nothing there yet and the engine drops the press then: the
/// gesture is done once more with the next frame, if that is still the same page's and
/// nothing of the gesture landed.
async fn press(
    ctx: &ToolContext,
    held: &TabHold,
    mut gesture: Pressing<'_>,
    pointer: Pointer,
) -> Result<(), String> {
    let human = human(ctx);
    let page = ctx.browser.as_ref();
    let first = held.before.state();
    let mut lost = first.map_or(0, |state| state.input_lost);
    for _ in 0..2 {
        match gesture {
            Pressing::Click(at, mouse) => {
                human
                    .press_release(&ctx.browser, at.x, at.y, mouse, pointer)
                    .await?;
            }
            Pressing::Drag(from, to) => human.drag(&ctx.browser, from, to, pointer).await?,
        }
        let now = held.before.lost_input(page).await;
        human.press_handled();
        if now <= lost {
            return Ok(());
        }
        if now - lost < gesture.presses() {
            return Err(HALF_PRESSED.to_owned());
        }
        lost = now;
        held.before.next_frame(page, FIRST_FRAME).await;
        let another = held
            .before
            .look(page)
            .is_some_and(|now| now.pending || first.is_some_and(|first| now.shown != first.shown));
        if another {
            return Err(ANOTHER_PAGE.to_owned());
        }
        // The page dropped the move to the point as well.
        if let (Pressing::Click(at, _), Pointer::Direct) = (&mut gesture, pointer) {
            *at = human.point_at(&ctx.browser, *at).await?;
        }
    }
    Err(DROPPED.to_owned())
}

/// Leave the pointer on a point it was just moved to. A page that had painted nothing
/// there yet did not see the move: it gets another one with the next frame.
async fn rest(ctx: &ToolContext, held: &TabHold, at: Point) -> Result<(), String> {
    let page = ctx.browser.as_ref();
    held.before.lost_input(page).await;
    let lost = |state: &LoadState| state.moves_lost;
    if held.before.look(page).as_ref().map(lost) > held.before.state().map(lost) {
        held.before.next_frame(page, FIRST_FRAME).await;
        human(ctx).point_at(&ctx.browser, at).await?;
    }
    Ok(())
}

pub(crate) async fn click_ref(
    ctx: &ToolContext,
    r: &str,
    pointer: Pointer,
) -> Result<Before, String> {
    click_ref_with(ctx, r, Mouse::default(), pointer).await
}

/// Click a ref, with the right or middle button or twice when `mouse` says so.
pub(crate) async fn click_ref_with(
    ctx: &ToolContext,
    r: &str,
    mouse: Mouse<'_>,
    pointer: Pointer,
) -> Result<Before, String> {
    let held = hold_tab(ctx, None).await?;
    let entry = entry(ctx, r).await?;
    let label = if mouse == Mouse::default() {
        named("AI click", &entry, 32)
    } else if mouse.click_count == Some(2.0) {
        named("AI double-click", &entry, 28)
    } else {
        let action = format!("AI {}-click", mouse.button.unwrap_or("left"));
        named(&action, &entry, 28)
    };
    let point = snapshotter(ctx)
        .point_for_ref(ctx.browser.as_ref(), r)
        .await?;
    let shown = ("click", label.as_str());
    let at = approach(ctx, &held, point, &ref_element(r), shown, pointer).await?;
    press(ctx, &held, Pressing::Click(at, mouse), pointer).await?;
    Ok(held.done())
}

/// Same sequence as a click WITHOUT the press/release — the cursor just arrives
/// and stays, so :hover styles / mouseover-driven menus stay open.
pub(crate) async fn hover_ref(
    ctx: &ToolContext,
    r: &str,
    pointer: Pointer,
) -> Result<Before, String> {
    let held = hold_tab(ctx, None).await?;
    let label = named("AI hover", &entry(ctx, r).await?, 32);
    let point = snapshotter(ctx)
        .point_for_ref(ctx.browser.as_ref(), r)
        .await?;
    let shown = ("hover", label.as_str());
    let at = approach(ctx, &held, point, &ref_element(r), shown, pointer).await?;
    rest(ctx, &held, at).await?;
    Ok(held.done())
}

/// The same sequence as a click, then focus + type (+ optional Enter).
pub(crate) async fn type_ref(
    ctx: &ToolContext,
    r: &str,
    text: &str,
    submit: bool,
    pointer: Pointer,
) -> Result<Before, String> {
    outside_typing_limit(text)?;
    let held = hold_tab(ctx, None).await?;
    let label = named("AI type →", &entry(ctx, r).await?, 24);
    let snapshotter = snapshotter(ctx);
    let point = snapshotter
        .point_to_type_into(ctx.browser.as_ref(), r)
        .await?;
    let shown = ("type", label.as_str());
    let at = approach(ctx, &held, point, &ref_element(r), shown, pointer).await?;
    press(ctx, &held, Pressing::Click(at, Mouse::default()), pointer).await?;
    // Focus the target element. Required so the key events land in it.
    snapshotter
        .act_on_ref(ctx.browser.as_ref(), r, RefAction::FocusToType)
        .await?;
    refuse_secret_focus_in(ctx.browser.as_ref(), held.key).await?;
    human(ctx)
        .type_text(&ctx.browser, text, submit, held.key)
        .await?;
    Ok(held.done())
}

pub(crate) async fn hover_selector(
    ctx: &ToolContext,
    selector: &str,
    pointer: Pointer,
) -> Result<Before, String> {
    if let Some(r) = named_ref(selector) {
        return hover_ref(ctx, r, pointer).await;
    }
    let held = hold_tab(ctx, None).await?;
    let point = point_for_selector(ctx.browser.as_ref(), selector).await?;
    let label = format!("AI hover \"{}\"", short(selector, 32));
    let shown = ("hover", label.as_str());
    let at = approach(ctx, &held, point, SELECTOR_ELEMENT, shown, pointer).await?;
    rest(ctx, &held, at).await?;
    Ok(held.done())
}

pub(crate) async fn click_selector(
    ctx: &ToolContext,
    selector: &str,
    pointer: Pointer,
) -> Result<Before, String> {
    if let Some(r) = named_ref(selector) {
        return click_ref(ctx, r, pointer).await;
    }
    let held = hold_tab(ctx, None).await?;
    let point = point_for_selector(ctx.browser.as_ref(), selector).await?;
    let label = format!("AI click \"{}\"", short(selector, 32));
    let shown = ("click", label.as_str());
    let at = approach(ctx, &held, point, SELECTOR_ELEMENT, shown, pointer).await?;
    press(ctx, &held, Pressing::Click(at, Mouse::default()), pointer).await?;
    Ok(held.done())
}

/// Refuse an outside agent's keys when the element that would receive them is a
/// password, one-time code or card field. Checked on the focused element, after
/// focusing, since a click on a wrapper or a label lands in the field inside it.
/// A check that fails refuses too.
pub(crate) async fn refuse_secret_focus(browser: &dyn Browser) -> Result<(), String> {
    refuse_secret_focus_in(browser, None).await
}

/// [`refuse_secret_focus`] in the tab a gesture resolved: refused too when the
/// selected tab is no longer that one.
pub(crate) async fn refuse_secret_focus_in(
    browser: &dyn Browser,
    tab: Option<TabKey>,
) -> Result<(), String> {
    if !is_external() {
        return Ok(());
    }
    still_selected(browser, tab).await?;
    secret_verdict(focus_secret(browser).await)
}

fn secret_verdict(found: Result<Option<SecretField>, String>) -> Result<(), String> {
    match found {
        Ok(None) => Ok(()),
        Ok(Some(field)) => Err(field.refusal().to_owned()),
        Err(error) => Err(format!(
            "Refused: Rever could not check the field that has focus ({error})."
        )),
    }
}

pub(crate) async fn type_selector(
    ctx: &ToolContext,
    selector: &str,
    text: &str,
    submit: bool,
    pointer: Pointer,
) -> Result<Before, String> {
    if let Some(r) = named_ref(selector) {
        return type_ref(ctx, r, text, submit, pointer).await;
    }
    outside_typing_limit(text)?;
    let held = hold_tab(ctx, None).await?;
    let point = point_to_type_into(ctx.browser.as_ref(), selector).await?;
    let label = format!("AI type → \"{}\"", short(selector, 24));
    let shown = ("type", label.as_str());
    let at = approach(ctx, &held, point, SELECTOR_ELEMENT, shown, pointer).await?;
    press(ctx, &held, Pressing::Click(at, Mouse::default()), pointer).await?;
    // Found again by the page script, not by `picked`, which the page or another
    // call could have changed since the point was measured. An outside agent's
    // focus and secret check go in one call.
    let browser = ctx.browser.as_ref();
    if is_external() {
        still_selected(browser, held.key).await?;
        secret_verdict(focus_selector_secret(browser, selector).await)?;
    } else {
        focus_selector(browser, selector).await?;
    }
    human(ctx)
        .type_text(&ctx.browser, text, submit, held.key)
        .await?;
    Ok(held.done())
}

/// Press, move and release inside one element — a canvas stroke, a signature
/// pad, a colour picker. `drag_ref` goes between two elements and cannot express
/// a gesture that starts and ends on the same surface.
///
/// Offsets are fractions of the element's box, so they survive a resize.
pub(crate) async fn draw_on_ref(
    ctx: &ToolContext,
    r: &str,
    from: Point,
    to: Point,
    pointer: Pointer,
) -> Result<Before, String> {
    let held = hold_tab(ctx, None).await?;
    entry(ctx, r).await?;
    let bounds = snapshotter(ctx)
        .marked_point_for_ref(ctx.browser.as_ref(), r)
        .await?;
    // `Math.min(1, Math.max(0, f))`; a NaN fraction stays NaN there as here.
    let pt = |f: Point| Point {
        x: bounds.left + bounds.width * f.x.clamp(0.0, 1.0),
        y: bounds.top + bounds.height * f.y.clamp(0.0, 1.0),
    };
    drag(ctx, &held, bounds.scrolled, pt(from), pt(to), pointer).await?;
    Ok(held.done())
}

/// Drag with the button held, once the pointer may start.
async fn drag(
    ctx: &ToolContext,
    held: &TabHold,
    scrolled: bool,
    from: Point,
    to: Point,
    pointer: Pointer,
) -> Result<(), String> {
    if pointer == Pointer::Human {
        human(ctx).thinking_pause().await;
    } else if scrolled {
        let page = ctx.browser.as_ref();
        held.before.next_frame(page, SCROLLED_FRAME).await;
    }
    press(ctx, held, Pressing::Drag(from, to), pointer).await
}

/// A cheap fingerprint of the drop target, used to tell whether a drag that
/// dispatched cleanly actually changed anything. A gesture no library listened
/// to leaves this identical.
async fn drop_signature(ctx: &ToolContext, r: &str) -> Result<Value, String> {
    let expression = format!(
        "(() => {{ const el = {}; return el ? el.className + \"|\" + el.childElementCount + \"|\" + (Reflect.get(Object.getPrototypeOf(el), \"textContent\", el) || \"\").slice(0, 200) : null }})()",
        ref_element(r)
    );
    ctx.browser.evaluate(&expression).await
}

/// Dispatch a full HTML5 drag sequence with a shared DataTransfer.
///
/// Last resort, and deliberately explicit about it: the handlers run and the
/// DataTransfer carries whatever dragstart put in it, but the events are not
/// trusted input, so a page that checks isTrusted will not be fooled.
async fn synthesise_drag(ctx: &ToolContext, from_ref: &str, to_ref: &str) -> Result<(), String> {
    let expression = format!(
        "(() => {{
  const from = {};
  const drop = {};
  if (!from || !drop) return 'gone';
  const dt = new DataTransfer();
  const at = (el) => {{
    const r = el.getBoundingClientRect();
    return {{ clientX: r.left + r.width / 2, clientY: r.top + r.height / 2 }};
  }};
  const fire = (el, type, pos) => {{
    const ev = new DragEvent(type, {{ bubbles: true, cancelable: true, dataTransfer: dt, ...pos }});
    el.dispatchEvent(ev);
    return ev;
  }};
  fire(from, 'dragstart', at(from));
  fire(drop, 'dragenter', at(drop));
  fire(drop, 'dragover', at(drop));
  fire(drop, 'drop', at(drop));
  fire(from, 'dragend', at(drop));
  return 'ok';
}})()",
        ref_element(from_ref),
        ref_element(to_ref)
    );
    if ctx.browser.evaluate(&expression).await? == "gone" {
        return Err(
            "a dragged ref is no longer on the page — call browser_snapshot again".to_owned(),
        );
    }
    Ok(())
}

/// Drag one ref onto another. Returns which mechanism actually ran, because
/// the two reach different libraries and a drag that changed nothing is
/// otherwise indistinguishable from one that worked.
pub(crate) async fn drag_ref(
    ctx: &ToolContext,
    from_ref: &str,
    to_ref: &str,
    pointer: Pointer,
) -> Result<(&'static str, Before), String> {
    let held = hold_tab(ctx, None).await?;
    for r in [from_ref, to_ref] {
        entry(ctx, r).await?;
    }
    let snapshotter = snapshotter(ctx);
    let mut scrolled = false;
    let mut point = async |r: &str| -> Result<Point, String> {
        let point = snapshotter.point_for_ref(ctx.browser.as_ref(), r).await?;
        scrolled |= point.scrolled;
        Ok(Point {
            x: point.x,
            y: point.y,
        })
    };
    // Two passes. The first may scroll either element into view, which moves the
    // other one — measuring source then target once gives a source coordinate
    // that the target's scroll has already invalidated. By the second pass both
    // are on screen, so neither scrolls and the pair is consistent.
    point(from_ref).await?;
    point(to_ref).await?;
    let from = point(from_ref).await?;
    let to = point(to_ref).await?;
    // Try the browser's own drag machinery first: a draggable element takes over
    // on mousedown and mouse events after that are invisible to the page. Fall
    // back to the held-button gesture, which is what pointer-based sortables
    // (dnd-kit, SortableJS in pointer mode) listen for.
    if human(ctx).native_drag(&ctx.browser, from, to).await? {
        return Ok(("native", held.done()));
    }

    // What follows reads the page itself, which does not see into a frame of another origin.
    if [from_ref, to_ref]
        .iter()
        .any(|r| snapshotter.in_other_origin_frame(r))
    {
        drag(ctx, &held, scrolled, from, to, pointer).await?;
        return Ok(("pointer", held.done()));
    }

    let before = drop_signature(ctx, to_ref).await?;
    match drag(ctx, &held, scrolled, from, to, pointer).await {
        // The middle of a wide element is outside the window, where no press lands.
        Err(text) if text == DROPPED => {}
        dragged => {
            dragged?;
            if drop_signature(ctx, to_ref).await? != before {
                return Ok(("pointer", held.done()));
            }
        }
    }

    // Neither real-input path reached the page. That happens with HTML5
    // draggable elements, where the browser takes the gesture over on mousedown
    // and the mouse events that follow are invisible to the document. Synthesise
    // the drag events as a last resort — the DataTransfer is real and the
    // handlers run, but the events carry isTrusted=false, so the caller is told
    // which path ran rather than being left to assume the drag was genuine.
    synthesise_drag(ctx, from_ref, to_ref).await?;
    Ok(("synthetic", held.done()))
}

/// What became of the files of an upload a picker took.
pub(crate) struct Attached {
    pub(crate) count: usize,
    /// A file input of the page holds them. Without it the page took them and keeps
    /// them in none: it read or sent them at once, or the input is not in the document.
    pub(crate) held: bool,
    pub(crate) before: Before,
}

/// Attach files to a file input.
///
/// A file input cannot be typed into — the browser owns its value, and clicking
/// it opens a native picker no tool can answer. The TypeScript set the files
/// with `DOM.setFileInputFiles`; here the files are handed to the engine, which
/// gives them to the picker the click on the ref opens. Only a picker of one tab gets
/// them: the one of `target` (tab number and origin, and then only from a document of
/// that origin), or else the selected tab.
pub(crate) async fn upload_to_ref(
    ctx: &ToolContext,
    r: &str,
    paths: &[&str],
    target: Option<(u32, String)>,
) -> Result<Attached, String> {
    entry(ctx, r).await?;
    let missing: Vec<&str> = paths
        .iter()
        .copied()
        .filter(|path| !is_on_a_drive(Path::new(path)) || !Path::new(path).exists())
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "file(s) not found: {} — pass absolute paths",
            missing.join(", ")
        ));
    }
    let (tab, origin) = match target {
        Some((tab, origin)) => (tab, Some(origin)),
        None => {
            let tabs = ctx.browser.tabs().await?;
            let selected = tabs.iter().find(|tab| tab.active);
            (selected.ok_or("no tab is selected")?.number, None)
        }
    };
    // The page of that tab, also when another one is selected while the picker is awaited.
    let own = ctx.browser.for_tab_number(tab);
    let own = own.as_ref().unwrap_or(&ctx.browser);
    let target = (tab, origin);
    /// Tells the files of one upload from those of another at the same time.
    static UPLOAD: AtomicU64 = AtomicU64::new(1);
    let upload = UPLOAD.fetch_add(1, Ordering::Relaxed);
    let owned = paths.iter().map(|path| (*path).to_owned()).collect();
    ctx.browser
        .arm_file_paths(upload, owned, target.clone())
        .await?;
    // Files no picker asked for must not reach a later, unrelated one: taken back
    // on every way out, and by the guard when the call is dropped half way.
    let mut disarm = Disarm(Some(ctx.browser.clone()), upload, target.clone());
    let attached = pick_files(ctx, own.as_ref(), r, paths).await;
    disarm.0 = None;
    // Only the app knows whether a picker took the files: a page can open one from an
    // input that is in no document, or empty its input as soon as it read them.
    let taken = ctx.browser.arm_file_paths(upload, Vec::new(), target).await;
    let (before, inputs) = attached?;
    match taken {
        Ok(true) => {}
        // An input that got the files says enough by itself: the app does not answer
        // when the user took the tab over since.
        _ if inputs == Inputs::GotFiles => {}
        Err(error) => return Err(error),
        Ok(false) => {
            return Err(
                "no file picker took the files — pass the ref of the file input or of the button that opens it"
                    .to_owned(),
            );
        }
    }
    Ok(Attached {
        count: paths.len(),
        held: inputs != Inputs::WithoutFiles,
        before,
    })
}

/// Takes back armed files when an upload call ends before it could.
struct Disarm(Option<Arc<dyn Browser>>, u64, (u32, Option<String>));

impl Drop for Disarm {
    fn drop(&mut self) {
        if let (Some(browser), Ok(runtime)) = (self.0.take(), tokio::runtime::Handle::try_current())
        {
            let (upload, target) = (self.1, self.2.clone());
            runtime.spawn(async move {
                let _ = browser.arm_file_paths(upload, Vec::new(), target).await;
            });
        }
    }
}

/// What the file inputs of a page say after a click on an upload control.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Inputs {
    /// One holds the files, and they were not there before the click.
    GotFiles,
    /// One holds files of these names, as before the click.
    HoldThem,
    WithoutFiles,
}

/// Click the ref. The page before that, and what the file inputs of `own`, the tab the
/// files are for, hold now.
async fn pick_files(
    ctx: &ToolContext,
    own: &dyn Browser,
    r: &str,
    paths: &[&str],
) -> Result<(Before, Inputs), String> {
    // The document's file inputs, and the ref itself: it can sit in a frame or a shadow
    // root, where a query of the document does not reach.
    let held = format!(
        "JSON.stringify([...document.querySelectorAll('input[type=file]'), {}].filter((i) => i && i.files).map((i) => [...i.files].map((f) => [f.name, f.size, f.lastModified])))",
        ref_element(r)
    );
    let before = own.evaluate(&held).await?;
    // The input itself is often hidden behind a styled button: when it cannot be
    // pointed at, it is clicked from script instead.
    let page = match click_ref(ctx, r, Pointer::Direct).await {
        Ok(page) => page,
        Err(_) => {
            // The script below takes the ref as it is: an error here when it is no ref of
            // this page.
            let refs = snapshotter(ctx);
            refs.act_on_ref(own, r, RefAction::Secret).await?;
            let page = Before::now(ctx.browser.as_ref(), None).await;
            own.evaluate(&format!(
                "(() => {{ const el = {}; if (!el) return false; el.click(); return true; }})()",
                ref_element(r)
            ))
            .await?;
            page
        }
    };
    let names: Vec<String> = paths
        .iter()
        .filter_map(|path| Path::new(path).file_name()?.to_str())
        .map(|name| format!("[{},", js_str(name)))
        .collect();
    let shows = |now: &Value| {
        now.as_str()
            .is_some_and(|now| names.iter().any(|name| now.contains(name)))
    };
    let mut inputs = Inputs::WithoutFiles;
    // The picker is answered on the engine's next turns. An input that held these files
    // before gets the whole time.
    for _ in 0..20 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        // An error is a page on its way to the next one: an upload can lead there.
        let now = own.evaluate(&held).await.unwrap_or_default();
        inputs = match shows(&now) {
            true if now != before => return Ok((page, Inputs::GotFiles)),
            true => Inputs::HoldThem,
            false => Inputs::WithoutFiles,
        };
    }
    Ok((page, inputs))
}

/// The page's address, or nothing when it cannot be read.
pub(crate) async fn page_url_in(browser: &dyn Browser) -> String {
    match browser.evaluate("location.href").await {
        Ok(Value::String(url)) => url,
        _ => String::new(),
    }
}

/// Move back or forward in the tab's own history.
///
/// Navigating to the previous URL is not the same thing: it pushes a new entry,
/// so the page sees a fresh load rather than a restore, and anything that keys
/// off history length or popstate behaves differently.
///
/// The TypeScript read the entry list (`Page.getNavigationHistory`) to refuse a
/// move past either end and to name the destination. A page only knows how long
/// its history is, not where in it it stands, so the one case refused here is a
/// history of a single entry; the caller reads the address once the move settled.
///
/// Through a tab's own handle a background tab moves without being selected.
pub(crate) async fn navigate_history_in(
    browser: &dyn Browser,
    direction: &str,
) -> Result<(), String> {
    let length = browser.evaluate("history.length").await.ok();
    if length.and_then(|length| length.as_f64()) == Some(1.0) {
        return Err(format!("nothing to go {direction} to — at entry 1 of 1"));
    }
    match direction {
        "back" => browser.back().await,
        _ => browser.forward().await,
    }
}

/// Scroll the window of a background tab from script, to `absolute_y` or by
/// `delta_y`. A wheel would be dropped there: Servo hit tests only the webviews it
/// paints. Returns the page's `scrollY` afterwards.
pub(crate) async fn scroll_in(
    ctx: &ToolContext,
    tab: &Tab,
    delta_y: f64,
    absolute_y: Option<f64>,
) -> Result<f64, String> {
    let _held = hold_tab(ctx, Some(tab.key)).await?;
    let call = match absolute_y {
        Some(y) => format!("scrollTo(0, {y})"),
        None => format!("scrollBy(0, {delta_y})"),
    };
    let after = tab
        .browser
        .evaluate(&format!("(window.{call}, window.scrollY)"))
        .await?;
    after
        .as_f64()
        .ok_or_else(|| "the page did not report its scroll position".to_owned())
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Settle {
    pub idle_ms: u64,
    pub timeout_ms: u64,
    pub min_wait_ms: u64,
    /// How old a request may be that is waited for.
    pub lookback_ms: u64,
}

impl Default for Settle {
    fn default() -> Self {
        Self {
            idle_ms: 500,
            timeout_ms: 1500,
            min_wait_ms: 250,
            lookback_ms: IN_FLIGHT_LOOKBACK_MS,
        }
    }
}

/// A request older than this that never finished is a stream left open, not
/// something the page is still loading.
const IN_FLIGHT_LOOKBACK_MS: u64 = 10_000;

/// Wait until the tab's network has been quiet for `idle_ms` or `timeout_ms`
/// elapses. Cheap alternative to Playwright's waitForLoadState.
///
/// The TypeScript counted in-flight requests from debugger events. Here the
/// count is read off the traffic store: a recent request without a completion
/// time is still in flight. With `tab_id` only the requests of the tab with this
/// webview id count.
pub(crate) async fn wait_for_settle_in(ctx: &ToolContext, opts: Settle, tab_id: Option<u64>) {
    let filter = ListFilter {
        tab_id,
        since: Some(now_ms().saturating_sub(opts.lookback_ms)),
        limit: Some(500),
        ..ListFilter::default()
    };
    sleep_ms(opts.min_wait_ms as f64).await;
    let in_flight = || {
        let traffic = lock(&ctx.traffic);
        let recent = traffic.list(&filter);
        recent.iter().any(|request| request.completed_at.is_none())
    };
    let start = Instant::now();
    let mut quiet_since = (!in_flight()).then(Instant::now);
    while start.elapsed() < Duration::from_millis(opts.timeout_ms) {
        if in_flight() {
            quiet_since = None;
        } else {
            let quiet = *quiet_since.get_or_insert_with(Instant::now);
            if quiet.elapsed() >= Duration::from_millis(opts.idle_ms) {
                return;
            }
        }
        sleep_ms(60.0).await;
    }
}

#[cfg(test)]
mod tests {
    use rever_core::traffic::RequestPatch;
    use rever_snapshot::snapshot::SnapshotOptions;
    use rever_tools_api::tool::{Input, TabInfo, Tool};
    use serde_json::json;

    use rever_tools_api::tool::unsupported;

    use rever_tools_api::caller::{
        AgentId, add_scan_session, as_external, as_external_agent, as_own_agent, as_saved_steps,
    };

    use super::*;
    use crate::browser::{
        BrowserClick, BrowserClickModified, BrowserClickSelector, BrowserDrag, BrowserDraw,
        BrowserFileUpload, BrowserHover, BrowserHoverSelector, BrowserPaste, BrowserPressKey,
        BrowserSelectOption, BrowserSnapshot, BrowserType, BrowserTypeSelector, OUTDATED,
    };
    use crate::explore_share::ExploreShare;
    use crate::insert_text::BrowserInsertText;
    use crate::test_support::{FakeBrowser, call, context, one_button, settle_overlay};

    /// Take the snapshot that hands the button `r1`, and forget the calls it made.
    async fn snapshot(browser: &FakeBrowser, ctx: &ToolContext) {
        snapshotter(ctx)
            .take_snapshot(ctx.browser.as_ref(), SnapshotOptions::default())
            .await
            .unwrap();
        browser.calls.lock().unwrap().clear();
    }

    /// Whether the gesture went well, without the page it started from.
    fn ended<T>(result: Result<T, String>) -> Result<(), String> {
        result.map(|_| ())
    }

    fn presses(inputs: &[Input]) -> Vec<Input> {
        inputs
            .iter()
            .filter(|input| !matches!(input, Input::MouseMove { .. }))
            .cloned()
            .collect()
    }

    const POINT_R1: &str = "script:(\"act\", {\"ref\":\"r1\",\"action\":\"point\",\"value\":null})";

    #[tokio::test(start_paused = true)]
    async fn click_moves_cursor_to_element_then_presses_its_center() {
        let (browser, ctx) = context(FakeBrowser::new());
        snapshot(&browser, &ctx).await;

        click_ref(&ctx, "r1", Pointer::Direct).await.unwrap();

        assert_eq!(browser.calls(), [POINT_R1]);
        let inputs = browser.inputs();
        assert!(matches!(inputs[0], Input::MouseMove { .. }));
        assert_eq!(
            presses(&inputs),
            [
                Input::MouseDown { x: 100.0, y: 50.0 },
                Input::MouseUp { x: 100.0, y: 50.0 }
            ]
        );
        settle_overlay().await;
        assert!(browser.overlay().contains(
            &"(() => { const el = (window.__reverSnapshot && window.__reverSnapshot.refs.get(\"r1\")); if (el && window.__reverAi) window.__reverAi.flashElement(el, \"AI click \\\"Save\\\"\", 'click') })()".to_owned()
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn rejects_unknown_ref_without_touching_page() {
        let (browser, ctx) = context(FakeBrowser::new());
        let unknown = Err("unknown ref \"r9\" — call browser_snapshot first".to_owned());
        assert_eq!(ended(click_ref(&ctx, "r9", Pointer::Direct).await), unknown);
        assert_eq!(ended(hover_ref(&ctx, "r9", Pointer::Direct).await), unknown);
        assert_eq!(
            ended(type_ref(&ctx, "r9", "x", false, Pointer::Direct).await),
            unknown
        );
        assert_eq!(
            ended(click_ref_with(&ctx, "r9", Mouse::default(), Pointer::Direct).await),
            unknown
        );
        assert!(browser.calls().is_empty() && browser.inputs().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn ref_gone_from_page_returns_page_reported_error() {
        let gone = "ref \"r1\" is no longer on the page — call browser_snapshot again";
        let (browser, ctx) = context(FakeBrowser::new().with_actions([json!({ "error": gone })]));
        snapshot(&browser, &ctx).await;
        assert_eq!(
            ended(click_ref(&ctx, "r1", Pointer::Direct).await),
            Err(gone.to_owned())
        );
        assert!(browser.inputs().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn hover_moves_cursor_without_pressing() {
        let (browser, ctx) = context(FakeBrowser::new());
        snapshot(&browser, &ctx).await;
        hover_ref(&ctx, "r1", Pointer::Direct).await.unwrap();
        let inputs = browser.inputs();
        assert!(!inputs.is_empty() && presses(&inputs).is_empty());
        settle_overlay().await;
        assert!(
            browser
                .overlay()
                .iter()
                .any(|call| call.contains("\"AI hover \\\"Save\\\"\", 'hover'"))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn typing_clicks_and_focuses_then_types_chars() {
        let (browser, ctx) = context(FakeBrowser::new());
        snapshot(&browser, &ctx).await;
        type_ref(&ctx, "r1", "hi", true, Pointer::Direct)
            .await
            .unwrap();
        assert_eq!(
            browser.calls(),
            [
                "script:(\"act\", {\"ref\":\"r1\",\"action\":\"point\",\"value\":\"text\"})",
                "script:(\"act\", {\"ref\":\"r1\",\"action\":\"focus\",\"value\":true})"
            ]
        );
        assert_eq!(
            presses(&browser.inputs()),
            [
                Input::MouseDown { x: 100.0, y: 50.0 },
                Input::MouseUp { x: 100.0, y: 50.0 },
                Input::Text {
                    text: "h".to_owned()
                },
                Input::Text {
                    text: "i".to_owned()
                },
                Input::Key {
                    key: "Enter".to_owned()
                },
            ]
        );
        settle_overlay().await;
        assert!(
            browser
                .overlay()
                .iter()
                .any(|call| call.contains("\"AI type → \\\"Save\\\"\", 'type'"))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn other_button_click_presses_and_releases_that_button() {
        let (browser, ctx) = context(FakeBrowser::new());
        snapshot(&browser, &ctx).await;
        let right = Mouse {
            button: Some("right"),
            click_count: None,
        };
        click_ref_with(&ctx, "r1", right, Pointer::Direct)
            .await
            .unwrap();
        let sent: Vec<Input> = browser
            .inputs()
            .into_iter()
            .filter(|input| matches!(input, Input::MouseButton { .. }))
            .collect();
        assert!(
            matches!(
                sent[..],
                [
                    Input::MouseButton {
                        down: true,
                        button: 2,
                        ..
                    },
                    Input::MouseButton {
                        down: false,
                        button: 2,
                        ..
                    }
                ]
            ),
            "{sent:?}"
        );
        browser.inputs.lock().unwrap().clear();

        // The default button and count is the plain click.
        click_ref_with(&ctx, "r1", Mouse::default(), Pointer::Direct)
            .await
            .unwrap();
        assert_eq!(presses(&browser.inputs()).len(), 2);
        settle_overlay().await;
        assert!(
            browser
                .overlay()
                .iter()
                .any(|call| call.contains("\"AI click \\\"Save\\\"\", 'click'"))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn clicks_by_selector_in_same_order_and_shortens_long_selector_label() {
        let (browser, ctx) = context(FakeBrowser::new());
        let selector = "div.results > ul.list > li.item:nth-child(3) > a";
        click_selector(&ctx, selector, Pointer::Direct)
            .await
            .unwrap();
        assert_eq!(
            browser.calls(),
            [format!(
                "script:(\"act\", {{\"selector\":\"{selector}\",\"action\":\"point\",\"value\":null}})"
            )]
        );
        assert_eq!(presses(&browser.inputs()).len(), 2);
        settle_overlay().await;
        assert!(browser.overlay().iter().any(|call| {
            call.contains("\"AI click \\\"div.results > ul.list > li.item:…\\\"\", 'click'")
        }));

        let (browser, ctx) = context(FakeBrowser::new());
        hover_selector(&ctx, "#q", Pointer::Direct).await.unwrap();
        assert!(presses(&browser.inputs()).is_empty());
        settle_overlay().await;
        assert!(
            browser
                .overlay()
                .iter()
                .any(|call| call.contains("\"AI hover \\\"#q\\\"\", 'hover'"))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn selector_without_match_returns_page_error() {
        let (browser, ctx) = context(
            FakeBrowser::new()
                .with_actions([json!({ "error": "no element matches selector: #x" })]),
        );
        assert_eq!(
            ended(click_selector(&ctx, "#x", Pointer::Direct).await),
            Err("no element matches selector: #x".to_owned())
        );
        assert!(browser.inputs().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn selector_typing_focuses_element_then_types() {
        let (browser, ctx) = context(FakeBrowser::new());
        type_selector(&ctx, "#q", "a", false, Pointer::Direct)
            .await
            .unwrap();
        assert_eq!(browser.calls()[1], focus_call("#q"));
        assert_eq!(
            presses(&browser.inputs()).last(),
            Some(&Input::Text {
                text: "a".to_owned()
            })
        );
    }

    /// Every form of the selector grammar but a ref. Bare CSS last: it is the old form.
    const SELECTOR_FORMS: [&str; 5] = [
        "text=Save",
        "role=button[name=\"Save\"]",
        "xpath=//button[@id='q']",
        "css=#q",
        "#q",
    ];

    /// The page script call that resolves `selector`: it is only inside the JSON argument.
    fn point_call(selector: &str) -> String {
        format!(
            "script:(\"act\", {{\"selector\":{},\"action\":\"point\",\"value\":null}})",
            serde_json::to_string(selector).unwrap()
        )
    }

    /// The point a typing gesture asks for: a cover inside the field is fine there.
    fn type_point_call(selector: &str) -> String {
        point_call(selector).replace(",\"action\"", ",\"cover\":\"layer\",\"action\"")
    }

    /// The focus step: the page script finds the selector again.
    fn focus_call(selector: &str) -> String {
        point_call(selector).replace("\"point\",\"value\":null", "\"focus\",\"value\":true")
    }

    const FOCUS_SECRET: &str = "script:(\"act\", {\"action\":\"focusSecret\"})";

    /// A selector that is a ref is used as one: with its snapshot, which a selector has not.
    #[tokio::test(start_paused = true)]
    async fn a_selector_that_names_a_ref_goes_the_way_of_the_ref() {
        for selector in ["\u{feff}r1", "r1", "@r1", " r1 "] {
            let (browser, ctx) = context(FakeBrowser::new());
            let click = async || ended(click_selector(&ctx, selector, Pointer::Direct).await);
            let hover = async || ended(hover_selector(&ctx, selector, Pointer::Direct).await);
            let typed =
                async || ended(type_selector(&ctx, selector, "a", false, Pointer::Direct).await);
            for said in [click().await, hover().await, typed().await] {
                assert!(
                    said.unwrap_err().contains("call browser_snapshot"),
                    "{selector}"
                );
            }
            assert!(browser.calls().is_empty() && browser.inputs().is_empty());

            snapshot(&browser, &ctx).await;
            for said in [click().await, hover().await, typed().await] {
                assert_eq!(said, Ok(()), "{selector}");
            }
            assert_eq!(browser.calls()[..2], [POINT_R1; 2], "{selector}");
        }
        for selector in ["r", "@", "r1a", "#r1", "f1r1", "tr"] {
            assert_eq!(named_ref(selector), None, "{selector}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn every_selector_form_clicks_and_flashes_the_element_it_named() {
        for selector in SELECTOR_FORMS {
            let (browser, ctx) = context(FakeBrowser::new());
            click_selector(&ctx, selector, Pointer::Direct)
                .await
                .unwrap();
            assert_eq!(browser.calls(), [point_call(selector)], "{selector}");
            assert_eq!(presses(&browser.inputs()).len(), 2, "{selector}");
            settle_overlay().await;
            let flash = format!(
                "(() => {{ const el = {SELECTOR_ELEMENT}; if (el && window.__reverAi) window.__reverAi.flashElement(el, {}, 'click') }})()",
                js_str(&format!("AI click \"{selector}\""))
            );
            assert!(browser.overlay().contains(&flash), "{selector}");
            assert!(
                !browser
                    .overlay()
                    .iter()
                    .any(|call| call.contains("querySelector")),
                "{selector}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn every_selector_form_types_into_the_element_it_named() {
        for selector in SELECTOR_FORMS {
            let (browser, ctx) = context(FakeBrowser::new());
            as_external(type_selector(&ctx, selector, "hi", false, Pointer::Direct))
                .await
                .unwrap();
            // Focused and checked in one call, then checked again before each later key.
            assert_eq!(
                browser.calls(),
                [
                    type_point_call(selector),
                    point_call(selector).replace("\"point\",\"value\":null", "\"focusSecret\""),
                    FOCUS_SECRET.to_owned()
                ],
                "{selector}"
            );
            assert_eq!(
                presses(&browser.inputs())[2..],
                [
                    Input::Text {
                        text: "h".to_owned()
                    },
                    Input::Text {
                        text: "i".to_owned()
                    }
                ],
                "{selector}"
            );
            settle_overlay().await;
            assert!(
                browser
                    .overlay()
                    .iter()
                    .any(|call| call.contains("s.picked = null") && call.contains("'type'")),
                "{selector}"
            );
        }
    }

    /// A selector of any form can land on a secret field, also through a label or
    /// a wrapper: the field that ends up with the focus is what an outside agent's
    /// keys are refused for.
    #[tokio::test(start_paused = true)]
    async fn every_selector_form_is_refused_on_a_secret_field() {
        let point = json!({ "ok": { "x": 100, "y": 50, "left": 80, "top": 40, "width": 40, "height": 20 } });
        for (kind, field) in [
            ("password", SecretField::Password),
            ("otp", SecretField::OneTimeCode),
            ("card", SecretField::Card),
        ] {
            for selector in SELECTOR_FORMS {
                let browser =
                    FakeBrowser::new().with_actions([point.clone(), json!({ "ok": kind })]);
                let (browser, ctx) = context(browser);
                assert_eq!(
                    ended(
                        as_external(type_selector(
                            &ctx,
                            selector,
                            "secret",
                            false,
                            Pointer::Direct
                        ))
                        .await
                    ),
                    Err(field.refusal().to_owned()),
                    "{selector} on {kind}"
                );
                assert!(
                    !browser
                        .inputs()
                        .iter()
                        .any(|input| matches!(input, Input::Text { .. })),
                    "{selector} on {kind}"
                );
            }
        }
    }

    /// An Enter in the text can move the focus to a password field (a sign-in form
    /// that jumps to the next field). The keys after it are refused there.
    #[tokio::test(start_paused = true)]
    async fn an_outside_agent_cannot_type_on_into_a_secret_field_after_enter() {
        let ordinary = json!({ "ok": "" });
        let browser = FakeBrowser::new().with_actions([
            json!({ "ok": { "x": 100, "y": 50, "left": 80, "top": 40, "width": 40, "height": 20 } }),
            ordinary.clone(),
            ordinary.clone(),
            ordinary,
            json!({ "ok": "password" }),
        ]);
        let (browser, ctx) = context(browser);
        assert_eq!(
            ended(
                as_external(type_selector(
                    &ctx,
                    "text=Email",
                    "me\nhunter2",
                    false,
                    Pointer::Direct
                ))
                .await
            ),
            Err(SecretField::Password.refusal().to_owned())
        );
        let typed: Vec<Input> = presses(&browser.inputs())[2..].to_vec();
        assert_eq!(
            typed,
            [
                Input::Text {
                    text: "m".to_owned()
                },
                Input::Text {
                    text: "e".to_owned()
                },
                Input::Key {
                    key: "Enter".to_owned()
                }
            ]
        );
    }

    /// The submit Enter is checked like every other key.
    #[tokio::test(start_paused = true)]
    async fn an_outside_agent_cannot_submit_after_the_focus_moved_to_a_secret_field() {
        let browser = FakeBrowser::new().with_actions([
            json!({ "ok": { "x": 100, "y": 50, "left": 80, "top": 40, "width": 40, "height": 20 } }),
            json!({ "ok": "" }),
            json!({ "ok": "password" }),
        ]);
        let (browser, ctx) = context(browser);
        assert_eq!(
            ended(as_external(type_selector(&ctx, "#q", "a", true, Pointer::Direct)).await),
            Err(SecretField::Password.refusal().to_owned())
        );
        assert!(
            !browser
                .inputs()
                .iter()
                .any(|input| matches!(input, Input::Key { .. }))
        );
    }

    /// Two calls at once in one tab: the second waits for the first to end, so its
    /// check and keys never fall between the first one's check and keys.
    #[tokio::test(start_paused = true)]
    async fn gestures_in_one_tab_take_turns() {
        let (browser, ctx) = context(FakeBrowser::new());
        snapshot(&browser, &ctx).await;
        let (first, second) = tokio::join!(
            type_ref(&ctx, "r1", "aaaa", false, Pointer::Direct),
            type_ref(&ctx, "r1", "bbbb", false, Pointer::Direct)
        );
        first.unwrap();
        second.unwrap();
        let typed: String = browser
            .inputs()
            .iter()
            .filter_map(|input| match input {
                Input::Text { text } => Some(text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(typed, "aaaabbbb");
    }

    /// An outside agent's call that waits longer than a few seconds gives up and
    /// says why. The app's own agent waits longer. A background tab does not wait.
    #[tokio::test(start_paused = true)]
    async fn an_outside_call_waits_a_few_seconds_then_fails() {
        let (browser, ctx) = context(FakeBrowser::new());
        two_tabs(&browser, 0);
        let first = hold_tab(&ctx, None).await.unwrap();
        let (outside, app, other_tab, ()) = tokio::join!(
            as_external(hold_tab(&ctx, None)),
            hold_tab(&ctx, None),
            hold_tab(&ctx, Some(TabKey::Index(1))),
            async {
                tokio::time::sleep(Duration::from_secs(10)).await;
                drop(first);
            }
        );
        assert_eq!(
            outside.err(),
            Some(crate::human_input::GESTURE_BUSY.to_owned())
        );
        assert_eq!(app.map(|held| held.key).ok(), Some(Some(TabKey::Number(1))));
        assert_eq!(
            other_tab.map(|held| held.key).ok(),
            Some(Some(TabKey::Number(2)))
        );
    }

    /// An outside agent cannot hold the lock long: long text and many presses are
    /// refused up front, and a gesture that runs too long stops.
    #[tokio::test(start_paused = true)]
    async fn an_outside_gesture_is_short() {
        use crate::human_input::{OUTSIDE_TYPED_CHARS, TOO_LONG};
        let (browser, ctx) = context(FakeBrowser::new());
        snapshot(&browser, &ctx).await;
        let long = "a".repeat(OUTSIDE_TYPED_CHARS + 1);
        let typed = as_external(type_ref(&ctx, "r1", &long, false, Pointer::Direct)).await;
        assert!(typed.unwrap_err().contains("browser_insert_text"));
        let human = human(&ctx);
        let pressed = as_external(human.press_key(&ctx.browser, "a", &[], Some(51.0))).await;
        assert!(pressed.unwrap_err().contains("at most 50 times"));
        assert!(browser.inputs().is_empty());
        let scrolled = as_external(human.scroll(&ctx.browser, 1_000_000.0, None)).await;
        assert_eq!(scrolled, Err(TOO_LONG.to_owned()));
        // The app's own agent scrolls the whole way.
        let wheels = browser.inputs().len();
        let scrolled = human.scroll(&ctx.browser, 100_000.0, None).await;
        assert_ne!(scrolled, Err(TOO_LONG.to_owned()));
        assert!(browser.inputs().len() - wheels >= 900);
    }

    /// A call whose page never answers stops at the limit: its locks drop and the
    /// button it held down is let go. Outside agents get a shorter limit.
    #[tokio::test(start_paused = true)]
    async fn a_stuck_gesture_stops_and_lets_go() {
        let (browser, ctx) = context(FakeBrowser::new());
        let human = human(&ctx);
        let stuck = || async {
            let _held = hold_tab(&ctx, None).await?;
            let down = Input::MouseDown { x: 5.0, y: 6.0 };
            human
                .press(&ctx.browser, down, Input::MouseUp { x: 5.0, y: 6.0 })
                .await?;
            std::future::pending::<Result<(), String>>().await
        };
        let start = tokio::time::Instant::now();
        let app = bounded(&ctx, stuck()).await.unwrap_err();
        assert!(app.starts_with("Stopped after 120 seconds"), "{app}");
        assert!(start.elapsed() >= Duration::from_secs(120));
        assert_eq!(
            browser.inputs().last(),
            Some(&Input::MouseUp { x: 5.0, y: 6.0 })
        );
        assert!(hold_tab(&ctx, None).await.is_ok());
        let outside = as_external(bounded(&ctx, stuck())).await.unwrap_err();
        assert!(outside.starts_with("Stopped after 30 seconds"), "{outside}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_gesture_whose_client_hung_up_lets_go() {
        let (browser, ctx) = context(FakeBrowser::new());
        let ctx = Arc::new(ctx);
        let call = tokio::spawn({
            let ctx = ctx.clone();
            async move {
                let pressed = bounded(&ctx, async {
                    let _held = hold_tab(&ctx, None).await?;
                    let down = Input::MouseDown { x: 5.0, y: 6.0 };
                    let up = Input::MouseUp { x: 5.0, y: 6.0 };
                    human(&ctx).press(&ctx.browser, down, up).await?;
                    std::future::pending::<Result<(), String>>().await
                });
                pressed.await
            }
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(
            browser.inputs().last(),
            Some(&Input::MouseDown { x: 5.0, y: 6.0 })
        );
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(
            browser.inputs().last(),
            Some(&Input::MouseUp { x: 5.0, y: 6.0 })
        );
        assert!(hold_tab(&ctx, None).await.is_ok());
    }

    /// Tabs t1 and t2, one of them selected.
    fn two_tabs(browser: &FakeBrowser, active: usize) {
        set_tabs(browser, &[1, 2], active);
    }

    fn set_tabs(browser: &FakeBrowser, numbers: &[u32], active: usize) {
        *browser.tabs.lock().unwrap() = numbers
            .iter()
            .enumerate()
            .map(|(index, &number)| rever_tools_api::tool::TabInfo {
                active: index == active,
                number,
                ..Default::default()
            })
            .collect();
    }

    /// A tab's lock follows its stable number, not its place in the list: once the
    /// tab before it closes, the same tab at a new index still waits on its lock.
    #[tokio::test(start_paused = true)]
    async fn a_tab_lock_follows_the_tab_number() {
        let (browser, ctx) = context(FakeBrowser::new());
        set_tabs(&browser, &[4, 9, 7], 0);
        let held = hold_tab(&ctx, Some(TabKey::Index(2))).await.unwrap();
        assert_eq!(held.key, Some(TabKey::Number(7)));
        // t9 closes: t7 moves to index 1 and t4 stays selected.
        set_tabs(&browser, &[4, 7], 0);
        assert_eq!(
            hold_tab(&ctx, Some(TabKey::Index(1))).await.err(),
            Some(crate::human_input::GESTURE_BUSY.to_owned())
        );
        drop(held);
        assert!(hold_tab(&ctx, Some(TabKey::Index(1))).await.is_ok());
    }

    /// A call with no tab and a call that names the selected tab by index wait on one
    /// lock; the other tab does not wait.
    #[tokio::test(start_paused = true)]
    async fn the_selected_tab_has_one_lock_by_index_or_without_one() {
        let (browser, ctx) = context(FakeBrowser::new());
        two_tabs(&browser, 1);
        let first = hold_tab(&ctx, None).await.unwrap();
        assert_eq!(first.key, Some(TabKey::Number(2)));
        assert_eq!(
            hold_tab(&ctx, Some(TabKey::Index(1))).await.err(),
            Some(crate::human_input::GESTURE_BUSY.to_owned())
        );
        assert_eq!(
            hold_tab(&ctx, Some(TabKey::Index(0)))
                .await
                .map(|held| held.key)
                .ok(),
            Some(Some(TabKey::Number(1)))
        );
        drop(first);
        assert!(hold_tab(&ctx, Some(TabKey::Index(1))).await.is_ok());
    }

    /// Keys go to whichever tab is selected: an outside agent's typing stops when the
    /// selected tab changes under it.
    #[tokio::test(start_paused = true)]
    async fn an_outside_agent_stops_typing_when_the_selected_tab_changes() {
        let (browser, ctx) = context(FakeBrowser::new());
        two_tabs(&browser, 0);
        as_external(snapshot(&browser, &ctx)).await;
        // With an end: a refusal sends no key.
        let switch = tokio::time::timeout(Duration::from_secs(60), async {
            while !browser
                .inputs()
                .iter()
                .any(|input| matches!(input, Input::Text { .. }))
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            two_tabs(&browser, 1);
        });
        let (typed, switched) = tokio::join!(
            as_external(type_ref(&ctx, "r1", "abcdef", false, Pointer::Direct)),
            switch
        );
        assert_eq!(ended(typed), Err(TAB_CHANGED.to_owned()));
        assert!(switched.is_ok(), "no key was sent");
        let keys = browser
            .inputs()
            .iter()
            .filter(|input| matches!(input, Input::Text { .. }))
            .count();
        assert!(keys < 6, "{keys}");
    }

    /// Every tool that acts in the selected tab or changes it waits for the
    /// gesture there.
    #[tokio::test(start_paused = true)]
    async fn scroll_select_navigate_and_tab_switch_wait_for_the_gesture() {
        use crate::browser::{
            BrowserHistory, BrowserNavigate, BrowserScrollElement, BrowserSelectOption, BrowserTabs,
        };
        use crate::test_support::call;
        let (browser, ctx) = context(FakeBrowser::new());
        two_tabs(&browser, 0);
        snapshot(&browser, &ctx).await;
        let held = hold_tab(&ctx, None).await.unwrap();
        let busy = Err(crate::human_input::GESTURE_BUSY.to_owned());
        let scroll = json!({ "ref": "r1", "deltaY": 100 });
        assert_eq!(call(&BrowserScrollElement, &ctx, scroll).await, busy);
        let select = json!({ "ref": "r1", "values": ["a"] });
        assert_eq!(call(&BrowserSelectOption, &ctx, select).await, busy);
        let switch = json!({ "action": "select", "index": 1 });
        assert_eq!(call(&BrowserTabs, &ctx, switch).await, busy);
        let go = json!({ "url": "https://b.test/x" });
        assert_eq!(call(&BrowserNavigate, &ctx, go).await, busy);
        let back = json!({ "direction": "back" });
        assert_eq!(call(&BrowserHistory, &ctx, back).await, busy);
        assert!(browser.calls().is_empty());
        drop(held);
    }

    #[tokio::test(start_paused = true)]
    async fn the_app_types_without_a_check_per_key() {
        let (browser, ctx) = context(FakeBrowser::new());
        type_selector(&ctx, "#q", "abc", false, Pointer::Direct)
            .await
            .unwrap();
        assert!(!browser.calls().iter().any(|call| call == FOCUS_SECRET));
    }

    #[tokio::test(start_paused = true)]
    async fn draw_maps_box_ratios_to_coords_and_clamps_outside_to_edges() {
        let (browser, ctx) = context(FakeBrowser::new());
        snapshot(&browser, &ctx).await;
        // The box the fake reports: left 80, top 40, 40 wide, 20 high.
        let (from, to) = (Point { x: 0.25, y: 0.5 }, Point { x: 2.0, y: -1.0 });
        draw_on_ref(&ctx, "r1", from, to, Pointer::Direct)
            .await
            .unwrap();
        assert_eq!(
            presses(&browser.inputs()),
            [
                Input::MouseDown { x: 90.0, y: 50.0 },
                Input::MouseUp { x: 120.0, y: 40.0 }
            ]
        );
    }

    fn two_buttons() -> FakeBrowser {
        let browser = FakeBrowser::new();
        *browser.capture.lock().unwrap() = Some(json!({
            "meta": { "url": "https://a.test/", "title": "A" },
            "nodes": [
                { "nodeId": "1", "role": { "value": "RootWebArea" }, "childIds": ["2", "3"] },
                { "nodeId": "2", "role": { "value": "button" }, "name": { "value": "Card" }, "backendDOMNodeId": 10 },
                { "nodeId": "3", "role": { "value": "button" }, "name": { "value": "Bin" }, "backendDOMNodeId": 11 }
            ]
        }));
        browser
    }

    #[tokio::test(start_paused = true)]
    async fn drag_ends_as_pointer_drag_when_target_changes() {
        let (browser, ctx) = context(two_buttons());
        snapshot(&browser, &ctx).await;
        *browser.evaluations.lock().unwrap() =
            [Ok(json!("bin|0|")), Ok(json!("bin|1|Card"))].into();

        let how = drag_ref(&ctx, "r1", "r2", Pointer::Direct)
            .await
            .map(|(how, _)| how);
        assert_eq!(how, Ok("pointer"));

        let calls = browser.calls();
        // Both elements are measured twice before anything moves.
        let points: Vec<&String> = calls.iter().filter(|c| c.starts_with("script:")).collect();
        assert_eq!(points.len(), 4);
        assert!(points[0].contains("\"r1\"") && points[1].contains("\"r2\""));
        assert!(points[2].contains("\"r1\"") && points[3].contains("\"r2\""));
        assert!(calls[4].contains("window.__reverSnapshot.refs.get(\"r2\")"));
        assert!(calls[4].contains("el.childElementCount"));
        assert_eq!(calls.len(), 6);
        assert_eq!(presses(&browser.inputs()).len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn dispatches_synthetic_drag_events_when_target_unchanged_and_says_so() {
        let (browser, ctx) = context(two_buttons());
        snapshot(&browser, &ctx).await;
        *browser.evaluations.lock().unwrap() =
            [Ok(json!("bin|0|")), Ok(json!("bin|0|")), Ok(json!("ok"))].into();

        let how = drag_ref(&ctx, "r1", "r2", Pointer::Direct)
            .await
            .map(|(how, _)| how);
        assert_eq!(how, Ok("synthetic"));
        let calls = browser.calls();
        let last = calls.last().unwrap();
        assert!(last.contains(
            "const from = (window.__reverSnapshot && window.__reverSnapshot.refs.get(\"r1\"));"
        ));
        assert!(last.contains("fire(drop, 'drop', at(drop));"));

        // The elements went away between the gesture and the fallback.
        *browser.evaluations.lock().unwrap() =
            [Ok(json!(null)), Ok(json!(null)), Ok(json!("gone"))].into();
        assert_eq!(
            ended(drag_ref(&ctx, "r1", "r2", Pointer::Direct).await),
            Err("a dragged ref is no longer on the page — call browser_snapshot again".to_owned())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn file_upload_checks_ref_and_files_then_reports_unsupported() {
        let (browser, ctx) = context(one_tab(FakeBrowser::new()));
        assert_eq!(
            ended(upload_to_ref(&ctx, "r1", &[], None).await),
            Err("unknown ref \"r1\" — call browser_snapshot first".to_owned())
        );
        snapshot(&browser, &ctx).await;

        let here = std::env::current_exe().unwrap();
        let here = here.to_str().unwrap();
        assert_eq!(
            ended(
                upload_to_ref(
                    &ctx,
                    "r1",
                    &["/no/such/a.png", here, "/no/such/b.png"],
                    None
                )
                .await
            ),
            Err(
                "file(s) not found: /no/such/a.png, /no/such/b.png — pass absolute paths"
                    .to_owned()
            )
        );
        // Windows signs this user in at the computer such a path names, so it is not looked at.
        #[cfg(windows)]
        {
            let shared = format!(r"\\localhost\{}", here.replacen(':', "$", 1));
            let attached = ended(upload_to_ref(&ctx, "r1", &[&shared], None).await);
            assert!(attached.unwrap_err().starts_with("file(s) not found"));
        }
        assert_eq!(
            ended(upload_to_ref(&ctx, "r1", &[here], None).await),
            Err(unsupported("attaching files to a file input"))
        );
        assert!(browser.calls().is_empty());
    }

    /// `browser` with one tab, the selected one.
    fn one_tab(browser: FakeBrowser) -> FakeBrowser {
        let tab = TabInfo {
            active: true,
            number: 3,
            ..TabInfo::default()
        };
        *browser.tabs.lock().unwrap() = vec![tab];
        browser
    }

    /// What the upload tool answers for one file, with what the file inputs hold before
    /// and after the click.
    async fn upload_answer(browser: FakeBrowser, inputs: &[Result<Value, String>]) -> String {
        let (browser, ctx) = context(one_tab(browser));
        snapshot(&browser, &ctx).await;
        *browser.evaluations.lock().unwrap() = inputs.iter().cloned().collect();
        let here = std::env::current_exe().unwrap();
        let args = json!({ "ref": "r1", "paths": [here.to_str().unwrap()] });
        let answer =
            crate::test_support::call(&crate::browser::BrowserFileUpload, &ctx, args).await;
        let text = answer.unwrap_or_else(|error| format!("error: {error}"));
        text.lines().next().unwrap_or_default().to_owned()
    }

    #[tokio::test(start_paused = true)]
    async fn an_upload_says_what_became_of_the_files() {
        let accepting = || FakeBrowser {
            accepts_files: true,
            ..FakeBrowser::new()
        };
        let here = std::env::current_exe().unwrap();
        let name = here.file_name().unwrap().to_str().unwrap();
        let (empty, full) = (
            Ok(json!("[[]]")),
            Ok(json!(format!("[[[\"{name}\",3,1]]]"))),
        );
        assert_eq!(
            upload_answer(accepting(), &[empty.clone(), full.clone()]).await,
            "attached 1 file(s) to r1"
        );
        // The same file again: the input shows it all the time.
        let again = vec![full.clone(); 21];
        assert_eq!(
            upload_answer(accepting(), &again).await,
            "attached 1 file(s) to r1"
        );
        // The button opens the picker from an input that is in no document, and the
        // page sends the file at once.
        let gone = upload_answer(accepting(), &[Ok(json!("[]"))]).await;
        assert!(
            gone.starts_with("the file picker r1 opened took 1 file(s)"),
            "{gone}"
        );
        // The upload leads to another page, which answers no script at first and has
        // other file inputs.
        let next = [
            empty.clone(),
            Err("no page".to_owned()),
            Ok(json!("[[],[]]")),
        ];
        let left = upload_answer(accepting(), &next).await;
        assert!(
            left.starts_with("the file picker r1 opened took 1 file(s)"),
            "{left}"
        );
        let no_picker = || FakeBrowser {
            opens_no_picker: true,
            ..accepting()
        };
        // The app knows of no picker, and the input that got the file says it.
        assert_eq!(
            upload_answer(no_picker(), &[empty.clone(), full.clone()]).await,
            "attached 1 file(s) to r1"
        );
        // No picker opened: the inputs are another page's, or held the file before.
        let next = vec![Ok(json!("[[],[]]")); 20];
        for inputs in [[vec![empty], next].concat(), again] {
            let none = upload_answer(no_picker(), &inputs).await;
            assert!(
                none.starts_with("error: no file picker took the files"),
                "{none}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn history_nav_refuses_with_single_entry_else_moves_in_direction() {
        let (browser, ctx) = context(FakeBrowser::answering([Ok(json!(1))]));
        assert_eq!(
            navigate_history_in(ctx.browser.as_ref(), "back").await,
            Err("nothing to go back to — at entry 1 of 1".to_owned())
        );
        assert_eq!(browser.calls(), ["evaluate:history.length"]);

        let (browser, ctx) = context(FakeBrowser::answering([
            Ok(json!(3)),
            // An unreadable length does not stop the move.
            Err("blocked".to_owned()),
        ]));
        navigate_history_in(ctx.browser.as_ref(), "back")
            .await
            .unwrap();
        navigate_history_in(ctx.browser.as_ref(), "forward")
            .await
            .unwrap();
        assert_eq!(
            browser.calls(),
            [
                "evaluate:history.length",
                "back",
                "evaluate:history.length",
                "forward"
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn reads_url_from_page_and_returns_empty_string_when_unreadable() {
        let (_, ctx) = context(FakeBrowser::answering([
            Ok(json!("https://a.test/x")),
            Ok(json!(null)),
            Err("gone".to_owned()),
        ]));
        assert_eq!(page_url_in(ctx.browser.as_ref()).await, "https://a.test/x");
        assert_eq!(page_url_in(ctx.browser.as_ref()).await, "");
        assert_eq!(page_url_in(ctx.browser.as_ref()).await, "");
    }

    fn request(ctx: &ToolContext, id: &str, started_at: u64, completed_at: Option<u64>) {
        let patch = RequestPatch {
            request_id: id.to_owned(),
            url: Some("https://a.test/api".to_owned()),
            started_at: Some(started_at),
            completed_at,
            ..RequestPatch::default()
        };
        lock(&ctx.traffic).upsert(patch, started_at);
    }

    #[tokio::test(start_paused = true)]
    async fn waits_only_min_wait_and_idle_time_when_network_quiet() {
        let (_, ctx) = context(FakeBrowser::new());
        // Finished, and one left open long ago: neither counts as in flight.
        request(&ctx, "done", now_ms(), Some(now_ms()));
        request(&ctx, "stream", now_ms() - 60_000, None);

        let started = Instant::now();
        wait_for_settle_in(&ctx, Settle::default(), None).await;
        // 250ms, then quiet for 500ms seen at a 60ms poll.
        assert_eq!(started.elapsed().as_millis(), 250 + 540);

        let started = Instant::now();
        let opts = Settle {
            idle_ms: 300,
            timeout_ms: 3000,
            ..Settle::default()
        };
        wait_for_settle_in(&ctx, opts, None).await;
        assert_eq!(started.elapsed().as_millis(), 250 + 300);
    }

    #[tokio::test(start_paused = true)]
    async fn waits_only_until_timeout_with_unfinished_requests() {
        let (_, ctx) = context(FakeBrowser::new());
        request(&ctx, "pending", now_ms(), None);
        let started = Instant::now();
        wait_for_settle_in(&ctx, Settle::default(), None).await;
        // 250ms, then 25 polls of 60ms reach the 1500ms limit.
        assert_eq!(started.elapsed().as_millis(), 250 + 1500);
    }

    #[tokio::test(start_paused = true)]
    async fn a_walk_does_not_wait_for_what_an_earlier_press_left_open() {
        let (_, ctx) = context(FakeBrowser::new());
        request(&ctx, "open", now_ms() - 2_000, None);
        let started = Instant::now();
        let opts = Settle {
            lookback_ms: 500,
            ..Settle::default()
        };
        wait_for_settle_in(&ctx, opts, None).await;
        assert_eq!(started.elapsed().as_millis(), 250 + 540);
    }

    /// A list with a "Delete" in the row of each name. The first row is the element 10 and its
    /// button 11. In the first outline of a caller the button of the first row is `r1`.
    fn orders(names: &[&str]) -> Value {
        let mut nodes = vec![
            json!({ "nodeId": "1", "role": { "value": "RootWebArea" }, "name": { "value": "Orders" }, "childIds": [] }),
        ];
        for (name, row) in names.iter().zip((10..).step_by(10)) {
            let [item, text, button] = [row, row + 2, row + 1].map(|id: u64| id.to_string());
            let inside = nodes[0]["childIds"].as_array_mut().unwrap();
            inside.push(json!(item));
            nodes.push(json!({ "nodeId": item, "role": { "value": "listitem" }, "backendDOMNodeId": row, "childIds": [text, button] }));
            nodes.push(json!({ "nodeId": text, "role": { "value": "StaticText" }, "name": { "value": name } }));
            nodes.push(json!({ "nodeId": button, "role": { "value": "button" }, "name": { "value": "Delete" }, "backendDOMNodeId": row + 1 }));
        }
        json!({ "meta": { "url": "https://a.test/orders", "title": "Orders" }, "nodes": nodes })
    }

    /// The list as `who` got it, `None` for the app itself, without a tab.
    async fn list_for(who: Option<&AgentId>) -> (Arc<FakeBrowser>, ToolContext, String) {
        let (browser, ctx) = context(FakeBrowser::new());
        *browser.capture.lock().unwrap() = Some(orders(&["Anna", "Dora"]));
        let outline = by(who, &BrowserSnapshot, &ctx, json!({})).await.unwrap();
        browser.calls.lock().unwrap().clear();
        (browser, ctx, outline)
    }

    async fn by(
        who: Option<&AgentId>,
        tool: &dyn Tool,
        ctx: &ToolContext,
        args: Value,
    ) -> Result<String, String> {
        match who.cloned() {
            None => call(tool, ctx, args).await,
            Some(own) if own.is_own() => as_own_agent(own, call(tool, ctx, args)).await,
            Some(agent) => as_external_agent(agent, call(tool, ctx, args)).await,
        }
    }

    fn outside() -> AgentId {
        AgentId::from_wire(Some("one"))
    }

    fn chat() -> AgentId {
        AgentId::own("pid:8200002:7")
    }

    /// Whether a page was only read by its call. "secret" asks what kind of field it is.
    fn only_read(call: &str) -> bool {
        ["\"look\"", "(\"capture\"", "(\"setRefs\"", "\"secret\""]
            .iter()
            .any(|reading| call.contains(reading))
    }

    /// The page sorts its list in place: the element of Dora's button is the one of Anna's now.
    #[tokio::test(start_paused = true)]
    async fn no_action_in_the_selected_tab_takes_an_old_ref_for_another_row() {
        let half = json!({ "x": 0.5, "y": 0.5 });
        let uses: [(&dyn Tool, Value); 14] = [
            (&BrowserClick, json!({ "ref": "r2" })),
            (
                &BrowserClickModified,
                json!({ "ref": "r2", "button": "right" }),
            ),
            (&BrowserClickSelector, json!({ "selector": "r2" })),
            (&BrowserHover, json!({ "ref": "r2" })),
            (&BrowserHoverSelector, json!({ "selector": "@r2" })),
            (&BrowserType, json!({ "ref": "r2", "text": "Ann" })),
            (
                &BrowserTypeSelector,
                json!({ "selector": "r2", "text": "Ann" }),
            ),
            (&BrowserInsertText, json!({ "ref": "r2", "text": "Ann" })),
            (&BrowserPaste, json!({ "selector": "r2", "text": "Ann" })),
            (&BrowserPressKey, json!({ "ref": "r2", "key": "Enter" })),
            (
                &BrowserSelectOption,
                json!({ "ref": "r2", "values": ["Ann"] }),
            ),
            (
                &BrowserDraw,
                json!({ "ref": "r2", "from": half, "to": half }),
            ),
            (&BrowserDrag, json!({ "from": "r2", "to": "r1" })),
            (
                &BrowserFileUpload,
                json!({ "ref": "r2", "paths": ["/tmp/a.txt"] }),
            ),
        ];
        // An older revb does not say which agent runs it.
        for who in [outside(), AgentId::legacy(), chat()] {
            for (tool, args) in &uses {
                let name = &tool.def().name;
                let (browser, ctx, _) = list_for(Some(&who)).await;
                *browser.capture.lock().unwrap() = Some(orders(&["Dora", "Anna"]));
                let error = by(Some(&who), *tool, &ctx, args.clone()).await.unwrap_err();
                assert!(error.contains("ref \"r2\" is gone"), "{name}: {error}");
                assert!(error.contains("Nothing was done"), "{name}: {error}");
                let now = "The button is r3 now: \"Delete\".";
                assert!(error.contains(now), "{name}: {error}");
                let calls = browser.calls();
                assert!(
                    calls.iter().all(|call| only_read(call)),
                    "{name}: {calls:?}"
                );
                assert!(browser.inputs().is_empty(), "{name}");
            }
        }
        // The drop target counts as well.
        let (browser, ctx, _) = list_for(Some(&outside())).await;
        *browser.capture.lock().unwrap() = Some(orders(&["Anna", "Cid"]));
        let args = json!({ "from": "r1", "to": "r2" });
        let error = by(Some(&outside()), &BrowserDrag, &ctx, args)
            .await
            .unwrap_err();
        assert!(error.contains("ref \"r2\" is gone"), "{error}");
        assert!(browser.inputs().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn an_old_ref_names_nothing_on_the_next_page_of_the_selected_tab() {
        for who in [outside(), chat()] {
            let (browser, ctx, _) = list_for(Some(&who)).await;
            *browser.capture.lock().unwrap() = Some(one_button());
            *browser.taken.lock().unwrap() = Value::Null;
            let next = by(Some(&who), &BrowserSnapshot, &ctx, json!({}))
                .await
                .unwrap();
            assert!(next.contains("\"Save\" [ref=r3]"), "{next}");
            let error = by(Some(&who), &BrowserClick, &ctx, json!({ "ref": "r1" }))
                .await
                .unwrap_err();
            assert!(error.contains("Nothing was done"), "{error}");
            assert!(browser.inputs().is_empty());
            let click = by(Some(&who), &BrowserClick, &ctx, json!({ "ref": "r3" })).await;
            assert!(click.is_ok(), "{click:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_ref_of_the_selected_tab_outlives_what_the_user_does() {
        for who in [outside(), chat()] {
            let (browser, ctx, _) = list_for(Some(&who)).await;
            let click = || by(Some(&who), &BrowserClick, &ctx, json!({ "ref": "r2" }));
            // The user looks at another tab, and comes back.
            let taken = browser.taken.lock().unwrap().take();
            *browser.capture.lock().unwrap() = Some(one_button());
            let error = click().await.unwrap_err();
            assert!(error.contains("is from another tab"), "{error}");
            assert!(error.contains("Nothing was done"), "{error}");
            assert!(browser.inputs().is_empty());
            *browser.taken.lock().unwrap() = taken;
            // A row that the user added moved the other ones, which the page drew anew.
            *browser.capture.lock().unwrap() = Some(orders(&["Cid", "Anna", "Dora"]));
            let clicked = click().await;
            assert!(clicked.is_err_and(|error| error.contains("The button is r")));
            *browser.capture.lock().unwrap() = Some(orders(&["Anna", "Dora"]));
            let clicked = click().await.unwrap();
            assert!(clicked.starts_with("clicked r2"), "{clicked}");
            assert!(clicked.contains("\"Delete\" [ref=r2]"), "{clicked}");
            assert_eq!(presses(&browser.inputs()).len(), 2);
        }
    }

    /// In a tab of a scan the press goes to the element, and what the scan judged is what the last
    /// outline said of it.
    #[tokio::test(start_paused = true)]
    async fn no_action_in_a_tab_of_a_scan_reaches_a_row_that_is_another_one_by_now() {
        let uses: [(&dyn Tool, Value); 5] = [
            (&BrowserClick, json!({ "tab": 1, "ref": "r2" })),
            (
                &BrowserClick,
                json!({ "tab": 1, "ref": "r2", "how": "right" }),
            ),
            (
                &BrowserType,
                json!({ "tab": 1, "ref": "r2", "text": "Ann" }),
            ),
            (
                &BrowserInsertText,
                json!({ "tab": 1, "ref": "r2", "text": "Ann" }),
            ),
            (
                &BrowserSelectOption,
                json!({ "tab": 1, "ref": "r2", "values": ["Ann"] }),
            ),
        ];
        for (tool, args) in uses {
            let page = Arc::new(FakeBrowser::new());
            *page.capture.lock().unwrap() = Some(orders(&["Anna", "Dora"]));
            let (browser, ctx) = context(FakeBrowser {
                tab_pages: vec![Arc::new(FakeBrowser::new()), page.clone()],
                ..FakeBrowser::new()
            });
            *browser.tabs.lock().unwrap() = [0, 1]
                .map(|number| TabInfo {
                    id: 7 + u64::from(number),
                    number,
                    active: number == 0,
                    ..TabInfo::default()
                })
                .into();
            let share = ctx.state::<ExploreShare>();
            share.start();
            share.add_worker(1, 1);
            let look = call(&BrowserSnapshot, &ctx, json!({ "tab": 1 }));
            assert!(look.await.unwrap().contains("[ref=r2]"));
            page.calls.lock().unwrap().clear();
            *page.capture.lock().unwrap() = Some(orders(&["Dora", "Anna"]));
            let error = call(tool, &ctx, args.clone()).await.unwrap_err();
            assert!(error.contains(OUTDATED), "{args}: {error}");
            let calls = page.calls();
            let acts = |call: &&String| call.contains("\"action\":") && !only_read(call);
            assert_eq!(calls.iter().find(acts), None, "{args}");
        }
    }

    /// A session of a scan without a tab of its own, and the app itself, which crawls and checks.
    #[tokio::test(start_paused = true)]
    async fn the_callers_of_the_app_get_refs_from_r1_on_each_page_and_no_look_at_a_row() {
        add_scan_session(8_200_001, Some(7));
        let scan = AgentId::own("pid:8200001:7");
        for who in [Some(&scan), None] {
            let (browser, ctx, outline) = list_for(who).await;
            assert!(outline.contains("[ref=r2]"), "{outline}");
            let args = json!({ "ref": "r2" });
            let clicked = by(who, &BrowserClick, &ctx, args).await.unwrap();
            assert!(clicked.contains("[ref=r2]"), "{clicked}");
            let calls = browser.calls();
            assert!(calls[0].contains("\"point\""), "{calls:?}");
            assert!(calls.iter().all(|call| !call.contains("\"look\"")));
            *browser.capture.lock().unwrap() = Some(one_button());
            *browser.taken.lock().unwrap() = Value::Null;
            let next = by(who, &BrowserSnapshot, &ctx, json!({})).await.unwrap();
            assert!(next.contains("\"Save\" [ref=r1]"), "{next}");
        }
    }

    /// Its steps were written down with refs from r1, whoever runs it.
    #[tokio::test(start_paused = true)]
    async fn the_steps_of_a_macro_count_from_r1_and_leave_no_ref_of_the_agent_that_ran_it() {
        for who in [outside(), chat()] {
            let who = Some(&who);
            let (browser, ctx, _) = list_for(who).await;
            *browser.capture.lock().unwrap() = Some(one_button());
            *browser.taken.lock().unwrap() = Value::Null;
            let no_args = || json!({});
            let next = by(who, &BrowserSnapshot, &ctx, no_args()).await.unwrap();
            assert!(next.contains("\"Save\" [ref=r3]"), "{next}");
            let step = by(who, &BrowserSnapshot, &ctx, no_args());
            let step = as_saved_steps(step).await.unwrap();
            assert!(step.contains("\"Save\" [ref=r1]"), "{step}");
            let step = by(who, &BrowserClick, &ctx, json!({ "ref": "r1" }));
            assert!(as_saved_steps(step).await.is_ok());
            browser.inputs.lock().unwrap().clear();
            for r in ["r1", "r3"] {
                let click = by(who, &BrowserClick, &ctx, json!({ "ref": r })).await;
                let error = click.unwrap_err();
                assert!(error.contains("Nothing was done"), "{r}: {error}");
            }
            assert!(browser.inputs().is_empty());
        }
    }

    /// The refs at hand are those of the agent that looked at the page, or there are none.
    #[tokio::test(start_paused = true)]
    async fn a_ref_in_a_saved_step_is_one_of_an_outline_from_r1() {
        let who = &chat();
        let saved = |ctx, r| as_saved_steps(by(Some(who), &BrowserClick, ctx, json!({ "ref": r })));
        let (browser, ctx, _) = list_for(Some(who)).await;
        *browser.capture.lock().unwrap() = Some(orders(&["Eva", "Finn"]));
        *browser.taken.lock().unwrap() = Value::Null;
        let next = by(Some(who), &BrowserSnapshot, &ctx, json!({})).await;
        assert!(next.unwrap().contains("[ref=r4]"));
        let clicked = saved(&ctx, "r2").await.unwrap();
        assert!(clicked.starts_with("clicked r2"), "{clicked}");
        let of_r1 = |call: &String| {
            call.contains("\"setRefs\"") && call.contains("\"r1\":11") && call.contains("\"r2\":21")
        };
        assert!(browser.calls().iter().any(of_r1));
        // The next step takes no outline of its own.
        browser.calls.lock().unwrap().clear();
        saved(&ctx, "r1").await.unwrap();
        assert!(browser.calls()[0].contains("\"point\""));

        let (browser, ctx) = context(FakeBrowser::new());
        *browser.capture.lock().unwrap() = Some(one_button());
        // A step before this one named its tab.
        snapshotter(&ctx).read_another_tab();
        let clicked = saved(&ctx, "r1").await.unwrap();
        assert!(clicked.starts_with("clicked r1"), "{clicked}");
        let error = saved(&ctx, "r2").await.unwrap_err();
        assert!(error.starts_with("unknown ref"), "{error}");
    }

    /// The answer to a macro shows refs that are the app's own, and nothing judges those.
    #[tokio::test(start_paused = true)]
    async fn an_agent_that_read_nothing_yet_has_no_ref_of_a_macro() {
        for who in [outside(), chat()] {
            let (browser, ctx, outline) = list_for(None).await;
            assert!(outline.contains("[ref=r1]"), "{outline}");
            let click = |r| by(Some(&who), &BrowserClick, &ctx, json!({ "ref": r }));
            let error = click("r1").await.unwrap_err();
            assert!(error.contains("Nothing was done"), "{error}");
            assert!(error.contains("call browser_snapshot"), "{error}");
            assert!(browser.inputs().is_empty());
            let outline = by(Some(&who), &BrowserSnapshot, &ctx, json!({})).await;
            let outline = outline.unwrap();
            let (_, own) = outline.split_once("\"Delete\" [ref=").unwrap();
            assert!(click(own.split(']').next().unwrap()).await.is_ok());
        }
    }

    /// The agent of the chat reads the page between two calls of an outside agent, and the other
    /// way round.
    #[tokio::test(start_paused = true)]
    async fn refs_of_the_chat_and_of_an_outside_agent_never_stand_for_each_other() {
        let callers = [outside(), chat()];
        for (first, second) in [(0, 1), (1, 0)] {
            let [first, second] = [first, second].map(|at| Some(&callers[at]));
            let (browser, ctx, _) = list_for(first).await;
            let outline = by(second, &BrowserSnapshot, &ctx, json!({})).await.unwrap();
            let error = by(first, &BrowserClick, &ctx, json!({ "ref": "r1" })).await;
            let error = error.unwrap_err();
            assert!(
                error.contains("another agent read this page last"),
                "{error}"
            );
            assert!(browser.inputs().is_empty());
            let (_, theirs) = outline.split_once("\"Delete\" [ref=").unwrap();
            let args = json!({ "ref": theirs.split(']').next() });
            assert!(by(second, &BrowserClick, &ctx, args).await.is_ok());
        }
    }
}
