//! Mouse, keyboard and wheel input shaped
//! like a person's: eased paths with jitter, per-step and per-key pauses.
//!
//! The TypeScript dispatched Chrome DevTools Protocol input events; here every
//! event goes through `Browser::input`, which has a left button, single clicks
//! and unmodified keys. A press with another button or a click count, a key with
//! modifiers held, and the browser's own drag machinery are reported as
//! unsupported instead of being sent as something else.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rever_tools_api::caller::is_external;
use rever_tools_api::tool::{Browser, Input, TabInfo};

use crate::cdp_eval::{fire, visualize};
use crate::page_wait::Before;
use crate::{js_round, lock, now_ms, sleep_ms, truthy};

fn ease_in_out_cubic(t: f64) -> f64 {
    if t < 0.5 {
        4.0 * t * t * t
    } else {
        1.0 - (-2.0 * t + 2.0).powi(3) / 2.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Point {
    pub x: f64,
    pub y: f64,
}

/// How the pointer gets to its target and presses there. The events are real input
/// either way.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Pointer {
    /// Straight there and no pause.
    #[default]
    Direct,
    /// The way a person does, for a site that watches for robots: a pause to look, an
    /// eased path, a held button. It takes one to two seconds more.
    Human,
}

/// Which button a press uses and how many clicks it counts as.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Mouse<'a> {
    pub button: Option<&'a str>,
    pub click_count: Option<f64>,
}

impl Mouse<'_> {
    /// A single left click, the only press `Input` can express.
    pub fn is_plain(&self) -> bool {
        self.button.unwrap_or("left") == "left" && self.presses() == 1
    }

    /// How many times the button goes down.
    pub fn presses(&self) -> u64 {
        if self.click_count.is_some_and(|n| n > 1.0) {
            2
        } else {
            1
        }
    }
}

/// What the TypeScript kept in module variables: the pointer position, and the
/// random source standing in for `Math.random`.
pub struct HumanInput {
    // Persisted pointer position so successive clicks travel from where the cursor
    // "was" rather than warping from the corner each time.
    cursor: Mutex<Point>,
    rng: Mutex<u64>,
    /// The locks a gesture holds from its secret check to its last key, so no
    /// other call acts in between.
    gestures: Mutex<HashMap<Lane, Arc<tokio::sync::Mutex<()>>>>,
    /// The release of a button a gesture holds down and the call that pressed it,
    /// sent if that call is cut short.
    release: Mutex<Option<(Option<u64>, Input)>>,
    /// Where and when the last press ended.
    last_press: Mutex<Option<(tokio::time::Instant, Point)>>,
}

/// The engine makes a double click of two presses on one spot closer than this.
const DOUBLE_CLICK: Duration = Duration::from_millis(310);

/// What a gesture lock guards. `Browser::input` has no tab: keys, presses and the
/// wheel all go to the selected tab, so everything that uses that channel or
/// changes the selected tab shares the one `Input` lock. Script that acts in a
/// tab takes that tab's lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Lane {
    Input,
    Tab(TabKey),
}

/// A tab as a gesture keys its lock: its stable number (`t<n>`), which does not move
/// when another tab closes, or its index when the backend gives no numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TabKey {
    Number(u32),
    Index(usize),
}

impl TabKey {
    fn at(tabs: &[TabInfo], index: usize) -> Self {
        match tabs.get(index).map(|tab| tab.number) {
            Some(number) if number != 0 => Self::Number(number),
            _ => Self::Index(index),
        }
    }

    /// Where the tab is in `tabs`, a list read later. `None` once it closed.
    pub(crate) fn place_in(self, tabs: &[TabInfo]) -> Option<usize> {
        match self {
            Self::Number(number) => tabs.iter().position(|tab| tab.number == number),
            Self::Index(index) => (index < tabs.len()).then_some(index),
        }
    }
}

/// The selected tab's key, or `None` when the backend cannot list tabs.
pub(crate) async fn selected_tab(browser: &dyn Browser) -> Option<TabKey> {
    let tabs = browser.tabs().await.ok()?;
    let index = tabs.iter().position(|tab| tab.active)?;
    Some(TabKey::at(&tabs, index))
}

/// How long an outside agent's call waits for the gesture before it.
const OUTSIDE_WAIT: Duration = Duration::from_secs(5);

/// How long a call of the app's own agent waits: longer than an outside agent's
/// gesture may run ([`OUTSIDE_HOLD`]) and its setup, so one never fails the other.
const APP_WAIT: Duration = Duration::from_secs(35);

/// How long an outside agent's keys, presses or wheel steps run under the lock.
pub(crate) const OUTSIDE_HOLD: Duration = Duration::from_secs(15);

/// What a gesture says when the one before it did not end in time.
pub(crate) const GESTURE_BUSY: &str =
    "Another action is still running in this tab. Wait for it to end, then try again.";

/// What an outside agent's gesture says when it ran past [`OUTSIDE_HOLD`].
pub(crate) const TOO_LONG: &str = "Stopped after 15 seconds so the app's own agent is not kept waiting. Split the action into smaller steps.";

/// The most characters an outside agent types key by key in one call.
pub(crate) const OUTSIDE_TYPED_CHARS: usize = 200;

/// The most times an outside agent presses one key in one call.
const OUTSIDE_REPEAT: f64 = 50.0;

/// Refuse an outside agent's text that would type for too long.
pub(crate) fn outside_typing_limit(text: &str) -> Result<(), String> {
    if is_external() && text.chars().count() > OUTSIDE_TYPED_CHARS {
        return Err(format!(
            "Type at most {OUTSIDE_TYPED_CHARS} characters at a time. Use browser_insert_text for longer text."
        ));
    }
    Ok(())
}

/// When an outside agent's gesture must stop; `None` for the app's own agent.
fn outside_deadline() -> Option<tokio::time::Instant> {
    is_external().then(|| tokio::time::Instant::now() + OUTSIDE_HOLD)
}

fn in_time(deadline: Option<tokio::time::Instant>) -> Result<(), String> {
    match deadline {
        Some(deadline) if tokio::time::Instant::now() >= deadline => Err(TOO_LONG.to_owned()),
        _ => Ok(()),
    }
}

type Held = tokio::sync::OwnedMutexGuard<()>;

tokio::task_local! {
    /// The bounded call this code runs in ([`crate::gestures::bounded`]), so a cut
    /// call lets go only of the button it pressed itself.
    pub(crate) static CALL: u64;
}

/// The bounded call running here, if any.
pub(crate) fn this_call() -> Option<u64> {
    CALL.try_with(|call| *call).ok()
}

/// A gesture's locks and the tab it acts in, resolved once at its start and kept
/// for the whole call. Dropping it lets the next gesture go.
pub(crate) struct TabHold {
    /// The tab named, or the selected tab when none is, as its lock is keyed and as
    /// a key checks it is still selected. `None` only when the backend cannot list
    /// tabs.
    pub key: Option<TabKey>,
    /// The page as it was once the locks were taken.
    pub before: Before,
    _input: Option<Held>,
    _tab: Option<Held>,
}

impl TabHold {
    /// Let the next gesture go, and keep what the page was before this one.
    pub(crate) fn done(self) -> Before {
        self.before
    }
}

impl Default for HumanInput {
    fn default() -> Self {
        // Unpredictable enough for jitter: the clock, and where this call's stack lives.
        let marker = 0u8;
        let here = std::ptr::from_ref(&marker) as usize as u64;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| u64::from(since.subsec_nanos()));
        let human = Self {
            cursor: Mutex::new(Point { x: 0.0, y: 0.0 }),
            // xorshift never leaves zero.
            rng: Mutex::new((now_ms() ^ nanos.rotate_left(32) ^ here) | 1),
            gestures: Mutex::default(),
            release: Mutex::default(),
            last_press: Mutex::default(),
        };
        let start = Point {
            x: 60.0 + human.random() * 200.0,
            y: 60.0 + human.random() * 200.0,
        };
        *lock(&human.cursor) = start;
        human
    }
}

impl HumanInput {
    async fn wait(&self, lane: Lane) -> Result<Held, String> {
        let gate = lock(&self.gestures).entry(lane).or_default().clone();
        let wait = if is_external() {
            OUTSIDE_WAIT
        } else {
            APP_WAIT
        };
        tokio::time::timeout(wait, gate.lock_owned())
            .await
            .map_err(|_| GESTURE_BUSY.to_owned())
    }

    /// Resolve the tab a gesture acts in and take its locks. No tab means the
    /// selected one. A call in the selected tab (named or not) takes the input
    /// lock, then the tab's lock; script in a background tab takes only its tab's
    /// lock. Always in that order, so two gestures never wait on each other. Not
    /// reentrant: a gesture takes it once, at its start.
    pub(crate) async fn hold_tab(
        &self,
        browser: &dyn Browser,
        tab: Option<TabKey>,
    ) -> Result<TabHold, String> {
        let mut tabs = browser.tabs().await.unwrap_or_default();
        // The tab may have moved since the call resolved it, and while the call waits.
        let place = |tabs: &[TabInfo]| match tab {
            Some(tab) => tab.place_in(tabs),
            None => tabs.iter().position(|tab| tab.active),
        };
        let input = if tab.is_none() || place(&tabs).is_some_and(|index| tabs[index].active) {
            let input = self.wait(Lane::Input).await?;
            // The selected tab could change while this call waited.
            tabs = browser.tabs().await.unwrap_or_default();
            Some(input)
        } else {
            None
        };
        let index = place(&tabs);
        let key = index.map(|index| TabKey::at(&tabs, index)).or(tab);
        let tab = match key {
            Some(key) => Some(self.wait(Lane::Tab(key)).await?),
            None => None,
        };
        Ok(TabHold {
            key,
            before: Before::of(browser, &tabs, index),
            _input: input,
            _tab: tab,
        })
    }

    /// Send a press and remember its release, so a gesture cut short can let go.
    pub(crate) async fn press(
        &self,
        browser: &Arc<dyn Browser>,
        down: Input,
        up: Input,
    ) -> Result<(), String> {
        *lock(&self.release) = Some((this_call(), up.clone()));
        let pressed = browser.input(down).await;
        if pressed.is_err() {
            self.forget(this_call());
        }
        pressed
    }

    /// Send the release of [`Self::press`].
    async fn release(&self, browser: &Arc<dyn Browser>, up: Input) -> Result<(), String> {
        self.forget(this_call());
        browser.input(up).await
    }

    /// Drop the release `call` left, without sending it.
    pub(crate) fn forget(&self, call: Option<u64>) {
        let mut slot = lock(&self.release);
        if slot.as_ref().is_some_and(|(by, _)| *by == call) {
            *slot = None;
        }
    }

    /// Let go of a button `call`, cut short, still holds down. The caller still holds
    /// its locks, so the release cannot land inside the next gesture; a button
    /// another call holds is not this call's to release.
    pub(crate) async fn let_go(&self, browser: &Arc<dyn Browser>, call: Option<u64>) {
        let up = {
            let mut slot = lock(&self.release);
            match slot.as_ref() {
                Some((by, _)) if *by == call => slot.take().map(|(_, up)| up),
                _ => None,
            }
        };
        if let Some(up) = up {
            // shortcut: a page that does not answer the release either keeps the
            // button down; the next press sends a new one.
            let _ = tokio::time::timeout(Duration::from_secs(2), browser.input(up)).await;
        }
    }

    /// `Math.random()`: uniform in [0, 1).
    fn random(&self) -> f64 {
        let mut state = lock(&self.rng);
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        (*state >> 11) as f64 / (1u64 << 53) as f64
    }

    fn rand(&self, min: f64, max: f64) -> f64 {
        min + self.random() * (max - min)
    }

    async fn pause(&self, min: f64, max: f64) {
        sleep_ms(self.rand(min, max)).await;
    }

    pub fn cursor(&self) -> Point {
        *lock(&self.cursor)
    }

    /// Mouse move from the persisted cursor position to (to_x, to_y) using an
    /// eased path with jitter and per-step delay. Real mousemove events fire
    /// along the path, so sites with behaviour-based bot detection see
    /// human-shaped input rather than a teleport.
    pub async fn mouse_move(
        &self,
        browser: &Arc<dyn Browser>,
        to_x: f64,
        to_y: f64,
    ) -> Result<(), String> {
        let from = self.cursor();
        let dist = (to_x - from.x).hypot(to_y - from.y);
        // ~1 step per 25px, capped 12–60. Larger distance = more steps but each ~10ms.
        let steps = js_round(dist / 25.0).clamp(12.0, 60.0) as u32;

        for i in 1..=steps {
            let e = ease_in_out_cubic(f64::from(i) / f64::from(steps));
            let x = from.x + (to_x - from.x) * e + self.rand(-1.5, 1.5);
            let y = from.y + (to_y - from.y) * e + self.rand(-1.5, 1.5);
            // The cursor sprite is cosmetic, so it is fired without waiting; only
            // the input event itself has to be awaited.
            fire(
                browser,
                format!(
                    "window.__reverAi && window.__reverAi.showCursorAt({}, {})",
                    crate::js_number(x),
                    crate::js_number(y)
                ),
            );
            browser.input(Input::MouseMove { x, y }).await?;
            self.pause(6.0, 14.0).await;
        }
        *lock(&self.cursor) = Point { x: to_x, y: to_y };
        Ok(())
    }

    /// Put the pointer on a point with one move: what opens on hover opens. Returns where
    /// it went. The engine ignores a move to the place the pointer is at, even when
    /// another element is there now, so the pointer goes right beside it then.
    pub async fn point_at(&self, browser: &Arc<dyn Browser>, to: Point) -> Result<Point, String> {
        let beside = if self.cursor() == to { 0.5 } else { 0.0 };
        let (x, y) = (to.x + beside, to.y);
        visualize(browser, "showCursorAt", &[x.into(), y.into()]);
        browser.input(Input::MouseMove { x, y }).await?;
        *lock(&self.cursor) = Point { x, y };
        Ok(Point { x, y })
    }

    /// The page handled the last press only now: a double click is counted from here.
    pub fn press_handled(&self) {
        if let Some((at, _)) = lock(&self.last_press).as_mut() {
            *at = tokio::time::Instant::now();
        }
    }

    /// Press + release at the current cursor position (no movement). Caller
    /// should `mouse_move` or `point_at` first.
    pub async fn press_release(
        &self,
        browser: &Arc<dyn Browser>,
        x: f64,
        y: f64,
        mouse: Mouse<'_>,
        pointer: Pointer,
    ) -> Result<(), String> {
        let last = *lock(&self.last_press);
        if let Some((at, spot)) = last
            && (spot.x - x).hypot(spot.y - y) <= 2.0
        {
            tokio::time::sleep_until(at + DOUBLE_CLICK).await;
        }
        let pressed = self.press_pairs(browser, x, y, mouse, pointer).await;
        *lock(&self.last_press) = Some((tokio::time::Instant::now(), Point { x, y }));
        pressed
    }

    /// The presses of [`Self::press_release`]. A person's one includes a settle delay
    /// and a realistic press hold so the highlight has a moment to render before the
    /// click.
    async fn press_pairs(
        &self,
        browser: &Arc<dyn Browser>,
        x: f64,
        y: f64,
        mouse: Mouse<'_>,
        pointer: Pointer,
    ) -> Result<(), String> {
        let human = pointer == Pointer::Human;
        // A double click is two press/release pairs close together, not two
        // separate clicks — two browser_click calls are seconds apart and the page
        // pairs nothing. The engine counts clicks from the timing itself, where
        // Chromium was told the run of counts (1, then the count).
        if !mouse.is_plain() {
            let button = match mouse.button.unwrap_or("left") {
                "middle" => 1,
                "right" => 2,
                _ => 0,
            };
            for _ in 0..mouse.presses() {
                for (down, low, high) in [(true, 30.0, 70.0), (false, 30.0, 60.0)] {
                    let input = Input::MouseButton { x, y, down, button };
                    if down {
                        let up = Input::MouseButton {
                            x,
                            y,
                            down: false,
                            button,
                        };
                        self.press(browser, input, up).await?;
                    } else {
                        self.release(browser, input).await?;
                    }
                    if human {
                        self.pause(low, high).await;
                    }
                }
            }
            return Ok(());
        }
        // Same reason as the cursor move: the press/release sprite is cosmetic, and
        // awaiting it queues behind the page's main thread.
        let up = Input::MouseUp { x, y };
        if !human {
            visualize(browser, "tapCursor", &[]);
            self.press(browser, Input::MouseDown { x, y }, up.clone())
                .await?;
            return self.release(browser, up).await;
        }
        self.pause(140.0, 260.0).await; // settle — also lets the highlight overlay render
        visualize(browser, "setCursorPress", &[true.into()]);
        self.press(browser, Input::MouseDown { x, y }, up.clone())
            .await?;
        self.pause(45.0, 95.0).await;
        visualize(browser, "setCursorPress", &[false.into()]);
        self.release(browser, up).await
    }

    /// Press at one point, move while held, release at another — one gesture.
    ///
    /// HTML5 drag-and-drop and pointer-based sortables both need the button to stay
    /// down across the move; a click at the source followed by a click at the target
    /// is two unrelated clicks and neither library sees a drag.
    pub async fn drag(
        &self,
        browser: &Arc<dyn Browser>,
        from: Point,
        to: Point,
        pointer: Pointer,
    ) -> Result<(), String> {
        let from = match pointer {
            Pointer::Human => {
                self.mouse_move(browser, from.x, from.y).await?;
                from
            }
            Pointer::Direct => self.point_at(browser, from).await?,
        };
        let down = Input::MouseDown {
            x: from.x,
            y: from.y,
        };
        let up = Input::MouseUp { x: to.x, y: to.y };
        self.press(browser, down, up.clone()).await?;
        if let Err(error) = self.drag_moves(browser, from, to).await {
            // Best effort: the button must not stay down after a failed move.
            let _ = self.release(browser, up).await;
            return Err(error);
        }
        self.release(browser, up).await?;
        *lock(&self.cursor) = to;
        Ok(())
    }

    /// The moves of [`Self::drag`] while the button is down.
    async fn drag_moves(
        &self,
        browser: &Arc<dyn Browser>,
        from: Point,
        to: Point,
    ) -> Result<(), String> {
        self.pause(80.0, 160.0).await;

        // Intermediate moves with the button held. A single jump to the target is
        // ignored by libraries that require a drag threshold to be crossed.
        let steps = 14;
        for i in 1..=steps {
            let t = ease_in_out_cubic(f64::from(i) / f64::from(steps));
            let x = from.x + (to.x - from.x) * t;
            let y = from.y + (to.y - from.y) * t;
            browser.input(Input::MouseMove { x, y }).await?;
            self.pause(10.0, 22.0).await;
        }

        self.pause(60.0, 140.0).await;
        Ok(())
    }

    /// HTML5 drag-and-drop, which mouse events alone cannot drive.
    ///
    /// A `draggable` element hands off to the browser's own drag machinery on
    /// mousedown, and from there mouse input produces nothing the page can see.
    /// The TypeScript intercepted that hand-off (`Input.setInterceptDrags`) and
    /// replayed it as drag events. `Browser` cannot intercept it, so this reports
    /// that the machinery did not take over — the answer the TypeScript gave when
    /// no interception arrived — and sends nothing, leaving the pointer free for
    /// the caller's fallback.
    pub async fn native_drag(
        &self,
        _browser: &Arc<dyn Browser>,
        _from: Point,
        _to: Point,
    ) -> Result<bool, String> {
        Ok(false)
    }

    /// Pre-action "thinking" pause — looking at the page before acting.
    pub async fn thinking_pause(&self) {
        self.pause(380.0, 950.0).await;
    }

    /// Send one key to whatever currently has focus.
    pub async fn press_key(
        &self,
        browser: &Arc<dyn Browser>,
        key: &str,
        modifiers: &[&str],
        repeat: Option<f64>,
    ) -> Result<(), String> {
        self.press_key_in(browser, key, modifiers, repeat, None)
            .await
            .map(|_| ())
    }

    /// [`Self::press_key`] in the tab at index `tab`, through that tab's own handle
    /// `browser`. Servo hands a key to its webview without a hit test, so a hidden
    /// tab gets it too and the tab is never selected for it.
    pub(crate) async fn press_key_in(
        &self,
        browser: &Arc<dyn Browser>,
        key: &str,
        modifiers: &[&str],
        repeat: Option<f64>,
        tab: Option<TabKey>,
    ) -> Result<Before, String> {
        // The user's clipboard stays out of an outside agent's reach both ways.
        if is_external() && clipboard_chord(key, modifiers) {
            return Err(CLIPBOARD_KEY_REFUSAL.to_owned());
        }
        if is_external() && repeat.unwrap_or(1.0) > OUTSIDE_REPEAT {
            return Err(format!(
                "Press a key at most {OUTSIDE_REPEAT} times in one call."
            ));
        }
        let held = self.hold_tab(browser.as_ref(), tab).await?;
        // A named tab's handle sends each key to that tab whichever tab is selected,
        // so only a call without one checks the selection did not change.
        let tab = if tab.is_some() { None } else { held.key };
        let deadline = outside_deadline();
        // A page that has not been interacted with DROPS key events and reports
        // no error — pressing Escape straight after a navigation silently did
        // nothing. Only a real mouse press or focusing an element grants the
        // renderer keyboard focus. document.hasFocus() separates the two states
        // exactly, so refuse rather than pretend the key was delivered.
        if !truthy(&browser.evaluate("document.hasFocus()").await?) {
            return Err(
                "the page does not have keyboard focus, so the key would be dropped — pass ref to focus an element first, or click something"
                    .to_owned(),
            );
        }

        let press = key_press(key, modifiers)?;

        let times = repeat.unwrap_or(1.0).max(1.0);
        let mut i = 0.0;
        while i < times {
            in_time(deadline)?;
            // Under the lock: no other call can move the focus to a secret field
            // between this check and the key.
            crate::gestures::refuse_secret_focus_in(browser.as_ref(), tab).await?;
            let key = press.key.clone();
            let input = match press.modifiers {
                0 => Input::Key { key },
                modifiers => Input::KeyChord { key, modifiers },
            };
            browser.input(input).await?;
            self.pause(20.0, 60.0).await;
            if i > 0.0 {
                self.pause(30.0, 80.0).await;
            }
            i += 1.0;
        }
        Ok(held.done())
    }

    /// Type the text into the focused element as real keyboard input, one
    /// character at a time, so behaviour-based bot detectors see authentic
    /// keystroke timing instead of a script-dispatched event burst.
    ///
    /// The caller focuses the element first, holding the lock of `tab`; per-char
    /// timing uses the same jitter profile as `mouse_move`.
    pub async fn type_text(
        &self,
        browser: &Arc<dyn Browser>,
        text: &str,
        submit: bool,
        tab: Option<TabKey>,
    ) -> Result<(), String> {
        let deadline = outside_deadline();
        for (i, ch) in text.chars().enumerate() {
            in_time(deadline)?;
            // The caller checked the field before the first key. The focus can move
            // while typing (an Enter in the text, a page that jumps to the next
            // field), so an outside agent's keys are checked again before each one.
            if i > 0 {
                crate::gestures::refuse_secret_focus_in(browser.as_ref(), tab).await?;
            }
            let k = key_params_for(ch);
            // A printable character is text (which is also how non-Latin input
            // reaches the page); a line break is the Enter key.
            let input = if k.key == "Enter" {
                Input::Key { key: k.key }
            } else {
                Input::Text { text: k.text }
            };
            browser.input(input).await?;
            // Typing beam + sparks — cosmetic, fire-and-forget for the same reason
            // as the cursor sprite.
            fire(
                browser,
                "window.__reverAi && window.__reverAi.typeKey()".to_owned(),
            );
            self.pause(15.0, 55.0).await;
            if self.random() < 0.04 {
                self.pause(120.0, 260.0).await;
            }
        }

        if submit {
            self.pause(220.0, 480.0).await;
            // The submit Enter is a key too: no key goes to a secret field.
            crate::gestures::refuse_secret_focus_in(browser.as_ref(), tab).await?;
            let key = "Enter".to_owned();
            browser.input(Input::Key { key }).await?;
        }
        Ok(())
    }

    /// Smooth scroll: break a single scroll request into many small wheel-sized
    /// chunks with per-chunk delay. `total_delta_y` ~ total pixels (sign =
    /// direction). Returns the page's `scrollY` afterwards.
    pub async fn scroll(
        &self,
        browser: &Arc<dyn Browser>,
        total_delta_y: f64,
        absolute_y: Option<f64>,
    ) -> Result<f64, String> {
        let _held = self.hold_tab(browser.as_ref(), None).await?;
        let deadline = outside_deadline();
        // Resolve to a concrete delta. If absolute_y supplied, compute current Y first.
        let mut delta = total_delta_y;
        if let Some(absolute_y) = absolute_y {
            let current = browser.evaluate("window.scrollY").await?;
            delta = absolute_y - current.as_f64().unwrap_or(f64::NAN);
        }

        // Real wheel input rather than window.scrollBy.
        //
        // scrollBy moves the page but fires no scroll event here — the event is
        // dispatched on a frame boundary and an agent-driven window produces none.
        // Infinite scroll, sticky headers and lazy images all hang off that event,
        // so the page moved and never reacted. A wheel goes through the browser's
        // input path and behaves the way a person's does, including handing the
        // scroll to whatever container is under the cursor.
        let Point { x, y } = self.cursor();
        let sign = if delta >= 0.0 { 1.0 } else { -1.0 };
        let mut remaining = delta.abs();
        while remaining > 0.0 {
            in_time(deadline)?;
            let chunk = remaining.min(100.0 + self.rand(-15.0, 15.0));
            let wheel = Input::Wheel {
                x,
                y,
                dx: 0.0,
                dy: sign * chunk,
            };
            browser.input(wheel).await?;
            remaining -= chunk;
            self.pause(14.0, 26.0).await;
        }

        let mut y = scroll_y(browser.as_ref()).await?;
        // The last wheel moves the page with a later frame (once the page answered it,
        // or 33 ms on), so a read right after it can be a chunk short. Read again
        // until two reads agree.
        if delta != 0.0 && delta.is_finite() {
            for _ in 0..SETTLE_READS {
                sleep_ms(SETTLE_GAP_MS).await;
                match scroll_y(browser.as_ref()).await {
                    Ok(next) if next != y => y = next,
                    _ => break,
                }
            }
        }
        Ok(y)
    }
}

/// Reads of the scroll position after a scroll, at most, while it still moves.
const SETTLE_READS: usize = 6;
/// Time between two of those reads: past the 33 ms a page has to answer a wheel, plus
/// a frame.
const SETTLE_GAP_MS: f64 = 50.0;

/// The page's `scrollY`.
async fn scroll_y(browser: &dyn Browser) -> Result<f64, String> {
    browser
        .evaluate("({ scrollY: window.scrollY })")
        .await?
        .get("scrollY")
        .and_then(serde_json::Value::as_f64)
        .ok_or_else(|| "the page did not report its scroll position".to_owned())
}

/// What one character is as a key event.
#[derive(Clone, Debug, PartialEq)]
pub struct KeyParams {
    pub key: String,
    pub code: Option<String>,
    pub key_code: Option<u32>,
    pub text: String,
}

// Map a single character to its key event. For ordinary printable chars this is
// enough; non-Latin (Korean, etc.) carries only `text`, which is how the IME
// path finally surfaces keys to the page.
pub fn key_params_for(ch: char) -> KeyParams {
    let params = |key: &str, code: Option<String>, key_code: Option<u32>, text: &str| KeyParams {
        key: key.to_owned(),
        code,
        key_code,
        text: text.to_owned(),
    };
    let own = ch.to_string();
    match ch {
        ' ' => params(" ", Some("Space".to_owned()), Some(32), " "),
        '\n' => params("Enter", Some("Enter".to_owned()), Some(13), "\r"),
        'a'..='z' | 'A'..='Z' => {
            let upper = ch.to_ascii_uppercase();
            params(
                &own,
                Some(format!("Key{upper}")),
                Some(u32::from(upper)),
                &own,
            )
        }
        '0'..='9' => params(&own, Some(format!("Digit{ch}")), Some(u32::from(ch)), &own),
        _ => params(&own, None, None, &own),
    }
}

/// Named keys that carry no printable text, plus the few that do.
///
/// Typing cannot stand in for these: a dialog closes on Escape, a listbox moves
/// on ArrowDown, and a field is cleared with Control+A then Delete. Without them
/// a keyboard-driven widget cannot be operated at all.
const NAMED_KEYS: [(&str, &str, u32, Option<&str>); 14] = [
    ("Enter", "Enter", 13, Some("\r")),
    ("Escape", "Escape", 27, None),
    ("Tab", "Tab", 9, Some("\t")),
    ("Backspace", "Backspace", 8, None),
    ("Delete", "Delete", 46, None),
    ("ArrowUp", "ArrowUp", 38, None),
    ("ArrowDown", "ArrowDown", 40, None),
    ("ArrowLeft", "ArrowLeft", 37, None),
    ("ArrowRight", "ArrowRight", 39, None),
    ("Home", "Home", 36, None),
    ("End", "End", 35, None),
    ("PageUp", "PageUp", 33, None),
    ("PageDown", "PageDown", 34, None),
    ("Space", "Space", 32, Some(" ")),
];

const MODIFIER_BITS: [(&str, u8); 4] = [("Alt", 1), ("Control", 2), ("Meta", 4), ("Shift", 8)];

/// Editing shortcuts Chromium routes through named commands rather than through
/// the key event itself. Dispatching Meta+A without this moves nothing: the
/// following Delete then eats a single character instead of the selection,
/// which looked like "clearing a field almost works".
const EDIT_COMMANDS: [(&str, &str); 5] = [
    ("a", "selectAll"),
    ("c", "copy"),
    ("v", "paste"),
    ("x", "cut"),
    ("z", "undo"),
];

/// What an outside agent is told for a key that copies, cuts or pastes.
pub(crate) const CLIPBOARD_KEY_REFUSAL: &str = "Refused: this key would copy, cut or paste with the user's clipboard. Use browser_paste to put text into a field.";

/// Whether a key and its modifiers reach the copy, cut or paste edit commands, on
/// any platform: the accelerator with c, v or x, Shift or Control with Insert, and
/// Shift with Delete.
fn clipboard_chord(key: &str, modifiers: &[&str]) -> bool {
    let held = |name: &str| modifiers.contains(&name);
    let lower = key.to_lowercase();
    ((held("Meta") || held("Control")) && matches!(lower.as_str(), "c" | "v" | "x"))
        || (lower == "insert" && (held("Shift") || held("Control")))
        || (lower == "delete" && held("Shift"))
}

/// The accelerator modifier this platform uses for editing shortcuts.
pub const ACCEL: &str = if cfg!(target_os = "macos") {
    "Meta"
} else {
    "Control"
};

pub fn is_named_key(key: &str) -> bool {
    NAMED_KEYS.iter().any(|(name, ..)| *name == key)
}

/// Every key this accepts, for an error message that can be acted on.
pub fn named_keys() -> Vec<&'static str> {
    NAMED_KEYS.iter().map(|(name, ..)| *name).collect()
}

/// One key press, worked out from the key name and the modifiers held.
#[derive(Clone, Debug, PartialEq)]
pub struct KeyPress {
    /// The W3C key value: what `Input::Key` takes.
    pub key: String,
    pub code: Option<String>,
    pub key_code: Option<u32>,
    /// `Alt` 1, `Control` 2, `Meta` 4, `Shift` 8.
    pub modifiers: u8,
    /// The text the key types; none for a shortcut.
    pub text: Option<String>,
    /// The editing command the shortcut stands for.
    pub command: Option<&'static str>,
}

/// Checks the key and the modifiers and works out what the press carries.
pub fn key_press(key: &str, modifiers: &[&str]) -> Result<KeyPress, String> {
    let named = NAMED_KEYS.iter().find(|(name, ..)| *name == key);
    let mut chars = key.chars();
    let single = match (chars.next(), chars.next()) {
        (Some(ch), None) if named.is_none() => Some(ch),
        _ => None,
    };
    let (w3c, code, key_code, text) = match (named, single) {
        (Some(&(name, code, key_code, text)), _) => (
            // The key value of the space bar is the space itself.
            text.filter(|_| name == "Space").unwrap_or(name).to_owned(),
            Some(code.to_owned()),
            Some(key_code),
            text.map(str::to_owned),
        ),
        (None, Some(ch)) => {
            let k = key_params_for(ch);
            (k.key, k.code, k.key_code, Some(k.text))
        }
        (None, None) => {
            return Err(format!(
                "unknown key \"{key}\" — use a single character or one of: {}",
                named_keys().join(", ")
            ));
        }
    };
    let mut bits = 0;
    for name in modifiers {
        let bit = MODIFIER_BITS.iter().find(|(known, _)| known == name);
        let Some((_, bit)) = bit else {
            return Err(format!(
                "unknown modifier \"{name}\" — use Alt, Control, Meta or Shift"
            ));
        };
        bits |= bit;
    }

    let command = if modifiers.contains(&ACCEL) && !modifiers.contains(&"Shift") {
        let lower = key.to_lowercase();
        let found = EDIT_COMMANDS.iter().find(|(letter, _)| *letter == lower);
        found.map(|(_, command)| *command)
    } else {
        None
    };
    Ok(KeyPress {
        key: w3c,
        code,
        key_code,
        modifiers: bits,
        // A modified key is a shortcut, not text. Sending `text` alongside makes
        // the browser treat Control+A as typing the letter "a" into the field.
        text: text.filter(|_| bits == 0),
        command,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::test_support::{FakeBrowser, context, settle_overlay};

    /// A cut call lets go only of the button it pressed itself, and a press that
    /// failed leaves no release behind.
    #[tokio::test(start_paused = true)]
    async fn a_call_lets_go_only_of_its_own_button() {
        let (browser, ctx) = context(FakeBrowser::new());
        let human = HumanInput::default();
        let up = Input::MouseUp { x: 1.0, y: 2.0 };
        let down = Input::MouseDown { x: 1.0, y: 2.0 };
        CALL.scope(5, human.press(&ctx.browser, down.clone(), up.clone()))
            .await
            .unwrap();
        human.let_go(&ctx.browser, Some(6)).await;
        assert_eq!(browser.inputs(), std::slice::from_ref(&down));
        human.let_go(&ctx.browser, Some(5)).await;
        assert_eq!(browser.inputs(), [down.clone(), up.clone()]);
        // Sent once only.
        human.let_go(&ctx.browser, Some(5)).await;
        assert_eq!(browser.inputs().len(), 2);

        let broken = FakeBrowser {
            fail_input: true,
            ..FakeBrowser::new()
        };
        let (_, ctx) = context(broken);
        let pressed = CALL.scope(7, human.press(&ctx.browser, down, up)).await;
        assert!(pressed.is_err());
        assert!(lock(&human.release).is_none());
    }

    fn human_at(x: f64, y: f64) -> HumanInput {
        let human = HumanInput::default();
        *lock(&human.cursor) = Point { x, y };
        human
    }

    fn moves(inputs: &[Input]) -> Vec<(f64, f64)> {
        inputs
            .iter()
            .filter_map(|input| match input {
                Input::MouseMove { x, y } => Some((*x, *y)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn easing_is_0_and_1_at_ends_and_half_in_middle() {
        assert_eq!(ease_in_out_cubic(0.0), 0.0);
        assert_eq!(ease_in_out_cubic(0.25), 0.0625);
        assert_eq!(ease_in_out_cubic(0.5), 0.5);
        assert_eq!(ease_in_out_cubic(0.75), 0.9375);
        assert_eq!(ease_in_out_cubic(1.0), 1.0);
    }

    #[test]
    fn initial_cursor_is_between_60_and_260_and_random_between_0_and_1() {
        for _ in 0..50 {
            let human = HumanInput::default();
            let Point { x, y } = human.cursor();
            assert!((60.0..260.0).contains(&x) && (60.0..260.0).contains(&y));
            let r = human.rand(6.0, 14.0);
            assert!((6.0..14.0).contains(&r));
        }
        // Not stuck on one value.
        let human = HumanInput::default();
        assert_ne!(human.random(), human.random());
    }

    #[test]
    fn turns_characters_into_key_events() {
        let params = |key: &str, code: Option<&str>, key_code: Option<u32>, text: &str| KeyParams {
            key: key.to_owned(),
            code: code.map(str::to_owned),
            key_code,
            text: text.to_owned(),
        };
        assert_eq!(
            key_params_for(' '),
            params(" ", Some("Space"), Some(32), " ")
        );
        assert_eq!(
            key_params_for('\n'),
            params("Enter", Some("Enter"), Some(13), "\r")
        );
        assert_eq!(
            key_params_for('a'),
            params("a", Some("KeyA"), Some(65), "a")
        );
        assert_eq!(
            key_params_for('Z'),
            params("Z", Some("KeyZ"), Some(90), "Z")
        );
        assert_eq!(
            key_params_for('7'),
            params("7", Some("Digit7"), Some(55), "7")
        );
        assert_eq!(key_params_for('!'), params("!", None, None, "!"));
        // Only ASCII letters get a code; other scripts are text alone.
        assert_eq!(key_params_for('한'), params("한", None, None, "한"));
        assert_eq!(key_params_for('é'), params("é", None, None, "é"));
    }

    #[test]
    fn lists_named_keys_in_typescript_order() {
        assert_eq!(
            named_keys().join(", "),
            "Enter, Escape, Tab, Backspace, Delete, ArrowUp, ArrowDown, ArrowLeft, ArrowRight, Home, End, PageUp, PageDown, Space"
        );
        assert!(is_named_key("Escape"));
        assert!(!is_named_key("escape"));
        assert!(!is_named_key("a"));
    }

    #[test]
    fn validates_key_and_modifiers_and_computes_press() {
        let escape = key_press("Escape", &[]).unwrap();
        assert_eq!((escape.key.as_str(), escape.key_code), ("Escape", Some(27)));
        assert_eq!(
            (escape.text, escape.modifiers, escape.command),
            (None, 0, None)
        );

        let enter = key_press("Enter", &[]).unwrap();
        assert_eq!(enter.text.as_deref(), Some("\r"));

        // The W3C key value of the space bar is the space.
        let space = key_press("Space", &[]).unwrap();
        assert_eq!(
            (space.key.as_str(), space.code.as_deref()),
            (" ", Some("Space"))
        );

        let letter = key_press("a", &[]).unwrap();
        assert_eq!(
            (letter.key.as_str(), letter.text.as_deref()),
            ("a", Some("a"))
        );
        assert_eq!(key_press("한", &[]).unwrap().key, "한");
        // One character, even when it is two UTF-16 units.
        assert_eq!(key_press("😀", &[]).unwrap().key, "😀");

        // A modified key is a shortcut: no text.
        let shifted = key_press("a", &["Shift", "Alt"]).unwrap();
        assert_eq!(
            (shifted.modifiers, shifted.text, shifted.command),
            (9, None, None)
        );
        assert_eq!(key_press("a", &["Control", "Meta"]).unwrap().modifiers, 6);
    }

    #[test]
    fn edit_shortcuts_attach_command_only_to_platform_accelerator() {
        assert_eq!(key_press("a", &[ACCEL]).unwrap().command, Some("selectAll"));
        assert_eq!(key_press("V", &[ACCEL]).unwrap().command, Some("paste"));
        assert_eq!(key_press("z", &[ACCEL, "Shift"]).unwrap().command, None);
        assert_eq!(key_press("b", &[ACCEL]).unwrap().command, None);
        assert_eq!(key_press("a", &["Alt"]).unwrap().command, None);
    }

    #[test]
    fn rejects_unknown_keys_and_modifiers_with_actionable_text() {
        assert_eq!(
            key_press("Esc", &[]),
            Err("unknown key \"Esc\" — use a single character or one of: Enter, Escape, Tab, Backspace, Delete, ArrowUp, ArrowDown, ArrowLeft, ArrowRight, Home, End, PageUp, PageDown, Space".to_owned())
        );
        assert!(key_press("", &[]).is_err());
        assert_eq!(
            key_press("a", &["Hyper"]),
            Err("unknown modifier \"Hyper\" — use Alt, Control, Meta or Shift".to_owned())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn mouse_moves_along_jittered_path_and_remembers_destination() {
        let (browser, ctx) = context(FakeBrowser::new());
        let human = human_at(100.0, 100.0);

        // 1000px away: 40 steps.
        human.mouse_move(&ctx.browser, 1100.0, 100.0).await.unwrap();
        let path = moves(&browser.inputs());
        assert_eq!(path.len(), 40);
        for (x, y) in &path {
            assert!((98.5..=1101.5).contains(x) && (98.5..=101.5).contains(y));
        }
        // Eased: the first step barely leaves, the last one arrives (within jitter).
        assert!(path[0].0 < 103.0);
        assert!((path[39].0 - 1100.0).abs() <= 1.5);
        assert_eq!(
            human.cursor(),
            Point {
                x: 1100.0,
                y: 100.0
            }
        );

        // The cursor sprite follows without being waited for.
        settle_overlay().await;
        let overlay = browser.overlay();
        assert_eq!(overlay.len(), 40);
        assert!(overlay[0].starts_with("window.__reverAi && window.__reverAi.showCursorAt("));
    }

    #[tokio::test(start_paused = true)]
    async fn clamps_step_count_between_12_and_60() {
        let (browser, ctx) = context(FakeBrowser::new());
        let human = human_at(100.0, 100.0);
        human.mouse_move(&ctx.browser, 101.0, 100.0).await.unwrap();
        assert_eq!(browser.inputs().len(), 12);

        human.mouse_move(&ctx.browser, 9000.0, 100.0).await.unwrap();
        assert_eq!(browser.inputs().len(), 12 + 60);
    }

    #[tokio::test(start_paused = true)]
    async fn sends_press_and_release_once_each_in_place() {
        let (browser, ctx) = context(FakeBrowser::new());
        let human = human_at(10.0, 10.0);
        let started = tokio::time::Instant::now();
        human
            .press_release(&ctx.browser, 30.0, 40.0, Mouse::default(), Pointer::Human)
            .await
            .unwrap();
        assert_eq!(
            browser.inputs(),
            [
                Input::MouseDown { x: 30.0, y: 40.0 },
                Input::MouseUp { x: 30.0, y: 40.0 }
            ]
        );
        // Settle 140–260ms, hold 45–95ms.
        let waited = started.elapsed().as_millis();
        assert!((185..=355).contains(&waited), "{waited}");
        settle_overlay().await;
        assert_eq!(
            browser.overlay(),
            [
                "window.__reverAi && window.__reverAi.setCursorPress(true)",
                "window.__reverAi && window.__reverAi.setCursorPress(false)"
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn sends_other_buttons_as_that_button_and_multi_click_as_two_pairs() {
        let (browser, ctx) = context(FakeBrowser::new());
        let human = human_at(10.0, 10.0);
        let pair = |button| {
            [true, false].map(|down| Input::MouseButton {
                x: 1.0,
                y: 2.0,
                down,
                button,
            })
        };
        let expected = [
            pair(2).to_vec(),
            pair(1).to_vec(),
            [pair(0), pair(0)].concat(),
            [pair(0), pair(0)].concat(),
        ];
        for (mouse, expected) in [
            Mouse {
                button: Some("right"),
                click_count: None,
            },
            Mouse {
                button: Some("middle"),
                click_count: Some(1.0),
            },
            Mouse {
                button: None,
                click_count: Some(2.0),
            },
            Mouse {
                button: Some("left"),
                click_count: Some(1.5),
            },
        ]
        .into_iter()
        .zip(expected)
        {
            browser.inputs.lock().unwrap().clear();
            human
                .press_release(&ctx.browser, 1.0, 2.0, mouse, Pointer::Human)
                .await
                .unwrap();
            assert_eq!(browser.inputs(), expected, "{mouse:?}");
        }
        // No cursor sprite for these: the TypeScript returns before it.
        assert!(browser.overlay().is_empty());
        browser.inputs.lock().unwrap().clear();

        // A count of 1 (or below) with the left button is the plain click.
        let plain = Mouse {
            button: Some("left"),
            click_count: Some(1.0),
        };
        assert!(plain.is_plain());
        human
            .press_release(&ctx.browser, 1.0, 2.0, plain, Pointer::Direct)
            .await
            .unwrap();
        assert_eq!(browser.inputs().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn drag_moves_14_steps_held_and_releases_at_target() {
        let (browser, ctx) = context(FakeBrowser::new());
        let human = human_at(50.0, 50.0);
        let (from, to) = (Point { x: 50.0, y: 60.0 }, Point { x: 250.0, y: 160.0 });
        human
            .drag(&ctx.browser, from, to, Pointer::Human)
            .await
            .unwrap();

        let inputs = browser.inputs();
        let down = inputs
            .iter()
            .position(|input| matches!(input, Input::MouseDown { .. }))
            .unwrap();
        // The approach (12 steps for 10px), then the press at the source.
        assert_eq!(down, 12);
        assert_eq!(inputs[down], Input::MouseDown { x: 50.0, y: 60.0 });
        let held = moves(&inputs[down..]);
        assert_eq!(held.len(), 14);
        // No jitter while held, and the last step is the target itself.
        assert_eq!(held[13], (250.0, 160.0));
        assert_eq!(held[6], (150.0, 110.0));
        assert_eq!(inputs.last(), Some(&Input::MouseUp { x: 250.0, y: 160.0 }));
        assert_eq!(human.cursor(), to);
    }

    #[tokio::test(start_paused = true)]
    async fn a_direct_press_has_no_pause_and_a_direct_drag_keeps_its_held_moves() {
        let (browser, ctx) = context(FakeBrowser::new());
        let human = human_at(50.0, 50.0);
        let started = tokio::time::Instant::now();
        human
            .press_release(&ctx.browser, 30.0, 40.0, Mouse::default(), Pointer::Direct)
            .await
            .unwrap();
        assert_eq!(started.elapsed(), Duration::ZERO);
        settle_overlay().await;
        assert_eq!(
            browser.overlay(),
            ["window.__reverAi && window.__reverAi.tapCursor()"]
        );
        browser.inputs.lock().unwrap().clear();

        let (from, to) = (Point { x: 50.0, y: 60.0 }, Point { x: 250.0, y: 160.0 });
        human
            .drag(&ctx.browser, from, to, Pointer::Direct)
            .await
            .unwrap();
        let inputs = browser.inputs();
        assert_eq!(inputs[0], Input::MouseMove { x: 50.0, y: 60.0 });
        assert_eq!(inputs[1], Input::MouseDown { x: 50.0, y: 60.0 });
        assert_eq!(moves(&inputs[1..]).len(), 14);
        assert_eq!(inputs.last(), Some(&Input::MouseUp { x: 250.0, y: 160.0 }));
        assert_eq!(human.cursor(), to);
    }

    #[tokio::test(start_paused = true)]
    async fn native_browser_drag_cannot_be_intercepted_so_sends_nothing() {
        let (browser, ctx) = context(FakeBrowser::new());
        let human = human_at(5.0, 5.0);
        let (from, to) = (Point { x: 1.0, y: 2.0 }, Point { x: 3.0, y: 4.0 });
        assert_eq!(human.native_drag(&ctx.browser, from, to).await, Ok(false));
        assert!(browser.inputs().is_empty());
        assert_eq!(human.cursor(), Point { x: 5.0, y: 5.0 });
    }

    #[tokio::test(start_paused = true)]
    async fn thinking_pause_is_380_to_950_ms() {
        let human = HumanInput::default();
        let started = tokio::time::Instant::now();
        human.thinking_pause().await;
        let waited = started.elapsed().as_millis();
        assert!((380..=951).contains(&waited), "{waited}");
    }

    #[tokio::test(start_paused = true)]
    async fn sends_keys_only_when_page_has_focus() {
        let (browser, ctx) = context(FakeBrowser::answering([Ok(json!(false))]));
        let human = HumanInput::default();
        assert_eq!(
            human.press_key(&ctx.browser, "Escape", &[], None).await,
            Err("the page does not have keyboard focus, so the key would be dropped — pass ref to focus an element first, or click something".to_owned())
        );
        assert_eq!(browser.calls(), ["evaluate:document.hasFocus()"]);
        assert!(browser.inputs().is_empty());

        // The focus check failing is the tool failing.
        let (_, ctx) = context(FakeBrowser::answering([Err("gone".to_owned())]));
        assert_eq!(
            human.press_key(&ctx.browser, "Escape", &[], None).await,
            Err("gone".to_owned())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn presses_key_as_w3c_value_repeat_times() {
        let focused = || Ok(json!(true));
        let (browser, ctx) = context(FakeBrowser::answering([focused(), focused(), focused()]));
        let human = HumanInput::default();
        let key = |key: &str| Input::Key {
            key: key.to_owned(),
        };

        human
            .press_key(&ctx.browser, "ArrowDown", &[], Some(3.0))
            .await
            .unwrap();
        assert_eq!(browser.inputs(), vec![key("ArrowDown"); 3]);

        // Below one still presses once; a fraction rounds up like `i < repeat`.
        human
            .press_key(&ctx.browser, "Space", &[], Some(0.0))
            .await
            .unwrap();
        human
            .press_key(&ctx.browser, "x", &[], Some(1.5))
            .await
            .unwrap();
        assert_eq!(browser.inputs()[3..], [key(" "), key("x"), key("x")]);
    }

    #[tokio::test(start_paused = true)]
    async fn outside_callers_cannot_press_copy_cut_or_paste() {
        let focused = || Ok(json!(true));
        let (browser, ctx) = context(FakeBrowser::answering([focused(), focused()]));
        let human = HumanInput::default();
        for (key, modifiers) in [
            ("v", vec!["Meta"]),
            ("V", vec!["Control"]),
            ("c", vec!["Meta", "Shift"]),
            ("x", vec!["Control", "Alt"]),
            ("Delete", vec!["Shift"]),
            ("Insert", vec!["Shift"]),
        ] {
            let press = human.press_key(&ctx.browser, key, &modifiers, None);
            assert_eq!(
                rever_tools_api::caller::as_external(press).await,
                Err(CLIPBOARD_KEY_REFUSAL.to_owned()),
                "{key} {modifiers:?}"
            );
        }
        assert!(browser.calls().is_empty() && browser.inputs().is_empty());
        // Plain letters and Delete still go out; the app's own agent keeps the chords.
        let plain = human.press_key(&ctx.browser, "v", &[], None);
        assert_eq!(rever_tools_api::caller::as_external(plain).await, Ok(()));
        human
            .press_key(&ctx.browser, "v", &["Meta"], None)
            .await
            .unwrap();
        assert_eq!(browser.inputs().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn does_not_send_unknown_keys_or_keys_with_unknown_modifiers() {
        let focused = || Ok(json!(true));
        let (browser, ctx) = context(FakeBrowser::answering([focused(), focused(), focused()]));
        let human = HumanInput::default();
        assert!(
            human
                .press_key(&ctx.browser, "Esc", &[], None)
                .await
                .is_err_and(|e| e.starts_with("unknown key \"Esc\""))
        );
        assert_eq!(
            human.press_key(&ctx.browser, "a", &["Hyper"], None).await,
            Err("unknown modifier \"Hyper\" — use Alt, Control, Meta or Shift".to_owned())
        );
        assert!(browser.inputs().is_empty());
        human
            .press_key(&ctx.browser, "a", &["Control", "Shift"], None)
            .await
            .unwrap();
        let chord = Input::KeyChord {
            key: "a".to_owned(),
            modifiers: 2 | 8,
        };
        assert_eq!(browser.inputs(), [chord]);
    }

    #[tokio::test(start_paused = true)]
    async fn types_chars_one_by_one_and_newline_and_submit_are_enter() {
        let (browser, ctx) = context(FakeBrowser::new());
        let human = HumanInput::default();
        let text = |text: &str| Input::Text {
            text: text.to_owned(),
        };
        let enter = Input::Key {
            key: "Enter".to_owned(),
        };

        human
            .type_text(&ctx.browser, "a 한😀\n", true, None)
            .await
            .unwrap();
        assert_eq!(
            browser.inputs(),
            [
                text("a"),
                text(" "),
                text("한"),
                text("😀"),
                enter.clone(),
                enter
            ]
        );
        settle_overlay().await;
        assert_eq!(browser.overlay().len(), 5);

        let (browser, ctx) = context(FakeBrowser::new());
        human
            .type_text(&ctx.browser, "", false, None)
            .await
            .unwrap();
        assert!(browser.inputs().is_empty());
    }

    fn wheel_total(inputs: &[Input], at: Point) -> f64 {
        inputs
            .iter()
            .map(|input| match input {
                Input::Wheel { x, y, dx, dy } => {
                    assert_eq!((*x, *y, *dx), (at.x, at.y, 0.0));
                    assert!(dy.abs() <= 115.0);
                    *dy
                }
                other => panic!("not a wheel: {other:?}"),
            })
            .sum()
    }

    #[tokio::test(start_paused = true)]
    async fn scroll_sends_wheel_sized_chunks_and_returns_position() {
        let (browser, ctx) = context(FakeBrowser::answering([Ok(json!({ "scrollY": 950 }))]));
        let human = human_at(40.0, 70.0);
        assert_eq!(human.scroll(&ctx.browser, 950.0, None).await, Ok(950.0));
        let inputs = browser.inputs();
        // 85–115px a chunk.
        assert!((9..=12).contains(&inputs.len()), "{}", inputs.len());
        let total = wheel_total(&inputs, Point { x: 40.0, y: 70.0 });
        assert!((total - 950.0).abs() < 1e-6);
        // Read once more to see the page settled; the fake has no second answer.
        assert_eq!(
            browser.calls(),
            ["evaluate:({ scrollY: window.scrollY })"; 2]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn scroll_returns_the_position_once_the_page_stops_moving() {
        // The last chunk lands after the first read: the second read sees it.
        let (browser, ctx) = context(FakeBrowser::answering([
            Ok(json!({ "scrollY": 880 })),
            Ok(json!({ "scrollY": 950 })),
            Ok(json!({ "scrollY": 950 })),
        ]));
        let human = human_at(40.0, 70.0);
        assert_eq!(human.scroll(&ctx.browser, 950.0, None).await, Ok(950.0));
        assert_eq!(
            browser.calls(),
            ["evaluate:({ scrollY: window.scrollY })"; 3]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn absolute_position_scrolls_by_difference_from_current() {
        let (browser, ctx) = context(FakeBrowser::answering([
            Ok(json!(500)),
            Ok(json!({ "scrollY": 200.5 })),
        ]));
        let human = human_at(40.0, 70.0);
        // The relative delta is ignored once an absolute position is given.
        assert_eq!(
            human.scroll(&ctx.browser, 9999.0, Some(200.0)).await,
            Ok(200.5)
        );
        let total = wheel_total(&browser.inputs(), Point { x: 40.0, y: 70.0 });
        assert!((total + 300.0).abs() < 1e-6);
        assert_eq!(
            browser.calls(),
            [
                "evaluate:window.scrollY",
                "evaluate:({ scrollY: window.scrollY })",
                "evaluate:({ scrollY: window.scrollY })"
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn sends_no_wheel_when_distance_is_zero_or_unknown() {
        // The page did not say where it is: the difference is NaN.
        let (browser, ctx) = context(FakeBrowser::answering([
            Ok(json!(null)),
            Ok(json!({ "scrollY": 0 })),
        ]));
        let human = HumanInput::default();
        assert_eq!(human.scroll(&ctx.browser, 0.0, Some(100.0)).await, Ok(0.0));
        assert!(browser.inputs().is_empty());

        let (browser, ctx) = context(FakeBrowser::answering([Ok(json!("nothing"))]));
        assert_eq!(
            human.scroll(&ctx.browser, 0.0, None).await,
            Err("the page did not report its scroll position".to_owned())
        );
        assert!(browser.inputs().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn returns_input_error_when_input_fails() {
        let (_, ctx) = context(FakeBrowser {
            fail_input: true,
            ..FakeBrowser::new()
        });
        let human = HumanInput::default();
        let failed = Err("input is broken".to_owned());
        assert_eq!(human.mouse_move(&ctx.browser, 1.0, 1.0).await, failed);
        assert_eq!(
            human
                .press_release(&ctx.browser, 1.0, 1.0, Mouse::default(), Pointer::Direct)
                .await,
            failed
        );
        assert_eq!(
            human.type_text(&ctx.browser, "a", false, None).await,
            failed
        );
        assert_eq!(
            human.scroll(&ctx.browser, 10.0, None).await,
            Err("input is broken".to_owned())
        );
    }
}
