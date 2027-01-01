//! The Servo side of rever: one WebView per tab, each rendered off-screen. The UI asks
//! for frames as images and forwards input; everything here stays on the main thread.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use dpi::PhysicalSize;
use image::RgbaImage;
use rever_core::kept_file;
use servo::{
    ConsoleLogLevel, CookieSource, CreateNewWebViewRequest, DeviceIntRect, DeviceIntSize,
    EmbedderControl, EmbedderControlId, EventLoopWaker, ImeEvent, InputEvent, InputEventId,
    InputEventResult, JSValue, JavaScriptEvaluationError, Key, KeyState, Modifiers, Notification,
    PermissionFeature, PermissionRequest, PrefValue, RenderingContext, Servo, ServoBuilder,
    ServoDelegate, SoftwareRenderingContext, Theme, UserContentManager, UserScript,
    WebDriverCommandMsg, WebDriverFrameId, WebDriverLoadStatusMessage, WebDriverScriptCommand,
    WebResourceLoad, WebView, WebViewBuilder, WebViewDelegate, WebViewId,
};
use servo_base::generic_channel;
use servo_base::id::BrowsingContextId;
use url::Url;

use crate::page_loads::PageLoads;

/// GL hands a frame over bottom row first: put the rows `stride` bytes long upright.
fn flip_rows(pixels: &mut [u8], stride: usize) {
    if stride == 0 {
        return;
    }
    let rows = pixels.len() / stride;
    for row in 0..rows / 2 {
        let (top, bottom) = pixels.split_at_mut((rows - row - 1) * stride);
        top[row * stride..(row + 1) * stride].swap_with_slice(&mut bottom[..stride]);
    }
}

/// `REVER_DEBUGGING_SERVER=1` starts Servo's debugging server, for the breakpoint tools.
const DEBUGGING_SERVER_ENV: &str = "REVER_DEBUGGING_SERVER";

/// How many pages a tab keeps alive behind the one it shows, and ahead of it, and how many
/// documents of their frames: going back to one takes a frame and no load. Servo's 20 let
/// a tab that had walked through news sites hold 16GB. A long Wikipedia article costs
/// about 27MB.
const KEPT_DOCUMENTS: i64 = 1;

/// How many addresses the in-memory HTTP cache answers for.
const HTTP_CACHE_ADDRESSES: u64 = 1000;

fn debugging_server_wanted(asked: Option<&str>) -> bool {
    asked == Some("1")
}

/// Turn on the web-platform features Servo ships but leaves off by default.
/// These are capability flags, not buffers: a flag costs nothing until a page
/// uses the feature, so enabling them matches rever's low-memory goal while
/// letting modern sites (React, canvas editors, CSS-rich landing pages) work.
fn enable_web_features(prefs: &mut servo::Preferences) {
    // React sites call IntersectionObserver on load and fail without it.
    prefs.dom_intersection_observer_enabled = true;
    // CanvasKit/Skia sites (inkpad.kr) ask for getContext('webgl2') and get
    // null without it; WebGL1 is already on once the `webgl` feature compiles.
    prefs.dom_webgl2_enabled = true;
    // GitHub spreads adoptedStyleSheets of every root it styles; the property
    // throws without this and its components never get their data.
    prefs.dom_adoptedstylesheet_enabled = true;
    // Variable fonts (one file per weight, as next/font ships them): without
    // this every weight draws at the font's default.
    prefs.layout_css_font_variations_enabled = true;
    // The Notification API; whether a page may show one is the app's switch.
    prefs.dom_notification_enabled = true;
    // CSS Font Loading API. careernote's editor throws
    // "ReferenceError: FontFace is not defined" without it.
    prefs.dom_fontface_enabled = true;
    // IndexedDB: client-side storage many SPAs expect; absence throws on open.
    prefs.dom_indexeddb_enabled = true;
    // StorageManager (navigator.storage) and the async CookieStore API.
    prefs.dom_storage_manager_api_enabled = true;
    prefs.dom_cookiestore_enabled = true;
    // Web Animations API (Element.animate), used by many UI libraries.
    prefs.dom_web_animations_enabled = true;
    // OffscreenCanvas: canvas rendering off the main thread.
    prefs.dom_offscreen_canvas_enabled = true;
    // Async Clipboard API (navigator.clipboard) for copy/paste in editors.
    prefs.dom_async_clipboard_enabled = true;
    // document.execCommand, still used by rich-text editors for formatting.
    prefs.dom_exec_command_enabled = true;
    // visualViewport, read by sticky headers and mobile-aware layouts.
    prefs.dom_visual_viewport_enabled = true;
    // Container queries and multi-column layout, common in modern CSS.
    prefs.layout_css_container_queries_enabled = true;
    prefs.layout_css_columns_enabled = true;
    // `aspect-ratio` on boxes that are not images: Servo 0.9 ignores it without this.
    prefs.layout_css_aspect_ratio_enabled = true;
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct TabId(pub u32);

/// What happened inside the engine since the last [`Engine::pump`].
pub enum EngineEvent {
    FrameReady(TabId),
    LoadStarted(TabId),
    /// The page `opener` opened a window (`target="_blank"`, `window.open`): it is a
    /// new tab.
    Opened {
        id: TabId,
        opener: TabId,
    },
    /// The page closed itself with `window.close()`.
    Closed(TabId),
    Title(TabId, String),
    /// The page's icon, as RGBA. `None`: the page that loads now has none so far.
    Favicon(TabId, Option<RgbaImage>),
    Url(TabId, String),
    /// The pointer is over something that asks for another cursor ([`Engine::cursor`]).
    Cursor,
    /// The answer to [`Engine::measure_memory`].
    Memory(MemoryReport),
    Console {
        level: String,
        message: String,
    },
    /// A tab was asked for typed text ([`Engine::ask_for_text`]) and has none.
    NoText,
    /// A page showed a notification (it was allowed to: see [`Engine::set_notifications`]).
    Notification {
        title: String,
        body: String,
    },
}

/// The phone the TypeScript's mobile mode pretends to be (viewport.ts).
const MOBILE_USER_AGENT: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1";

/// A desktop identity for the engine's user agent.
///
/// Servo's own UA string names `Servo/0.9.0`, which antibot pages reject on
/// sight. A scan can present one of these Chrome UAs instead. Each entry is a
/// paired set: the UA's platform tokens and `platform` (what real Chrome
/// reports for `navigator.platform` with that UA) agree with each other, so
/// the UA string never contradicts itself. The table is the same data
/// obscura-browser ships (Apache-2.0).
// No caller yet: scan realism (a later milestone) pins one profile per
// session. Rotation between identities is itself a bot signal, so the
// caller decides; the table only guarantees each identity is self-consistent.
// allow (not expect): the tests read the table, so --all-targets would call
// the expectation unfulfilled there.
#[allow(dead_code)]
pub struct UserProfile {
    pub user_agent: &'static str,
    /// The platform the UA claims. Servo has no pref for `navigator.platform`
    /// and sends no UA client hints, so this is metadata today; a future
    /// servo patch can serve it instead of the real OS.
    pub platform: &'static str,
}

/// Stable per-OS identities: Chrome 143 to 146 on Windows and macOS. Rotation
/// between identities from one address is itself a bot signal, so callers pin
/// one profile for a session rather than cycling.
#[allow(dead_code)]
pub static USER_AGENT_PROFILES: &[UserProfile] = &[
    UserProfile {
        user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
        platform: "Win32",
    },
    UserProfile {
        user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36",
        platform: "Win32",
    },
    UserProfile {
        user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36",
        platform: "Win32",
    },
    UserProfile {
        user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36",
        platform: "Win32",
    },
    UserProfile {
        user_agent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
        platform: "MacIntel",
    },
    UserProfile {
        user_agent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36",
        platform: "MacIntel",
    },
    UserProfile {
        user_agent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36",
        platform: "MacIntel",
    },
    UserProfile {
        user_agent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36",
        platform: "MacIntel",
    },
];
/// The width of that phone in CSS pixels.
pub const MOBILE_WIDTH: f32 = 390.0;

type Events = Rc<RefCell<Vec<EngineEvent>>>;
/// Servo's memory report, cut down to the pages: the label of each set of documents
/// measured together (`url(a, b)`) and the bytes it holds.
pub type MemoryReport = Vec<(String, u64)>;
/// What the pages asked the interface to show: dialogs, file pickers, select lists.
type Controls = Rc<RefCell<Vec<(TabId, EmbedderControl)>>>;

/// Whether a tab holds text somebody typed, which is lost with its page. Shared by the
/// page, which sees the input, and its delegate, which hears from Servo.
///
/// The document that was typed into remembers where the text went (typed_text.js), so the
/// mark goes and comes back with it, whatever the tab shows in between. It is asked whether
/// the text is still there only when the tab would go to sleep ([`Engine::ask_for_text`]).
#[derive(Default)]
struct Typing {
    /// The `<input>` or `<textarea>` of this page that has the focus: Servo shows an
    /// input-method control for it until it loses the focus. Each page has its own, a field
    /// in another tab changes nothing here. A `contenteditable` shows no such control, so
    /// `None` means the input method is composing where the engine cannot.
    field: Cell<Option<EmbedderControlId>>,
    /// Text went into a document of this tab.
    typed: Cell<bool>,
    /// What was sent to the page, until Servo says what became of it.
    waiting: RefCell<Vec<Waiting>>,
    /// Text came, and the document has yet to note where it went. `lost`: the focus has moved
    /// since. `certain`: some of it is no shortcut of the page, since Servo put it in, or it
    /// was pasted or composed. `noted`: it did, and the focus is where it was. `sure`: with
    /// certain text. Without it the document may have taken all of it for shortcuts.
    to_note: Cell<bool>,
    lost: Cell<bool>,
    certain: Cell<bool>,
    noted: Cell<bool>,
    sure: Cell<bool>,
    /// Notes the document has not confirmed. Until then nobody knows where the text is.
    open_notes: Cell<u32>,
    asked: Cell<Asked>,
    /// Counts what may change the answer: input, and another document or address.
    changes: Cell<u32>,
    documents: Cell<u32>,
}

/// What the page said when it was asked for typed text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Asked {
    /// Not since something changed.
    #[default]
    No,
    /// It has text, or has not answered.
    Yes,
    /// It has none.
    Empty,
}

/// A key that may bring text, or something else that was pressed ([`Text::None`]) and may
/// move the focus. Servo reports them in the order they were sent, often several at once.
struct Waiting {
    id: InputEventId,
    text: Text,
    in_field: bool,
    /// The document has noted the place it goes to.
    noted: bool,
    /// The document it was sent to.
    document: u32,
}

/// Events that wait for Servo's answer at most. A page that answers none of so many hangs.
const EVENTS_WAITING: usize = 256;

impl Typing {
    /// A key that brings `text`, or something that may move the focus, went to the page as
    /// `id`.
    fn sent(&self, id: InputEventId, text: Text) {
        self.changed();
        let settled = !self.waits(|sent| sent.text == Text::None);
        if text == Text::None {
            self.moved();
        }
        // Noted before the page sees the key, which may move the focus on to the next field.
        // Without a field a letter is a shortcut of the page, unless it goes into a
        // contenteditable. Only Servo knows. Nor is it known behind a click that waits.
        let in_field = self.field.get().is_some() && settled && text != Text::None;
        if in_field {
            self.took_text(true);
        }
        let noted = settled && (in_field || self.noted.get());
        let document = self.documents.get();
        let mut waiting = self.waiting.borrow_mut();
        if waiting.len() < EVENTS_WAITING {
            waiting.push(Waiting {
                id,
                text,
                in_field,
                noted,
                document,
            });
        } else if text != Text::None {
            drop(waiting);
            self.lost_text();
        }
    }

    /// Whether the page shown has yet to answer such an event.
    fn waits(&self, such: impl Fn(&Waiting) -> bool) -> bool {
        let waiting = self.waiting.borrow();
        let mut here = waiting
            .iter()
            .filter(|sent| sent.document == self.documents.get());
        here.any(such)
    }

    /// The page is done with event `id`: it took it for itself (`prevented`), or Servo did
    /// something with it (`consumed`).
    fn handled(&self, id: InputEventId, prevented: bool, consumed: bool) {
        let at = self.waiting.borrow().iter().position(|sent| sent.id == id);
        let Some(at) = at else {
            return;
        };
        let key = self.waiting.borrow_mut().remove(at);
        let is_text = match key.text {
            Text::None => return,
            // Servo does not tell when the page puts it in by itself.
            Text::Pasted => true,
            Text::Typed | Text::Composed => key.in_field || prevented || consumed,
            // It scrolls.
            Text::Space => key.in_field || prevented,
        };
        if !is_text {
            return;
        }
        // With no field in use a plain key that only the page took can be a shortcut of it.
        let certain = match key.text {
            Text::Typed => consumed,
            Text::Space => false,
            _ => true,
        };
        if key.noted && (self.sure.get() || !certain) {
            self.typed.set(true);
        } else if self.waits(|sent| sent.text == Text::None) {
            // Done as well by now, and told after this one.
            self.lost_text();
        } else {
            self.took_text(certain);
        }
    }

    fn lost_text(&self) {
        self.lost.set(true);
        self.to_note.set(true);
        self.typed.set(true);
    }

    fn took_text(&self, certain: bool) {
        self.typed.set(true);
        if !self.noted.get() || certain && !self.sure.get() {
            self.to_note.set(true);
            self.certain.set(self.certain.get() || certain);
        }
    }

    fn changed(&self) {
        self.changes.set(self.changes.get().wrapping_add(1));
        self.asked.set(Asked::No);
    }

    /// The focus may be elsewhere.
    fn moved(&self) {
        self.noted.set(false);
    }

    /// Another document began.
    fn started(&self) {
        self.changed();
        self.moved();
        self.to_note.set(false);
        self.lost.set(false);
        self.certain.set(false);
        self.open_notes.set(0);
        // Those sent last may have been for this one already.
        let before = self.documents.get();
        self.waiting
            .borrow_mut()
            .retain(|sent| sent.document == before);
        self.documents.set(before.wrapping_add(1));
    }

    fn holds_text(&self) -> bool {
        let typed = self.typed.get() || self.waits(|sent| sent.text != Text::None);
        typed && self.asked.get() != Asked::Empty
    }

    /// The document began a note. Gives what [`Self::noted`] needs.
    fn notes(&self) -> u32 {
        self.noted.set(!self.waits(|sent| sent.text == Text::None));
        self.sure.set(self.certain.get());
        self.open_notes.set(self.open_notes.get() + 1);
        self.documents.get()
    }

    /// The note of `document` is done. One that failed stays open.
    fn noted(&self, document: u32) {
        if document == self.documents.get() {
            let open = self.open_notes.get();
            self.open_notes.set(open.saturating_sub(1));
        }
    }

    /// Whether the document is asked now. Not twice when nothing changed, and not when it
    /// may not know of a text.
    fn asks(&self) -> bool {
        let knows = self.open_notes.get() == 0 && !self.waits(|sent| sent.text != Text::None);
        let asks = self.typed.get() && self.asked.get() == Asked::No && knows;
        if asks {
            self.asked.set(Asked::Yes);
        }
        asks
    }

    /// The page has no text, as an answer to the question put to it at `changes`. Whether
    /// that still holds.
    fn is_empty(&self, changes: u32) -> bool {
        let holds = self.changes.get() == changes;
        if holds {
            self.asked.set(Asked::Empty);
        }
        holds
    }
}

/// typed_text.js, with what it asks: `{ note: true }`, with `lost` when the focus has moved
/// since and `taken` when only the page did something with a plain key, or `{ echoed }` for
/// the answer to a form or not.
fn typed_text(asks: &str) -> String {
    include_str!("typed_text.js").replace("ASKS", asks)
}

/// What an input event may bring into a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Text {
    /// A character key that is no shortcut.
    Typed,
    /// What an input method composes, or made of it.
    Composed,
    Space,
    /// Cmd+V or Ctrl+V.
    Pasted,
    None,
}

fn text_of(event: &InputEvent) -> Text {
    match event {
        InputEvent::Keyboard(key) if key.event.state == KeyState::Down => {
            let Key::Character(typed) = &key.event.key else {
                return Text::None;
            };
            let shortcut = Modifiers::CONTROL | Modifiers::META;
            if !key.event.modifiers.intersects(shortcut) {
                if typed == " " {
                    Text::Space
                } else {
                    Text::Typed
                }
            } else if typed.eq_ignore_ascii_case("v") {
                Text::Pasted
            } else {
                Text::None
            }
        }
        InputEvent::Ime(ImeEvent::Composition(composed)) if !composed.data.is_empty() => {
            Text::Composed
        }
        _ => Text::None,
    }
}

/// A press of the mouse or of a key: somebody does something in the page.
fn is_press(event: &InputEvent) -> bool {
    match event {
        InputEvent::Keyboard(key) => key.event.state == KeyState::Down,
        InputEvent::MouseButton(button) => button.action == servo::MouseButtonAction::Down,
        _ => false,
    }
}

/// Whether the focus may be elsewhere after this event: a click, Tab, Enter, an arrow key or
/// a shortcut. Not after the keys that go with the typing.
fn moves_focus(event: &InputEvent) -> bool {
    use servo::NamedKey::{Alt, AltGraph, Backspace, CapsLock, Control, Delete, Meta, Shift};
    let stays = matches!(event, InputEvent::Keyboard(key) if matches!(
        key.event.key,
        Key::Named(Alt | AltGraph | Backspace | CapsLock | Control | Delete | Meta | Shift)
    ));
    is_press(event) && !stays
}

/// Where a tab is in its history, for the way back from a download
/// ([`Engine::leave_download`]). Shared by the page and its delegate.
#[derive(Default)]
struct Steps {
    at: Cell<usize>,
    shown: RefCell<Option<Url>>,
    /// The last page that was asked for was added after the one shown then, and did not
    /// take its place.
    added: Cell<bool>,
    /// The address that was asked for last, before any redirect, and whether with a form.
    /// Taken by the entry it leads to.
    asked: RefCell<String>,
    asking: Cell<Option<bool>>,
    /// Of each entry, whether its page is the answer to a form that was sent. Servo cannot
    /// send one a second time: it shows an error in the place of a page it did not keep, and
    /// does not say which ones it keeps. So there is no way back to such a page.
    sent: RefCell<Vec<bool>>,
    back: RefCell<Back>,
    /// The entry of the download the tab left, which is ahead of it now. A step forward
    /// would lead to "Unknown content type", or save the file once more.
    left: Cell<Option<usize>>,
    /// The tab stays on what Servo made of a download: it has no page to go back to.
    on_file: Cell<bool>,
}

/// The way back from a download, which nobody asked for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
enum Back {
    #[default]
    No,
    /// From the download that was asked for at `file`, with what the tools count as shown
    /// ([`crate::page_loads::PageLoads::stayed`]). Servo reports the step at once, and with
    /// the address `from` of the download when it has to load the page `again`: the tab is
    /// back when another address is shown.
    Going {
        file: String,
        from: Option<Url>,
        shown: u64,
        again: bool,
    },
    /// The tab is back `since` then. A page that was loaded `again` may start the same
    /// download again by script: round and round. Its request is answered with nothing for
    /// [`STARTS_AGAIN`], or until somebody presses something. A page that Servo kept runs on,
    /// and what it asks for is wanted. But Servo also shows one that it does not keep when the
    /// tab is back before that page has ended, and then the page loads itself again.
    There {
        file: String,
        shown: u64,
        again: bool,
        since: std::time::Instant,
    },
}

/// Whether two addresses differ in their fragment at most.
pub fn same_document(one: &str, other: &str) -> bool {
    one.split('#').next() == other.split('#').next()
}

/// How long after it was loaded a page starts its download by itself at the latest. What
/// comes later is a script that asks for the file once more, as an agent's does.
const STARTS_AGAIN: std::time::Duration = std::time::Duration::from_secs(10);

impl Steps {
    fn shows(&self, at: usize, url: &Option<Url>) -> bool {
        self.at.get() == at && *self.shown.borrow() == *url
    }

    /// The tab shows entry `at` of its history, `url`. Gives what the tools count as shown
    /// when that is the way back from a download.
    fn history(&self, at: usize, url: Option<Url>) -> Option<u64> {
        if self.shows(at, &url) {
            return self.loaded_again();
        }
        let before = self.at.replace(at);
        self.shown.replace(url);
        if at < before {
            // A page that was loaded again asked last, and got no entry of its own.
            self.asking.take();
        }
        self.added.set(at == before + 1);
        // Another entry took the place of the download, also one the page made without a
        // request: a link to a part of it, or an address it gave itself.
        self.left.set(self.left.get().filter(|left| *left > at));
        self.on_file.set(false);
        let mut entries = self.sent.borrow_mut();
        if let Some(sent) = self.asking.take() {
            entries.truncate(at);
            entries.resize(at, true);
            entries.push(sent);
        } else if at >= entries.len() {
            // Another address the page gave itself.
            let sent = entries.last().copied().unwrap_or(true);
            entries.resize(at + 1, sent);
        }
        let mut back = self.back.borrow_mut();
        let Back::Going {
            file,
            from,
            shown,
            again,
        } = back.clone()
        else {
            return None;
        };
        if *self.shown.borrow() == from {
            return None;
        }
        *back = Back::There {
            file,
            shown,
            again,
            since: std::time::Instant::now(),
        };
        Some(shown)
    }

    /// A document began, or its entry in the history is told once more. What the tools count
    /// as shown when it is the page the tab went back to, which was loaded again.
    fn loaded_again(&self) -> Option<u64> {
        let mut back = self.back.borrow_mut();
        let Back::There {
            shown,
            again: true,
            since,
            ..
        } = &mut *back
        else {
            return None;
        };
        *since = std::time::Instant::now();
        Some(*shown)
    }

    /// The tab asks for a page at `url`. Whether that is refused: a form would be sent a
    /// second time, or a download start again, and nobody asked for either.
    fn asks(&self, method: &str, url: &str) -> bool {
        self.added.set(false);
        let reads = matches!(method, "GET" | "HEAD");
        // A form that is redirected counts as sent.
        let hop = self.asking.get().filter(|_| *self.asked.borrow() == url);
        let shown = self.shown.borrow();
        let is_page = shown
            .as_ref()
            .is_some_and(|shown| same_document(shown.as_str(), url));
        let mut back = self.back.borrow_mut();
        let refused = match &mut *back {
            Back::No => false,
            // Requests and steps reach the app on two ways: the page that was loaded again may
            // ask for the file before its step is told.
            Back::Going { file, again, .. } if *again && reads => file == url,
            Back::Going { again, .. } => {
                *again = true;
                !reads
            }
            Back::There { since, .. } if since.elapsed() >= STARTS_AGAIN => {
                *back = Back::No;
                false
            }
            Back::There { again, .. } if reads && is_page => {
                *again = true;
                false
            }
            Back::There { file, again, .. } => {
                let circle = *again && reads && file == url;
                if !circle {
                    *back = Back::No;
                }
                circle
            }
        };
        if !refused {
            self.on_file.set(false);
            url.clone_into(&mut self.asked.borrow_mut());
            self.asking.set(Some(!reads || hop == Some(true)));
        } else if !reads {
            // The tab stays on the download.
            *back = Back::No;
        }
        refused
    }

    /// The tab goes back from the download that was asked for last.
    fn leave(&self, shown: u64) {
        *self.back.borrow_mut() = Back::Going {
            file: self.asked.borrow().clone(),
            from: self.shown.borrow().clone(),
            shown,
            again: false,
        };
        self.left.set(Some(self.at.get()));
    }

    /// Somebody goes back or forward by hand.
    fn by_hand(&self) {
        self.back.take();
        self.asking.take();
    }

    /// Whether the document shown is the answer to a form, as far as is known.
    fn is_answer(&self) -> bool {
        let sent = self.sent.borrow().get(self.at.get()).copied();
        sent.unwrap_or(true)
    }

    /// Whether the entry shown was added after a page the tab can go back to.
    fn has_way_back(&self) -> bool {
        let before = self.at.get().checked_sub(1);
        let sent = |at: usize| self.sent.borrow().get(at).copied().unwrap_or(true);
        self.added.get() && before.is_some_and(|before| !sent(before))
    }

    /// Whether the next entry is a download the tab has left.
    fn download_ahead(&self) -> bool {
        self.left.get() == Some(self.at.get() + 1)
    }

    /// Somebody does something in the page: what it asks for now is wanted.
    fn pressed(&self) {
        let mut back = self.back.borrow_mut();
        if matches!(*back, Back::There { .. }) {
            *back = Back::No;
        }
    }
}

/// Decides each HTTP request before it is sent; dropping the load sends it.
/// The app's request hook: the requesting tab's [`webview_key`] (`None` for a load
/// no tab sent, such as a beacon) and the load.
type LoadHook = Rc<RefCell<Option<Box<dyn FnMut(Option<u64>, WebResourceLoad)>>>>;

/// A WebView id hashed to a u64: the same fixed-seed hash the network tap stamps
/// onto captured requests, so a request the app answers itself names its tab too.
pub(crate) fn webview_key(id: WebViewId) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::hash::DefaultHasher::new();
    id.hash(&mut hasher);
    hasher.finish()
}

struct Delegate {
    tab: TabId,
    events: Events,
    /// This tab's surface: a window it opens starts at the same size.
    context: Rc<SoftwareRenderingContext>,
    // Shared with the engine, which is borrowed while Servo calls the delegate.
    next_id: Rc<Cell<u32>>,
    opened: Rc<RefCell<Vec<Page>>>,
    controls: Controls,
    loads: LoadHook,
    page_loads: PageLoads,
    notifications: Rc<Cell<bool>>,
    typing: Rc<Typing>,
    steps: Rc<Steps>,
}

impl Delegate {
    fn push(&self, event: EngineEvent) {
        self.events.borrow_mut().push(event);
    }
}

impl WebViewDelegate for Delegate {
    fn notify_new_frame_ready(&self, webview: WebView) {
        self.page_loads.painted(webview_key(webview.id()));
        self.push(EngineEvent::FrameReady(self.tab));
    }

    fn notify_cursor_changed(&self, _: WebView, _: servo::Cursor) {
        self.push(EngineEvent::Cursor);
    }

    fn request_create_new(&self, parent: WebView, request: CreateNewWebViewRequest) {
        // Without a surface the request is dropped, which leaves the link dead.
        let Ok((context, frames)) = page_context(self.context.size()) else {
            return;
        };
        let context = Rc::new(context);
        let id = TabId(self.next_id.get());
        self.next_id.set(id.0 + 1);
        // The opener's init scripts (capture hooks, injections) apply to its windows too.
        let Some(scripts) = parent.user_content_manager() else {
            return;
        };
        let (typing, steps) = (Rc::<Typing>::default(), Rc::<Steps>::default());
        let webview = request
            .builder(context.clone())
            .user_content_manager(scripts.clone())
            .hidpi_scale_factor(parent.hidpi_scale_factor())
            .delegate(Rc::new(Delegate {
                tab: id,
                events: self.events.clone(),
                context: context.clone(),
                next_id: self.next_id.clone(),
                opened: self.opened.clone(),
                controls: self.controls.clone(),
                loads: self.loads.clone(),
                page_loads: self.page_loads.clone(),
                notifications: self.notifications.clone(),
                typing: typing.clone(),
                steps: steps.clone(),
            }))
            .build();
        // A scan tab's window is the scan's from its first request on: the app hears of
        // the window only after Servo may have sent that request.
        rever_scope::fence::add_scan_window(webview_key(webview.id()), webview_key(parent.id()));
        self.page_loads.opened(webview_key(webview.id()));
        self.opened.borrow_mut().push(Page {
            id,
            webview,
            context,
            scripts,
            hidden: Cell::new(false),
            framed: ShownFrames::default(),
            frames,
            input_at: Cell::new(None),
            typing,
            steps,
            #[cfg(target_os = "macos")]
            shown: Default::default(),
        });
        self.push(EngineEvent::Opened {
            id,
            opener: self.tab,
        });
    }

    fn load_web_resource(&self, webview: WebView, load: WebResourceLoad) {
        self.page_loads
            .sent(webview_key(webview.id()), &load.request);
        let request = &load.request;
        let page = request.is_for_main_frame && format!("{:?}", request.destination) == "Document";
        // The hook hears of each address of a chain of redirects. The way back goes by the
        // one that was asked for: a signed address behind it is another one each time.
        let first = request
            .headers
            .get(net::request_interceptor::FIRST_URL_HEADER);
        let first = first.and_then(|first| first.to_str().ok());
        let asked = first.unwrap_or(request.url.as_str());
        if page && self.steps.asks(request.method.as_str(), asked) {
            let nothing = crate::intercept::Decision::Fulfill {
                status: 204,
                headers: Vec::new(),
                body: Vec::new(),
            };
            return crate::intercept::answer(load, nothing);
        }
        if let Some(hook) = self.loads.borrow_mut().as_mut() {
            hook(Some(webview_key(webview.id())), load);
        }
    }

    fn notify_closed(&self, _: WebView) {
        self.push(EngineEvent::Closed(self.tab));
    }

    fn show_embedder_control(&self, _: WebView, control: EmbedderControl) {
        // An input method control means an `<input>`/`<textarea>` took focus: the engine
        // composes text there, so rever forwards the preedit. Remember it so a composition
        // elsewhere (a contenteditable, which shows no such control) is handled differently.
        if let EmbedderControl::InputMethod(ref ime) = control {
            self.typing.field.set(Some(ime.id()));
            self.typing.moved();
        }
        // Dropping a control answers it with "dismissed", so it is kept for the app.
        self.controls.borrow_mut().push((self.tab, control));
    }

    fn hide_embedder_control(&self, _: WebView, id: EmbedderControlId) {
        // The focused text control was blurred: later composition is in a contenteditable.
        if self.typing.field.get() == Some(id) {
            self.typing.field.set(None);
        }
        self.typing.moved();
    }

    fn notify_page_title_changed(&self, _: WebView, title: Option<String>) {
        self.push(EngineEvent::Title(self.tab, title.unwrap_or_default()));
    }

    fn notify_favicon_changed(&self, webview: WebView) {
        let icon = webview.favicon().and_then(|image| favicon_rgba(&image));
        self.push(EngineEvent::Favicon(self.tab, icon));
    }

    fn notify_load_status_changed(&self, webview: WebView, status: servo::LoadStatus) {
        self.page_loads.status(webview_key(webview.id()), status);
        if matches!(status, servo::LoadStatus::Started) {
            if let Some(shown) = self.steps.loaded_again() {
                self.page_loads.stayed(webview_key(webview.id()), shown);
            }
            self.typing.started();
            self.push(EngineEvent::LoadStarted(self.tab));
        }
    }

    fn notify_input_event_handled(
        &self,
        webview: WebView,
        event: InputEventId,
        result: InputEventResult,
    ) {
        let prevented = result.contains(InputEventResult::DefaultPrevented);
        let consumed = result.contains(InputEventResult::Consumed);
        self.typing.handled(event, prevented, consumed);
        self.page_loads
            .handled(webview_key(webview.id()), event, result);
    }

    fn notify_url_changed(&self, webview: WebView, url: Url) {
        self.page_loads.shows(webview_key(webview.id()), &url);
        self.push(EngineEvent::Url(self.tab, url.into()));
    }

    fn notify_history_changed(&self, webview: WebView, entries: Vec<Url>, at: usize) {
        let shown = entries.into_iter().nth(at);
        self.typing.changed();
        self.typing.moved();
        if let Some(shown) = self.steps.history(at, shown) {
            self.page_loads.stayed(webview_key(webview.id()), shown);
        }
    }

    // Only the notification permission is answered here; any other request is dropped,
    // which denies it, as before.
    fn request_permission(&self, _: WebView, request: PermissionRequest) {
        if matches!(request.feature(), PermissionFeature::Notifications) {
            if self.notifications.get() {
                request.allow();
            } else {
                request.deny();
            }
        }
    }

    fn show_notification(&self, _: WebView, notification: Notification) {
        if self.notifications.get() {
            self.push(EngineEvent::Notification {
                title: notification.title,
                body: notification.body,
            });
        }
    }

    fn show_console_message(&self, _: WebView, level: ConsoleLogLevel, message: String) {
        self.push(EngineEvent::Console {
            level: format!("{level:?}").to_lowercase(),
            message,
        });
    }
}

/// Where Servo's own debugging server listens and the token that admits a client:
/// the app is its only client, anyone else is refused by default.
type Devtools = Rc<RefCell<Option<(u16, String)>>>;

struct AppDelegate {
    devtools: Devtools,
    loads: LoadHook,
}

impl ServoDelegate for AppDelegate {
    fn notify_devtools_server_started(&self, port: u16, token: String) {
        *self.devtools.borrow_mut() = Some((port, token));
    }

    // A load no tab sent (`navigator.sendBeacon`) comes here and not to a tab's
    // delegate. Unhandled it would go out past every fence.
    fn load_web_resource(&self, load: WebResourceLoad) {
        if let Some(hook) = self.loads.borrow_mut().as_mut() {
            hook(None, load);
        }
    }
}

/// A port nothing listens on right now.
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .map_or(0, |address| address.port())
}

/// Frames a page shown again paints before a wheel or a click reaches it. Measured on
/// a covered window: the first wheel sent with the first frame was lost, one sent a
/// tenth of a second later was not. The first frame only puts the page back in the
/// scene; the second follows its own new display list.
const HIT_TEST_FRAMES: u8 = 2;

/// Frames a page painted since it was last shown, as far as hit testing cares.
#[derive(Default)]
struct ShownFrames(Cell<u8>);

impl ShownFrames {
    /// Shown again: the page is not in the hit test yet.
    fn shown(&self) {
        self.0.set(0);
    }

    fn painted(&self) {
        self.0.set(self.0.get().saturating_add(1));
    }

    /// Input waited the whole limit for the frames: count them as painted, so a page
    /// that paints no second frame does not hold every later event that long too.
    fn waited_out(&self) {
        self.0.set(self.0.get().max(HIT_TEST_FRAMES));
    }

    fn ready(&self) -> bool {
        self.0.get() >= HIT_TEST_FRAMES
    }
}

/// How often pages get an animation frame.
const FRAME_INTERVAL: std::time::Duration = std::time::Duration::from_micros(16_667);

/// How often a page on screen in a window without focus gets one
/// ([`Engine::set_slow_frames`]). An idle Wikipedia article then takes 4.4 times fewer
/// instructions and 8.7 times less energy than at the full rate, but only 15% less CPU
/// time: macOS moves work this light to its efficiency cores and to a lower clock.
const SLOW_FRAME_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);

/// How long after the last input to a page its frames stay at the full rate: a hover, a
/// wheel or a click in a window without focus still moves smoothly to its end.
const INPUT_FULL_RATE: std::time::Duration = std::time::Duration::from_secs(2);

/// An animation frame a page asked for.
struct AskedFrame {
    start: Box<dyn Fn() + Send>,
    /// The page's frames are slowed. Read again until the frame starts: a page back at
    /// the full rate gets the frame it waits for at once.
    slow: Arc<AtomicBool>,
    at: std::time::Instant,
}

enum PacerMessage {
    Frame(AskedFrame),
    /// A page is back at the full rate: look at the waiting frames again.
    FullRate,
}

/// Starts the pages' animation frames at most [`FRAME_INTERVAL`] apart. Servo's own
/// timer starts one every 8ms, and every frame of an animated page lays out and builds
/// the whole document again: an idle Wikipedia article (a pulsing dot in its header)
/// kept 0.85 of a core busy with frames a 60Hz screen never showed.
struct FramePacer(std::sync::mpsc::Sender<PacerMessage>);

impl FramePacer {
    fn start(interval: std::time::Duration, slow_interval: std::time::Duration) -> Self {
        let (sender, messages) = std::sync::mpsc::channel();
        let _ = std::thread::Builder::new()
            .name("FramePacer".to_owned())
            .spawn(move || Self::run(&messages, interval, slow_interval));
        Self(sender)
    }

    fn run(
        messages: &std::sync::mpsc::Receiver<PacerMessage>,
        interval: std::time::Duration,
        slow_interval: std::time::Duration,
    ) {
        use std::sync::mpsc::RecvTimeoutError;
        let mut waiting: Vec<AskedFrame> = Vec::new();
        // When the last frame at the full rate started. A slow page's frame does not
        // count: it would push back the next frame of a page at the full rate.
        let mut last = std::time::Instant::now();
        loop {
            let due = |frame: &AskedFrame| {
                if frame.slow.load(Ordering::Relaxed) {
                    frame.at + slow_interval
                } else {
                    last + interval
                }
            };
            let message = match waiting.iter().map(due).min() {
                None => messages.recv().map_err(RecvTimeoutError::from),
                Some(first) => messages
                    .recv_timeout(first.saturating_duration_since(std::time::Instant::now())),
            };
            match message {
                Ok(PacerMessage::Frame(frame)) => waiting.push(frame),
                Ok(PacerMessage::FullRate) => {}
                Err(RecvTimeoutError::Timeout) => {
                    let now = std::time::Instant::now();
                    // Every page whose frame is due starts it now.
                    let (starting, later): (Vec<_>, Vec<_>) =
                        waiting.into_iter().partition(|frame| due(frame) <= now);
                    waiting = later;
                    if starting
                        .iter()
                        .any(|frame| !frame.slow.load(Ordering::Relaxed))
                    {
                        last = now;
                    }
                    for frame in starting {
                        (frame.start)();
                    }
                }
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    /// The driver of one page's frames, at the full rate until slowed.
    fn page(&self) -> PageFrames {
        PageFrames {
            pacer: self.0.clone(),
            slow: Arc::new(AtomicBool::new(false)),
        }
    }
}

/// One page's animation frames, started by the thread of the [`FramePacer`].
struct PageFrames {
    pacer: std::sync::mpsc::Sender<PacerMessage>,
    slow: Arc<AtomicBool>,
}

impl PageFrames {
    fn set_slow(&self, slow: bool) {
        if self.slow.swap(slow, Ordering::Relaxed) && !slow {
            let _ = self.pacer.send(PacerMessage::FullRate);
        }
    }
}

impl servo::RefreshDriver for PageFrames {
    fn observe_next_frame(&self, start: Box<dyn Fn() + Send + 'static>) {
        let frame = AskedFrame {
            start,
            slow: self.slow.clone(),
            at: std::time::Instant::now(),
        };
        // Without the thread the frame starts at once, as unpaced as Servo's own.
        if let Err(std::sync::mpsc::SendError(PacerMessage::Frame(frame))) =
            self.pacer.send(PacerMessage::Frame(frame))
        {
            (frame.start)();
        }
    }
}

/// A page's surface, and its animation frames paced by the one [`FramePacer`].
fn page_context(
    size: PhysicalSize<u32>,
) -> Result<(SoftwareRenderingContext, Rc<PageFrames>), impl std::fmt::Debug> {
    thread_local! {
        static PACER: FramePacer = FramePacer::start(FRAME_INTERVAL, SLOW_FRAME_INTERVAL);
    }
    let frames = Rc::new(PACER.with(FramePacer::page));
    #[cfg(windows)]
    let on_the_card = {
        let frames = frames.clone();
        on_the_graphics_card(|| {
            SoftwareRenderingContext::new_on_the_graphics_card(size, frames).inspect(say_what_draws)
        })
    };
    #[cfg(not(windows))]
    let on_the_card = None;
    on_the_card
        .map_or_else(
            || SoftwareRenderingContext::new_with_refresh_driver(size, frames.clone()),
            Ok,
        )
        .map(|context| (context, frames))
}

/// What `draw` made on the graphics card, or `None` where that failed: then the processor
/// draws, and every later page too, for the card is not asked again. What draws the pages
/// answers some failures of a driver with a failed assertion instead of an error.
#[cfg(any(windows, test))]
fn on_the_graphics_card<T, E: std::fmt::Debug>(draw: impl FnOnce() -> Result<T, E>) -> Option<T> {
    thread_local!(static CANNOT: Cell<bool> = const { Cell::new(false) });
    if CANNOT.get() {
        return None;
    }
    let why = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(draw)) {
        Ok(Ok(made)) => return Some(made),
        Ok(Err(error)) => format!("{error:?}"),
        Err(_) => "a failed assertion".to_owned(),
    };
    eprintln!("[rever] the graphics card cannot draw pages ({why}), so the processor does");
    CANNOT.set(true);
    None
}

/// Writes the graphics card into the log. A computer without one still names one, which is the
/// processor: "Microsoft Basic Render Driver".
#[cfg(windows)]
fn say_what_draws(context: &SoftwareRenderingContext) {
    static SAID: std::sync::Once = std::sync::Once::new();
    SAID.call_once(|| {
        let name = context.gleam_gl_api().get_string(gleam::gl::RENDERER);
        eprintln!("[rever] pages are drawn by {name}");
    });
}

#[derive(Clone)]
struct Waker(Arc<dyn Fn() + Send + Sync>);

impl EventLoopWaker for Waker {
    fn clone_box(&self) -> Box<dyn EventLoopWaker> {
        Box::new(self.clone())
    }

    fn wake(&self) {
        (self.0)();
    }
}

struct Page {
    id: TabId,
    webview: WebView,
    context: Rc<SoftwareRenderingContext>,
    scripts: Rc<UserContentManager>,
    /// Hidden from painting: Servo stops its animations and throttles its timers.
    hidden: Cell<bool>,
    /// Frames painted since the page was last shown.
    framed: ShownFrames,
    /// Starts the page's animation frames.
    frames: Rc<PageFrames>,
    /// When the page last got input, of the user or of an agent.
    input_at: Cell<Option<std::time::Instant>>,
    typing: Rc<Typing>,
    steps: Rc<Steps>,
    /// Frames handed to the window as they are, newest last. Kept until the window can
    /// no longer be drawing them, then given back to the swap chain to draw in again.
    #[cfg(target_os = "macos")]
    shown: std::cell::RefCell<std::collections::VecDeque<surfman::Surface>>,
}

impl Page {
    /// Hand `event` to the page.
    fn send(&self, event: InputEvent) -> InputEventId {
        let text = text_of(&event);
        self.send_text(event, text)
    }

    fn send_text(&self, event: InputEvent, text: Text) -> InputEventId {
        if is_press(&event) {
            self.steps.pressed();
        }
        let moves = moves_focus(&event);
        let id = self.webview.notify_input_event(event);
        if text != Text::None || moves {
            self.typing.sent(id, text);
        } else {
            self.typing.changed();
        }
        id
    }
}

/// How many frames a page keeps for the window: the one shown, and the ones the GPU
/// may still be drawing from. Given back sooner, the next frame is drawn into a picture
/// that is on screen.
#[cfg(target_os = "macos")]
const SHOWN_FRAMES: usize = 3;

#[cfg(target_os = "macos")]
impl Drop for Page {
    // A surfman surface panics when dropped: the swap chain destroys what it is given back.
    fn drop(&mut self) {
        for surface in self.shown.get_mut().drain(..) {
            self.context.recycle_presented(surface);
        }
    }
}

/// How long [`Engine::evaluate_in`] waits for a script and the promise it returns.
const EVALUATE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// A failed evaluation as the tools show it: what the script threw, as its message.
fn evaluation_error(error: JavaScriptEvaluationError) -> String {
    match error {
        // A thrown string or Symbol reads as Servo words an uncaught one; the tools
        // showed the value alone before.
        JavaScriptEvaluationError::EvaluationFailure(Some(info)) => {
            let message = &info.message;
            message
                .strip_prefix("uncaught exception: ")
                .unwrap_or(message)
                .to_owned()
        }
        other => format!("{other:?}"),
    }
}

/// A script that runs in every new document of some tabs, also after they slept.
struct InitScript {
    /// What it was handed out under: Servo removes one only by the handle it was added with.
    id: String,
    tabs: Vec<TabId>,
    script: Rc<UserScript>,
}

pub struct Engine {
    devtools: Devtools,
    servo: Servo,
    pages: Vec<Page>,
    /// The tab of every page there was, by its [`webview_key`].
    page_tabs: HashMap<u64, TabId>,
    /// The tabs an agent acted in last and not the user, each with the id of the agent.
    agents: RefCell<HashMap<TabId, Option<String>>>,
    events: Events,
    scale: f32,
    next_id: Rc<Cell<u32>>,
    /// Tabs the pages opened during the current pump.
    opened: Rc<RefCell<Vec<Page>>>,
    controls: Controls,
    loads: LoadHook,
    page_loads: PageLoads,
    /// Where Servo reports the navigations of the pages to `page_loads`.
    load_status: Option<generic_channel::GenericSender<WebDriverLoadStatusMessage>>,
    /// Pages may show notifications (the menu's switch).
    notifications: Rc<Cell<bool>>,
    /// What the engine called itself at start, to go back to from mobile mode.
    desktop_user_agent: String,
    init_scripts: Vec<InitScript>,
    next_script: u32,
    /// The scripts every page gets ([`Engine::set_page_scripts`]).
    page_scripts: Vec<Rc<UserScript>>,
    /// Whether pages are told the color scheme is dark (`prefers-color-scheme`).
    dark: bool,
    wake: Arc<dyn Fn() + Send + Sync>,
    /// Servo's memory report, left here by its reply until the next pump.
    memory: Arc<Mutex<Option<MemoryReport>>>,
    /// The last field, so it goes after Servo has ended and written the files.
    logins: LoginCopies,
}

const COOKIE_JAR: &str = "cookie_jar.json";

/// What Servo keeps the user logged in with, and where a copy of it waits while it is
/// written. Servo writes these in place when it ends, so a full disk or a forced quit in
/// that moment leaves half a file.
fn login_files(profile_dir: &std::path::Path) -> [(std::path::PathBuf, std::path::PathBuf); 2] {
    [COOKIE_JAR, "auth_cache.json"].map(|name| {
        let copy = profile_dir.join(format!("{name}.before-quit"));
        (profile_dir.join(name), copy)
    })
}

/// Whether the file holds JSON. False without a file.
fn is_whole(file: &std::path::Path) -> bool {
    matches!(
        kept_file::read_json::<serde::de::IgnoredAny>(file),
        Ok(Some(_))
    )
}

/// To be called before Servo reads the login files in `profile_dir`: it takes a broken one
/// for empty and writes over it at the next quit. A broken file gets another name, and the
/// copy from before the last quit takes its place. Returns the new names of the files that
/// have no such copy.
pub fn keep_unreadable_logins(profile_dir: &std::path::Path) -> Vec<String> {
    let mut lost = Vec::new();
    for (file, copy) in login_files(profile_dir) {
        if is_whole(&file) {
            let _ = std::fs::remove_file(copy);
            continue;
        }
        let aside = match kept_file::set_aside(&file) {
            Ok(aside) => aside,
            Err(error) => {
                eprintln!("rever: {}: {error}", file.display());
                continue;
            }
        };
        // Also without a broken file: the app may have ended after it got its new name.
        let restored = is_whole(&copy) && std::fs::rename(&copy, &file).is_ok();
        if let Some(aside) = &aside {
            eprintln!("rever: a login file is now {aside}, restored: {restored}");
        }
        lost.extend(aside.filter(|_| !restored));
    }
    lost
}

/// The copies of the login files, there only while Servo ends.
struct LoginCopies {
    profile_dir: std::path::PathBuf,
    /// When Servo was about to start.
    started: std::time::SystemTime,
}

impl LoginCopies {
    fn new(profile_dir: std::path::PathBuf) -> Self {
        Self {
            profile_dir,
            started: std::time::SystemTime::now(),
        }
    }

    fn make(&self) {
        for (file, copy) in login_files(&self.profile_dir) {
            // Without a file there is nothing to lose yet.
            let _ = std::fs::copy(file, copy);
        }
    }
}

impl Drop for LoginCopies {
    fn drop(&mut self) {
        for (file, copy) in login_files(&self.profile_dir) {
            // Windows flushes only what is open for writing.
            let mut open = std::fs::OpenOptions::new();
            open.read(true).write(cfg!(windows));
            let on_disk = || open.open(&file).and_then(|file| file.sync_all());
            if is_whole(&file) && on_disk().is_ok() {
                let _ = std::fs::remove_file(copy);
                if file.ends_with(COOKIE_JAR) {
                    crate::profile_windows::jar_is_written(&file, self.started);
                }
            }
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // Servo is a field, so it ends after this.
        self.logins.make();
    }
}

impl Engine {
    /// `wake` is called from Servo's threads whenever [`Engine::pump`] should run
    /// on the main thread.
    /// `profile_dir` is where Servo keeps its persistent state (cookies, HSTS,
    /// auth cache) between runs.
    /// `page_loads` is kept up to date with every page's loads and input.
    pub fn new(
        wake: impl Fn() + Send + Sync + 'static,
        scale: f32,
        profile_dir: std::path::PathBuf,
        page_loads: PageLoads,
    ) -> Self {
        // Servo's TLS stack needs a process-wide crypto provider; GPUI may have installed one already.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let _ = std::fs::create_dir_all(&profile_dir);
        let logins = LoginCopies::new(profile_dir.clone());
        let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(wake);
        let proxy = crate::profile_windows::engine_proxy().unwrap_or_default();
        // `mask-image` parses only with this on; icon sets (Wikipedia's among them) draw
        // every icon as a colored box masked by an SVG, a black square without it.
        stylo_static_prefs::set_pref!("layout.css.masking.enabled", true);
        // `background-clip: text` with `-webkit-text-fill-color: transparent` is the
        // gradient-text idiom (hero headings on careernote.io and most landing pages).
        // Both parse only with these on; without them the gradient paints as a solid box
        // behind black text. See servo-layout's `background::is_text_clip`.
        stylo_static_prefs::set_pref!("layout.css.background-clip.text.enabled", true);
        stylo_static_prefs::set_pref!("layout.css.webkit-text-fill-color.enabled", true);
        let servo = ServoBuilder::default()
            // Where Servo reads and writes cookie_jar.json, so logins survive a restart.
            .opts(servo::Opts {
                config_dir: Some(profile_dir),
                ..Default::default()
            })
            // Web-platform features Servo ships but leaves off by default (see
            // `enable_web_features`). React/editor sites fail without them.
            .preferences(servo::Preferences {
                session_history_max_length: KEPT_DOCUMENTS,
                // The breakpoint tools drive pages through Servo's debugging server.
                // It keeps the source of every script and every console message of
                // every page visited, for a client that may attach later: 60MB after
                // six news sites, and growing. Those tools are hidden for now, so the
                // server starts only when asked for.
                devtools_server_enabled: debugging_server_wanted(
                    std::env::var(DEBUGGING_SERVER_ENV).ok().as_deref(),
                ),
                // Responses kept in memory to answer a request again without the
                // network: counted in addresses, whatever their size. Servo's 5,000
                // came to several hundred MB in a long session.
                network_http_cache_size: HTTP_CACHE_ADDRESSES,
                // On this machine only. Servo reports the port it was told, not the
                // one it got, so a free one is picked here first.
                devtools_server_listen_address: format!("127.0.0.1:{}", free_port()),
                // A proxy window's proxy: every request and WebSocket of this process.
                network_http_proxy_uri: proxy.clone(),
                network_https_proxy_uri: proxy,
                ..{
                    let mut p = servo::Preferences::default();
                    enable_web_features(&mut p);
                    p
                }
            })
            .event_loop_waker(Box::new(Waker(wake.clone())))
            .build();
        let devtools = Devtools::default();
        let loads = LoadHook::default();
        servo.set_delegate(Rc::new(AppDelegate {
            devtools: devtools.clone(),
            loads: loads.clone(),
        }));
        Self {
            devtools,
            servo,
            pages: Vec::new(),
            page_tabs: HashMap::new(),
            agents: RefCell::default(),
            events: Events::default(),
            scale,
            next_id: Rc::new(Cell::new(1)),
            opened: Rc::default(),
            controls: Rc::default(),
            loads,
            load_status: page_loads.listen(),
            page_loads,
            notifications: Rc::default(),
            desktop_user_agent: servo::prefs::get().user_agent.clone(),
            init_scripts: Vec::new(),
            next_script: 1,
            page_scripts: Vec::new(),
            dark: false,
            wake,
            memory: Arc::default(),
            logins,
        }
    }

    /// Open a tab. Sizes are device pixels.
    pub fn open(&mut self, url: Url, size: PhysicalSize<u32>) -> Result<TabId, String> {
        let id = self.reserve();
        self.open_as(id, url, size)?;
        Ok(id)
    }

    /// Open a tab that starts with a copy of the session storage of the tab `source`:
    /// the whole-tab copy a window that `source` opens gets, made before the page's
    /// first script runs. Each origin still reads its own area only. Without a page
    /// in `source` the tab opens as any other.
    pub fn open_with_session_of(
        &mut self,
        url: Url,
        size: PhysicalSize<u32>,
        source: TabId,
    ) -> Result<TabId, String> {
        let id = self.reserve();
        self.open_page(id, url, size, Some(source))?;
        Ok(id)
    }

    /// An id for a tab whose page is opened later with [`Engine::open_as`].
    pub fn reserve(&self) -> TabId {
        let id = TabId(self.next_id.get());
        self.next_id.set(id.0 + 1);
        id
    }

    /// Open the page of the tab `id`: one that was reserved, or closed to sleep.
    pub fn open_as(&mut self, id: TabId, url: Url, size: PhysicalSize<u32>) -> Result<(), String> {
        self.open_page(id, url, size, None)
    }

    fn open_page(
        &mut self,
        id: TabId,
        url: Url,
        size: PhysicalSize<u32>,
        session_of: Option<TabId>,
    ) -> Result<(), String> {
        let (context, frames) = page_context(size)
            .map_err(|error| format!("could not create a rendering surface: {error:?}"))?;
        let context = Rc::new(context);
        let scripts = Rc::new(UserContentManager::new(&self.servo));
        // `window.__reverAi`: the tools call it to show what the agent does on the page.
        // Windows the page opens share this manager, so they get it too.
        scripts.add_script(Rc::new(UserScript::new(
            rever_inject::visualizer::VISUALIZER_INIT_SCRIPT.to_owned(),
            None,
        )));
        let own = self.init_scripts.iter();
        let own = own.filter(|init| init.tabs.contains(&id));
        for script in self.page_scripts.iter().chain(own.map(|init| &init.script)) {
            scripts.add_script(script.clone());
        }
        let (typing, steps) = (Rc::<Typing>::default(), Rc::<Steps>::default());
        let mut builder = WebViewBuilder::new(&self.servo, context.clone());
        // Asked of Servo before the page: no script of it runs ahead of the copy.
        if let Some(source) = session_of.and_then(|tab| self.page(tab)) {
            builder = builder.clone_session_storage_from(&source.webview);
        }
        let webview = builder
            .user_content_manager(scripts.clone())
            .url(url)
            .hidpi_scale_factor(euclid::Scale::new(self.scale))
            .delegate(Rc::new(Delegate {
                tab: id,
                events: self.events.clone(),
                context: context.clone(),
                next_id: self.next_id.clone(),
                opened: self.opened.clone(),
                controls: self.controls.clone(),
                loads: self.loads.clone(),
                page_loads: self.page_loads.clone(),
                notifications: self.notifications.clone(),
                typing: typing.clone(),
                steps: steps.clone(),
            }))
            .build();
        webview.notify_theme_change(page_theme(self.dark));
        self.page_loads.opened(webview_key(webview.id()));
        self.page_tabs.insert(webview_key(webview.id()), id);
        self.watch_loads(&webview);
        self.pages.push(Page {
            id,
            webview,
            context,
            scripts,
            hidden: Cell::new(false),
            framed: ShownFrames::default(),
            frames,
            input_at: Cell::new(None),
            typing,
            steps,
            #[cfg(target_os = "macos")]
            shown: Default::default(),
        });
        self.mark_agents_page(id);
        Ok(())
    }

    /// Have Servo report the page's navigations to `page_loads`.
    fn watch_loads(&self, webview: &WebView) {
        if let Some(sender) = &self.load_status {
            self.servo
                .execute_webdriver_command(WebDriverCommandMsg::AddLoadStatusSender(
                    webview.id(),
                    sender.clone(),
                ));
        }
    }

    /// Whether the tab is being painted ([`Engine::set_painting`]).
    pub fn painting(&self, id: TabId) -> bool {
        self.page(id).is_some_and(|page| !page.hidden.get())
    }

    /// Pointer and wheel events reach the page: it paints, and painted
    /// [`HIT_TEST_FRAMES`] frames since it was last shown.
    pub fn hit_testable(&self, id: TabId) -> bool {
        self.page(id)
            .is_some_and(|page| !page.hidden.get() && page.framed.ready())
    }

    /// Input for the tab waited the whole limit for its frames: from now on it counts as
    /// hit testable until it is shown again.
    pub fn input_waited_out(&self, id: TabId) {
        if let Some(page) = self.page(id) {
            page.framed.waited_out();
        }
    }

    /// Paint the tab, or stop: a page nobody looks at keeps no animations running,
    /// lets WebRender drop what it drew and gives its surfaces back (54MB measured for
    /// a tab of 2040x1492 pixels). The page itself stays as it is, at the size it had.
    /// No frame can be read from it until it is painted again.
    pub fn set_painting(&self, id: TabId, paint: bool) {
        let Some(page) = self.page(id) else {
            return;
        };
        if page.hidden.get() == !paint {
            return;
        }
        page.hidden.set(!paint);
        if paint {
            page.framed.shown();
            page.context.unpark();
            page.webview.show();
        } else {
            page.webview.hide();
            // The frames the window was given are surfaces too.
            self.forget_shown(id);
            page.context.park();
        }
    }

    /// Start the tab's animation frames only every [`SLOW_FRAME_INTERVAL`], or at the
    /// full rate again: then the frame it waits for starts at once. A page that got
    /// input within [`INPUT_FULL_RATE`] is not slowed yet.
    pub fn set_slow_frames(&self, id: TabId, slow: bool) {
        if let Some(page) = self.page(id) {
            let used = page
                .input_at
                .get()
                .is_some_and(|at| at.elapsed() < INPUT_FULL_RATE);
            page.frames.set_slow(slow && !used);
        }
    }

    /// Give the frames the window was given of `id` back to its page: none of them is
    /// drawn any more.
    pub fn forget_shown(&self, id: TabId) {
        #[cfg(target_os = "macos")]
        if let Some(page) = self.page(id) {
            for surface in page.shown.borrow_mut().drain(..) {
                page.context.recycle_presented(surface);
            }
        }
        #[cfg(not(target_os = "macos"))]
        let _ = id;
    }

    /// End the tab's page for good: what was added for the tab goes too.
    pub fn close(&mut self, id: TabId) {
        self.sleep(id);
        self.agents.get_mut().remove(&id);
        self.init_scripts.retain_mut(|init| {
            init.tabs.retain(|tab| *tab != id);
            !init.tabs.is_empty()
        });
    }

    /// End the tab's page until [`Engine::open_as`] opens it again.
    pub fn sleep(&mut self, id: TabId) {
        if let Some(page) = self.webview_u64(id) {
            self.page_loads.closed(page);
            rever_scope::fence::user_acts(page);
        }
        self.pages.retain(|page| page.id != id);
    }

    /// The tab's WebView id hashed to a u64 — the same key the network tap
    /// stamps onto captured requests (same fixed-seed hash of the same
    /// WebViewId), so a tab index resolves to its captured requests.
    pub fn webview_u64(&self, id: TabId) -> Option<u64> {
        Some(webview_key(self.page(id)?.webview.id()))
    }

    /// Make the tab one of the running scan's: the request hook judges what it sends
    /// ([`rever_scope::fence::is_scan_tab`]). `worker` is the session that acts there.
    pub fn enrol_scan_tab(&self, id: TabId, worker: Option<&rever_tools_api::caller::AgentId>) {
        let Some(page) = self.page(id) else {
            return;
        };
        let key = webview_key(page.webview.id());
        rever_scope::fence::add_scan_tab(key);
        if let Some(worker) = worker {
            rever_scope::fence::add_worker_tab(worker.as_str(), key);
        }
        // A page it shows already: the hook sees the later ones.
        if let Some(url) = page.webview.url() {
            rever_scope::fence::add_scan_page(url.as_str());
        }
    }

    /// An agent acts in the tab: what its page sends next is the agent's, and the rules of
    /// the Scope editor hold for it ([`rever_scope::fence::rule_hold_reason`]).
    pub fn agent_acts(&self, id: TabId, by: Option<&rever_tools_api::caller::AgentId>) {
        let by = by.map(|by| by.as_str().to_owned());
        self.agents.borrow_mut().insert(id, by);
        self.mark_agents_page(id);
    }

    /// Tell the request hook of the page of a tab an agent acts in: a tab that slept has a new
    /// one when it wakes.
    fn mark_agents_page(&self, id: TabId) {
        if let Some(by) = self.agents.borrow().get(&id)
            && let Some(page) = self.page(id)
        {
            let shows = page.webview.url();
            let shows = shows.as_ref().map(|url| url.as_str());
            let key = webview_key(page.webview.id());
            rever_scope::fence::agent_acts(key, shows, by.as_deref());
        }
    }

    /// The user acts in the tab: what its page sends next is theirs.
    pub fn user_acts(&self, id: TabId) {
        self.agents.borrow_mut().remove(&id);
        if let Some(key) = self.webview_u64(id) {
            rever_scope::fence::user_acts(key);
        }
    }

    /// Whether the tab's page finished loading, or its load was stopped, and no other page is on
    /// its way. A tab that is gone has not.
    pub fn loaded(&self, id: TabId) -> bool {
        self.page(id).is_some_and(|page| {
            let state = self.page_loads.get(webview_key(page.webview.id()));
            let on_its_way = state.is_some_and(|state| state.pending);
            !on_its_way
                && matches!(
                    page.webview.load_status(),
                    servo::LoadStatus::Complete | servo::LoadStatus::Stopped
                )
        })
    }

    /// Whether the tab holds text somebody typed, as far as is known: closing its page
    /// would lose it.
    pub fn typed(&self, id: TabId) -> bool {
        self.page(id).is_some_and(|page| page.typing.holds_text())
    }

    /// Have the document remember where the text went that somebody just typed.
    fn note_typing(&self, page: &Page) {
        if !page.typing.to_note.take() {
            return;
        }
        let typing = page.typing.clone();
        let document = typing.notes();
        let (lost, taken) = (typing.lost.take(), !typing.certain.take());
        let note = typed_text(&format!("{{ note: true, lost: {lost}, taken: {taken} }}"));
        self.evaluate(page.id, note, move |answer| {
            if matches!(answer, Ok(JSValue::Boolean(true))) {
                typing.noted(document);
            }
        });
    }

    /// The tab would go to sleep but for its typed text: ask the document whether that is
    /// still there. [`EngineEvent::NoText`] says that it is not. False when there is nothing
    /// to ask, or nothing changed since the last time.
    pub fn ask_for_text(&self, id: TabId) -> bool {
        let Some(page) = self.page(id).filter(|page| page.typing.asks()) else {
            return false;
        };
        let (typing, events) = (page.typing.clone(), self.events.clone());
        let changes = typing.changes.get();
        let question = typed_text(&format!("{{ echoed: {} }}", page.steps.is_answer()));
        self.evaluate(id, question, move |answer| {
            if matches!(answer, Ok(JSValue::Boolean(false))) && typing.is_empty(changes) {
                events.borrow_mut().push(EngineEvent::NoText);
            }
        });
        true
    }

    /// Something was pasted into the page through its context menu.
    pub fn pasted(&self, id: TabId) {
        if let Some(page) = self.page(id) {
            page.typing.changed();
            page.typing.took_text(true);
            self.note_typing(page);
        }
    }

    /// The tab whose page has this [`webview_key`], or had it before the tab slept. The tab
    /// can be closed.
    pub fn tab_ever_of(&self, key: u64) -> Option<TabId> {
        self.page_tabs.get(&key).copied()
    }

    /// The tab whose page has this [`webview_key`].
    pub fn tab_of(&self, key: u64) -> Option<TabId> {
        let page = self
            .pages
            .iter()
            .find(|page| webview_key(page.webview.id()) == key)?;
        Some(page.id)
    }

    /// The address the tab shows.
    pub fn url(&self, id: TabId) -> Option<String> {
        Some(self.page(id)?.webview.url()?.into())
    }

    /// Whether the tab shows what Servo made of the download at `url`, behind the page it
    /// was asked for on. Not when it took the place of that page in the history.
    pub fn shows_download(&self, id: TabId, url: &str) -> bool {
        self.page(id).is_some_and(|page| page.steps.has_way_back())
            && self.url(id).is_some_and(|shown| same_document(&shown, url))
    }

    /// The download at `url` has no page to go back to: the tab stays on it, once it is shown.
    pub fn stay_on_download(&self, id: TabId, url: &str) {
        if self.url(id).is_some_and(|shown| same_document(&shown, url))
            && let Some(page) = self.page(id)
        {
            page.steps.on_file.set(true);
        }
    }

    /// Whether the tab stays on a download. Its address asks for the file once more.
    pub fn is_on_download(&self, id: TabId) -> bool {
        self.page(id).is_some_and(|page| page.steps.on_file.get())
    }

    /// Go back from the page Servo made of a download to the one it was asked for on. The
    /// tab stays when there is none.
    pub fn leave_download(&self, id: TabId) {
        if let Some(page) = self.page(id).filter(|page| page.webview.can_go_back()) {
            let key = webview_key(page.webview.id());
            page.steps.leave(self.page_loads.shown_before(key));
            page.webview.go_back(1);
        }
    }

    fn page(&self, id: TabId) -> Option<&Page> {
        self.pages.iter().find(|page| page.id == id)
    }

    /// Let Servo process its queue; returns what changed.
    pub fn pump(&mut self) -> Vec<EngineEvent> {
        self.servo.spin_event_loop();
        // A window a page opened has not been told the color scheme yet.
        for page in self.opened.borrow().iter() {
            let key = webview_key(page.webview.id());
            self.page_tabs.insert(key, page.id);
            page.webview.notify_theme_change(page_theme(self.dark));
            self.watch_loads(&page.webview);
            // It shares the scripts of the page that opened it, and has them back after it
            // slept.
            for init in &mut self.init_scripts {
                let mut openers = self
                    .pages
                    .iter()
                    .filter(|open| init.tabs.contains(&open.id));
                if openers.any(|open| Rc::ptr_eq(&open.scripts, &page.scripts)) {
                    init.tabs.push(page.id);
                }
            }
        }
        self.pages.append(&mut self.opened.borrow_mut());
        for page in &self.pages {
            self.note_typing(page);
        }
        let mut events = std::mem::take(&mut *self.events.borrow_mut());
        for event in &events {
            if let EngineEvent::FrameReady(id) = event
                && let Some(page) = self.page(*id)
            {
                page.framed.painted();
            }
        }
        if let Some(report) = self.memory.lock().ok().and_then(|mut slot| slot.take()) {
            events.push(EngineEvent::Memory(report));
        }
        address_first(&mut events);
        events
    }

    /// Drop what Servo keeps only to be faster: the in-memory HTTP cache and the
    /// documents kept for going back.
    // shortcut: WebRender's own memory pressure call (a servo-paint patch) freed
    // nothing measurable on Wikipedia tabs, so it is not made; try it again for
    // image-heavy pages.
    pub fn release_caches(&self) {
        self.servo.network_manager().clear_cache();
        self.drop_kept_documents();
    }

    /// Close the documents every tab keeps for going back; going back then loads the page
    /// again. Costs nothing when none is kept.
    pub fn drop_kept_documents(&self) {
        for page in &self.pages {
            // No step at all: our servo-constellation patch closes them for it.
            page.webview.go_back(0);
        }
    }

    /// Ask Servo what each page holds; the answer comes as [`EngineEvent::Memory`].
    /// Every script thread walks its documents for it, so call it sparingly.
    pub fn measure_memory(&self) {
        use servo::profile_traits::mem::{MemoryReportResult, ReportKind};
        let (slot, wake) = (self.memory.clone(), self.wake.clone());
        let answered = servo_base::generic_channel::GenericCallback::new(
            move |result: Result<MemoryReportResult, _>| {
                let Ok(result) = result else { return };
                let report = result
                    .results
                    .into_iter()
                    .flat_map(|process| process.reports)
                    // "Non-explicit" sizes cut across the others: counting them counts twice.
                    .filter(|report| !matches!(report.kind, ReportKind::NonExplicitSize))
                    .filter_map(|report| {
                        let label = report.path.into_iter().next()?;
                        label
                            .starts_with("url(")
                            .then_some((label, report.size as u64))
                    })
                    .collect();
                if let Ok(mut slot) = slot.lock() {
                    *slot = Some(report);
                }
                wake();
            },
        );
        if let Ok(answered) = answered {
            self.servo.create_memory_report(answered);
        }
    }

    /// Paint the tab's page and read it back as RGBA.
    /// Have `hook` decide every HTTP request of every tab before it is sent. It gets
    /// the requesting tab's webview key with each load.
    pub fn on_resource_load(&self, hook: impl FnMut(Option<u64>, WebResourceLoad) + 'static) {
        *self.loads.borrow_mut() = Some(Box::new(hook));
    }

    /// The dialogs and pickers the pages opened since the last call; each must be
    /// answered, or dropped to dismiss it.
    pub fn take_controls(&mut self) -> Vec<(TabId, EmbedderControl)> {
        std::mem::take(&mut *self.controls.borrow_mut())
    }

    /// Whether the focused editable of the tab is a native text control
    /// (`<input>`/`<textarea>`), where the engine composes text. `false` means the input
    /// method is composing in a `contenteditable` editing host, where composition is
    /// unsupported and preedit text must be withheld until the input method commits it.
    pub fn ime_is_form_control(&self, id: TabId) -> bool {
        self.page(id)
            .is_some_and(|page| page.typing.field.get().is_some())
    }

    /// Let a tab that is not on screen take in the frames it has built. WebRender
    /// hands every built frame to the tab's renderer, which takes them in only when it
    /// paints: a tab that was never painted kept each frame it ever built (128KB and
    /// more apiece), and a page animating in the background grew without end.
    pub fn settle(&self, id: TabId) {
        if let Some(page) = self.page(id) {
            page.webview.paint();
            page.context.present();
        }
    }

    /// The page of a tab that is painted: one that is not has no surface to read.
    fn painted_page(&self, id: TabId) -> Option<&Page> {
        self.page(id).filter(|page| !page.hidden.get())
    }

    pub fn frame(&self, id: TabId) -> Option<RgbaImage> {
        let page = self.painted_page(id)?;
        page.webview.paint();
        let size = page.context.size();
        let area =
            DeviceIntRect::from_size(DeviceIntSize::new(size.width as i32, size.height as i32));
        let image = page.context.read_to_image(area);
        page.context.present();
        image
    }

    /// The tab's frame in the byte order GPUI paints (BGRA, in an `RgbaImage`). Read that
    /// way from the GPU: the framebuffer is BGRA on macOS, so asking for RGBA made the
    /// driver convert every pixel and the app convert it back. Those two were the top of
    /// a profile taken while scrolling.
    pub fn frame_bgra(&self, id: TabId) -> Option<RgbaImage> {
        let page = self.painted_page(id)?;
        page.webview.paint();
        let size = page.context.size();
        page.context.make_current().ok()?;
        // Binds the surface's framebuffer, which is what is read.
        page.context.prepare_for_rendering();
        let gl = page.context.gleam_gl_api();
        // Servo's own readback does this for an OSMesa bug; kept to read the same way.
        gl.bind_vertex_array(0);
        // OpenGL ES, which ANGLE speaks on Windows, has no packed type for the same four bytes.
        let four_bytes = match gl.get_type() {
            gleam::gl::GlType::Gl => gleam::gl::UNSIGNED_INT_8_8_8_8_REV,
            gleam::gl::GlType::Gles => gleam::gl::UNSIGNED_BYTE,
        };
        let mut pixels = gl.read_pixels(
            0,
            0,
            size.width as i32,
            size.height as i32,
            gleam::gl::BGRA,
            four_bytes,
        );
        page.context.present();
        flip_rows(&mut pixels, size.width as usize * 4);
        RgbaImage::from_raw(size.width, size.height, pixels)
    }

    /// The tab's next frame as the GPU drew it, for the window to draw without a copy:
    /// reading it back and uploading it again took a third of the main thread on a page
    /// that animates.
    #[cfg(target_os = "macos")]
    pub fn frame_surface(
        &self,
        id: TabId,
    ) -> Option<objc2_core_foundation::CFRetained<objc2_core_video::CVPixelBuffer>> {
        self.frame_surface_keeping(id, SHOWN_FRAMES)
    }

    /// [`Engine::frame_surface`], with the page keeping only its `keep` newest frames
    /// out of its swap chain. A picture that changes twice a second keeps one: the
    /// one it shows.
    #[cfg(target_os = "macos")]
    pub fn frame_surface_keeping(
        &self,
        id: TabId,
        keep: usize,
    ) -> Option<objc2_core_foundation::CFRetained<objc2_core_video::CVPixelBuffer>> {
        let page = self.painted_page(id)?;
        page.webview.paint();
        page.context.present();
        let surface = page.context.take_presented()?;
        let native = page.context.native_surface(&surface);
        let mut buffer = std::ptr::null_mut();
        // SAFETY: the IOSurface is retained by `native` for the call; the pixel buffer
        // retains it from then on.
        let status = unsafe {
            objc2_core_video::CVPixelBufferCreateWithIOSurface(
                None,
                &native.0,
                None,
                std::ptr::NonNull::from(&mut buffer),
            )
        };
        let mut shown = page.shown.borrow_mut();
        shown.push_back(surface);
        while shown.len() > keep.max(1) {
            if let Some(old) = shown.pop_front() {
                page.context.recycle_presented(old);
            }
        }
        let buffer = std::ptr::NonNull::new(buffer)
            .filter(|_| status == objc2_core_video::kCVReturnSuccess)?;
        // SAFETY: the call created this pixel buffer. It is owned from here on.
        Some(unsafe { objc2_core_foundation::CFRetained::from_raw(buffer) })
    }

    /// The cookies sent to `url`, HTTP-only ones included.
    pub fn cookies(&self, url: Url) -> Vec<cookie::Cookie<'static>> {
        self.servo
            .site_data_manager()
            .cookies_for_url(url, CookieSource::HTTP)
    }

    /// Store a cookie as if `url` had set it. One that is already expired removes
    /// the cookie of that name, which is how a cookie is deleted.
    pub fn set_cookie(&self, url: Url, cookie: cookie::Cookie<'static>) {
        self.servo
            .site_data_manager()
            .set_cookie_for_url(url, cookie, None);
        // A kept page was made for the session of before.
        self.drop_kept_documents();
    }

    /// Clear the localStorage and sessionStorage of the origin of `url` and of no
    /// other origin. Answers the kinds that held data, or an error when the storage
    /// did not answer or could not delete. Only an http or https origin is cleared.
    pub fn clear_origin_storage(
        &self,
        url: &Url,
        local: bool,
        session: bool,
    ) -> Result<(bool, bool), String> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(format!("not a web origin: {}", url.scheme()));
        }
        let mut which = servo::StorageType::empty();
        which.set(servo::StorageType::Local, local);
        which.set(servo::StorageType::Session, session);
        let held = self
            .servo
            .site_data_manager()
            .clear_storage_for_origin(url, which)
            .ok_or("the storage of this origin could not be cleared")?;
        // A kept page still shows what it had read.
        self.drop_kept_documents();
        Ok((
            held.contains(servo::StorageType::Local),
            held.contains(servo::StorageType::Session),
        ))
    }

    /// Identify as a phone, or as the desktop browser again. The user agent is one
    /// setting for the whole engine, so it holds for every tab.
    pub fn set_mobile_user_agent(&self, mobile: bool) {
        let user_agent = if mobile {
            MOBILE_USER_AGENT.to_owned()
        } else {
            self.desktop_user_agent.clone()
        };
        self.apply_user_agent(&user_agent);
    }

    /// Switch the whole engine to a desktop identity from
    /// [`USER_AGENT_PROFILES`]. Like the mobile toggle, the user agent is one
    /// setting for the whole engine, so it holds for every tab.
    #[allow(dead_code)]
    pub fn set_user_agent_profile(&self, profile: &'static UserProfile) {
        self.apply_user_agent(profile.user_agent);
    }

    fn apply_user_agent(&self, user_agent: &str) {
        self.servo
            .set_preference("user_agent", PrefValue::Str(user_agent.to_owned()));
        // A kept page was made for the other identity.
        self.drop_kept_documents();
    }

    /// The port of Servo's debugging server and the token that admits a client;
    /// `None` until the server has started.
    pub fn devtools(&self) -> Option<(u16, String)> {
        self.devtools.borrow().clone()
    }

    /// Device pixels per CSS pixel.
    pub fn scale(&self) -> f32 {
        self.scale
    }

    /// Follow the window to a screen with a different backing scale factor. Updates the
    /// HiDPI scale on every live page so Servo lays out and hit-tests at the screen's
    /// real device-pixel ratio; without this a window opened on (or moved to) a screen
    /// of a different scale laid out at the old ratio, so the page looked shrunk and
    /// clicks landed off the pointer. New pages already open at [`Engine::scale`].
    pub fn set_scale(&mut self, scale: f32) {
        if self.scale == scale {
            return;
        }
        self.scale = scale;
        for page in &self.pages {
            page.webview
                .set_hidpi_scale_factor(euclid::Scale::new(scale));
        }
    }

    pub fn size(&self, id: TabId) -> Option<PhysicalSize<u32>> {
        self.page(id).map(|page| page.context.size())
    }

    pub fn resize(&self, id: TabId, size: PhysicalSize<u32>) {
        if let Some(page) = self.page(id) {
            page.webview.resize(size);
        }
    }

    pub fn load(&self, id: TabId, url: Url) {
        if let Some(page) = self.page(id) {
            page.steps.back.take();
            page.webview.load(url);
        }
    }

    pub fn back(&self, id: TabId) {
        if let Some(page) = self.page(id).filter(|page| page.webview.can_go_back()) {
            page.steps.by_hand();
            page.webview.go_back(1);
        }
    }

    pub fn forward(&self, id: TabId) {
        if let Some(page) = self
            .page(id)
            .filter(|page| page.webview.can_go_forward() && !page.steps.download_ahead())
        {
            page.steps.by_hand();
            page.webview.go_forward(1);
        }
    }

    pub fn reload(&self, id: TabId) {
        if let Some(page) = self.page(id) {
            self.page_loads.reloads(webview_key(page.webview.id()));
            // Servo does not report the next document as started then.
            page.typing.started();
            page.steps.back.take();
            page.webview.reload();
        }
    }

    /// Whether the page has an icon.
    pub fn has_icon(&self, id: TabId) -> bool {
        self.page(id)
            .is_some_and(|page| page.webview.favicon().is_some())
    }

    /// The cursor the page asks for under the pointer (`cursor: pointer`, text, ...).
    pub fn cursor(&self, id: TabId) -> servo::Cursor {
        self.page(id)
            .map(|page| page.webview.cursor())
            .unwrap_or_default()
    }

    /// Chrome's zoom steps: `None` resets to 100%, otherwise one step in or out.
    pub fn zoom(&self, id: TabId, step_in: Option<bool>) {
        let Some(page) = self.page(id) else { return };
        let current = page.webview.page_zoom();
        let next = match step_in {
            None => Some(1.0),
            Some(true) => ZOOM_STEPS.iter().copied().find(|z| *z > current + 0.001),
            Some(false) => ZOOM_STEPS
                .iter()
                .rev()
                .copied()
                .find(|z| *z < current - 0.001),
        };
        if let Some(zoom) = next {
            page.webview.set_page_zoom(zoom);
        }
    }

    pub fn set_page_zoom(&self, id: TabId, zoom: f32) {
        if let Some(page) = self.page(id) {
            page.webview.set_page_zoom(zoom);
        }
    }

    /// A tab's page zoom: 1.0 at 100%.
    pub fn page_zoom(&self, id: TabId) -> f32 {
        self.page(id).map_or(1.0, |page| page.webview.page_zoom())
    }

    /// Tell every page, and the ones opened later, whether the color scheme is dark, so
    /// `prefers-color-scheme` follows the app's theme as it follows the OS in Chrome.
    /// Let pages ask for and show notifications, or not.
    pub fn set_notifications(&self, on: bool) {
        self.notifications.set(on);
    }

    pub fn set_dark(&mut self, dark: bool) {
        if self.dark == dark {
            return;
        }
        self.dark = dark;
        for page in &self.pages {
            page.webview.notify_theme_change(page_theme(dark));
        }
    }

    /// The address of the link under the pointer, which the page reports for a status bar.
    pub fn hovered_link(&self, id: TabId) -> Option<String> {
        self.page(id)?.webview.status_text()
    }

    /// Evaluate JavaScript in the tab; `done` runs later, on the main thread.
    /// The page's CSP does not apply to `script`, as with [`Engine::evaluate_in`].
    pub fn evaluate(
        &self,
        id: TabId,
        script: String,
        done: impl FnOnce(Result<JSValue, String>) + 'static,
    ) {
        match self.page(id) {
            Some(page) => page.webview.evaluate_javascript(script, move |result| {
                done(result.map_err(|error| format!("{error:?}")))
            }),
            None => done(Err("the tab is closed".to_owned())),
        }
    }

    /// Send a command to the script thread of one of the tab's documents: the tab's own,
    /// or the one in `frame`.
    fn frame_command(
        &self,
        id: TabId,
        frame: Option<BrowsingContextId>,
        command: WebDriverScriptCommand,
    ) -> Result<(), String> {
        let page = self.page(id).ok_or("the tab is closed")?;
        let context = frame.unwrap_or_else(|| page.webview.id().into());
        self.servo
            .execute_webdriver_command(WebDriverCommandMsg::ScriptCommand(context, command));
        Ok(())
    }

    /// Evaluate JavaScript in a frame's document, whatever its origin (`None`: the
    /// tab's own). A promise is awaited, for [`EVALUATE_TIMEOUT`] at most. Servo
    /// compiles the script itself, so the page's CSP does not apply to it (it still
    /// applies to any `eval` the script calls). `done` runs on a thread of its own:
    /// the answer does not come through `pump`, so something has to wait for it.
    pub fn evaluate_in(
        &self,
        id: TabId,
        frame: Option<BrowsingContextId>,
        script: String,
        done: impl FnOnce(Result<JSValue, String>) + Send + 'static,
    ) {
        self.evaluate_in_within(id, frame, script, EVALUATE_TIMEOUT, done);
    }

    fn evaluate_in_within(
        &self,
        id: TabId,
        frame: Option<BrowsingContextId>,
        script: String,
        timeout: std::time::Duration,
        done: impl FnOnce(Result<JSValue, String>) + Send + 'static,
    ) {
        let Some((sender, answered)) = generic_channel::channel() else {
            return done(Err("no channel to the page".to_owned()));
        };
        let command = WebDriverScriptCommand::ExecuteScriptWithCallback(script, sender);
        if let Err(error) = self.frame_command(id, frame, command) {
            return done(Err(error));
        }
        std::thread::spawn(move || {
            done(match answered.try_recv_timeout(timeout) {
                Ok(Ok(value)) => Ok(value),
                Ok(Err(error)) => Err(evaluation_error(error)),
                Err(generic_channel::TryReceiveError::Empty) => Err(format!(
                    "evaluate: the script did not finish within {timeout:?}"
                )),
                // Servo drops the command when the document is not there yet or is
                // going, and the reply when a promise nothing can settle is collected.
                // Answer as the old route did, so a caller that polls tries again.
                Err(_) => Err(evaluation_error(
                    JavaScriptEvaluationError::DocumentNotFound,
                )),
            })
        });
    }

    /// The frame an `<iframe>` element holds. `element` is what `evaluate_in` answered
    /// for the element, in the document `parent` names.
    pub fn frame_of(
        &self,
        id: TabId,
        parent: Option<BrowsingContextId>,
        element: String,
        done: impl FnOnce(Result<BrowsingContextId, String>) + Send + 'static,
    ) {
        let Some((sender, answered)) = generic_channel::channel() else {
            return done(Err("no channel to the page".to_owned()));
        };
        let command = WebDriverScriptCommand::GetBrowsingContextId(
            WebDriverFrameId::Element(element),
            sender,
        );
        if let Err(error) = self.frame_command(id, parent, command) {
            return done(Err(error));
        }
        // The script thread panics when nobody is left to hear this answer, so the
        // wait has no time limit.
        std::thread::spawn(move || {
            done(match answered.recv() {
                Ok(Ok(frame)) => Ok(frame),
                Ok(Err(error)) => Err(format!("the element holds no frame: {error:?}")),
                Err(_) => Err("the frame is gone".to_owned()),
            })
        });
    }

    /// Run `source` in every new document of the tab, before the page's own scripts.
    /// Returns the id to remove the script with; `None` when the tab is gone.
    pub fn add_init_script(&mut self, id: TabId, source: String) -> Option<String> {
        let script = Rc::new(UserScript::new(source, None));
        let scripts = &self.page(id)?.scripts;
        scripts.add_script(script.clone());
        // A window the page opened shares them.
        let sharing = self.pages.iter();
        let sharing = sharing.filter(|page| Rc::ptr_eq(&page.scripts, scripts));
        let tabs = sharing.map(|page| page.id).collect();
        let script_id = self.next_script.to_string();
        self.next_script += 1;
        self.init_scripts.push(InitScript {
            id: script_id.clone(),
            tabs,
            script,
        });
        // A kept page was made without the script.
        self.drop_kept_documents();
        Some(script_id)
    }

    /// False when no script has this id.
    pub fn remove_init_script(&mut self, script_id: &str) -> bool {
        let mut scripts = self.init_scripts.iter();
        let Some(at) = scripts.position(|init| init.id == script_id) else {
            return false;
        };
        let init = self.init_scripts.remove(at);
        for page in &self.pages {
            if init.tabs.contains(&page.id) {
                page.scripts.remove_script(init.script.clone());
            }
        }
        self.drop_kept_documents();
        true
    }

    /// Run `sources` in every new document of every page, those that are open and those
    /// that open later, before the page's own scripts. They take the place of the ones of
    /// the last call.
    pub fn set_page_scripts(&mut self, sources: Vec<String>) {
        let sources = sources.into_iter();
        let new = sources.map(|source| Rc::new(UserScript::new(source, None)));
        let old = std::mem::replace(&mut self.page_scripts, new.collect());
        let mut done: Vec<&Rc<UserContentManager>> = Vec::new();
        for page in &self.pages {
            // A window shares them with the page that opened it.
            if done
                .iter()
                .any(|scripts| Rc::ptr_eq(scripts, &page.scripts))
            {
                continue;
            }
            for script in &old {
                page.scripts.remove_script(script.clone());
            }
            for script in &self.page_scripts {
                page.scripts.add_script(script.clone());
            }
            done.push(&page.scripts);
        }
        self.drop_kept_documents();
    }

    pub fn input(&self, id: TabId, event: InputEvent) {
        let text = text_of(&event);
        self.input_text(id, event, text);
    }

    /// [`Engine::input`] for the key of a character that an input method composed.
    pub fn input_composed(&self, id: TabId, event: InputEvent) {
        let text = match text_of(&event) {
            Text::Typed => Text::Composed,
            text => text,
        };
        self.input_text(id, event, text);
    }

    fn input_text(&self, id: TabId, event: InputEvent, text: Text) {
        if let Some(page) = self.page(id) {
            page.input_at.set(Some(std::time::Instant::now()));
            page.frames.set_slow(false);
            page.send_text(event, text);
            self.note_typing(page);
        }
    }

    /// [`Engine::input`] for a tool, which reads in `page_loads` when the page is done
    /// with the events.
    pub fn tool_input(&self, id: TabId, events: Vec<InputEvent>) {
        if let Some(page) = self.page(id) {
            let sent = events
                .into_iter()
                .map(|event| {
                    let press = matches!(&event, InputEvent::MouseButton(button)
                        if button.action == servo::MouseButtonAction::Down);
                    (page.send(event), press)
                })
                .collect();
            self.page_loads.input(webview_key(page.webview.id()), sent);
            self.note_typing(page);
        }
    }
}

/// Chrome's zoom levels.
const ZOOM_STEPS: [f32; 15] = [
    0.25, 0.33, 0.5, 0.67, 0.75, 0.8, 0.9, 1.0, 1.1, 1.25, 1.5, 1.75, 2.0, 2.5, 3.0,
];

/// Titles and icons last. On the way back to a kept page its address and its title come
/// at once and over two channels, and the app files a title under the address it knows.
fn address_first(events: &mut [EngineEvent]) {
    events.sort_by_key(|event| matches!(event, EngineEvent::Title(..) | EngineEvent::Favicon(..)));
}

/// Servo hands the icon in one of several layouts; the tab strip wants RGBA.
fn page_theme(dark: bool) -> Theme {
    if dark { Theme::Dark } else { Theme::Light }
}

fn favicon_rgba(image: &servo::Image) -> Option<RgbaImage> {
    use servo::PixelFormat;
    let data = image.data();
    let rgba: Vec<u8> = match image.format {
        PixelFormat::RGBA8 => data.to_vec(),
        PixelFormat::BGRA8 => data
            .as_chunks::<4>()
            .0
            .iter()
            .flat_map(|p| [p[2], p[1], p[0], p[3]])
            .collect(),
        PixelFormat::RGB8 => data
            .as_chunks::<3>()
            .0
            .iter()
            .flat_map(|p| [p[0], p[1], p[2], 255])
            .collect(),
        PixelFormat::KA8 => data
            .as_chunks::<2>()
            .0
            .iter()
            .flat_map(|p| [p[0], p[0], p[0], p[1]])
            .collect(),
        PixelFormat::K8 => data.iter().flat_map(|k| [*k, *k, *k, 255]).collect(),
    };
    RgbaImage::from_raw(image.width, image.height, rgba)
}

#[cfg(test)]
pub(crate) mod tests {
    use rever_core::traffic::StoredRequest;

    use super::*;

    #[test]
    fn pages_are_drawn_by_the_processor_once_the_graphics_card_failed() {
        let draws: fn() -> Result<u8, String> = || Ok(1);
        let fails: [fn() -> Result<u8, String>; 2] = [|| Err("no".to_owned()), || panic!("no")];
        for fails in fails {
            // A thread remembers what failed, so each has its own.
            let drawn = std::thread::spawn(move || [draws, fails, draws].map(on_the_graphics_card));
            assert_eq!(drawn.join().ok(), Some([Some(1), None, None]));
        }
    }

    #[test]
    fn flips_upside_down_frame_row_by_row() {
        // 한 줄에 2바이트씩 세 줄: GL은 아래 줄부터 준다.
        let mut pixels = vec![5, 6, 3, 4, 1, 2];
        flip_rows(&mut pixels, 2);
        assert_eq!(pixels, [1, 2, 3, 4, 5, 6]);
        let mut even = vec![3, 4, 1, 2];
        flip_rows(&mut even, 2);
        assert_eq!(even, [1, 2, 3, 4]);
    }

    // Servo once read half a cookie jar as an empty one and wrote over it at the next quit.
    #[test]
    fn unreadable_login_files_get_another_name_before_servo_reads_them() {
        let dir = std::env::temp_dir().join(format!("rever-login-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(keep_unreadable_logins(&dir).is_empty());
        std::fs::create_dir_all(&dir).unwrap();
        let (jar, auth) = (dir.join("cookie_jar.json"), dir.join("auth_cache.json"));
        std::fs::write(&jar, r#"{"version":1,"cookies_map":{"a.test":[{"coo"#).unwrap();
        std::fs::write(&auth, r#"{"version":1,"entries":{}}"#).unwrap();

        let asides = keep_unreadable_logins(&dir);
        let [aside] = asides.as_slice() else {
            panic!("{asides:?}");
        };
        assert!(aside.starts_with("cookie_jar.json.broken-"), "{aside}");
        let kept = std::fs::read_to_string(dir.join(aside)).unwrap();
        assert!(kept.ends_with(r#"[{"coo"#));
        assert!(!jar.exists() && auth.exists());
        assert!(keep_unreadable_logins(&dir).is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_quit_that_leaves_half_a_login_file_costs_no_logins() {
        let dir = std::env::temp_dir().join(format!("rever-login-copies-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let jar = dir.join("cookie_jar.json");
        let names = || {
            let entries = std::fs::read_dir(&dir).unwrap();
            let names = entries.map(|entry| entry.unwrap().file_name().into_string().unwrap());
            let mut names: Vec<String> = names.collect();
            names.sort();
            names
        };
        let quit = |written: &str| {
            let copies = LoginCopies::new(dir.clone());
            copies.make();
            std::fs::write(&jar, written).unwrap();
        };
        std::fs::write(&jar, r#"{"jar":1}"#).unwrap();
        quit(r#"{"jar":2}"#);
        assert_eq!(names(), ["cookie_jar.json"]);

        quit(r#"{"jar":"#);
        assert_eq!(names(), ["cookie_jar.json", "cookie_jar.json.before-quit"]);
        // The user has the logins, so there is nothing to tell. The broken file stays.
        assert!(keep_unreadable_logins(&dir).is_empty());
        assert_eq!(std::fs::read_to_string(&jar).unwrap(), r#"{"jar":2}"#);
        let [_, aside]: [String; 2] = names().try_into().unwrap();
        assert!(aside.starts_with("cookie_jar.json.broken-"), "{aside}");
        assert_eq!(
            std::fs::read_to_string(dir.join(aside)).unwrap(),
            r#"{"jar":"#
        );

        // The app ended before the copy was in its place.
        std::fs::rename(&jar, dir.join("cookie_jar.json.before-quit")).unwrap();
        assert!(keep_unreadable_logins(&dir).is_empty());
        assert_eq!(std::fs::read_to_string(&jar).unwrap(), r#"{"jar":2}"#);
        assert_eq!(names().len(), 2);

        // The app was killed before Servo wrote: the file is the newer or the same one.
        LoginCopies::new(dir.clone()).make();
        assert_eq!(names().len(), 2);
        std::fs::copy(&jar, dir.join("cookie_jar.json.before-quit")).unwrap();
        assert!(keep_unreadable_logins(&dir).is_empty());
        assert_eq!(names().len(), 2);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_address_comes_before_the_title_and_icon_of_its_page() {
        let tab = TabId(1);
        let mut events = vec![
            EngineEvent::Title(tab, "first".to_owned()),
            EngineEvent::Opened {
                id: tab,
                opener: TabId(0),
            },
            EngineEvent::Favicon(tab, None),
            EngineEvent::Url(tab, "https://a.test/".to_owned()),
            EngineEvent::Title(tab, "second".to_owned()),
        ];
        address_first(&mut events);
        let order: Vec<_> = events
            .iter()
            .map(|event| match event {
                EngineEvent::Title(_, title) => title.as_str(),
                EngineEvent::Opened { .. } => "opened",
                EngineEvent::Favicon(..) => "icon",
                EngineEvent::Url(..) => "address",
                _ => "other",
            })
            .collect();
        assert_eq!(order, ["opened", "address", "first", "icon", "second"]);
    }

    fn key_event(state: KeyState, key: Key, held: Modifiers) -> InputEvent {
        InputEvent::Keyboard(servo::KeyboardEvent::new_without_event(
            state,
            key,
            servo::Code::Unidentified,
            servo::Location::Standard,
            held,
            false,
            false,
        ))
    }

    #[test]
    fn a_key_brings_text_unless_it_is_a_shortcut() {
        let key = |state, name: &str, held| key_event(state, Key::Character(name.into()), held);
        let down = |name, held| key(KeyState::Down, name, held);
        let composes = |state, data: &str| {
            InputEvent::Ime(ImeEvent::Composition(servo::CompositionEvent {
                state,
                data: data.to_owned(),
            }))
        };
        let arrow = Key::Named(servo::NamedKey::ArrowLeft);
        let none = Modifiers::empty();
        for (what, event, text) in [
            ("a letter", down("c", none), Text::Typed),
            ("a space", down(" ", none), Text::Space),
            (
                "Shift and a letter",
                down("C", Modifiers::SHIFT),
                Text::Typed,
            ),
            ("an accent", down("c", Modifiers::ALT), Text::Typed),
            ("Cmd+C", down("c", Modifiers::META), Text::None),
            ("Ctrl+C", down("c", Modifiers::CONTROL), Text::None),
            ("Cmd+V", down("v", Modifiers::META), Text::Pasted),
            (
                "Ctrl+Shift+V",
                down("V", Modifiers::CONTROL | Modifiers::SHIFT),
                Text::Pasted,
            ),
            ("a key let go", key(KeyState::Up, "c", none), Text::None),
            (
                "an arrow key",
                key_event(KeyState::Down, arrow, none),
                Text::None,
            ),
            (
                "an input method",
                composes(servo::CompositionState::Update, "\u{d558}"),
                Text::Composed,
            ),
            (
                "an input method that starts",
                composes(servo::CompositionState::Start, ""),
                Text::None,
            ),
        ] {
            assert_eq!(text_of(&event), text, "{what}");
        }
    }

    #[test]
    fn the_keys_that_go_with_the_typing_leave_the_focus_where_it_is() {
        use servo::NamedKey::{ArrowDown, Backspace, Enter, Shift, Tab};
        for (key, moves) in [
            (Key::Named(Tab), true),
            (Key::Named(Enter), true),
            (Key::Named(ArrowDown), true),
            (Key::Named(Shift), false),
            (Key::Named(Backspace), false),
        ] {
            let press = |state| key_event(state, key.clone(), Modifiers::empty());
            assert_eq!(moves_focus(&press(KeyState::Down)), moves, "{key:?}");
            assert!(!moves_focus(&press(KeyState::Up)), "{key:?}");
        }
        let click = rever_tools_api::tool::Input::MouseDown { x: 9.0, y: 9.0 };
        let click = crate::bridge::input_events(&click, 1.0);
        assert!(click.iter().any(moves_focus));
    }

    #[test]
    fn a_tab_holds_text_the_page_took_until_the_page_says_it_is_gone() {
        let next = || {
            let tab = Key::Named(servo::NamedKey::Tab);
            let event = key_event(KeyState::Down, tab, Modifiers::empty());
            servo::InputEventAndId::from(event).id
        };
        let types = |typing: &Typing, text, prevented, consumed| {
            let key = next();
            typing.sent(key, text);
            typing.handled(key, prevented, consumed);
        };
        // Without a field in use only what the page takes is text. A plain key that it takes
        // for itself can be a shortcut.
        for (text, prevented, consumed, is_text, certain) in [
            (Text::Typed, false, false, false, false),
            (Text::Typed, false, true, true, true),
            (Text::Typed, true, false, true, false),
            (Text::Composed, false, false, false, false),
            (Text::Composed, true, false, true, true),
            // Pasted by the page itself, which Servo does not tell.
            (Text::Pasted, false, false, true, true),
            (Text::Pasted, false, true, true, true),
            // It scrolls, unless the page draws it.
            (Text::Space, false, true, false, false),
            (Text::Space, true, false, true, false),
            (Text::None, true, true, false, false),
        ] {
            let typing = Typing::default();
            types(&typing, text, prevented, consumed);
            let holds = (typing.holds_text(), typing.to_note.get());
            assert_eq!(holds, (is_text, is_text), "{text:?} {prevented} {consumed}");
            assert_eq!(typing.certain.get(), certain, "{text:?} {prevented}");
        }

        // A paste where the document has taken a letter for a shortcut is noted anew, once.
        let typing = Typing::default();
        types(&typing, Text::Typed, true, false);
        for (text, notes) in [
            (Text::Typed, false),
            (Text::Pasted, true),
            (Text::Pasted, false),
        ] {
            typing.to_note.take();
            typing.noted(typing.notes());
            types(&typing, text, true, false);
            assert_eq!(typing.to_note.get(), notes, "{text:?}");
        }

        // The document notes where the text goes: once, until the focus may be elsewhere.
        let typing = Typing::default();
        types(&typing, Text::Typed, false, true);
        assert!(typing.to_note.take());
        let document = typing.notes();
        assert!(!typing.asks(), "the document may not know of the text yet");
        typing.noted(document);
        types(&typing, Text::Typed, false, true);
        assert!(!typing.to_note.get(), "the same place twice");
        typing.moved();
        types(&typing, Text::Typed, false, true);
        assert!(typing.to_note.take(), "another place");
        // The page was slow: several keys at once, and one of them moved the focus on.
        typing.noted(typing.notes());
        for (second, lost) in [(Text::Typed, false), (Text::None, true)] {
            typing.moved();
            let keys = [(next(), Text::Typed), (next(), second)];
            for (key, text) in keys {
                typing.sent(key, text);
            }
            assert!(typing.holds_text() && !typing.asks(), "keys wait");
            for (key, _) in keys {
                typing.handled(key, false, true);
            }
            assert!(typing.to_note.take());
            assert_eq!(typing.lost.take(), lost, "{second:?}");
            typing.noted(typing.notes());
        }
        // The place was noted before: a word and Enter at once are no loss.
        let keys = [(next(), Text::Typed), (next(), Text::None)];
        for (key, text) in keys {
            typing.sent(key, text);
        }
        for (key, _) in keys {
            typing.handled(key, false, true);
        }
        assert!(!typing.to_note.get() && !typing.lost.get());
        types(&typing, Text::Typed, false, true);
        assert!(typing.to_note.take(), "Enter may have moved the focus");
        // Another document has nothing to note, and does not speak for this one.
        let document = typing.notes();
        typing.moved();
        types(&typing, Text::Typed, false, true);
        typing.started();
        assert!(!typing.to_note.get());
        let other = typing.notes();
        typing.noted(document);
        assert!(!typing.asks());
        typing.noted(other);

        assert!(typing.asks());
        assert!(!typing.asks(), "asked twice");
        assert!(typing.holds_text(), "no answer is no");
        let asked = typing.changes.get();
        assert!(typing.is_empty(asked));
        assert!(!typing.holds_text());
        // Something was pressed, or another page is shown: the answer is an old one.
        typing.sent(next(), Text::None);
        assert!(typing.holds_text());
        assert!(!typing.is_empty(asked));
        assert!(typing.holds_text());
    }

    #[test]
    fn only_a_page_that_was_added_to_the_history_is_left_for_the_one_before_it() {
        let url = |path: &str| Some(Url::parse(&format!("http://a.test/{path}")).unwrap());
        let steps = Steps::default();
        steps.history(0, url("form"));
        assert!(!steps.added.get());
        // Said twice.
        for _ in 0..2 {
            steps.history(1, url("file"));
            assert!(steps.added.get());
        }
        // One with the same address, and one with another, in the place of the page.
        for path in ["file", "in-its-place"] {
            steps.asks("GET", "http://a.test/");
            steps.history(1, url(path));
            assert!(!steps.added.get(), "{path}");
        }
        steps.history(2, url("next"));
        assert!(steps.added.get());
        steps.history(1, url("in-its-place"));
        assert!(!steps.added.get());
    }

    #[test]
    fn the_way_back_from_a_download_sends_no_form_and_starts_no_download() {
        const FILE: &str = "http://a.test/file";
        let url = |url: &str| Some(Url::parse(url).unwrap());
        // A tab that shows the download, one step behind its page.
        let on_a_download = |methods: &[&str]| {
            let steps = Steps::default();
            for method in methods {
                steps.asks(method, "http://a.test/page");
            }
            steps.history(0, url("http://a.test/page"));
            assert!(!steps.asks("GET", FILE));
            steps.history(1, url("http://cdn.test/moved"));
            steps
        };
        let leaves = || {
            let steps = on_a_download(&["GET"]);
            assert!(steps.has_way_back());
            steps.leave(7);
            steps
        };
        // Servo kept the page: it runs on, and what it asks for is wanted.
        let steps = leaves();
        assert_eq!(steps.history(0, url("http://a.test/page")), Some(7));
        assert!(steps.download_ahead(), "a step forward saves it again");
        assert!(!steps.asks("GET", FILE));
        steps.history(1, url("http://a.test/next"));
        assert!(!steps.download_ahead());
        // A link to a part of the page asks for nothing, and takes the place of the download.
        let steps = leaves();
        steps.history(0, url("http://a.test/page"));
        steps.history(1, url("http://a.test/page#part"));
        steps.history(0, url("http://a.test/page"));
        assert!(!steps.download_ahead(), "no way forward to the part");
        // It loads the page again, which starts the download by script. The step is told
        // at once, while the download is still shown.
        let steps = leaves();
        assert_eq!(steps.history(0, url("http://cdn.test/moved")), None);
        assert!(!steps.asks("GET", "http://a.test/page"));
        assert!(steps.asks("GET", FILE), "asked for before the step is told");
        assert_eq!(steps.history(0, url("http://a.test/page")), Some(7));
        assert_eq!(steps.history(0, url("http://a.test/page#top")), None);
        assert!(steps.asks("GET", FILE));
        let back = |since| Back::There {
            file: FILE.to_owned(),
            shown: 7,
            again: true,
            since,
        };
        let now = std::time::Instant::now();
        *steps.back.borrow_mut() = back(now - STARTS_AGAIN);
        assert!(!steps.asks("GET", FILE), "a script asks for it later");
        *steps.back.borrow_mut() = back(now);
        steps.pressed();
        assert!(!steps.asks("GET", FILE));
        // The tab was back before the page had ended: it is shown, and loads itself again.
        let steps = leaves();
        assert_eq!(steps.history(0, url("http://a.test/page")), Some(7));
        assert_eq!(
            steps.loaded_again(),
            None,
            "it was kept, as far as is known"
        );
        assert!(!steps.asks("GET", "http://a.test/page"));
        assert_eq!(steps.loaded_again(), Some(7), "the tools see no other page");
        assert_eq!(steps.history(0, url("http://a.test/page")), Some(7));
        assert!(steps.asks("GET", FILE), "round and round");
        assert!(!steps.asks("GET", "http://a.test/other"));
        assert_eq!(steps.loaded_again(), None, "another page");
        assert!(!steps.asks("GET", FILE), "which wants the file too");
        // The page was the answer to a form, also behind a redirect: the tab stays.
        assert!(!on_a_download(&["POST"]).has_way_back());
        assert!(!on_a_download(&["POST", "GET"]).has_way_back());
        // Should a form be sent on the way back all the same, a press changes nothing.
        let steps = leaves();
        steps.history(0, url("http://cdn.test/moved"));
        steps.pressed();
        assert!(steps.asks("POST", "http://a.test/page"));
        assert!(!steps.asks("POST", "http://a.test/page"), "the user's own");
    }

    #[test]
    fn the_answer_to_a_form_stays_one_when_another_page_is_loaded_again() {
        let url = |url: &str| Some(Url::parse(url).unwrap());
        let loads = |steps: &Steps, method, at, page: &str| {
            assert!(!steps.asks(method, page));
            steps.history(at, url(page));
        };
        let (first, second) = ("http://a.test/first", "http://a.test/second");
        let steps = Steps::default();
        loads(&steps, "POST", 0, first);
        assert!(steps.is_answer());
        loads(&steps, "GET", 1, second);
        loads(&steps, "GET", 1, second);
        assert!(!steps.is_answer());
        steps.history(0, url(first));
        assert!(steps.is_answer(), "on the way back");

        let steps = Steps::default();
        loads(&steps, "GET", 0, first);
        loads(&steps, "POST", 1, second);
        steps.history(0, url(first));
        loads(&steps, "GET", 0, first);
        steps.by_hand();
        steps.history(1, url(second));
        assert!(steps.is_answer(), "on the way forward");
    }

    #[test]
    fn a_page_shown_again_is_hit_testable_after_two_frames_or_the_wait() {
        let frames = ShownFrames::default();
        assert!(!frames.ready());
        frames.painted();
        assert!(!frames.ready());
        // The limit passed with one frame: later input goes at once.
        frames.waited_out();
        assert!(frames.ready());
        frames.painted();
        assert!(frames.ready());
        // Shown again, it waits for its own frames again.
        frames.shown();
        assert!(!frames.ready());
        frames.painted();
        frames.painted();
        assert!(frames.ready());
    }

    /// Ask for a frame of the page; the channel hears when it starts.
    fn ask_frame(page: &PageFrames) -> std::sync::mpsc::Receiver<std::time::Instant> {
        use servo::RefreshDriver;
        let (sender, started) = std::sync::mpsc::channel();
        page.observe_next_frame(Box::new(move || {
            let _ = sender.send(std::time::Instant::now());
        }));
        started
    }

    const FRAME_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

    #[test]
    fn frame_pacer_starts_frames_an_interval_apart_and_each_one_asked() {
        let interval = std::time::Duration::from_millis(40);
        let pacer = FramePacer::start(interval, interval * 100);
        let pages = [pacer.page(), pacer.page()];
        let mut last: Option<std::time::Instant> = None;
        for _ in 0..4 {
            // Two pages ask for every frame: both start with it.
            let [first, second] = pages
                .each_ref()
                .map(ask_frame)
                .map(|started| started.recv_timeout(FRAME_WAIT).expect("a frame"));
            // Asked again at once, the next frame still waits out the interval.
            if let Some(last) = last {
                assert!(first.duration_since(last) >= interval / 2);
            }
            last = Some(second);
        }
    }

    #[test]
    fn a_slowed_page_waits_longer_and_holds_no_other_page_back() {
        let interval = std::time::Duration::from_millis(10);
        let slow_interval = std::time::Duration::from_millis(400);
        let pacer = FramePacer::start(interval, slow_interval);
        let (slowed, full) = (pacer.page(), pacer.page());
        slowed.set_slow(true);
        let asked = std::time::Instant::now();
        let slow_frame = ask_frame(&slowed);
        let mut frames = 0;
        let at = loop {
            ask_frame(&full).recv_timeout(FRAME_WAIT).expect("a frame");
            frames += 1;
            if let Ok(at) = slow_frame.try_recv() {
                break at;
            }
        };
        assert!(at.duration_since(asked) >= slow_interval);
        assert!(frames > 1, "the other page got no frame meanwhile");
    }

    #[test]
    fn a_page_back_at_the_full_rate_gets_its_waiting_frame_at_once() {
        let slow_interval = std::time::Duration::from_secs(60);
        let pacer = FramePacer::start(std::time::Duration::from_millis(10), slow_interval);
        let page = pacer.page();
        page.set_slow(true);
        let started = ask_frame(&page);
        assert!(
            started
                .recv_timeout(std::time::Duration::from_millis(100))
                .is_err()
        );
        page.set_slow(false);
        started.recv_timeout(FRAME_WAIT).expect("the waiting frame");
    }

    /// Pages as the app runs them, but without a window: Servo is pumped and every
    /// frame it reports is painted. Servo starts once in a process, so one test owns this.
    pub(crate) struct Headless {
        pub(crate) engine: Engine,
        /// The page the frames and the scripts are of: the one opened last.
        pub(crate) tab: TabId,
        /// The one that comes to the front when another tab is selected.
        pub(crate) behind: Option<TabId>,
        /// The last frame Servo reported, which is what the window would show.
        pub(crate) shown: Option<RgbaImage>,
        cursor_events: usize,
        /// The downloads on their way, and those that broke off.
        arriving: crate::arriving::Arriving,
        cut: Vec<crate::arriving::File>,
        /// Files for the next file picker, and whether one took the last ones.
        armed: Vec<std::path::PathBuf>,
        taken: bool,
        // Dropped after the engine, which writes its profile while it shuts down.
        dir: TempDir,
    }

    struct TempDir(std::path::PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl Headless {
        fn new() -> Self {
            let dir =
                std::env::temp_dir().join(format!("rever-engine-test-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            Self {
                engine: Engine::new(|| {}, 1.0, dir.join("profile"), PageLoads::default()),
                tab: TabId(0),
                behind: None,
                shown: None,
                cursor_events: 0,
                arriving: crate::arriving::Arriving::new(|| {}),
                cut: Vec::new(),
                armed: Vec::new(),
                taken: false,
                dir: TempDir(dir),
            }
        }

        pub(crate) fn open(&mut self, html: &str) {
            let file = self.dir.0.join(format!("page{}.html", self.tab.0));
            std::fs::write(&file, html).unwrap();
            let url = Url::from_file_path(&file).unwrap();
            self.tab = self.engine.open(url, PhysicalSize::new(400, 300)).unwrap();
            self.shown = None;
        }

        pub(crate) fn loads(&self) -> PageLoads {
            self.engine.page_loads.clone()
        }

        /// Pump until `done`, for ten seconds at most. True when `done`.
        pub(crate) fn spin(&mut self, mut done: impl FnMut(&Self) -> bool) -> bool {
            let started = std::time::Instant::now();
            while !done(self) {
                if started.elapsed() > std::time::Duration::from_secs(10) {
                    return false;
                }
                self.pump_once();
            }
            true
        }

        fn pump_once(&mut self) {
            for event in self.engine.pump() {
                match event {
                    EngineEvent::FrameReady(tab) if tab == self.tab => {
                        self.shown = self.engine.frame(tab);
                    }
                    EngineEvent::Cursor => self.cursor_events += 1,
                    _ => {}
                }
            }
            self.cut
                .extend(self.arriving.settle(&self.engine, |_| true));
            if !self.armed.is_empty() {
                for (_, control) in self.engine.take_controls() {
                    if let EmbedderControl::FilePicker(mut picker) = control {
                        picker.select(&std::mem::take(&mut self.armed));
                        picker.submit();
                        self.taken = true;
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }

        /// Run `work` on a thread of its own with a browser that sends its commands
        /// here, as the tools' calls reach the app's main thread, and answer them
        /// from this engine until it ends.
        pub(crate) fn through_bridge<T, F>(
            &mut self,
            work: impl FnOnce(Arc<dyn rever_tools_api::tool::Browser>) -> F,
        ) -> T
        where
            T: Send + 'static,
            F: std::future::Future<Output = T> + Send + 'static,
        {
            let (commands, mut queue) = futures::channel::mpsc::unbounded();
            let (wake, _wakes) = futures::channel::mpsc::unbounded();
            let loads = self.engine.page_loads.clone();
            let work = work(Arc::new(crate::bridge::AppBrowser::new(
                commands, wake, loads,
            )));
            let worker = std::thread::spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(work)
            });
            let started = std::time::Instant::now();
            while !worker.is_finished() {
                assert!(
                    started.elapsed() < std::time::Duration::from_secs(120),
                    "the work through the bridge did not end"
                );
                while let Ok(command) = queue.try_recv() {
                    self.answer(command);
                }
                self.pump_once();
            }
            worker.join().unwrap()
        }

        /// The commands the page tools send, answered as the app does for one tab.
        pub(crate) fn answer(&mut self, command: crate::bridge::Command) {
            use crate::bridge::Command;
            match command {
                Command::ByAgent(command, ..) => self.answer(*command),
                Command::EvaluateIn(_, frame, script, answer) => {
                    self.engine
                        .evaluate_in(self.tab, frame, script, move |result| {
                            let _ = answer.send(result);
                        })
                }
                Command::FrameOf(_, parent, element, answer) => {
                    self.engine
                        .frame_of(self.tab, parent, element, move |result| {
                            let _ = answer.send(result);
                        })
                }
                Command::Input(_, input, answer) => {
                    let events = crate::bridge::input_events(&input, 1.0);
                    self.engine.tool_input(self.tab, events);
                    let _ = answer.send(Ok(()));
                }
                Command::Navigate(_, url, answer) => {
                    self.engine.load(self.tab, Url::parse(&url).unwrap());
                    let _ = answer.send(Ok(()));
                }
                Command::Back(_, answer) => {
                    self.engine.back(self.tab);
                    let _ = answer.send(Ok(()));
                }
                Command::Cookies(url, answer) => {
                    let cookies = self.engine.cookies(Url::parse(&url).unwrap());
                    let cookies = cookies.iter().map(crate::bridge::from_engine_cookie);
                    let _ = answer.send(Ok(cookies.collect()));
                }
                Command::SetCookie(url, cookie, answer) => {
                    let cookie = crate::bridge::to_engine_cookie(&cookie);
                    self.engine.set_cookie(Url::parse(&url).unwrap(), cookie);
                    let _ = answer.send(Ok(()));
                }
                Command::Viewport(answer) => {
                    let size = self.engine.size(self.tab).unwrap_or_default();
                    let _ = answer.send(Ok((size.width, size.height)));
                }
                Command::Tabs(answer) => {
                    let tab = rever_tools_api::tool::TabInfo {
                        active: true,
                        id: self.engine.webview_u64(self.tab).unwrap_or(0),
                        number: 1,
                        ..Default::default()
                    };
                    let _ = answer.send(Ok(vec![tab]));
                }
                Command::AddInitScript(source, answer) => {
                    let added = self.engine.add_init_script(self.tab, source);
                    let _ = answer.send(added.ok_or_else(|| "no page".to_owned()));
                }
                Command::SetPageScripts(sources, answer) => {
                    self.engine.set_page_scripts(sources);
                    let _ = answer.send(Ok(()));
                }
                Command::SelectTab(_, answer) => {
                    let front = self.behind.expect("one tab alone is open");
                    self.engine.set_painting(self.tab, false);
                    self.behind = Some(std::mem::replace(&mut self.tab, front));
                    self.engine.set_painting(self.tab, true);
                    let _ = answer.send(Ok(()));
                }
                Command::ArmFiles(_, paths, _, answer) => {
                    self.armed = paths.into_iter().map(Into::into).collect();
                    let _ = answer.send(Ok(std::mem::take(&mut self.taken)));
                }
                other => other.refuse("not served by this test".to_owned()),
            }
        }

        pub(crate) fn evaluate(&mut self, script: &str) -> String {
            let answer = Rc::new(RefCell::new(None));
            let slot = answer.clone();
            self.engine
                .evaluate(self.tab, script.to_owned(), move |result| {
                    *slot.borrow_mut() = Some(format!("{result:?}"));
                });
            self.spin(|_| answer.borrow().is_some());
            answer.borrow_mut().take().unwrap_or_default()
        }

        /// Ask the page as the app does before the tab would sleep. False when there was
        /// nothing to ask.
        fn ask_for_text(&mut self) -> bool {
            // The page answers one after the other: its notes before, and this after.
            self.evaluate("0");
            let asked = self.engine.ask_for_text(self.tab);
            self.evaluate("0");
            asked
        }

        fn shown_pixel(&self, x: u32, y: u32) -> Option<[u8; 4]> {
            self.shown.as_ref().map(|image| image.get_pixel(x, y).0)
        }
    }

    /// A stylesheet that takes `delay` to arrive, as one from a font service does.
    fn slow_stylesheet(delay: std::time::Duration) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let _ = stream.read(&mut [0; 4096]);
                std::thread::sleep(delay);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/css\r\nContent-Length: 7\r\nConnection: close\r\n\r\nbody {}",
                );
            }
        });
        format!("http://{address}/slow.css")
    }

    /// A site that sends `csp` with its page (none when empty): a field, a button
    /// and a tall body, and `/app.js`, its own script, which logs what the tools do
    /// and whether the page itself may use `eval` and `Function`.
    fn csp_site(csp: &'static str) -> String {
        use std::io::{Read, Write};
        const PAGE: &str = "<!doctype html><title>csp</title>\
            <input id=q aria-label=Search><button id=go>Go</button>\
            <div style=\"height:3000px\"></div>\
            <script>window.inline = 'ran';</script><script src=\"/app.js\"></script>";
        const SCRIPT: &str = "window.log = [];\
            document.getElementById('go').addEventListener('click', () => log.push('click'));\
            document.getElementById('q').addEventListener('keydown', (e) => log.push(e.key));\
            window.pageEval = 'ran'; try { eval('1') } catch (e) { window.pageEval = 'blocked' }\
            window.pageFunction = 'ran';\
            try { new Function('return 1')() } catch (e) { window.pageFunction = 'blocked' }\
            window.first = 'loaded';";
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut request = [0; 4096];
                let read = stream.read(&mut request).unwrap_or(0);
                let (kind, header, body) = if request[..read].starts_with(b"GET /app.js") {
                    ("text/javascript", String::new(), SCRIPT)
                } else if csp.is_empty() {
                    ("text/html", String::new(), PAGE)
                } else {
                    (
                        "text/html",
                        format!("Content-Security-Policy: {csp}\r\n"),
                        PAGE,
                    )
                };
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\n{header}Content-Length: {}\r\n\
                        Connection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
        });
        format!("http://{address}/")
    }

    /// What an outside agent's page tools and evaluate calls give on a page.
    #[derive(Debug, PartialEq)]
    struct ToolRun {
        snapshot_has_refs: bool,
        click: String,
        typed: String,
        key: String,
        scroll: String,
        log: serde_json::Value,
        value: serde_json::Value,
        title: Result<serde_json::Value, String>,
        promise: Result<serde_json::Value, String>,
        later: Result<serde_json::Value, String>,
        top_level_const_twice: Vec<Result<serde_json::Value, String>>,
        thrown: Result<serde_json::Value, String>,
        rejected: Result<serde_json::Value, String>,
        /// Rejections and a throw with values that are no Error.
        not_errors: Vec<Result<serde_json::Value, String>>,
        eval_inside_a_call: serde_json::Value,
        cursor: Result<serde_json::Value, String>,
    }

    /// The ref of the first snapshot line that names `role`.
    pub(crate) fn ref_of(snapshot: &str, role: &str) -> String {
        let line = snapshot
            .lines()
            .find(|line| line.contains(role) && line.contains("[ref="))
            .unwrap_or_else(|| panic!("no {role} in the snapshot:\n{snapshot}"));
        let start = line.find("[ref=").unwrap() + 5;
        line[start..line[start..].find(']').unwrap() + start].to_owned()
    }

    fn run_page_tools(page: &mut Headless, url: &str) -> ToolRun {
        page.tab = page
            .engine
            .open(Url::parse(url).unwrap(), PhysicalSize::new(400, 300))
            .unwrap();
        assert_eq!(first_read(page), r#"Ok(String("loaded"))"#, "{url}");
        assert!(
            page.spin(|page| page.shown.is_some()),
            "{url} never painted"
        );
        let run = page.through_bridge(|browser| async move {
            use rever_tools_api::utils::Content;
            let mut registry = rever_tools_api::tool::ToolRegistry::default();
            rever_tools_browser::register(&mut registry);
            let ctx = rever_tools_api::tool::ToolContext::new(
                Arc::default(),
                browser.clone(),
                std::env::temp_dir(),
            );
            let call = |name: &'static str, args: serde_json::Value| {
                let tool = registry.find(name).unwrap();
                let ctx = &ctx;
                async move {
                    let call = tool.call(ctx, args);
                    let call = rever_tools_api::caller::as_external(call);
                    let result = rever_control_server::as_tool_call(call).await;
                    let Content::Text { text } = &result.content[0];
                    if result.is_error {
                        format!("error: {text}")
                    } else {
                        text.clone()
                    }
                }
            };
            let snapshot = call("browser_snapshot", serde_json::json!({})).await;
            let field = ref_of(&snapshot, "textbox");
            let button = ref_of(&snapshot, "button");
            let click = call("browser_click", serde_json::json!({ "ref": button })).await;
            let typed = call(
                "browser_type",
                serde_json::json!({ "ref": field, "text": "hi" }),
            )
            .await;
            let key = call(
                "browser_press_key",
                serde_json::json!({ "key": "Enter", "ref": field }),
            )
            .await;
            let scroll = call("browser_scroll", serde_json::json!({ "deltaY": 200 })).await;
            let evaluate = |script: &'static str| {
                let browser = browser.clone();
                async move { browser.evaluate(script).await }
            };
            const TOP_LEVEL_CONST: &str = "const field = document.getElementById('q'); field.id";
            ToolRun {
                snapshot_has_refs: !snapshot.starts_with("error"),
                click: click.lines().next().unwrap_or_default().to_owned(),
                typed: typed.lines().next().unwrap_or_default().to_owned(),
                key: key.lines().next().unwrap_or_default().to_owned(),
                scroll: if scroll.starts_with("scrolled, scrollY=0") || scroll.starts_with("error")
                {
                    scroll
                } else {
                    "scrolled".to_owned()
                },
                log: evaluate("log").await.unwrap_or_default(),
                value: evaluate("document.getElementById('q').value")
                    .await
                    .unwrap_or_default(),
                title: evaluate("document.title").await,
                promise: evaluate("(async () => document.title + '!')()").await,
                later: evaluate("new Promise((done) => setTimeout(() => done('later'), 300))")
                    .await,
                top_level_const_twice: vec![
                    evaluate(TOP_LEVEL_CONST).await,
                    evaluate(TOP_LEVEL_CONST).await,
                ],
                thrown: evaluate("nope()").await,
                rejected: evaluate("Promise.reject(new Error('no'))").await,
                // A rejection Servo could not turn into text panicked its script thread.
                not_errors: vec![
                    evaluate("Promise.reject(Symbol('async'))").await,
                    evaluate("Promise.reject(Object.create(null))").await,
                    evaluate("throw 'text'").await,
                ],
                eval_inside_a_call: evaluate(
                    "let out = 'ran'; try { eval('1') } catch (e) { out = e.message } out",
                )
                .await
                .unwrap_or_default(),
                cursor: evaluate("window.__reverAi.showCursorAt(5, 5); 'shown'").await,
            }
        });
        page.engine.close(page.tab);
        run
    }

    /// An outside agent's page tools work on a page whose CSP allows no `eval`, as on
    /// one without a CSP, and the page itself still may not use `eval` or `Function`.
    fn page_tools_run_under_a_strict_csp(page: &mut Headless) {
        let expected = |eval_inside_a_call: &str| ToolRun {
            snapshot_has_refs: true,
            click: "clicked r2".to_owned(),
            typed: "typed into r1".to_owned(),
            key: "pressed Enter".to_owned(),
            scroll: "scrolled".to_owned(),
            log: serde_json::json!(["click", "h", "i", "Enter"]),
            value: serde_json::json!("hi"),
            title: Ok(serde_json::json!("csp")),
            promise: Ok(serde_json::json!("csp!")),
            later: Ok(serde_json::json!("later")),
            top_level_const_twice: vec![Ok(serde_json::json!("q")), Ok(serde_json::json!("q"))],
            thrown: Err("nope is not defined".to_owned()),
            rejected: Err("no".to_owned()),
            not_errors: vec![
                Err("unknown (can't convert to string)".to_owned()),
                Err("unknown (can't convert to string)".to_owned()),
                Err("text".to_owned()),
            ],
            eval_inside_a_call: serde_json::json!(eval_inside_a_call),
            cursor: Ok(serde_json::json!("shown")),
        };
        let page_own = |page: &mut Headless| {
            [
                page.evaluate("window.inline"),
                page.evaluate("window.pageEval"),
                page.evaluate("window.pageFunction"),
            ]
        };
        for csp in [
            "script-src 'self'",
            "script-src 'self'; require-trusted-types-for 'script'",
        ] {
            let site = csp_site(csp);
            assert_eq!(
                run_page_tools(page, &site),
                expected("call to eval() blocked by CSP"),
                "{csp}"
            );
            page.tab = page
                .engine
                .open(Url::parse(&site).unwrap(), PhysicalSize::new(400, 300))
                .unwrap();
            assert_eq!(first_read(page), r#"Ok(String("loaded"))"#);
            assert_eq!(
                page_own(page),
                [
                    "Ok(Undefined)".to_owned(),
                    r#"Ok(String("blocked"))"#.to_owned(),
                    r#"Ok(String("blocked"))"#.to_owned(),
                ],
                "the page's own inline script, eval and Function under {csp}"
            );
            page.engine.close(page.tab);
        }
        let site = csp_site("");
        assert_eq!(run_page_tools(page, &site), expected("ran"), "no CSP");
    }

    /// Text typed into a tab marks it and no other one, for as long as the page says that
    /// some of it is there.
    fn a_tab_is_marked_while_its_page_holds_typed_text(page: &mut Headless) {
        let site = Url::parse(&csp_site("")).unwrap();
        let open = |page: &mut Headless| {
            let size = PhysicalSize::new(400, 300);
            page.tab = page.engine.open(site.clone(), size).unwrap();
            assert_eq!(first_read(page), r#"Ok(String("loaded"))"#);
            page.tab
        };
        let letter = || {
            [KeyState::Down, KeyState::Up]
                .map(|state| key_event(state, Key::Character("a".into()), Modifiers::empty()))
        };
        // The page takes a key with its next frame. Without a field in use it is a shortcut,
        // and has to be over before a field gets the focus, or it goes there.
        let send = |page: &mut Headless, keys: Vec<InputEvent>| {
            page.engine.tool_input(page.tab, keys);
            let handled = |page: &Headless| {
                let key = page.engine.webview_u64(page.tab)?;
                Some(!page.engine.page_loads.get(key)?.input_waits)
            };
            assert!(page.spin(|page| handled(page) == Some(true)), "key lost");
        };
        let press = |page: &mut Headless| send(page, letter().into());
        let field_focused = |page: &Headless| {
            let shown = page.engine.page(page.tab);
            shown.is_some_and(|shown| shown.typing.field.get().is_some())
        };
        let focus = |page: &mut Headless| {
            page.evaluate("document.getElementById('q').focus()");
            assert!(page.spin(field_focused), "no field took the focus");
        };
        let still_typed = |page: &mut Headless| {
            page.ask_for_text();
            page.engine.typed(page.tab)
        };
        let touched = |page: &mut Headless| {
            let point = servo::WebViewPoint::Page(euclid::Point2D::new(1.0, 1.0));
            let moved = servo::MouseMoveEvent::new(point);
            page.engine.input(page.tab, InputEvent::MouseMove(moved));
        };
        const VALUE: &str = "document.getElementById('q').value";

        let first = open(page);
        press(page);
        assert!(!page.engine.typed(first), "a shortcut counted");
        assert!(!page.ask_for_text(), "asked for nothing");
        focus(page);
        // Another tab has a field in use for a while. The one here keeps the focus.
        let second = open(page);
        press(page);
        assert!(!page.engine.typed(second), "a field of another tab counted");
        focus(page);
        page.evaluate("document.activeElement.blur()");
        assert!(
            page.spin(|page| !field_focused(page)),
            "the field kept the focus"
        );
        page.tab = first;
        press(page);
        assert!(still_typed(page));
        assert!(!page.engine.typed(second));
        answers(page, VALUE, "a").unwrap();
        page.engine.close(second);
        // Asked once, until something happens in the tab.
        assert!(!page.ask_for_text());

        // Another page holds none. Servo kept the first one, and the text in it.
        page.engine.load(first, site.join("/next").unwrap());
        let next = "document.readyState + location.pathname";
        answers(page, next, "complete/next").unwrap();
        assert!(
            !still_typed(page),
            "the next page has text of the one before it"
        );
        page.engine.back(first);
        answers(page, VALUE, "a").unwrap();
        assert!(
            page.engine.typed(first),
            "the text that came back is not known"
        );
        assert!(still_typed(page));

        // The same with a page that writes what is typed into the default, when the next one
        // was loaded again in between.
        page.evaluate(
            "(() => { const q = document.getElementById('q'); q.defaultValue = q.value })()",
        );
        page.engine.load(first, site.join("/other").unwrap());
        answers(page, next, "complete/other").unwrap();
        page.evaluate("window.mark = 'before'");
        page.engine.reload(first);
        answers(
            page,
            "String(window.mark) + document.readyState",
            "undefinedcomplete",
        )
        .unwrap();
        assert!(
            !still_typed(page),
            "the page that was loaded again has text"
        );
        page.engine.back(first);
        answers(page, VALUE, "a").unwrap();
        assert!(still_typed(page), "a draft counts as the page's own text");

        // Sent: the page empties the field.
        page.evaluate("document.getElementById('q').value = ''");
        assert!(page.engine.typed(first));
        touched(page);
        assert!(!still_typed(page), "a sent message keeps the tab awake");
        page.evaluate("document.getElementById('q').blur()");
        page.evaluate("document.getElementById('q').focus()");
        press(page);
        assert!(still_typed(page));
        page.engine.reload(first);
        answers(page, VALUE, "").unwrap();
        assert!(!still_typed(page), "the reloaded page has text");
        // A letter and a space with no field in use are not typed into it, a new address is
        // no step back to the typing, and the page's own text is no draft.
        page.evaluate(
            "document.getElementById('q').value = 'its own'; history.pushState(null, '', '/later')",
        );
        let space = key_event(
            KeyState::Down,
            Key::Character(" ".into()),
            Modifiers::empty(),
        );
        page.engine.tool_input(first, vec![space]);
        press(page);
        answers(page, next, "complete/later").unwrap();
        assert!(
            !still_typed(page),
            "a page that came later keeps the tab awake"
        );
        // The page has shortcuts of its own, and the focus is in no field.
        page.evaluate("addEventListener('keydown', (key) => key.preventDefault()); 1");
        press(page);
        assert!(!still_typed(page), "a shortcut keeps the tab awake");
        page.engine.close(first);

        page.open(
            "<!doctype html><title>Chat</title><style>body { margin: 0 }\
            #box { height: 100px }</style><div id=box contenteditable></div>\
            <input id=one maxlength=1 oninput=\"document.getElementById('two').focus()\">\
            <input id=two><script>window.first = 'loaded'</script>",
        );
        assert_eq!(first_read(page), r#"Ok(String("loaded"))"#);
        assert!(page.spin(|page| page.shown.is_some()), "never painted");
        page.evaluate("document.getElementById('box').focus()");
        use rever_tools_api::tool::Input;
        for click in [
            Input::MouseDown { x: 9.0, y: 9.0 },
            Input::MouseUp { x: 9.0, y: 9.0 },
        ] {
            let events = crate::bridge::input_events(&click, 1.0);
            page.engine.tool_input(page.tab, events);
        }
        press(page);
        answers(page, "document.getElementById('box').textContent", "a").unwrap();
        assert!(
            page.engine.typed(page.tab),
            "a contenteditable is not known"
        );
        assert!(still_typed(page));
        page.evaluate("document.getElementById('box').innerHTML = '<p><br></p>'");
        touched(page);
        assert!(!still_typed(page), "a sent message keeps the tab awake");
        // A code in several boxes: each letter moves the focus on to the next one.
        page.evaluate("document.getElementById('one').focus()");
        assert!(page.spin(field_focused), "no field took the focus");
        press(page);
        let boxes = "document.getElementById('one').value + document.activeElement.id";
        answers(page, boxes, "atwo").unwrap();
        assert!(still_typed(page), "the text is in the box before this one");
        // The next step of a form took the place of this one.
        page.evaluate("document.getElementById('one').remove()");
        touched(page);
        assert!(still_typed(page), "the form has the text still");
        page.engine.close(page.tab);

        // A board draws what is pasted, and takes the letters as its shortcuts.
        const BOARD: &str = "<!doctype html><title>Board</title><input id=q><script>\
            addEventListener('keydown', (key) => key.metaKey || key.preventDefault());\
            addEventListener('paste', (paste) => paste.preventDefault());\
            window.first = 'loaded'</script>";
        let board = |page: &mut Headless| {
            page.open(BOARD);
            assert_eq!(first_read(page), r#"Ok(String("loaded"))"#);
        };
        let paste = |page: &mut Headless| {
            let key = |state| key_event(state, Key::Character("v".into()), Modifiers::META);
            send(page, vec![key(KeyState::Down), key(KeyState::Up)]);
        };
        board(page);
        focus(page);
        paste(page);
        page.evaluate("document.getElementById('q').value = 'pasted'");
        assert!(still_typed(page));
        page.evaluate("document.getElementById('q').value = ''");
        touched(page);
        assert!(!still_typed(page), "a paste into a field is somewhere else");
        page.evaluate("document.activeElement.blur()");
        assert!(page.spin(|page| !field_focused(page)));
        press(page);
        assert!(!still_typed(page), "a shortcut of the board counted");
        paste(page);
        assert!(still_typed(page), "what the board draws is not known");
        page.engine.close(page.tab);
        // The same with what an input method made.
        board(page);
        press(page);
        assert!(!still_typed(page));
        let steps = crate::shell::page::plan_commit(false, &mut None, "\u{d55c}");
        crate::shell::page::run_ime(&page.engine, page.tab, steps);
        assert!(page.spin(|page| !page.engine.page(page.tab).unwrap().typing.waits(|_| true)));
        assert!(still_typed(page), "a word on the board is not known");
        page.engine.close(page.tab);
    }

    /// What the page says when it is asked for typed text.
    fn a_page_knows_the_text_that_would_be_lost(page: &mut Headless) {
        page.open(
            "<!doctype html><title>Forms</title><div id=root></div>\
            <script>window.first = 'loaded'</script>",
        );
        assert_eq!(first_read(page), r#"Ok(String("loaded"))"#);
        const INPUT: &str = "<input id=a><input id=b value='its own'>";
        const RICH: &str = "<div id=a contenteditable></div>";
        const X: &str = "a.focus(); a.value = 'x'";
        const RICH_X: &str = "a.focus(); a.textContent = 'x'";
        // A component that keeps its fields to itself.
        const CLOSED: &str = "const root = a.attachShadow({ mode: 'closed' }); \
            root.innerHTML = '<input>'; root.firstChild.focus(); root.firstChild.value = 'x'";
        const OPEN: &str = "a.attachShadow({ mode: 'open' }).innerHTML = '<input>'; \
            a.shadowRoot.firstChild.focus(); a.shadowRoot.firstChild.value = 'x'";
        // Editors that take the keys from a field and keep the text themselves.
        const MIRROR: &str = "<div id=a class=CodeMirror><textarea></textarea></div>";
        const ACE: &str = "<div id=a class=ace_editor><textarea></textarea></div>";
        const MONACO: &str = "<div id=a class=monaco-editor><textarea></textarea></div>";
        const KEYS: &str = "a.querySelector('textarea').focus()";
        let mut wrong: Vec<String> = [
            // (the page, what is typed, what happens then, has text)
            (INPUT, X, "", true),
            ("<textarea id=a></textarea>", X, "", true),
            (INPUT, X, "a.value = ''", false),
            (INPUT, X, "a.value = ' '", false),
            // As React does.
            (INPUT, X, "a.defaultValue = 'x'", true),
            (INPUT, X, "a.style.display = 'none'", true),
            (INPUT, X, "a.remove()", true),
            (RICH, RICH_X, "", true),
            // Without a height of its own.
            (RICH, "a.focus()", "", false),
            (RICH, RICH_X, "a.innerHTML = '<img src=x>'", true),
            // What editors leave in an empty box.
            (
                RICH,
                RICH_X,
                "a.innerHTML = '<p>\u{feff}<img class=separator><br></p>'",
                false,
            ),
            (INPUT, "a.focus()", "document.getElementById('b').focus()", false),
            ("<x-box id=a></x-box><input id=b>", CLOSED, "", true),
            (
                "<x-box id=a></x-box><input id=b>",
                CLOSED,
                "document.getElementById('b').focus()",
                true,
            ),
            ("<div id=a></div>", OPEN, "", true),
            (
                "<div id=a></div>",
                OPEN,
                "a.shadowRoot.firstChild.value = ''",
                false,
            ),
            // A letter chooses in a list. Whatever else took it may have it.
            ("<select id=a><option>x</select>", "a.focus()", "", false),
            ("<button id=a>x</button>", "a.focus()", "", true),
            ("<iframe id=a srcdoc='<input>'></iframe>", "a.focus()", "", true),
            ("<canvas></canvas>", "", "", true),
            // The form gives its field for `form.parentElement`, on the way up from the text.
            (
                "<form><textarea id=a></textarea><input name=parentElement></form>",
                "a.focus()",
                "",
                false,
            ),
            // A field nobody can read is that of an editor.
            (
                "<textarea id=a style='width: 1px; height: 1px; padding: 0; border: 0'></textarea>",
                "a.focus()",
                "",
                true,
            ),
            (
                "<div style='width: 1px; height: 1px; overflow: hidden'><textarea id=a></textarea></div>",
                "a.focus()",
                "",
                true,
            ),
            ("<textarea id=a style='opacity: 0'></textarea>", "a.focus()", "", true),
            (
                "<textarea id=a style='position: absolute; left: -9999px'></textarea>",
                "a.focus()",
                "",
                true,
            ),
            // Only one that is known can say that it has none, or that it is saved.
            (MIRROR, KEYS, "", true),
            (
                MIRROR,
                KEYS,
                "a.CodeMirror = { getValue: () => 'x', isClean: () => false }",
                true,
            ),
            (
                MIRROR,
                KEYS,
                "a.CodeMirror = { getValue: () => 'x', isClean: () => true }",
                false,
            ),
            (
                MIRROR,
                KEYS,
                "a.CodeMirror = { getValue: () => '', isClean: () => false }",
                false,
            ),
            (
                ACE,
                KEYS,
                "a.env = { editor: { getValue: () => 'x', session: { \
                getUndoManager: () => ({ isClean: () => false }) } } }",
                true,
            ),
            (
                ACE,
                KEYS,
                "a.env = { editor: { getValue: () => 'x', session: { \
                getUndoManager: () => ({ isClean: () => true }) } } }",
                false,
            ),
            (MONACO, KEYS, "", true),
            (
                MONACO,
                KEYS,
                "window.monaco = { editor: { getModels: () => [{ \
                getAlternativeVersionId: () => 2, getValue: () => 'x' }] } }",
                true,
            ),
            (
                MONACO,
                KEYS,
                "window.monaco = { editor: { getModels: () => [{ \
                getAlternativeVersionId: () => 1, getValue: () => 'x' }] } }",
                false,
            ),
        ]
        .into_iter()
        .filter_map(|(html, typed, then, has)| {
            let set = page.evaluate(&format!(
                "delete window.monaco; delete window[Symbol.for('rever.typed')]; \
                document.getElementById('root').innerHTML = {html:?}; \
                (() => {{ const a = document.getElementById('a'); {typed} }})(); 'set'"
            ));
            let noted = page.evaluate(&typed_text("{ note: true, lost: false }"));
            let happened = page.evaluate(&format!(
                "(() => {{ const a = document.getElementById('a'); {then} }})(); 'set'"
            ));
            let answer = page.evaluate(&typed_text("{ echoed: false }"));
            let right = set.contains("\"set\"")
                && noted == "Ok(Boolean(true))"
                && happened.contains("\"set\"")
                && answer == format!("Ok(Boolean({has}))");
            (!right).then(|| {
                format!("{html} {typed} {then}: {set}, {noted}, {happened}, {answer}")
            })
        })
        .collect();
        // The focus had moved on when the key was told, or the page took the key for itself.
        for (html, focus, lost, taken, has) in [
            ("<input id=a>", "a.focus()", true, false, true),
            (
                "<p id=a>x</p>",
                "document.activeElement.blur()",
                false,
                true,
                false,
            ),
            (
                "<p id=a>x</p>",
                "document.activeElement.blur()",
                false,
                false,
                true,
            ),
            (
                "<p id=a>x</p>",
                "document.activeElement.blur()",
                true,
                true,
                true,
            ),
            (
                "<iframe id=a srcdoc='<input>'></iframe>",
                "a.focus()",
                false,
                true,
                true,
            ),
            ("<x-box id=a></x-box>", CLOSED, false, true, true),
        ] {
            page.evaluate(&format!(
                "delete window[Symbol.for('rever.typed')]; \
                document.getElementById('root').innerHTML = {html:?}; \
                (() => {{ const a = document.getElementById('a'); {focus} }})()"
            ));
            let note = format!("{{ note: true, lost: {lost}, taken: {taken} }}");
            page.evaluate(&typed_text(&note));
            let answer = page.evaluate(&typed_text("{ echoed: false }"));
            if answer != format!("Ok(Boolean({has}))") {
                wrong.push(format!("{html} {focus} {note}: {answer}"));
            }
        }
        // Nothing was typed into this one. The answer to a form may have the text that was
        // sent in its fields again, in those somebody can change.
        for (html, echoed, has) in [
            ("<input value=x>", false, false),
            ("<input value=x>", true, true),
            ("<textarea>x</textarea>", true, true),
            ("<input value=x readonly><input>", true, false),
            (
                "<input type=range value=7><input type=checkbox checked>",
                true,
                false,
            ),
        ] {
            page.evaluate(&format!(
                "delete window[Symbol.for('rever.typed')]; \
                document.getElementById('root').innerHTML = {html:?}"
            ));
            let answer = page.evaluate(&typed_text(&format!("{{ echoed: {echoed} }}")));
            if answer != format!("Ok(Boolean({has}))") {
                wrong.push(format!("{html}, the answer to a form: {echoed}: {answer}"));
            }
        }
        page.engine.close(page.tab);
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// The downloads of the running test, fed by the tap as the app's are.
    struct Files {
        store: Mutex<rever_core::traffic::TrafficStore>,
        saved: rever_tools_page::downloads::DownloadState,
        arriving: crate::arriving::Arriving,
    }

    static FILES: std::sync::OnceLock<Files> = std::sync::OnceLock::new();

    /// The editors of the network stack stay those of the first call in a process, so each
    /// test that needs them sets the same ones.
    fn install_editors() {
        crate::intercept::install_editors(Arc::default(), Arc::default(), |url, headers| {
            if let Some(files) = FILES.get() {
                files.arriving.headers_came(&files.store, url, headers);
            }
        });
    }

    /// Hand the app's own `record` a tapped event, which cannot be cloned.
    fn keep_file(event: &net::tap::NetworkTapEvent) {
        use net::tap::NetworkTapEvent::{Request, Response};
        let Some(files) = FILES.get() else {
            return;
        };
        let mut copy = match event {
            Request {
                id,
                url,
                method,
                headers,
                body,
                body_truncated,
                destination,
                webview_id,
            } => Request {
                id: id.clone(),
                url: url.clone(),
                method: method.clone(),
                headers: headers.clone(),
                body: body.clone(),
                body_truncated: *body_truncated,
                destination: destination.clone(),
                webview_id: *webview_id,
            },
            Response {
                id,
                url,
                status,
                headers,
                body,
            } => Response {
                id: id.clone(),
                url: url.clone(),
                status: *status,
                headers: headers.clone(),
                body: body.clone(),
            },
            _ => return,
        };
        files.arriving.tapped(&files.store, &mut copy);
        crate::app::record(&files.store, &Default::default(), &files.saved, copy);
    }

    /// A site with downloads. `/form` has a form that is sent to `/paid`, a page that cannot
    /// be kept, and `/self` one that is sent to its own address and answered with a file.
    /// `/file` may be kept in the cache, `/moved` leads to it, and `/auto`, which cannot be
    /// kept, starts it by itself. `/signed` leads to it at another address each time, and
    /// `/auto-signed` starts that one and is slow to end. `/cut` breaks off, and `/slow` and
    /// `/refused` end when they are let go. These are longer than what Servo reads before it
    /// makes a page of a download. `/refused` is an error page that carries the header of a
    /// download.
    struct DownloadSite {
        url: Url,
        /// Method and path of each request.
        asked: Arc<Mutex<Vec<String>>>,
        let_go: Arc<AtomicBool>,
    }

    impl DownloadSite {
        fn new() -> Self {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let asked = Arc::new(Mutex::new(Vec::new()));
            let let_go = Arc::new(AtomicBool::new(false));
            let (seen, go) = (asked.clone(), let_go.clone());
            std::thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    let (seen, go) = (seen.clone(), go.clone());
                    std::thread::spawn(move || Self::answer(stream, &seen, &go));
                }
            });
            Self {
                url: Url::parse(&format!("http://{address}/")).unwrap(),
                asked,
                let_go,
            }
        }

        fn answer(mut stream: std::net::TcpStream, asked: &Mutex<Vec<String>>, go: &AtomicBool) {
            use std::io::{Read, Write};
            let mut request = [0; 4096];
            let read = stream.read(&mut request).unwrap_or(0);
            let request = String::from_utf8_lossy(&request[..read]).into_owned();
            let mut words = request.split([' ', '?']);
            let method = words.next().unwrap_or_default();
            let path = words.next().unwrap_or_default();
            let what = format!("{method} {path}");
            asked.lock().unwrap().push(what.clone());
            let page = |more: &str| {
                format!(
                    "<!doctype html><title>{path}</title><input id=q>{more}\
                    <script>window.first = 'loaded'</script>"
                )
            };
            let form = |to: &str| page(&format!("<form id=f method=post action='{to}'></form>"));
            const HTML: &str = "Content-Type: text/html";
            const FILE: &str = "Content-Type: application/octet-stream\r\n\
                Content-Disposition: attachment; filename=report.txt";
            let not_kept = format!("{HTML}\r\nCache-Control: no-store");
            let (status, headers, body) = match what.as_str() {
                "GET /form" => ("200 OK", HTML.to_owned(), form("/paid")),
                "GET /self" => ("200 OK", HTML.to_owned(), form("/self")),
                "GET /file" | "POST /self" => {
                    let kept = "Cache-Control: max-age=600\r\nETag: \"1\"";
                    ("200 OK", format!("{FILE}\r\n{kept}"), "whole".to_owned())
                }
                "GET /moved" => ("302 Found", "Location: /file".to_owned(), String::new()),
                "GET /cut" | "GET /slow" => ("200 OK", FILE.to_owned(), "x".repeat(6000)),
                "GET /refused" => {
                    let headers = FILE.replace("application/octet-stream", "text/html");
                    let page = page("<p>You may not have this file.");
                    (
                        "403 Forbidden",
                        headers,
                        format!("{page}{}", " ".repeat(6000)),
                    )
                }
                "GET /signed" => {
                    let turn = asked.lock().unwrap().len();
                    let signed = format!("Location: /file?signed={turn}");
                    ("302 Found", signed, String::new())
                }
                "GET /auto" | "GET /auto-signed" => {
                    let file = path.replace("/auto-", "/").replace("/auto", "/file");
                    // The tab is back before this one has ended, and it loads itself again.
                    let slow = "<script>addEventListener('pagehide', () => { \
                        const from = Date.now(); while (Date.now() - from < 500); })</script>";
                    let slow = if path == "/auto-signed" { slow } else { "" };
                    let start = "<script>onload = () => setTimeout(() => { \
                        window.asked = 'file'; location.href = 'FILE' }, 100)</script>";
                    let start = start.replace("FILE", &file);
                    ("200 OK", not_kept, page(&format!("{slow}{start}")))
                }
                "POST /paid" => ("200 OK", not_kept, page("")),
                "GET /framed" => (
                    "200 OK",
                    HTML.to_owned(),
                    page("<iframe src=/cut></iframe>"),
                ),
                _ => ("404 Not Found", HTML.to_owned(), page("")),
            };
            let head = format!(
                "HTTP/1.1 {status}\r\n{headers}\r\nContent-Length: {}\r\n\
                Connection: close\r\n\r\n",
                body.len()
            );
            let (now, later) = match path {
                "/cut" | "/slow" | "/refused" => body.split_at(3000),
                _ => (body.as_str(), ""),
            };
            let _ = stream.write_all(format!("{head}{now}").as_bytes());
            if matches!(path, "/slow" | "/refused") {
                let started = std::time::Instant::now();
                while !go.load(Ordering::Relaxed) && started.elapsed().as_secs() < 30 {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                let _ = stream.write_all(later.as_bytes());
            }
        }

        fn at(&self, path: &str) -> Url {
            self.url.join(path).unwrap()
        }

        /// How often `what` was asked for.
        fn count(&self, what: &str) -> usize {
            let asked = self.asked.lock().unwrap();
            asked.iter().filter(|asked| *asked == what).count()
        }
    }

    /// A download leaves the tab on the page it was asked for on, is saved each time, and
    /// one that breaks off is known too.
    fn a_download_is_saved_each_time_and_leaves_its_page_alone(page: &mut Headless) {
        let site = DownloadSite::new();
        let folder = page.dir.0.join("files");
        let files = FILES.get_or_init(|| Files {
            store: Mutex::default(),
            saved: rever_tools_page::downloads::DownloadState::in_dir(folder),
            arriving: page.arriving.clone(),
        });
        install_editors();
        const VALUE: &str = "document.getElementById('q').value";
        let shows = |page: &Headless, path: &str| {
            page.engine.url(page.tab).as_deref() == Some(site.at(path).as_str())
        };
        let open = |page: &mut Headless, path: &str| {
            let size = PhysicalSize::new(400, 300);
            page.tab = page.engine.open(site.at(path), size).unwrap();
        };
        let load = |page: &mut Headless, path: &str| page.engine.load(page.tab, site.at(path));
        let saved = || files.saved.list(50);
        // `count` files are there, none is on its way, and the tab shows `path`.
        let settled = |page: &mut Headless, count: usize, path: &str| {
            let done = page.spin(|page| {
                page.arriving.is_empty() && saved().len() == count && shows(page, path)
            });
            let (shown, asked) = (page.engine.url(page.tab), site.asked.lock().unwrap());
            assert!(done, "{path}: {:?} {shown:?} {asked:?}", saved());
        };
        let broke_off = |page: &mut Headless| {
            assert!(page.spin(|page| !page.cut.is_empty()), "nobody noticed");
            let file = page.cut.remove(0);
            assert_eq!((file.incoming().filename, file.size), ("report.txt", 6000));
            assert!(page.cut.is_empty(), "{:?}", page.cut);
        };
        open(page, "/form");
        assert_eq!(first_read(page), r#"Ok(String("loaded"))"#);
        page.evaluate(&format!("{VALUE} = 'typed'"));

        // The second one is in the cache, if the first was let in.
        for turn in 1..=2 {
            load(page, "/file");
            settled(page, turn, "/form");
            answers(page, VALUE, "typed").unwrap();
        }
        assert_eq!(site.count("GET /file"), 2);
        assert!(!page.engine.is_on_download(page.tab), "it is back");
        for file in saved() {
            assert_eq!(file.state, "completed");
            assert_eq!(std::fs::read(&file.save_path).unwrap(), b"whole");
            assert_eq!(file.tab, page.engine.webview_u64(page.tab));
        }
        // The user sees what the site said, not what was changed for the cache.
        let rows = files.store.lock().unwrap().live_snapshot();
        let row = rows.iter().find(|row| row.url == site.at("/file").as_str());
        let headers = row.unwrap().response_headers.as_ref().unwrap();
        assert_eq!(headers["cache-control"], "max-age=600");
        load(page, "/moved");
        settled(page, 3, "/form");
        assert_eq!(site.count("GET /file"), 3);

        // A step forward would lead to what Servo made of the file, or save it once more.
        page.engine.forward(page.tab);
        wait(page, 200);
        assert!(shows(page, "/form"), "{:?}", page.engine.url(page.tab));
        assert_eq!(saved().len(), 3);

        // The tab is back while the file still comes in.
        load(page, "/slow");
        assert!(
            page.spin(|page| !page.arriving.is_empty()),
            "no download began"
        );
        assert!(
            page.spin(|page| shows(page, "/form")),
            "still on the download"
        );
        answers(page, VALUE, "typed").unwrap();
        wait(page, 300);
        assert!(page.cut.is_empty(), "{:?}", page.cut);
        assert_eq!(saved().len(), 3);
        site.let_go.store(true, Ordering::Relaxed);
        settled(page, 4, "/form");
        assert_eq!(saved()[3].received_bytes, 6000);

        load(page, "/cut");
        broke_off(page);
        settled(page, 4, "/form");
        answers(page, VALUE, "typed").unwrap();

        // An error page stays, whatever its header says. It is known for one at its end.
        site.let_go.store(false, Ordering::Relaxed);
        load(page, "/refused");
        assert!(page.spin(|page| shows(page, "/refused")), "no error page");
        wait(page, 200);
        assert!(shows(page, "/refused"), "left before its status was known");
        site.let_go.store(true, Ordering::Relaxed);
        settled(page, 4, "/refused");
        wait(page, 200);
        assert!(shows(page, "/refused") && page.cut.is_empty());
        page.engine.back(page.tab);
        answers(page, VALUE, "typed").unwrap();

        // Sent once, whatever Servo does to get the page back: then the tab stays.
        page.evaluate("document.getElementById('f').submit()");
        assert!(page.spin(|page| shows(page, "/paid")), "not sent");
        answers(
            page,
            "document.readyState + location.pathname",
            "complete/paid",
        )
        .unwrap();
        page.evaluate("location.href = '/file'");
        assert!(page.spin(|_| saved().len() == 5), "not saved");
        wait(page, 500);
        assert_eq!(site.count("POST /paid"), 1, "the form was sent again");
        assert!(shows(page, "/file"), "{:?}", page.engine.url(page.tab));

        // A form that is answered with a file at its own address: Servo puts the file in the
        // place of the page, and the one before that is not the one it was asked for on.
        load(page, "/self");
        answers(
            page,
            "document.readyState + location.pathname",
            "complete/self",
        )
        .unwrap();
        page.evaluate("document.getElementById('f').submit()");
        assert!(page.spin(|_| saved().len() == 6), "not saved");
        wait(page, 500);
        assert_eq!(site.count("POST /self"), 1);
        assert!(shows(page, "/self"), "{:?}", page.engine.url(page.tab));

        // In a frame, and in a tab that has no page to go back to.
        load(page, "/framed");
        broke_off(page);
        assert!(shows(page, "/framed"));
        page.engine.close(page.tab);
        open(page, "/cut");
        broke_off(page);
        page.engine.close(page.tab);

        // The file comes when its tab is closed.
        site.let_go.store(false, Ordering::Relaxed);
        open(page, "/form");
        assert_eq!(first_read(page), r#"Ok(String("loaded"))"#);
        load(page, "/slow");
        assert!(
            page.spin(|page| !page.arriving.is_empty()),
            "no download began"
        );
        page.engine.close(page.tab);
        wait(page, 200);
        site.let_go.store(true, Ordering::Relaxed);
        assert!(page.spin(|_| saved().len() == 7), "lost with its tab");
        assert_eq!(saved()[6].state, "completed");

        // The page is loaded again on the way back, and may not start it again by itself.
        open(page, "/auto");
        let before = site.count("GET /file");
        assert!(
            page.spin(|page| page.arriving.is_empty() && saved().len() == 8),
            "not saved"
        );
        assert!(
            page.spin(|page| shows(page, "/auto")),
            "still on the download"
        );
        assert!(page.spin(|_| site.count("GET /auto") == 2), "not loaded");
        answers(page, "String(window.asked)", "file").unwrap();
        wait(page, 300);
        assert!(shows(page, "/auto"));
        assert_eq!(site.count("GET /file"), before + 1, "round in circles");
        // Somebody presses something: it is asked for again.
        let shift = Key::Named(servo::NamedKey::Shift);
        let pressed = key_event(KeyState::Down, shift, Modifiers::empty());
        page.engine.input(page.tab, pressed);
        page.evaluate("location.href = '/file'");
        assert!(page.spin(|_| saved().len() == 9), "not again");
        page.engine.close(page.tab);

        // The same when a redirect leads to the file, at another address each time, and the
        // page has not ended when the tab is back.
        open(page, "/auto-signed");
        assert!(
            page.spin(|_| site.count("GET /auto-signed") == 2),
            "not loaded"
        );
        answers(page, "String(window.asked)", "file").unwrap();
        wait(page, 300);
        assert_eq!(site.count("GET /signed"), 1, "round in circles");
        assert_eq!(saved().len(), 10);
        assert!(shows(page, "/auto-signed"));
        page.engine.close(page.tab);

        // A tab with no page to go back to stays on the file. When it wakes, or the app
        // starts again, the file is not asked for.
        open(page, "/file");
        assert!(
            page.spin(|page| saved().len() == 11 && page.engine.is_on_download(page.tab)),
            "the tab does not know of its file"
        );
        let before = site.count("GET /file");
        crate::app::tests::a_tab_on_a_file_wakes_without_it(page, site.at("/file").as_str());
        wait(page, 300);
        assert_eq!(site.count("GET /file"), before, "saved once more");
        assert_eq!(saved().len(), 11);
        page.engine.close(page.tab);
        assert!(page.cut.is_empty(), "{:?}", page.cut);
    }

    /// A tab that has just opened has no document for a script yet. That answers as
    /// a document that is not there, which a polling tool tries again, and
    /// `browser_wait_for` waits for the text instead of failing at its first poll.
    fn a_script_before_the_first_document_is_tried_again(page: &mut Headless) {
        let site = csp_site("script-src 'self'");
        let open = |page: &mut Headless| {
            page.tab = page
                .engine
                .open(Url::parse(&site).unwrap(), PhysicalSize::new(400, 300))
                .unwrap();
        };
        open(page);
        let (sender, answered) = std::sync::mpsc::channel();
        page.engine
            .evaluate_in(page.tab, None, "1".to_owned(), move |result| {
                drop(sender.send(result))
            });
        let answer = RefCell::new(None);
        page.spin(|_| {
            if let Ok(result) = answered.try_recv() {
                *answer.borrow_mut() = Some(result);
            }
            answer.borrow().is_some()
        });
        assert_eq!(
            answer.into_inner(),
            Some(Err("DocumentNotFound".to_owned()))
        );
        page.engine.close(page.tab);

        open(page);
        let waited = page.through_bridge(|browser| async move {
            let mut registry = rever_tools_api::tool::ToolRegistry::default();
            rever_tools_browser::register(&mut registry);
            let ctx = rever_tools_api::tool::ToolContext::new(
                Arc::default(),
                browser,
                std::env::temp_dir(),
            );
            let args = serde_json::json!({ "text": "Go", "timeoutMs": 10000 });
            let tool = registry.find("browser_wait_for").unwrap();
            let call = tool.call(&ctx, args);
            let result = rever_control_server::as_tool_call(call).await;
            let rever_tools_api::utils::Content::Text { text } = &result.content[0];
            (result.is_error, text.clone())
        });
        assert!(!waited.0, "{}", waited.1);
        page.engine.close(page.tab);
    }

    /// A script that never ends answers at the timeout instead of holding its caller.
    fn an_evaluation_that_never_ends_answers_at_the_timeout(page: &mut Headless) {
        page.open("<!doctype html><p>wait</p>");
        // A script sent before the page replaced its first document would go with it.
        answers(page, "document.body.textContent", "wait").unwrap();
        let (sender, answered) = std::sync::mpsc::channel();
        page.engine.evaluate_in_within(
            page.tab,
            None,
            // The timer holds the promise: one nothing holds is collected and dropped.
            "new Promise((done) => setTimeout(done, 60000))".to_owned(),
            std::time::Duration::from_millis(300),
            move |result| drop(sender.send(result)),
        );
        let answer = RefCell::new(None);
        page.spin(|_| {
            if let Ok(result) = answered.try_recv() {
                *answer.borrow_mut() = Some(result);
            }
            answer.borrow().is_some()
        });
        assert_eq!(
            answer.into_inner(),
            Some(Err(
                "evaluate: the script did not finish within 300ms".to_owned()
            ))
        );
    }

    /// A site with a first page, and a second one its server takes 600 ms to answer.
    /// `/empty` answers without a page and `/moved` leads to the second page.
    fn slow_site() -> String {
        use std::io::{Read, Write};
        const FIRST: &str = "<!doctype html><title>first</title>\
            <a href=/second>Second</a><button id=b>Act</button>\
            <script>window.log = []; window.entered = 0;\
            document.getElementById('b').onmouseenter = () => entered++;\
            for (const type of ['mouseover', 'mousedown', 'mouseup', 'click'])\
            document.getElementById('b').addEventListener(type, (e) => log.push(type + e.isTrusted));\
            </script>";
        const SECOND: &str = "<!doctype html><title>second</title><button>There</button>";
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut request = [0; 4096];
                    let read = stream.read(&mut request).unwrap_or(0);
                    let request = String::from_utf8_lossy(&request[..read]).into_owned();
                    let path = request.split(' ').nth(1).unwrap_or_default();
                    if path == "/second" {
                        std::thread::sleep(std::time::Duration::from_millis(600));
                    }
                    let (status, header, body) = match path {
                        "/" => ("200 OK", "", FIRST),
                        "/second" => ("200 OK", "", SECOND),
                        "/moved" => ("302 Found", "Location: /second\r\n", ""),
                        _ => ("204 No Content", "", ""),
                    };
                    let _ = stream.write_all(
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Type: text/html\r\n{header}\
                            Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    );
                });
            }
        });
        format!("http://{address}/")
    }

    /// The pointer comes from outside: the first gesture in a document enters the element
    /// under it and what is around that, whatever the gesture is. It opens no menu on its
    /// way there.
    fn the_first_gesture_in_a_page_enters_its_target_and_nothing_else(page: &mut Headless) {
        use serde_json::{Value, json};
        type Args = fn(&str, &str) -> Value;
        let gestures: [(&str, Args); 5] = [
            ("browser_hover", |one, _| json!({ "ref": one })),
            ("browser_click", |one, _| json!({ "ref": one })),
            (
                "browser_click_modified",
                |one, _| json!({ "ref": one, "clickCount": 2 }),
            ),
            ("browser_draw", |one, _| {
                let (from, to) = (json!({ "x": 0.2, "y": 0.5 }), json!({ "x": 0.8, "y": 0.5 }));
                json!({ "ref": one, "from": from, "to": to })
            }),
            ("browser_drag", |one, two| json!({ "from": one, "to": two })),
        ];
        for (tool, args) in gestures {
            page.open(
                "<!doctype html><style>nav { position: fixed; left: 0; top: 0; width: 40px;\
                height: 40px; } div { position: absolute; left: 100px; top: 100px; }\
                button { width: 90px; height: 100px; }</style><nav>Menu</nav>\
                <div><button>One</button><button>Two</button></div><script>window.log = [];\
                for (const node of document.querySelectorAll('nav, div, button'))\
                for (const type of ['pointerenter', 'mouseenter'])\
                node.addEventListener(type, (e) => log.push(\
                `${node.localName} ${type} ${e.isTrusted}`));</script>",
            );
            assert!(page.spin(|page| page.shown.is_some()), "never painted");
            let (said, log) = page.through_bridge(move |browser| async move {
                let mut registry = rever_tools_api::tool::ToolRegistry::default();
                rever_tools_browser::register(&mut registry);
                let ctx = rever_tools_api::tool::ToolContext::new(
                    Arc::default(),
                    browser.clone(),
                    std::env::temp_dir(),
                );
                let call = async |name: &str, args: Value| {
                    let result = registry.find(name).unwrap().call(&ctx, args).await;
                    let rever_tools_api::utils::Content::Text { text } = &result.content[0];
                    text.clone()
                };
                let snapshot = call("browser_snapshot", json!({})).await;
                let args = args(&ref_of(&snapshot, "\"One\""), &ref_of(&snapshot, "\"Two\""));
                let said = call(tool, args).await;
                (said, browser.evaluate("log.join()").await)
            });
            let mut wanted = "div pointerenter true,div mouseenter true,\
                button pointerenter true,button mouseenter true"
                .to_owned();
            if tool == "browser_drag" {
                wanted += ",button pointerenter true,button mouseenter true";
            }
            assert_eq!(log, Ok(wanted.into()), "{tool}: {said}");
            page.engine.close(page.tab);
        }
    }

    /// After a scroll the snapshot shows the text on the screen and no other, also when
    /// the boxes of `html` and `body` are one screen high and scrolled off it.
    fn a_scrolled_page_shows_the_text_on_the_screen(page: &mut Headless) {
        let wrong: Vec<String> = [
            "",
            "html, body { height: 100%; }",
            "html, body { height: 100%; } body { overflow-x: hidden; }",
            "html { height: 100%; overflow-y: scroll; } body { height: 100%; }",
        ]
        .into_iter()
        .filter_map(|style| {
            let text: String = (0..60).map(|i| format!("<p>Paragraph {i}</p>")).collect();
            page.open(&format!(
                "<!doctype html><title>Long</title><style>body, p {{ margin: 0; }}\
                p {{ height: 100px; }} {style}</style><a href='#'>Top<span \
                style='position: fixed; top: 0'>Badge</span></a><main>{text}</main>"
            ));
            assert!(page.spin(|page| page.shown.is_some()), "never painted");
            let tree = page.through_bridge(|browser| async move {
                let mut registry = rever_tools_api::tool::ToolRegistry::default();
                rever_tools_browser::register(&mut registry);
                let ctx = rever_tools_api::tool::ToolContext::new(
                    Arc::default(),
                    browser.clone(),
                    std::env::temp_dir(),
                );
                browser.evaluate("scrollTo(0, 3050)").await.unwrap();
                let tool = registry.find("browser_snapshot").unwrap();
                let result = tool.call(&ctx, serde_json::json!({})).await;
                let rever_tools_api::utils::Content::Text { text } = &result.content[0];
                text.clone()
            });
            page.engine.close(page.tab);
            let shown: Vec<usize> = (0..60)
                .filter(|i| tree.contains(&format!("\"Paragraph {i}\"")))
                .collect();
            // The window is 300px high and stands in the paragraph 30.
            let right = [30, 31, 32].iter().all(|i| shown.contains(i)) && shown.len() <= 5;
            // Of the link at the top only the badge it holds is on the screen.
            let right = right && tree.contains("text \"Badge\"") && !tree.contains("Top");
            (!right).then(|| format!("[{style}] {shown:?}\n{tree}"))
        })
        .collect();
        assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
    }

    /// The upload tool says what became of the file: an input of the page holds it, or
    /// the page took it through an input it keeps out of the document, or no picker opened.
    fn an_upload_is_seen_where_no_input_of_the_page_holds_the_file(page: &mut Headless) {
        page.open(
            "<!doctype html><title>Upload</title><input type=file aria-label=Kept>\
            <button onclick=\"const input = document.createElement('input');\
            input.type = 'file'; input.onchange = () => window.sent = input.files[0].name;\
            input.click()\">Send</button><button>Nothing</button><div id=host></div>\
            <script>host.attachShadow({ mode: 'open' }).innerHTML =\
            '<input type=file aria-label=Inner>';</script>",
        );
        assert!(page.spin(|page| page.shown.is_some()), "never painted");
        let file = page.dir.0.join("report.txt");
        std::fs::write(&file, "text").unwrap();
        let (said, sent) = page.through_bridge(move |browser| async move {
            use serde_json::json;
            let mut registry = rever_tools_api::tool::ToolRegistry::default();
            rever_tools_browser::register(&mut registry);
            let ctx = rever_tools_api::tool::ToolContext::new(
                Arc::default(),
                browser.clone(),
                std::env::temp_dir(),
            );
            let call = async |name: &str, args: serde_json::Value| {
                let result = registry.find(name).unwrap().call(&ctx, args).await;
                let rever_tools_api::utils::Content::Text { text } = &result.content[0];
                text.clone()
            };
            let mut said = Vec::new();
            for control in ["\"Send\"", "\"Kept\"", "\"Inner\"", "\"Nothing\""] {
                let snapshot = call("browser_snapshot", json!({})).await;
                let args = json!({ "ref": ref_of(&snapshot, control), "paths": [&file] });
                let answer = call("browser_file_upload", args).await;
                said.push(answer.lines().next().unwrap_or_default().to_owned());
            }
            (said, browser.evaluate("window.sent").await)
        });
        page.engine.close(page.tab);
        assert_eq!(sent, Ok("report.txt".into()), "{said:?}");
        assert!(said[0].contains("took 1 file(s)"), "{said:?}");
        assert!(said[1].starts_with("attached 1 file(s)"), "{said:?}");
        assert!(said[2].starts_with("attached 1 file(s)"), "{said:?}");
        assert!(
            said[3].contains("no file picker took the files"),
            "{said:?}"
        );
    }

    /// Every action answers with the page it led to, never with the one it left, and an
    /// action that leads nowhere does not wait for a page.
    fn actions_answer_with_the_page_they_led_to(page: &mut Headless) {
        let site = slow_site();
        page.tab = page
            .engine
            .open(Url::parse(&site).unwrap(), PhysicalSize::new(400, 300))
            .unwrap();
        page.shown = None;
        assert!(page.spin(|page| page.shown.is_some()), "never painted");
        let steps = page.through_bridge(|browser| async move {
            use serde_json::json;
            let mut registry = rever_tools_api::tool::ToolRegistry::default();
            rever_tools_browser::register(&mut registry);
            let ctx = rever_tools_api::tool::ToolContext::new(
                Arc::default(),
                browser.clone(),
                std::env::temp_dir(),
            );
            let mut steps: Vec<(&str, String, u128)> = Vec::new();
            let mut call = async |step: &'static str, name: &str, args: serde_json::Value| {
                let start = std::time::Instant::now();
                let result = registry.find(name).unwrap().call(&ctx, args).await;
                let took = start.elapsed().as_millis();
                let rever_tools_api::utils::Content::Text { text } = &result.content[0];
                steps.push((step, text.clone(), took));
                text.clone()
            };
            let first = call("look", "browser_snapshot", json!({})).await;
            let button = ref_of(&first, "button");
            let first = call("hover", "browser_hover", json!({ "ref": button })).await;
            let button = ref_of(&first, "button");
            call("act", "browser_click", json!({ "ref": button })).await;
            let log = browser.evaluate("entered + log.join()").await;
            // The cursor a click shows hides after 1.5 s and fades out: the page rests then.
            tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
            let id = browser.tabs().await.unwrap()[0].id;
            let frames = || browser.load_state(id).map(|state| state.frames);
            let before = frames();
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            let rested = (before, frames());
            let first = call("look", "browser_snapshot", json!({})).await;
            let link = ref_of(&first, "link");
            call("click", "browser_click", json!({ "ref": link })).await;
            let first = call("back", "browser_history", json!({ "direction": "back" })).await;
            let kept = browser.evaluate("log.length").await;
            let link = ref_of(&first, "link");
            let enter = json!({ "key": "Enter", "ref": link });
            call("key", "browser_press_key", enter).await;
            let first = call("back", "browser_history", json!({ "direction": "back" })).await;
            assert!(first.contains("title: first"), "{first}");
            for (step, path) in [("empty", "empty"), ("same", ""), ("moved", "moved")] {
                let url = format!("{site}{path}");
                call(step, "browser_navigate", json!({ "url": url })).await;
            }
            browser
                .evaluate("history.pushState(1, '', '#here')")
                .await
                .unwrap();
            call("inside", "browser_history", json!({ "direction": "back" })).await;
            browser.evaluate("history.pushState(1, '')").await.unwrap();
            call("step", "browser_history", json!({ "direction": "back" })).await;
            (steps, log, rested, kept)
        });
        page.engine.close(page.tab);
        let (steps, log, rested, kept) = steps;
        for (step, text, took) in &steps {
            eprintln!(
                "{step}: {took} ms, {}",
                text.lines().next().unwrap_or_default()
            );
        }
        let of = |name: &str| {
            let (_, text, took) = steps.iter().find(|(step, ..)| *step == name).unwrap();
            (text.as_str(), *took)
        };
        assert_eq!(
            log,
            Ok("1mouseovertrue,mousedowntrue,mouseuptrue,clicktrue".into())
        );
        assert!(rested.0.is_some_and(|frames| frames > 0), "{rested:?}");
        assert_eq!(rested.0, rested.1, "the hidden cursor still animates");
        for step in ["click", "key", "moved"] {
            let (text, took) = of(step);
            assert!(text.contains("title: second"), "{step}: {text}");
            assert!((600..10_000).contains(&took), "{step}: {took}");
        }
        assert!(of("back").0.contains("title: first"), "{}", of("back").0);
        // The page that was left comes back without a load to wait for: sooner than the
        // click led to a page its server holds back, and that wait has a limit of 1 s.
        assert_eq!(kept, Ok(4.into()), "loaded again");
        assert!(of("back").1 < of("click").1, "back: {}", of("back").1);
        for (step, title) in [
            ("empty", "first"),
            ("same", "first"),
            ("inside", "second"),
            ("step", "second"),
        ] {
            let (text, _) = of(step);
            assert!(text.contains(&format!("title: {title}")), "{step}: {text}");
            let nowhere = text.contains("[the address opened no page");
            assert_eq!(nowhere, step == "empty", "{step}: {text}");
        }
    }

    /// A TLS server's setup with a certificate for `name` that only its own key signed, valid
    /// until `until` (`YYMMDDHHMMSSZ`). Certificate and key are made at each run.
    fn self_signed(name: &str, until: &str) -> Arc<rustls::ServerConfig> {
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
        /// One DER value: its tag, its length and its content.
        fn der(tag: u8, content: &[&[u8]]) -> Vec<u8> {
            let content = content.concat();
            let length = match content.len() {
                short @ ..128 => vec![short as u8],
                middle @ ..256 => vec![0x81, middle as u8],
                long => vec![0x82, (long >> 8) as u8, long as u8],
            };
            [vec![tag], length, content].concat()
        }
        const ECDSA_WITH_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 4, 3, 2];
        const EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 2, 1];
        const P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 3, 1, 7];
        const COMMON_NAME: &[u8] = &[0x55, 4, 3];
        const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
        let algorithm = der(0x30, &[&der(6, &[ECDSA_WITH_SHA256])]);
        let common_name = [der(6, &[COMMON_NAME]), der(0x0C, &[name.as_bytes()])].concat();
        let issuer = der(0x30, &[&der(0x31, &[&der(0x30, &[&common_name])])]);
        let validity = [
            der(0x17, &[b"200101000000Z"]),
            der(0x17, &[until.as_bytes()]),
        ]
        .concat();
        let key_type = der(0x30, &[&der(6, &[EC_PUBLIC_KEY]), &der(6, &[P256])]);
        let point = der(3, &[&[0], key.public_key().as_ref()]);
        let names = der(4, &[&der(0x30, &[&der(0x82, &[name.as_bytes()])])]);
        let extension = der(0x30, &[&der(6, &[SUBJECT_ALT_NAME]), &names]);
        let version_and_serial = [der(0xA0, &[&[2, 1, 2]]), der(2, &[&[1]])].concat();
        let content = der(
            0x30,
            &[
                &version_and_serial,
                &algorithm,
                &issuer,
                &der(0x30, &[&validity]),
                &issuer,
                &der(0x30, &[&key_type, &point]),
                &der(0xA3, &[&der(0x30, &[&extension])]),
            ],
        );
        let signature = key
            .sign(&aws_lc_rs::rand::SystemRandom::new(), &content)
            .unwrap();
        let signature = der(3, &[&[0], signature.as_ref()]);
        let certificate = der(0x30, &[&content, &algorithm, &signature]);
        let key = key.to_pkcs8v1().unwrap().as_ref().to_vec();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.into()], key.try_into().unwrap())
        .unwrap();
        Arc::new(config)
    }

    /// The answer that opens the WebSocket a request asks for.
    fn accept_socket(request: &str) -> Option<String> {
        use base64::Engine as _;
        let key = request.lines().find_map(|line| {
            let (name, value) = line.split_once(": ")?;
            name.eq_ignore_ascii_case("sec-websocket-key")
                .then_some(value)
        })?;
        let accept = aws_lc_rs::digest::digest(
            &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY,
            format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
        );
        let accept = base64::engine::general_purpose::STANDARD.encode(accept);
        Some(format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
            Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        ))
    }

    /// An HTTPS site on one port of 127.0.0.1 and ::1. Its page asks for a script, for data
    /// and for a WebSocket, at the address in its query or else at its own, and says in
    /// `window.first` what came. Every answer asks for HTTPS only from then on (HSTS).
    fn https_site(config: Arc<rustls::ServerConfig>) -> u16 {
        use std::io::{Read, Write};
        const PAGE: &str = "<!doctype html><title>page</title><body><script>\
            const at = location.search.slice(1) || location.host;\
            const data = 'https://' + at + '/data';\
            const asks = {\
            script: new Promise((came, refused) => {\
            const script = document.createElement('script');\
            script.src = 'https://' + at + '/script.js'; script.onerror = refused;\
            script.onload = () => came(window.script); document.body.append(script); }),\
            fetch: fetch(data).then((answer) => answer.text()),\
            xhr: new Promise((came, refused) => { const ask = new XMLHttpRequest();\
            ask.open('GET', data); ask.onload = () => came(ask.responseText);\
            ask.onerror = refused; ask.send(); }),\
            wss: new Promise((came, refused) => {\
            const socket = new WebSocket('wss://' + at + '/socket');\
            socket.onmessage = (event) => came(event.data); socket.onerror = refused; }),\
            worker: new Promise((came) => {\
            new Worker('/worker.js?' + at).onmessage = (event) => came(event.data); }) };\
            Promise.all(Object.entries(asks).map(([kind, ask]) =>\
            ask.catch(() => 'refused').then((answer) => kind + ' ' + answer)))\
            .then((all) => { window.first = all.join(' '); });</script>";
        const WORKER: &str = "fetch('https://' + location.search.slice(1) + '/data')\
            .then((answer) => answer.text()).catch(() => 'refused').then(postMessage);";
        fn answer(mut stream: impl Read + Write) {
            let mut request = [0; 4096];
            // A client that refuses the certificate ends the connection here.
            let Ok(read @ 1..) = stream.read(&mut request) else {
                return;
            };
            let request = String::from_utf8_lossy(&request[..read]);
            if let Some(accept) = accept_socket(&request) {
                let _ = stream.write_all(accept.as_bytes());
                // One text frame.
                let _ = stream.write_all(b"\x81\x04came");
                let _ = stream.read(&mut [0; 64]);
                return;
            }
            let (kind, body) = match request.split([' ', '?']).nth(1) {
                Some("/data") => ("text/plain", "came"),
                Some("/script.js") => ("text/javascript", "window.script = 'came';"),
                Some("/worker.js") => ("text/javascript", WORKER),
                _ => ("text/html", PAGE),
            };
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\
                    Access-Control-Allow-Origin: *\r\nStrict-Transport-Security: max-age=600\r\n\
                    Connection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
        let on_v4 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = on_v4.local_addr().unwrap().port();
        let on_v6 = std::net::TcpListener::bind(("::1", port)).unwrap();
        for listener in [on_v4, on_v6] {
            let config = config.clone();
            std::thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    let tls = rustls::ServerConnection::new(config.clone()).unwrap();
                    std::thread::spawn(move || answer(rustls::StreamOwned::new(tls, stream)));
                }
            });
        }
        port
    }

    /// Whether a connection of the engine to the site on `port` takes its certificate when
    /// the address says `name`. Nothing is looked up: the socket goes to 127.0.0.1.
    fn takes_certificate(name: &str, port: u16) -> bool {
        use net::connector::{CACertificates, CertificateErrorOverrideManager, create_tls_config};
        let config = create_tls_config(
            CACertificates::Default,
            false,
            CertificateErrorOverrideManager::new(),
        );
        let name = rustls::pki_types::ServerName::try_from(name.to_owned()).unwrap();
        let mut tls = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
        let mut socket = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        tls.complete_io(&mut socket).is_ok()
    }

    /// A local development server has a certificate that does not verify. The page and all
    /// it asks for take it when the address names this computer, and only then.
    fn a_certificate_nobody_vouches_for_is_taken_on_this_computer_only(page: &mut Headless) {
        const FIRST: &str = "document.title + ' ' + location.host + ' ' + window.first";
        let all = |answer: &str| {
            ["script", "fetch", "xhr", "wss", "worker"]
                .map(|kind| format!("{kind} {answer}"))
                .join(" ")
        };
        let shows = |page: &mut Headless, address: &str, wanted: &str| {
            let url = Url::parse(&format!("https://{address}")).unwrap();
            page.engine.load(page.tab, url);
            answers(page, FIRST, wanted).err()
        };
        let port = https_site(self_signed("localhost", "491231235959Z"));
        let other = https_site(self_signed("dev.example.com", "491231235959Z"));
        let expired = https_site(self_signed("localhost", "210101000000Z"));
        page.open("<!doctype html>");
        let mut wrong = Vec::new();
        for (host, port) in [
            ("localhost", port),
            ("a.localhost", port),
            ("127.0.0.1", port),
            ("[::1]", port),
            ("localhost", expired),
            ("localhost", other),
        ] {
            let address = format!("{host}:{port}");
            let came = format!("page {address} {}", all("came"));
            wrong.extend(shows(page, &address, &came));
        }
        // 0.0.0.0 reaches the same server, and does not name this computer.
        let refused = format!("page localhost:{port} {}", all("refused"));
        wrong.extend(shows(
            page,
            &format!("localhost:{port}/?0.0.0.0:{port}"),
            &refused,
        ));
        let refused = |address: &str| format!("Certificate error {address} undefined");
        let address = format!("0.0.0.0:{port}");
        wrong.extend(shows(page, &address, &refused(&address)));
        for (name, taken) in [
            ("localhost", true),
            ("b.a.localhost", true),
            ("127.255.0.9", true),
            ("::1", true),
            ("localhost.example.com", false),
            ("127.0.0.1.example.com", false),
            ("notlocalhost", false),
            ("dev.example.com", false),
            ("10.0.0.1", false),
            ("192.168.0.10", false),
            ("0.0.0.0", false),
            ("::", false),
            ("::ffff:127.0.0.1", false),
        ] {
            if takes_certificate(name, port) != taken {
                wrong.push(format!("{name}: taken is not {taken}"));
            }
        }
        // HSTS holds for every port of a host: a site on plain HTTP stays reachable.
        let plain = history_site().port().unwrap();
        let plain = Url::parse(&format!("http://localhost:{plain}/start")).unwrap();
        page.engine.load(page.tab, plain);
        wrong.extend(answers(page, WHERE, "/start undefined").err());
        // With a proxy these names are the proxy's own computer.
        let proxied = https_site(self_signed("localhost", "491231235959Z"));
        let set_proxy = |page: &Headless, uri: &str| {
            page.engine
                .servo
                .set_preference("network_https_proxy_uri", PrefValue::Str(uri.to_owned()));
        };
        set_proxy(page, "http://127.0.0.1:9");
        let address = format!("127.0.0.1:{proxied}");
        wrong.extend(shows(page, &address, &refused(&address)));
        for name in ["localhost", "a.localhost", "127.0.0.1", "::1"] {
            if takes_certificate(name, proxied) {
                wrong.push(format!("{name}: taken behind a proxy"));
            }
        }
        set_proxy(page, "");
        page.engine.close(page.tab);
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// One test for every check that needs a running Servo: it starts once in a process.
    #[test]
    fn page_cursor_and_entry_animation_reach_the_window() {
        let mut page = Headless::new();
        a_tab_opened_with_the_session_of_another_starts_with_its_entries(&mut page);
        a_tab_that_is_not_painted_keeps_its_page_and_paints_again(&mut page);
        cursor_none_is_reported(&mut page);
        animation_behind_a_slow_stylesheet_starts_at_its_first_keyframe(&mut page);
        a_slowed_page_ticks_less_until_input(&mut page);
        an_animation_shorter_than_a_frame_keeps_moving(&mut page);
        a_beacon_and_a_custom_method_are_held_under_the_strict_fence(&mut page);
        a_server_action_is_a_call_of_its_own_sent_and_held(&mut page);
        a_held_request_is_let_go_by_time_rule_page_and_tab(&mut page);
        a_scan_that_only_watches_sends_nothing_that_takes_a_thing_away(&mut page);
        a_form_that_deletes_is_held_in_a_tab_of_the_scan(&mut page);
        a_redirect_is_judged_by_the_address_it_leads_to(&mut page);
        a_page_write_is_judged_by_what_it_carries(&mut page);
        a_tab_is_the_scans_once_a_session_of_it_acts_there(&mut page);
        an_agent_does_not_click_past_the_rules_of_the_user(&mut page);
        a_page_that_opened_a_database_is_freed_after_it_is_left(&mut page);
        going_back_shows_the_page_that_was_left(&mut page);
        going_back_ends_the_load_under_way(&mut page);
        an_address_replaces_the_load_under_way(&mut page);
        an_address_replaces_a_step_that_hangs(&mut page);
        a_script_that_never_ends_holds_only_one_address(&mut page);
        a_timer_that_is_due_while_its_page_unloads_ends_quietly(&mut page);
        a_body_that_was_cut_answers_no_other_request(&mut page);
        the_page_that_came_back_keeps_its_title(&mut page);
        a_page_that_came_back_gets_frames_at_the_rate_of_its_tab(&mut page);
        a_page_that_cannot_wait_is_loaded_again_on_the_way_back(&mut page);
        a_page_left_for_good_is_closed(&mut page);
        clearing_one_origin_keeps_the_storage_of_another_port(&mut page);
        the_storage_panel_reads_and_changes_the_page(&mut page);
        scripts_stay_with_their_tab_and_snippets_reach_every_page(&mut page);
        the_socket_list_says_that_nothing_holds_the_sockets(&mut page);
        a_socket_that_was_open_before_is_held_from_its_next_message_on(&mut page);
        clearing_cookies_of_one_host_takes_its_own_and_parent_cookies(&mut page);
        page.through_bridge(crate::storage_host::tests::use_a_real_jar);
        page_tools_run_under_a_strict_csp(&mut page);
        a_tab_is_marked_while_its_page_holds_typed_text(&mut page);
        a_page_knows_the_text_that_would_be_lost(&mut page);
        a_download_is_saved_each_time_and_leaves_its_page_alone(&mut page);
        the_first_gesture_in_a_page_enters_its_target_and_nothing_else(&mut page);
        a_scrolled_page_shows_the_text_on_the_screen(&mut page);
        an_upload_is_seen_where_no_input_of_the_page_holds_the_file(&mut page);
        actions_answer_with_the_page_they_led_to(&mut page);
        an_evaluation_that_never_ends_answers_at_the_timeout(&mut page);
        a_script_before_the_first_document_is_tried_again(&mut page);
        a_certificate_nobody_vouches_for_is_taken_on_this_computer_only(&mut page);
        a_texture_upload_reads_only_its_bytes_from_the_offset(&mut page);
        the_script_heap_goes_back_to_the_system_while_a_page_runs(&mut page);
        the_script_heap_goes_back_to_the_system_at_rest(&mut page);
        crate::shell::find::tests::finds_text_on_a_page(&mut page);
        crate::shell::page::tests::a_function_key_has_its_name_and_types_nothing(&mut page);
        crate::shell::page::tests::hangul_goes_to_the_tab_it_was_typed_in(&mut page);
        crate::app::tests::a_tab_that_wakes_has_its_zoom_and_is_no_new_visit(&mut page);
        crate::page_press_tests::presses_and_keys_of_an_agent(&mut page);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(crate::intercept::tests::held_body_reads());
        the_login_files_are_written_when_the_engine_ends(page);
    }

    fn the_login_files_are_written_when_the_engine_ends(page: Headless) {
        use std::os::unix::fs::PermissionsExt;
        let Headless { engine, dir, .. } = page;
        let profile = dir.0.join("profile");
        let jar = profile.join("cookie_jar.json");
        std::fs::write(&jar, "{}").unwrap();
        std::fs::set_permissions(&jar, std::fs::Permissions::from_mode(0o600)).unwrap();
        // Brought from another browser and taken in at the start of this window.
        let brought = rever_tools_api::tool::Cookie {
            name: "brought".to_owned(),
            value: "in".to_owned(),
            domain: "brought.test".to_owned(),
            path: "/".to_owned(),
            expires: Some(4_000_000_000.0),
            ..Default::default()
        };
        crate::profile_windows::leave_cookies(&dir.0, std::slice::from_ref(&brought)).unwrap();
        let mut left = std::fs::File::options();
        let left = left.write(true).open(dir.0.join("import-cookies.json"));
        let left = left.unwrap();
        left.set_modified(std::time::SystemTime::UNIX_EPOCH)
            .unwrap();
        engine.set_cookie(
            Url::parse("https://brought.test/").unwrap(),
            crate::bridge::to_engine_cookie(&brought),
        );
        drop(engine);
        assert_ne!(std::fs::read_to_string(&jar).unwrap(), "{}");
        let mode = std::fs::metadata(&jar).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // Servo has ended by then, so the copy is not needed any more.
        assert!(!profile.join("cookie_jar.json.before-quit").exists());
        // Nor are the cookies that were brought: the jar has them.
        let written = std::fs::read_to_string(&jar).unwrap();
        assert!(written.contains("brought.test"), "{written}");
        assert!(crate::profile_windows::left_cookies(&dir.0).is_empty());
    }

    /// A site whose `/db` page opens an IndexedDB database and then says `open` in
    /// `window.first`. Any other path is a page that keeps the script engine
    /// allocating so that it collects what nothing holds.
    fn database_site() -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut request = [0; 4096];
                let read = stream.read(&mut request).unwrap_or(0);
                let body = if request[..read].starts_with(b"GET /db") {
                    "<!doctype html><script>\
                    window.held = Array.from({length: 50000}, (_, i) => ({i}));\
                    const open = indexedDB.open('leak', 1);\
                    open.onupgradeneeded = () => open.result.createObjectStore('s');\
                    open.onsuccess = () => { window.first = 'open' + location.search; };\
                    open.onblocked = () => { window.first = 'blocked'; };\
                    open.onerror = () => { window.first = 'error'; };</script>"
                } else {
                    "<!doctype html><script>\
                    setInterval(() => { window.churn = Array.from({length: 50000}, (_, i) => ({i})); }, 5);\
                    window.first = 'churn';</script>"
                };
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                        Connection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
        });
        format!("http://{address}")
    }

    /// Windows Servo still holds for pages that were left: its memory report names
    /// each `url(…)-zombie-N`.
    fn zombie_windows(page: &mut Headless) -> usize {
        windows(page, |name| name.contains("-zombie-"))
    }

    /// Windows in Servo's memory report whose name there is `wanted`.
    fn windows(page: &mut Headless, wanted: fn(&str) -> bool) -> usize {
        use servo::profile_traits::mem::MemoryReportResult;
        let answer = Arc::new(Mutex::new(None));
        let slot = answer.clone();
        let answered = servo_base::generic_channel::GenericCallback::new(
            move |result: Result<MemoryReportResult, _>| {
                let Ok(result) = result else { return };
                let found = result
                    .results
                    .into_iter()
                    .flat_map(|process| process.reports)
                    .filter(|report| {
                        // `.., url(<address>)-<n>, Window [<count>]`
                        matches!(report.path.as_slice(), [.., name, kind]
                            if wanted(name) && kind.starts_with("Window "))
                    })
                    .count();
                *slot.lock().unwrap() = Some(found);
            },
        )
        .unwrap();
        page.engine.servo.create_memory_report(answered);
        assert!(
            page.spin(|_| answer.lock().unwrap().is_some()),
            "no memory report"
        );
        answer.lock().unwrap().take().unwrap()
    }

    /// How often the database check loads its page.
    const DATABASE_ROUNDS: usize = 12;

    /// A page that opened an IndexedDB database is let go once it is left. Servo
    /// 0.9 kept the database callback in the window's factory and the callback
    /// rooted the factory with its own `Trusted` reference. So every such page
    /// stayed in memory for good and a tab on a page that reloaded itself grew by
    /// gigabytes.
    fn a_page_that_opened_a_database_is_freed_after_it_is_left(page: &mut Headless) {
        let site = database_site();
        let url = |path: &str| Url::parse(&format!("{site}{path}")).unwrap();
        page.tab = page
            .engine
            .open(url("/db"), PhysicalSize::new(400, 300))
            .unwrap();
        for round in 0..DATABASE_ROUNDS {
            let query = if round == 0 {
                String::new()
            } else {
                page.engine.load(page.tab, url(&format!("/db?{round}")));
                format!("?{round}")
            };
            let wanted = format!(r#"Ok(String("open{query}"))"#);
            let mut seen = String::new();
            let started = std::time::Instant::now();
            while seen != wanted && started.elapsed() < std::time::Duration::from_secs(10) {
                seen = page.evaluate("window.first");
            }
            assert_eq!(
                seen, wanted,
                "round {round}: the page did not open its database"
            );
        }
        page.engine.load(page.tab, url("/churn"));
        let mut zombies = usize::MAX;
        let started = std::time::Instant::now();
        while started.elapsed() < std::time::Duration::from_secs(20) {
            zombies = zombie_windows(page);
            if zombies <= 2 {
                break;
            }
            let until = std::time::Instant::now() + std::time::Duration::from_millis(500);
            page.spin(|_| std::time::Instant::now() >= until);
        }
        assert!(
            zombies <= 2,
            "{zombies} of {DATABASE_ROUNDS} pages that opened a database are still held"
        );
        page.engine.close(page.tab);
    }

    /// A site whose pages say `loaded` in `window.first` and keep the longest time their
    /// timer stood still in `window.gap`. The path names what else a page has.
    fn history_site() -> Url {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut unanswered = Vec::new();
            let mut asked = false;
            for mut stream in listener.incoming().flatten() {
                let mut request = [0; 4096];
                let read = stream.read(&mut request).unwrap_or(0);
                let request = String::from_utf8_lossy(&request[..read]);
                let path = request.split([' ', '?']).nth(1).unwrap_or_default();
                match path {
                    "/once" if !asked => asked = true,
                    "/never" | "/once" => {
                        unanswered.push(stream);
                        continue;
                    }
                    "/events" => {
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n",
                        );
                        unanswered.push(stream);
                        continue;
                    }
                    "/worker.js" => {
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/javascript\r\n\
                            Content-Length: 1\r\nConnection: close\r\n\r\n0",
                        );
                        continue;
                    }
                    "/late" | "/late-once" => {
                        std::thread::sleep(std::time::Duration::from_millis(500));
                    }
                    _ => {}
                }
                let (header, more) = match path {
                    "/no-store" | "/once" | "/late-once" => ("Cache-Control: no-store\r\n", ""),
                    "/frame" => ("", "<iframe srcdoc=inner></iframe>"),
                    "/worker" => ("", "<script>new Worker('/worker.js')</script>"),
                    "/loading" => ("", "<img src=/never>"),
                    "/loading-frame" => ("", "<iframe src=/never></iframe>"),
                    // Without the timer below: a page that animates is ticked at up to
                    // 33 FPS by any message to its script thread, whatever its frames do.
                    "/moving" => (
                        "",
                        "<style>@keyframes turn { to { transform: rotate(360deg); } }\
                        #box { width: 80px; height: 80px; background: #1f6f3a;\
                        animation: turn 3s linear infinite; }</style><div id=box></div>\
                        <script>window.setInterval = () => 0; window.ticks = 0;\
                        (function tick() { window.ticks++; requestAnimationFrame(tick); })();\
                        </script>",
                    ),
                    "/stream" => ("", "<script>new EventSource('/events')</script>"),
                    "/database" => ("", "<script>indexedDB.open('waits', 1)</script>"),
                    "/request" => ("", "<script>onload = () => fetch('/never')</script>"),
                    "/blob" => ("", "<script>window.blob = new Blob(['text'])</script>"),
                    "/renames" => (
                        "",
                        "<script>addEventListener('pagehide', () => {\
                        const end = Date.now() + 100; while (Date.now() < end);\
                        document.title = 'left'; })</script>",
                    ),
                    // Cannot be kept, and has a timer that is due at any moment.
                    "/due" => (
                        "Cache-Control: no-store\r\n",
                        "<script>const loop = new MessageChannel();\
                        loop.port1.onmessage = () => { setTimeout(() => 0);\
                        loop.port2.postMessage(0); }; loop.port2.postMessage(0);</script>",
                    ),
                    // Still unloading when the user is back.
                    "/slow-to-leave" => (
                        "",
                        "<script>addEventListener('unload', () => {\
                        const end = Date.now() + 500; while (Date.now() < end); })</script>",
                    ),
                    _ => ("", ""),
                };
                let body = format!(
                    "<!doctype html><title>{path}</title><button>go</button>{more}<script>\
                    let last = Date.now(); window.gap = 0;\
                    setInterval(() => {{ const now = Date.now();\
                    gap = Math.max(gap, now - last); last = now; }}, 10);\
                    onresize = () => {{ window.resized = true }};\
                    window.first = 'loaded';</script>"
                );
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{header}Content-Length: {}\r\n\
                        Connection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
        });
        Url::parse(&format!("http://{address}/")).unwrap()
    }

    /// Wait until the page answers `wanted` to `script`; says what it answered last.
    pub(crate) fn answers(page: &mut Headless, script: &str, wanted: &str) -> Result<(), String> {
        let wanted = format!("Ok(String({wanted:?}))");
        let mut seen = String::new();
        let started = std::time::Instant::now();
        while started.elapsed() < std::time::Duration::from_secs(10) {
            seen = page.evaluate(script);
            if seen == wanted {
                return Ok(());
            }
        }
        Err(format!("{script}: {seen} and not {wanted}"))
    }

    /// The path of the page shown once it has loaded, and what [`visit`] left there.
    const WHERE: &str = "document.readyState === 'complete' && window.first === 'loaded' \
        ? location.pathname + ' ' + window.mark : 'loading'";

    /// Load another address in the open tab and wait until the engine shows it. A script
    /// that is sent earlier runs in the page that is left.
    fn load(page: &mut Headless, url: &Url) {
        page.engine.load(page.tab, url.clone());
        let shown = |page: &Headless| page.engine.page(page.tab)?.webview.url();
        assert!(
            page.spin(|page| shown(page).as_ref() == Some(url)),
            "{url} was not shown"
        );
    }

    /// Load `path` in the open tab and leave a mark, which a page loaded again has not.
    fn visit(page: &mut Headless, site: &Url, path: &str) {
        load(page, &site.join(path).unwrap());
        answers(page, WHERE, &format!("{path} undefined")).unwrap();
        page.evaluate("window.mark = 'kept'");
    }

    fn wait(page: &mut Headless, millis: u64) {
        let until = std::time::Instant::now() + std::time::Duration::from_millis(millis);
        page.spin(|_| std::time::Instant::now() >= until);
    }

    fn open_site(page: &mut Headless) -> Url {
        let site = history_site();
        page.tab = page
            .engine
            .open(site.join("/start").unwrap(), PhysicalSize::new(400, 300))
            .unwrap();
        answers(page, WHERE, "/start undefined").unwrap();
        site
    }

    /// A tab keeps the document it left, with its state and without running it, and as
    /// many as [`KEPT_DOCUMENTS`]. The app can drop them.
    fn going_back_shows_the_page_that_was_left(page: &mut Headless) {
        let site = open_site(page);
        visit(page, &site, "/a");
        // Whatever the snapshot put into the page is of the time before.
        page.through_bridge(|browser| async move {
            let mut registry = rever_tools_api::tool::ToolRegistry::default();
            rever_tools_browser::register(&mut registry);
            let ctx = rever_tools_api::tool::ToolContext::new(
                Arc::default(),
                browser,
                std::env::temp_dir(),
            );
            let snapshot = registry.find("browser_snapshot").unwrap();
            let _ = snapshot.call(&ctx, serde_json::json!({})).await;
        });
        let refs = "String(window.__reverSnapshot.refs.size)";
        answers(page, refs, "1").unwrap();
        visit(page, &site, "/b");
        page.engine.resize(page.tab, PhysicalSize::new(500, 300));
        wait(page, 600);

        page.shown = None;
        page.engine.back(page.tab);
        answers(page, WHERE, "/a kept").unwrap();
        answers(page, refs, "0").unwrap();
        answers(page, "String(window.gap >= 500)", "true").unwrap();
        answers(page, "String(window.resized)", "true").unwrap();
        assert!(
            page.spin(|page| page.shown.is_some()),
            "the page that came back was not painted"
        );

        page.engine.forward(page.tab);
        answers(page, WHERE, "/b kept").unwrap();

        // One document is kept: the page before it loads again.
        visit(page, &site, "/c");
        page.engine.back(page.tab);
        answers(page, WHERE, "/b kept").unwrap();
        page.engine.back(page.tab);
        answers(page, WHERE, "/a undefined").unwrap();

        visit(page, &site, "/d");
        page.evaluate("window.mark = 'kept'");
        visit(page, &site, "/e");
        page.engine.drop_kept_documents();
        page.engine.back(page.tab);
        answers(page, WHERE, "/d undefined").unwrap();
        // The cap holds again after that.
        visit(page, &site, "/f");
        visit(page, &site, "/g");
        page.engine.back(page.tab);
        answers(page, WHERE, "/f kept").unwrap();

        // Steps inside a page and in its frame are no pages: the one behind it stays.
        visit(page, &site, "/h");
        visit(page, &site, "/i");
        page.evaluate("history.pushState(1, '', '#one')");
        page.evaluate("history.pushState(2, '', '#two')");
        for step in ["/i#one", "/i"] {
            page.engine.back(page.tab);
            answers(page, "location.pathname + location.hash", step).unwrap();
        }
        page.engine.back(page.tab);
        answers(page, WHERE, "/h kept").unwrap();
        visit(page, &site, "/frame");
        page.evaluate("frames[0].location.href = '/j'");
        let framed = "frames[0].document.readyState + frames[0].location.pathname";
        answers(page, framed, "complete/j").unwrap();
        page.engine.back(page.tab);
        answers(page, framed, "completesrcdoc").unwrap();
        page.engine.back(page.tab);
        answers(page, WHERE, "/h kept").unwrap();
        page.engine.close(page.tab);
    }

    /// Going back ends the load under way: the page that came back stays and counts as
    /// loaded, and the tab still loads.
    fn going_back_ends_the_load_under_way(page: &mut Headless) {
        let site = open_site(page);
        visit(page, &site, "/a");
        page.engine.load(page.tab, site.join("/loading").unwrap());
        answers(page, "location.pathname", "/loading").unwrap();
        // The page may answer a script before the engine hears that it is there.
        assert!(page.spin(|page| !page.engine.loaded(page.tab)));
        page.engine.back(page.tab);
        answers(page, WHERE, "/a kept").unwrap();
        assert!(
            page.spin(|page| page.engine.loaded(page.tab)),
            "the page that came back was not reported as loaded"
        );

        visit(page, &site, "/b");
        page.evaluate("location.replace('/late')");
        wait(page, 100);
        page.engine.back(page.tab);
        answers(page, WHERE, "/a kept").unwrap();
        wait(page, 900);
        answers(page, WHERE, "/a kept").unwrap();
        page.evaluate("history.pushState(0, '', '#state')");
        answers(page, WHERE, "/a kept").unwrap();
        visit(page, &site, "/c");

        // Closing the kept pages is no navigation, which a tool would wait for.
        page.engine.load(page.tab, site.join("/loading").unwrap());
        answers(page, "location.pathname", "/loading").unwrap();
        let state = |page: &Headless| {
            let key = page.engine.webview_u64(page.tab)?;
            let state = page.engine.page_loads.get(key)?;
            Some((state.navigations, state.pending))
        };
        // The page may answer a script before the engine hears that it is there.
        let there = |page: &Headless| state(page).is_some_and(|(_, pending)| !pending);
        assert!(page.spin(there), "{:?}", state(page));
        let before = state(page);
        page.engine.drop_kept_documents();
        wait(page, 200);
        assert_eq!(state(page), before);
        page.engine.close(page.tab);
    }

    /// A server that never answers holds the tab only until the next address: whoever
    /// asked for the page that does not come, and also when it is a page to go back to.
    fn an_address_replaces_the_load_under_way(page: &mut Headless) {
        let site = open_site(page);
        let never = site.join("/never").unwrap();
        page.engine.load(page.tab, never.clone());
        wait(page, 200);
        page.engine.load(page.tab, never);
        wait(page, 200);
        visit(page, &site, "/a");
        page.evaluate("location.href = '/never'");
        wait(page, 200);
        visit(page, &site, "/once");
        visit(page, &site, "/b");
        page.engine.back(page.tab);
        wait(page, 200);
        answers(page, WHERE, "/b kept").unwrap();
        visit(page, &site, "/c");
        page.engine.back(page.tab);
        answers(page, WHERE, "/b kept").unwrap();
        page.engine
            .load(page.tab, site.join("/loading-frame").unwrap());
        answers(page, "location.pathname", "/loading-frame").unwrap();
        visit(page, &site, "/d");
        page.engine.close(page.tab);

        // The first page of a tab may hang too.
        page.tab = page
            .engine
            .open(site.join("/never").unwrap(), PhysicalSize::new(400, 300))
            .unwrap();
        wait(page, 200);
        visit(page, &site, "/a");
        page.engine.close(page.tab);
    }

    /// An address given while a step in the history hangs ends that step and the ones
    /// behind it. The history goes on from the page that was shown.
    fn an_address_replaces_a_step_that_hangs(page: &mut Headless) {
        let site = open_site(page);
        visit(page, &site, "/a");
        visit(page, &site, "/once");
        visit(page, &site, "/b");
        // Two steps back, the second one waits for the first.
        page.engine.back(page.tab);
        wait(page, 200);
        page.engine.back(page.tab);
        wait(page, 200);
        visit(page, &site, "/c");
        page.engine.back(page.tab);
        answers(page, WHERE, "/b kept").unwrap();
        page.engine.close(page.tab);

        let site = open_site(page);
        visit(page, &site, "/a");
        visit(page, &site, "/once");
        page.engine.back(page.tab);
        answers(page, WHERE, "/a kept").unwrap();
        page.engine.forward(page.tab);
        wait(page, 200);
        visit(page, &site, "/c");
        page.engine.back(page.tab);
        answers(page, WHERE, "/a kept").unwrap();
        page.engine.back(page.tab);
        answers(page, WHERE, "/start undefined").unwrap();
        page.engine.close(page.tab);
    }

    /// A script that never ends holds every page of its site. The second address after it
    /// gets a new thread, whether its page is shown or behind the page of another site. A
    /// step in the history that ends the load of that address leaves a tab that still loads.
    fn a_script_that_never_ends_holds_only_one_address(page: &mut Headless) {
        for behind in [false, true] {
            let site = open_site(page);
            visit(page, &site, "/late-once");
            visit(page, &site, "/a");
            page.evaluate("setTimeout(() => { while (true); }, 0)");
            wait(page, 200);
            if behind {
                let mut other = site.clone();
                other.set_host(Some("localhost")).unwrap();
                visit(page, &other, "/b");
            }
            page.engine.load(page.tab, site.join("/c").unwrap());
            wait(page, 9000);
            if !behind {
                page.engine.load(page.tab, site.join("/never").unwrap());
                wait(page, 200);
                page.engine.back(page.tab);
                wait(page, 200);
            }
            page.engine.load(page.tab, site.join("/d").unwrap());
            wait(page, 1000);
            answers(page, WHERE, "/d undefined").unwrap();
            page.evaluate("window.mark = 'kept'");
            page.engine.back(page.tab);
            let left = if behind {
                "/b kept"
            } else {
                "/late-once undefined"
            };
            answers(page, WHERE, left).unwrap();
            page.engine.forward(page.tab);
            answers(page, WHERE, "/d kept").unwrap();
            page.engine.close(page.tab);
        }
    }

    /// A page that unloads clears its timers. One that is due then must find nothing to
    /// do, and not end the script thread with every page in it.
    fn a_timer_that_is_due_while_its_page_unloads_ends_quietly(page: &mut Headless) {
        let panics = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hook = std::panic::take_hook();
        let count = panics.clone();
        std::panic::set_hook(Box::new(move |info| {
            if std::thread::current()
                .name()
                .is_some_and(|name| name.starts_with("Script"))
            {
                count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            hook(info);
        }));
        let panics = || panics.load(std::sync::atomic::Ordering::Relaxed);
        let site = open_site(page);
        let mut other = site.clone();
        other.set_host(Some("localhost")).unwrap();
        // The timer has to come between two messages of the browser, so not every page left
        // meets it. Each address is of another site: the thread of the page that is left
        // must not be busy with the new one.
        for turn in 0..40 {
            let next = if turn % 2 == 0 { &other } else { &site };
            page.engine.load(page.tab, next.join("/due").unwrap());
            let loaded = answers(page, WHERE, "/due undefined");
            assert_eq!(panics(), 0);
            loaded.unwrap();
            page.evaluate("window.mark = 'kept'");
        }
        page.engine.close(page.tab);
        drop(std::panic::take_hook());
    }

    /// A site whose `/slow` holds the second half of an answer back while the flag is set,
    /// and whose `/broken` ends after the first half the first time. Both may be stored,
    /// and the server says each time that they did not change.
    fn halves_site() -> (Url, Arc<std::sync::atomic::AtomicBool>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let broken = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let hold = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let held = hold.clone();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let (broken, held) = (broken.clone(), held.clone());
                std::thread::spawn(move || {
                    let mut request = [0; 4096];
                    let read = stream.read(&mut request).unwrap_or(0);
                    let request = String::from_utf8_lossy(&request[..read]).to_lowercase();
                    let path = request.split([' ', '?']).nth(1).unwrap_or_default();
                    let head = "Content-Type: text/html\r\nETag: \"1\"\r\n\
                        Cache-Control: max-age=0, must-revalidate\r\nConnection: close\r\n";
                    if request.contains("if-none-match") {
                        let _ = stream.write_all(
                            format!("HTTP/1.1 304 Not Modified\r\n{head}\r\n").as_bytes(),
                        );
                        return;
                    }
                    // The parser holds the first 1,024 bytes back to look for an encoding.
                    let first = format!("<!doctype html><!--{:2000}--><p>START</p>", "");
                    let length = first.len() + "<p>END".len();
                    let _ = stream.write_all(
                        format!("HTTP/1.1 200 OK\r\n{head}Content-Length: {length}\r\n\r\n{first}")
                            .as_bytes(),
                    );
                    while path == "/slow" && held.load(std::sync::atomic::Ordering::Relaxed) {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    let breaks = path == "/broken"
                        && broken.swap(false, std::sync::atomic::Ordering::Relaxed);
                    if !breaks {
                        let _ = stream.write_all(b"<p>END");
                    }
                });
            }
        });
        (Url::parse(&format!("http://{address}/")).unwrap(), hold)
    }

    /// A page that was left while it came in, or that broke off, is whole when it is asked
    /// for again, and so is a body that two requests want at the same time.
    fn a_body_that_was_cut_answers_no_other_request(page: &mut Headless) {
        const TEXT: &str = "document.body ? document.body.textContent : ''";
        let (site, hold) = halves_site();
        let hold = |held| hold.store(held, std::sync::atomic::Ordering::Relaxed);
        let start = site.join("/start").unwrap();
        page.tab = page
            .engine
            .open(start.clone(), PhysicalSize::new(400, 300))
            .unwrap();
        answers(page, TEXT, "STARTEND").unwrap();
        for path in ["/slow", "/broken"] {
            let url = site.join(path).unwrap();
            hold(true);
            load(page, &url);
            answers(page, TEXT, "START").unwrap_or_else(|seen| panic!("{path}: {seen}"));
            load(page, &start);
            hold(false);
            load(page, &url);
            answers(page, TEXT, "STARTEND").unwrap_or_else(|seen| panic!("{path}: {seen}"));
        }
        // The second request finds the first one still coming in. That one then ends, is
        // cancelled, or leaves the cache.
        for case in ["ends", "stops", "cleared"] {
            hold(true);
            page.evaluate(&format!(
                "window.got = ''; window.stop = new AbortController();\
                window.text = async (signal) => (await fetch('/slow?{case}', {{ signal }})).text();\
                text(stop.signal).catch(() => 0);\
                setTimeout(() => text().then((all) => {{ got = all.slice(-3); }}), 100); 0"
            ));
            wait(page, 300);
            match case {
                "stops" => drop(page.evaluate("stop.abort()")),
                "cleared" => page.engine.release_caches(),
                _ => {}
            }
            wait(page, 100);
            hold(false);
            answers(page, "got", "END").unwrap_or_else(|seen| panic!("{case}: {seen}"));
        }
        page.engine.close(page.tab);
    }

    /// A page that changes its title while it is left does not rename the one that came
    /// back. They are of two sites, so nothing orders the two titles.
    fn the_page_that_came_back_keeps_its_title(page: &mut Headless) {
        let site = open_site(page);
        visit(page, &site, "/a");
        let mut other = site.clone();
        other.set_host(Some("localhost")).unwrap();
        visit(page, &other, "/renames");
        page.engine.back(page.tab);
        answers(page, WHERE, "/a kept").unwrap();
        wait(page, 400);
        let title = page.engine.page(page.tab).unwrap().webview.page_title();
        assert_eq!(title.as_deref(), Some("/a"));
        page.engine.close(page.tab);
    }

    /// In a window without focus a page that comes back is painted and stays slowed, the
    /// kept one and the one loaded again after memory pressure. An agent that takes the
    /// tab gets the full rate.
    fn a_page_that_came_back_gets_frames_at_the_rate_of_its_tab(page: &mut Headless) {
        let site = open_site(page);
        visit(page, &site, "/moving");
        visit(page, &site, "/b");
        page.engine.set_slow_frames(page.tab, true);
        for mark in ["kept", "undefined"] {
            // The middle of the box in the page to go back to.
            let boxed = |page: &Headless| page.shown_pixel(48, 70).map(|color| color[1] == 111);
            assert!(page.spin(|page| boxed(page) == Some(false)));
            let left = std::time::Instant::now();
            page.engine.back(page.tab);
            assert!(
                page.spin(|page| boxed(page) == Some(true)),
                "the {mark} page was not painted"
            );
            eprintln!("back while slowed ({mark}): {:?}", left.elapsed());
            answers(page, WHERE, &format!("/moving {mark}")).unwrap();
            let slowed = ticks_per_second(page);
            assert!((1..=15).contains(&slowed), "{mark}: {slowed} ticks slowed");
            page.engine.set_slow_frames(page.tab, false);
            let driven = ticks_per_second(page);
            assert!(
                clearly_more(driven, slowed),
                "{mark}: {driven} ticks driven and {slowed} slowed"
            );

            visit(page, &site, "/b");
            page.engine.set_slow_frames(page.tab, true);
            page.engine.release_caches();
        }
        page.engine.close(page.tab);
    }

    /// Servo does not pause what these pages have, and a page that must not be stored is
    /// not to come back after a sign-out.
    fn a_page_that_cannot_wait_is_loaded_again_on_the_way_back(page: &mut Headless) {
        let site = open_site(page);
        for path in [
            "/no-store",
            "/frame",
            "/worker",
            "/stream",
            "/database",
            "/request",
            "/blob",
            "/slow-to-leave",
        ] {
            visit(page, &site, path);
            load(page, &site.join("/next").unwrap());
            // At once: the page may still be unloading, and must not be closed while it
            // is the one shown.
            page.engine.back(page.tab);
            answers(page, WHERE, &format!("{path} undefined")).unwrap();
        }
        page.engine.close(page.tab);
    }

    /// A page that `pushState` or a hash link takes out of the history is closed. Servo
    /// 0.9 kept its document until the tab was closed.
    fn a_page_left_for_good_is_closed(page: &mut Headless) {
        let site = open_site(page);
        for (path, step) in [
            ("/dropped-by-state", "history.pushState(0, '', '#state')"),
            ("/dropped-by-hash", "location.hash = 'hash'"),
        ] {
            visit(page, &site, path);
            page.engine.back(page.tab);
            answers(page, "location.pathname", "/start").unwrap();
            let live = |page: &mut Headless| {
                windows(page, |name| {
                    name.contains("/dropped-by-") && !name.contains("-zombie-")
                })
            };
            assert_eq!(live(page), 1, "{path} waits ahead");
            page.evaluate(step);
            let started = std::time::Instant::now();
            while live(page) > 0 {
                assert!(
                    started.elapsed() < std::time::Duration::from_secs(10),
                    "{path} is still alive"
                );
            }
        }
        page.engine.close(page.tab);
    }

    /// A site on an origin of its own (its port): `/set` and `/set-other` write the
    /// session storage, and any other path keeps what its first script read there in
    /// `window.first`.
    fn session_site() -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut request = [0; 4096];
                let read = stream.read(&mut request).unwrap_or(0);
                let body = if request[..read].starts_with(b"GET /set ") {
                    "<!doctype html><script>sessionStorage.setItem('signin', 'start tab');\
                    sessionStorage.setItem('blob', 'x'.repeat(400000));\
                    window.first = 'set';</script>"
                } else if request[..read].starts_with(b"GET /set-other ") {
                    "<!doctype html><script>sessionStorage.setItem('signin', 'other origin');\
                    window.first = 'set other';</script>"
                } else {
                    "<!doctype html><script>\
                    window.first = String(sessionStorage.getItem('signin'));</script>"
                };
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                        Connection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
        });
        format!("http://{address}")
    }

    /// What the page's first script left in `window.first`.
    pub(crate) fn first_read(page: &mut Headless) -> String {
        let mut read = String::new();
        let started = std::time::Instant::now();
        while started.elapsed() < std::time::Duration::from_secs(10) {
            read = page.evaluate("window.first");
            if read.starts_with("Ok(String(") {
                break;
            }
        }
        read
    }

    /// A site whose `/set` page writes `k` in both storages and says `set` in
    /// `window.first`.
    fn storage_site() -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let _ = stream.read(&mut [0; 4096]);
                let body = "<!doctype html><script>localStorage.setItem('k', 'v');\
                    sessionStorage.setItem('k', 'v'); window.first = 'set';</script>";
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                        Connection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
        });
        format!("http://{address}")
    }

    /// clear_site_data clears one origin. Two ports of one host are two origins of
    /// one site, and Servo's own clear works per site, so it would take both.
    fn clearing_one_origin_keeps_the_storage_of_another_port(page: &mut Headless) {
        const READ: &str =
            "String(localStorage.getItem('k')) + ' ' + String(sessionStorage.getItem('k'))";
        let size = PhysicalSize::new(400, 300);
        let mut tabs = Vec::new();
        for site in [storage_site(), storage_site()] {
            let url = Url::parse(&format!("{site}/set")).unwrap();
            page.tab = page.engine.open(url.clone(), size).unwrap();
            assert_eq!(first_read(page), r#"Ok(String("set"))"#);
            tabs.push((page.tab, url));
        }
        let (cleared, kept) = (&tabs[0], &tabs[1]);
        assert_eq!(
            page.engine.clear_origin_storage(&cleared.1, true, true),
            Ok((true, true))
        );
        // Nothing is left to clear the second time. Asked before a read, which
        // makes Servo note the origin again.
        assert_eq!(
            page.engine.clear_origin_storage(&cleared.1, true, true),
            Ok((false, false))
        );
        // Not a web origin: refused, and nothing else is touched.
        let file = Url::parse("file:///tmp/x.html").unwrap();
        assert!(page.engine.clear_origin_storage(&file, true, true).is_err());
        page.tab = cleared.0;
        assert_eq!(page.evaluate(READ), r#"Ok(String("null null"))"#);
        page.tab = kept.0;
        assert_eq!(page.evaluate(READ), r#"Ok(String("v v"))"#);
        for (tab, _) in tabs {
            page.engine.close(tab);
        }
    }

    /// The storage panel's scripts on a page that has a storage and on one that has none.
    fn the_storage_panel_reads_and_changes_the_page(page: &mut Headless) {
        use crate::storage_host::tests::{use_a_real_page, use_a_written_popup};
        let bare = "data:text/html,<script>window.first = 'set'</script>".to_owned();
        for (url, stores) in [(format!("{}/set", storage_site()), true), (bare, false)] {
            let address = Url::parse(&url).unwrap();
            let tab = page.engine.open(address, PhysicalSize::new(400, 300));
            page.tab = tab.unwrap();
            assert_eq!(first_read(page), r#"Ok(String("set"))"#);
            page.through_bridge(|browser| use_a_real_page(browser, stores));
            if stores {
                let opener = page.tab;
                page.evaluate("window.open('').document.write('<p>popup'); 1");
                let popup = |page: &Headless| page.engine.pages.last().map(|page| page.id);
                assert!(page.spin(|page| popup(page) != Some(opener)), "no popup");
                page.tab = popup(page).unwrap();
                page.through_bridge(|browser| use_a_written_popup(browser, url));
                page.engine.close(page.tab);
                page.tab = opener;
            }
            page.engine.close(page.tab);
        }
    }

    /// A script given to a tab was gone after the tab slept, and a saved snippet ran in the
    /// one tab it was added in.
    fn scripts_stay_with_their_tab_and_snippets_reach_every_page(page: &mut Headless) {
        use serde_json::json;
        // What the page set, the snippet, the tab's own script, and whether the page finds
        // the name that the snippet declared.
        const MARKS: &str = "[window.first, window.snippet, window.own, typeof helper].join(' ')";
        let marks = |page: &mut Headless, wanted: &str| answers(page, MARKS, wanted).unwrap();
        let site = || Url::parse(&format!("{}/set", storage_site())).unwrap();
        let open = |page: &mut Headless, url: &Url| {
            let size = PhysicalSize::new(400, 300);
            page.tab = page.engine.open(url.clone(), size).unwrap();
            page.tab
        };
        let sleep_and_wake = |page: &mut Headless, url: &Url| {
            let size = PhysicalSize::new(400, 300);
            page.engine.sleep(page.tab);
            page.engine.open_as(page.tab, url.clone(), size).unwrap();
        };
        let (here, other) = (site(), site());
        let first = open(page, &here);
        marks(page, "set   undefined");

        let folder = page.dir.0.join("snippets");
        let glob = here[url::Position::BeforeHost..url::Position::AfterPort].to_owned();
        // While the user has scope rules they are asked first.
        let serial = crate::intercept::fence_serial();
        let added = page.through_bridge(move |browser| async move {
            let mut registry = rever_tools_api::tool::ToolRegistry::default();
            rever_tools_page::register(&mut registry);
            let ctx = rever_tools_api::tool::ToolContext::new(Arc::default(), browser, folder);
            let mut added = Vec::new();
            for code in [
                "const = 1",
                // It ends its function, and the rest would run on every host.
                "})(); window.snippet = 'out'; (() => {",
                "const helper = 1; window.snippet = 'ran'",
            ] {
                let args = json!({ "name": "n", "hostGlob": glob, "code": code });
                let tool = registry.find("inject_add").unwrap();
                added.push(!tool.call(&ctx, args).await.is_error);
            }
            added
        });
        drop(serial);
        assert_eq!(added, [false, false, true]);
        let script = page
            .engine
            .add_init_script(first, "window.own = 'own'".to_owned());

        // Another tab, and one that comes to the host later.
        let second = open(page, &here);
        marks(page, "set ran  undefined");
        let third = open(page, &other);
        marks(page, "set   undefined");
        load(page, &here);
        marks(page, "set ran  undefined");

        page.tab = first;
        sleep_and_wake(page, &here);
        marks(page, "set ran own undefined");
        assert!(page.engine.remove_init_script(&script.unwrap()));
        load(page, &here.join("/removed").unwrap());
        marks(page, "set ran  undefined");

        // A window has the scripts of the page that opened it, and keeps them.
        let script = page
            .engine
            .add_init_script(first, "window.own = 'own'".to_owned());
        page.evaluate("window.open('/window'); 1");
        let last = |page: &Headless| page.engine.pages.last().map(|page| page.id);
        assert!(page.spin(|page| last(page) != Some(first)), "no window");
        let window = last(page).unwrap();
        page.tab = window;
        marks(page, "set ran own undefined");
        page.engine.close(first);
        sleep_and_wake(page, &here);
        marks(page, "set ran own undefined");
        page.engine.close(window);
        assert!(!page.engine.remove_init_script(&script.unwrap()));

        page.engine.set_page_scripts(Vec::new());
        page.tab = second;
        load(page, &here.join("/without").unwrap());
        marks(page, "set   undefined");
        for tab in [second, third] {
            page.engine.close(tab);
        }
    }

    /// `ws_capture_list` said `[]` for a page whose sockets nobody holds. The WebSocket panel
    /// hid that: it put the wrapper into every page as long as the app ran.
    fn the_socket_list_says_that_nothing_holds_the_sockets(page: &mut Headless) {
        let site = Url::parse(&format!("{}/set", storage_site())).unwrap();
        let size = PhysicalSize::new(400, 300);
        page.tab = page.engine.open(site, size).unwrap();
        assert_eq!(first_read(page), r#"Ok(String("set"))"#);
        let told = page.through_bridge(|browser| async move {
            let mut registry = rever_tools_api::tool::ToolRegistry::default();
            rever_tools_traffic::register(&mut registry);
            let folder = std::env::temp_dir();
            let ctx = rever_tools_api::tool::ToolContext::new(Arc::default(), browser, folder);
            let mut told = Vec::new();
            for name in ["ws_capture_list", "ws_capture_enable", "ws_capture_list"] {
                let tool = registry.find(name).unwrap();
                let result = tool.call(&ctx, serde_json::json!({})).await;
                let rever_tools_api::utils::Content::Text { text } = &result.content[0];
                told.push((result.is_error, text.clone()));
            }
            told
        });
        assert!(
            told[0].0 && told[0].1.contains("ws_capture_enable first"),
            "{told:?}"
        );
        assert!(!told[1].0, "{told:?}");
        assert_eq!(told[2], (false, "[]".to_owned()));
        page.engine.close(page.tab);
    }

    /// A page opens its socket while it loads, before anything holds it. The WebSocket panel
    /// said that none is open while its frames came in, and a send of the panel or of an agent
    /// opened a second one.
    fn a_socket_that_was_open_before_is_held_from_its_next_message_on(page: &mut Headless) {
        use rever_tools_traffic::websocket::{send_by_url_expression, sockets_expression};
        use std::io::{Read, Write};
        const PAGE: &str = "<!doctype html><script>\
            const socket = new WebSocket('ws://' + location.host);\
            socket.onmessage = (event) => { window.first = 'set'; window.said = event.data; };\
            </script>";
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let host = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut sockets = 0;
            for mut stream in listener.incoming().flatten() {
                let mut request = [0; 4096];
                let read = stream.read(&mut request).unwrap_or(0);
                let request = String::from_utf8_lossy(&request[..read]);
                let Some(accept) = accept_socket(&request) else {
                    let _ = stream.write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                            Content-Length: {}\r\nConnection: close\r\n\r\n{PAGE}",
                            PAGE.len()
                        )
                        .as_bytes(),
                    );
                    continue;
                };
                sockets += 1;
                // It says again and again which socket it is, and whether it was sent anything.
                std::thread::spawn(move || {
                    let pause = std::time::Duration::from_millis(50);
                    stream.set_read_timeout(Some(pause)).unwrap();
                    let mut open = stream.write_all(accept.as_bytes()).is_ok();
                    let mut heard = false;
                    while open {
                        heard |= stream.read(&mut [0; 64]).is_ok_and(|read| read > 0);
                        let said = format!("{sockets} {heard}");
                        let frame = [&[0x81, said.len() as u8], said.as_bytes()].concat();
                        open = stream.write_all(&frame).is_ok();
                    }
                });
            }
        });
        let site = Url::parse(&format!("http://{host}/")).unwrap();
        let size = PhysicalSize::new(400, 300);
        page.tab = page.engine.open(site.clone(), size).unwrap();
        assert_eq!(first_read(page), r#"Ok(String("set"))"#);
        // An agent sends, with the address the capture has.
        let address = format!("ws://{host}/");
        let url = address.clone();
        let told = page.through_bridge(|browser| async move {
            let mut registry = rever_tools_api::tool::ToolRegistry::default();
            rever_tools_traffic::register(&mut registry);
            let folder = std::env::temp_dir();
            let ctx = rever_tools_api::tool::ToolContext::new(Arc::default(), browser, folder);
            let mut told = Vec::new();
            for (url, reconnect) in [(url.clone(), true), (format!("{url}none"), false)] {
                let args = serde_json::json!({
                    "url": url, "payload": "hi", "reconnect": reconnect
                });
                let result = registry.find("ws_send").unwrap().call(&ctx, args).await;
                let rever_tools_api::utils::Content::Text { text } = &result.content[0];
                told.push((result.is_error, text.clone()));
            }
            told
        });
        assert_eq!(told[0], (false, "sent on the page socket".to_owned()));
        assert!(
            told[1].0 && told[1].1.contains("nothing was sent"),
            "{told:?}"
        );
        answers(page, "window.said", "1 true").unwrap();

        // The panel asks, in the next page.
        load(page, &site.join("/next").unwrap());
        assert_eq!(first_read(page), r#"Ok(String("set"))"#);
        let started = std::time::Instant::now();
        while !page.evaluate(&sockets_expression()).contains(&address) {
            assert!(
                started.elapsed() < std::time::Duration::from_secs(10),
                "the socket is not in the list"
            );
        }
        let send = send_by_url_expression(&address, "hi", false, false);
        assert_eq!(page.evaluate(&send), r#"Ok(String("ok"))"#);
        answers(page, "window.said", "2 true").unwrap();
        page.engine.close(page.tab);
    }

    /// The cookie names the engine sends to `url`, sorted.
    fn cookie_names(page: &Headless, url: &str) -> Vec<String> {
        let mut names: Vec<String> = page
            .engine
            .cookies(Url::parse(url).unwrap())
            .iter()
            .map(|cookie| cookie.name().to_owned())
            .collect();
        names.sort();
        names
    }

    /// clear_site_data's expired cookies delete in the real jar: a `__Host-` and an
    /// HttpOnly cookie, a parent domain cookie and a cookie set from another port.
    /// The sibling's and the parent host's own cookies stay.
    fn clearing_cookies_of_one_host_takes_its_own_and_parent_cookies(page: &mut Headless) {
        use rever_tools_api::tool::Cookie;
        let set = |url: &str, name: &str, domain: &str, secure: bool| {
            let cookie = Cookie {
                name: name.to_owned(),
                value: "v".to_owned(),
                domain: domain.to_owned(),
                path: "/".to_owned(),
                http_only: true,
                secure,
                ..Cookie::default()
            };
            page.engine.set_cookie(
                Url::parse(url).unwrap(),
                crate::bridge::to_engine_cookie(&cookie),
            );
        };
        let mail = "https://mail.example.test/";
        set(mail, "__Host-sid", "", true);
        set(mail, "__Secure-id", "mail.example.test", true);
        set(mail, "sid", "example.test", false);
        set("http://mail.example.test:8080/", "plain", "", false);
        set("https://api.example.test/", "api", "", false);
        set("https://example.test/", "root", "", false);
        assert_eq!(
            cookie_names(page, mail),
            ["__Host-sid", "__Secure-id", "plain", "sid"]
        );
        for cookie in page.engine.cookies(Url::parse(mail).unwrap()) {
            let cookie = crate::bridge::from_engine_cookie(&cookie);
            let (path, expired) = rever_tools_page::site_data::expiry(&cookie);
            page.engine.set_cookie(
                Url::parse(&format!("https://mail.example.test{path}")).unwrap(),
                crate::bridge::to_engine_cookie(&expired),
            );
        }
        assert!(cookie_names(page, mail).is_empty());
        assert_eq!(cookie_names(page, "https://api.example.test/"), ["api"]);
        assert_eq!(cookie_names(page, "https://example.test/"), ["root"]);
    }

    /// The bytes Servo holds as session storage, for all tabs together.
    fn session_storage_bytes(page: &mut Headless) -> usize {
        use servo::profile_traits::mem::MemoryReportResult;
        let answer = Arc::new(Mutex::new(None));
        let slot = answer.clone();
        let answered = servo_base::generic_channel::GenericCallback::new(
            move |result: Result<MemoryReportResult, _>| {
                let Ok(result) = result else { return };
                let bytes = result
                    .results
                    .into_iter()
                    .flat_map(|process| process.reports)
                    .filter(|report| report.path == ["storage", "session"])
                    .map(|report| report.size)
                    .sum();
                *slot.lock().unwrap() = Some(bytes);
            },
        )
        .unwrap();
        page.engine.servo.create_memory_report(answered);
        assert!(
            page.spin(|_| answer.lock().unwrap().is_some()),
            "no memory report"
        );
        answer.lock().unwrap().take().unwrap()
    }

    /// How often the session check opens two tabs and closes them at once.
    const SESSION_ROUNDS: usize = 20;

    /// The tab a scan opens: it has the entries of the tab it was given when its first
    /// script runs, and they are let go when it closes. A tab opened as any other has
    /// none of them.
    fn a_tab_opened_with_the_session_of_another_starts_with_its_entries(page: &mut Headless) {
        const BLOB: usize = 400_000;
        let site = session_site();
        let size = PhysicalSize::new(400, 300);
        let url = |path: &str| Url::parse(&format!("{site}{path}")).unwrap();
        let start = page.engine.open(url("/set"), size).unwrap();
        page.tab = start;
        assert_eq!(first_read(page), r#"Ok(String("set"))"#);
        // The start tab goes on to another origin and writes the same key there.
        let other = session_site();
        let other_url = |path: &str| Url::parse(&format!("{other}{path}")).unwrap();
        page.engine.load(start, other_url("/set-other"));
        answers(page, "window.first", "set other").unwrap();
        let alone = session_storage_bytes(page);
        assert!(alone >= BLOB, "the start tab holds {alone} bytes");

        page.tab = page.engine.open(url("/read"), size).unwrap();
        assert_eq!(first_read(page), r#"Ok(String("null"))"#, "an ordinary tab");
        page.engine.close(page.tab);

        page.tab = page
            .engine
            .open_with_session_of(url("/read"), size, start)
            .unwrap();
        assert_eq!(
            first_read(page),
            r#"Ok(String("start tab"))"#,
            "a tab opened with the start tab's session storage"
        );
        let copied = session_storage_bytes(page);
        assert!(
            copied >= alone + BLOB,
            "the copy holds {copied} bytes, the start tab alone {alone}"
        );
        page.engine.close(page.tab);
        // The whole tab was copied, and each origin reads its own area only.
        page.tab = page
            .engine
            .open_with_session_of(other_url("/read"), size, start)
            .unwrap();
        assert_eq!(first_read(page), r#"Ok(String("other origin"))"#);
        // The start tab keeps its own: the copy is not a move.
        page.engine.close(page.tab);
        page.tab = start;
        assert_eq!(
            page.evaluate("sessionStorage.getItem('signin')"),
            r#"Ok(String("other origin"))"#
        );
        // Opened and closed at once, many times: a close that overtakes the page's load,
        // a copy taken from a tab that closes the same moment, and a close with no
        // turn of Servo in between.
        for round in 0..SESSION_ROUNDS {
            let tab = page
                .engine
                .open_with_session_of(url("/read"), size, start)
                .unwrap();
            let child = page
                .engine
                .open_with_session_of(url("/read"), size, tab)
                .unwrap();
            if round % 2 == 0 {
                page.engine.pump();
            }
            page.engine.close(tab);
            page.engine.close(child);
        }
        let mut left = copied;
        for _ in 0..50 {
            left = session_storage_bytes(page);
            if left < alone + BLOB / 2 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(
            left < alone + BLOB / 2,
            "a closed tab's copy is still held: {left} bytes, the start tab alone {alone}"
        );
        page.engine.close(start);
    }

    /// A scan tab's beacon (sent with no tab), a `MERGE`, a form POST and a WebSocket
    /// to a public host: the strict fence answers each with a 204 and records it. A held
    /// body over the cap is cut and marked, and a Blob body is read. A Modify rule's
    /// answer is noted at once and taps no answer, so an attachment saves no file.
    fn a_beacon_and_a_custom_method_are_held_under_the_strict_fence(page: &mut Headless) {
        use rever_scope::fence;
        let _serial = crate::intercept::fence_serial();
        // What the engine taps: a held write's body arrives under its captured id.
        // Each tapped request as its id and body, and each answer as its id and status.
        static TAPPED: Mutex<Vec<(String, Vec<u8>, bool)>> = Mutex::new(Vec::new());
        static ANSWERED: Mutex<Vec<(String, u16, Vec<u8>)>> = Mutex::new(Vec::new());
        // Each answer's id and whether its headers still carry the held id.
        static ANSWER_ID: Mutex<Vec<(String, bool)>> = Mutex::new(Vec::new());
        net::tap::set_network_tap(|event| {
            keep_row(&event);
            match event {
                net::tap::NetworkTapEvent::Request {
                    id,
                    body,
                    body_truncated,
                    ..
                } => {
                    TAPPED.lock().unwrap().push((id, body, body_truncated));
                }
                net::tap::NetworkTapEvent::Response {
                    id,
                    status,
                    headers,
                    body,
                    ..
                } => {
                    ANSWER_ID.lock().unwrap().push((
                        id.clone(),
                        headers.contains_key(net::request_interceptor::HELD_ID_HEADER),
                    ));
                    // The body was tapped first: a call is taken in once it has a status.
                    let first = TAPPED
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|(tapped, ..)| *tapped == id);
                    ANSWERED
                        .lock()
                        .unwrap()
                        .push((id, if first { status } else { 0 }, body));
                }
                _ => {}
            }
        });
        let notes = Rc::new(RefCell::new(Vec::new()));
        let noted = notes.clone();
        let rules = Arc::new(rever_tools_debug::intercept::InterceptState::default());
        page.engine.on_resource_load(crate::intercept::on_load(
            rules.clone(),
            crate::intercept::Held::default(),
            move |patch| noted.borrow_mut().push(patch),
        ));
        fence::acquire_strict_fence();
        // `.test` never resolves: a request the fence let through goes nowhere.
        page.open(
            "<!doctype html><form id=f method=post action='http://fence.test/form'>\
            <input name=a value=1></form><script>\
            navigator.sendBeacon('http://fence.test/beacon', 'x');\
            fetch('http://fence.test/merge', { method: 'MERGE' }).catch(function () {});\
            fetch('http://fence.test/save', { method: 'POST', headers: { 'content-type': \
            'application/json' }, body: JSON.stringify({ user: { name: 'made-up' }, items: \
            [{ id: 7 }] }) }).catch(function () {});\
            fetch('http://fence.test/big', { method: 'POST', body: 'x'.repeat(1572864) })\
            .catch(function () {});\
            fetch('http://fence.test/blob', { method: 'POST', body: new Blob(['made-up blob']) \
            }).catch(function () {});\
            new WebSocket('ws://fence.test/socket');\
            document.getElementById('f').submit();</script>",
        );
        // Enrolled before Servo runs again, as the app enrols a scan's tab.
        fence::add_scan_tab(page.engine.webview_u64(page.tab).unwrap());
        let wanted = [
            ("http://fence.test/beacon", fence::FenceReason::Mutation),
            ("http://fence.test/merge", fence::FenceReason::Mutation),
            ("http://fence.test/save", fence::FenceReason::Mutation),
            ("http://fence.test/form", fence::FenceReason::Mutation),
            ("http://fence.test/socket", fence::FenceReason::WebSocket),
        ];
        let held = |_: &Headless| {
            let blocks = fence::get_fence_blocks();
            wanted.iter().all(|(url, reason)| {
                blocks
                    .iter()
                    .any(|block| block.url == *url && block.reason == *reason)
            })
        };
        let all_held = page.spin(held);
        let id_of = |url: &str| {
            notes
                .borrow()
                .iter()
                .find(|patch| patch.url.as_deref() == Some(url))
                .map(|patch| patch.request_id.clone())
        };
        let save_id = || id_of("http://fence.test/save");
        let tapped = |id: &str| {
            TAPPED
                .lock()
                .unwrap()
                .iter()
                .find(|(tapped, ..)| tapped == id)
                .map(|(_, body, cut)| (body.clone(), *cut))
        };
        let tapped_body =
            |id: &str| tapped(id).map(|(body, _)| String::from_utf8_lossy(&body).into_owned());
        let answer_of = |id: &str| {
            ANSWERED
                .lock()
                .unwrap()
                .iter()
                .find(|(answered, ..)| answered == id)
                .map(|(_, status, body)| (*status, body.clone()))
        };
        let answered = |id: &str| answer_of(id).map(|(status, _)| status);
        let answer_has_id = |id: &str| {
            ANSWER_ID
                .lock()
                .unwrap()
                .iter()
                .find(|(answered, _)| answered == id)
                .map(|(_, has)| *has)
        };
        let body_tapped = page.spin(|_| {
            ["save", "big", "blob"].iter().all(|path| {
                id_of(&format!("http://fence.test/{path}"))
                    .is_some_and(|id| answered(&id).is_some())
            })
        });
        // The page that sent the Blob body still runs.
        let alive = page.evaluate("1 + 1");
        let blocks = fence::get_fence_blocks();
        fence::release_strict_fence();
        // A Modify rule answers a navigation with an attachment.
        rules.set_rules(vec![rever_tools_debug::intercept::InterceptRule {
            id: "file".to_owned(),
            url_pattern: "http://modify.test/*".to_owned(),
            mode: rever_tools_debug::intercept::Mode::Modify,
            stage: rever_tools_debug::intercept::Stage::Request,
            modify_headers: Some(vec![(
                "content-disposition".to_owned(),
                "attachment; filename=made-up.txt".to_owned(),
            )]),
            replace_body: Some("made-up file".to_owned()),
        }]);
        page.engine
            .load(page.tab, Url::parse("http://modify.test/file").unwrap());
        let file_id = || id_of("http://modify.test/file");
        let file_noted = page.spin(|_| file_id().is_some());
        // Some turns of Servo for a tap that should not come.
        let turns = std::cell::Cell::new(0);
        page.spin(|_| {
            turns.set(turns.get() + 1);
            turns.get() > 50
        });
        rules.set_rules(Vec::new());
        page.engine.on_resource_load(|_, _| {});
        assert!(all_held, "held: {blocks:?}");
        let beacon_tab = notes
            .borrow()
            .iter()
            .find(|patch| patch.url.as_deref() == Some("http://fence.test/beacon"))
            .map(|patch| patch.tab_id);
        assert_eq!(beacon_tab, Some(None), "the beacon is no tab's request");
        // The held write keeps its payload, under the id its captured row has.
        assert!(body_tapped, "the held write's body never reached the tap");
        let id = save_id().unwrap();
        let body = tapped_body(&id).unwrap();
        assert_eq!(body, r#"{"user":{"name":"made-up"},"items":[{"id":7}]}"#);
        assert_eq!(answered(&id), Some(204), "the 204 came before the body");
        // The id the app put on the answer is stripped from the Response the page gets.
        assert_eq!(answer_has_id(&id), Some(false));
        // Over the cap: cut at it and marked, and still answered.
        let big = id_of("http://fence.test/big").unwrap();
        let (body, cut) = tapped(&big).unwrap();
        assert_eq!(
            (body.len(), cut),
            (net::request_interceptor::HELD_BODY_MAX, true)
        );
        assert_eq!(answered(&big), Some(204));
        // A Blob body is read like any other, and the page lives on.
        let blob = id_of("http://fence.test/blob").unwrap();
        assert_eq!(tapped_body(&blob).as_deref(), Some("made-up blob"));
        assert_eq!(answered(&blob), Some(204));
        assert_eq!(alive, "Ok(Number(2.0))");
        // The rule's answer is noted with its status, and nothing is tapped: the app
        // saves a download only from a tapped answer.
        assert!(file_noted, "the Modify answer was not noted");
        let file = file_id().unwrap();
        let status = notes
            .borrow()
            .iter()
            .find(|patch| patch.request_id == file)
            .and_then(|patch| patch.status);
        assert_eq!(status, Some(200));
        assert_eq!(answer_of(&file), None);
        assert_eq!(tapped(&file), None);
    }

    /// The rows [`keep_row`] made of what the engine taps.
    static SEEN: Mutex<Vec<StoredRequest>> = Mutex::new(Vec::new());

    /// Keep a tapped request in [`SEEN`] as a row of the traffic store. The first tap a
    /// process sets stays its only one, so the tests that read a tap share it.
    fn keep_row(event: &net::tap::NetworkTapEvent) {
        keep_file(event);
        match event {
            net::tap::NetworkTapEvent::Request {
                id,
                url,
                method,
                headers,
                body,
                destination,
                webview_id,
                ..
            } => SEEN.lock().unwrap().push(StoredRequest {
                request_id: id.clone(),
                url: url.to_string(),
                method: method.to_string(),
                resource_type: rever_core::traffic::resource_type_of(destination).to_owned(),
                request_headers: Some(
                    headers
                        .iter()
                        .map(|(name, value)| {
                            let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
                            (name.to_string(), value)
                        })
                        .collect(),
                ),
                request_post_data: Some(String::from_utf8_lossy(body).into_owned()),
                tab_id: *webview_id,
                ..StoredRequest::default()
            }),
            net::tap::NetworkTapEvent::Response { id, status, .. } => {
                let mut seen = SEEN.lock().unwrap();
                if let Some(row) = seen.iter_mut().find(|row| row.request_id == *id) {
                    row.status = Some(*status);
                }
            }
            _ => {}
        }
    }

    /// The page of a Next.js Server Action: it reads itself again as a component and
    /// posts to its own address with the action's id in a header.
    const ACTION_PAGE: &str = "<!doctype html><script>\
        fetch('/notes/new?_rsc=1', { headers: { rsc: '1' } }).catch(function () {});\
        fetch(location.href, { method: 'POST', headers: { 'next-action': '7f3a', \
        accept: 'text/x-component', 'content-type': 'text/plain;charset=UTF-8' }, \
        body: JSON.stringify(['made-up']) }).catch(function () {});</script>";

    /// A small site on this computer that answers `/notes/new` with [`ACTION_PAGE`] and
    /// its Server Action as Next.js does.
    fn action_site() -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let answer = |mut stream: std::net::TcpStream| {
            let mut request = Vec::new();
            let mut part = [0; 4096];
            // A post is read to the end of its body.
            loop {
                let read = stream.read(&mut part).unwrap_or(0);
                request.extend_from_slice(&part[..read]);
                let text = String::from_utf8_lossy(&request);
                if read == 0 || !text.starts_with("POST ") || text.contains("[\"made-up\"]") {
                    break;
                }
            }
            let (kind, body) = if request.starts_with(b"POST ") {
                ("text/x-component", "0:{\"a\":\"$@1\"}\n1:{\"id\":42}\n")
            } else {
                ("text/html", ACTION_PAGE)
            };
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\
                Connection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(format!("{head}{body}").as_bytes());
        };
        std::thread::spawn(move || {
            // A thread each: Servo may open a connection it sends nothing on.
            for stream in listener.incoming().flatten() {
                std::thread::spawn(move || answer(stream));
            }
        });
        format!("http://{address}/notes/new")
    }

    /// A Server Action is a row of the API map beside what reads its page: sent to a site
    /// on this computer, and held for a public host.
    fn a_server_action_is_a_call_of_its_own_sent_and_held(page: &mut Headless) {
        use rever_scope::fence;
        use rever_tools_debug::intercept::{InterceptRule, InterceptState, Mode, Stage};
        let _serial = crate::intercept::fence_serial();
        // A public host that never resolves: a rule answers its page, and the fence holds
        // what the page posts before any rule is asked.
        let public = "http://actions.test/notes/new";
        let rules = Arc::new(InterceptState::default());
        rules.set_rules(vec![InterceptRule {
            id: "page".to_owned(),
            url_pattern: "http://actions.test/*".to_owned(),
            mode: Mode::Modify,
            stage: Stage::Request,
            modify_headers: Some(vec![("content-type".to_owned(), "text/html".to_owned())]),
            replace_body: Some(ACTION_PAGE.to_owned()),
        }]);
        page.engine.on_resource_load(crate::intercept::on_load(
            rules.clone(),
            crate::intercept::Held::default(),
            |_| {},
        ));
        fence::acquire_strict_fence();
        let mut found = Vec::new();
        for address in [action_site(), public.to_owned()] {
            SEEN.lock().unwrap().clear();
            let url = Url::parse(&address).unwrap();
            page.tab = page.engine.open(url, PhysicalSize::new(400, 300)).unwrap();
            page.shown = None;
            fence::add_scan_tab(page.engine.webview_u64(page.tab).unwrap());
            page.spin(|_| {
                let seen = SEEN.lock().unwrap();
                seen.iter()
                    .any(|row| row.method == "POST" && row.status.is_some())
            });
            let rows = SEEN.lock().unwrap().clone();
            let mut map = rever_ui_apimap::api_map_panel::EndpointMap::uncapped();
            for row in rows
                .iter()
                .filter(|row| rever_api_export::capture::is_api_call(row))
            {
                map.observe(row, &mut Vec::new());
            }
            let action = crate::scan_report::api_seen(map.sorted(), 0)
                .into_iter()
                .find(|ep| ep.method == "POST" && ep.path == "/notes/new")
                .map(|ep| (ep.count, ep.statuses));
            found.push((address, action, rows));
        }
        fence::release_strict_fence();
        rules.set_rules(Vec::new());
        page.engine.on_resource_load(|_, _| {});
        for ((address, action, rows), (status, held)) in found
            .into_iter()
            .zip([(200, false), (rever_core::traffic::HELD, true)])
        {
            assert_eq!(action, Some((1, vec![status])), "{address}: {rows:?}");
            let row = rows.iter().find(|row| row.method == "POST").unwrap();
            assert_eq!(row.url, address);
            assert_eq!(row.request_post_data.as_deref(), Some("[\"made-up\"]"));
            let sent = row.request_headers.as_ref().unwrap();
            assert_eq!(sent.get("next-action").map(String::as_str), Some("7f3a"));
            assert_eq!(row.request_id.starts_with(crate::intercept::HOOK_ID), held);
        }
    }

    /// The tab of a scan that only watches sends no request to an address that reads like it
    /// takes something away, not by a script, a frame, a redirect or a page it goes to. Scripts
    /// and pictures of such a name come, and a tab of the user sends all of it.
    fn a_scan_that_only_watches_sends_nothing_that_takes_a_thing_away(page: &mut Headless) {
        use rever_scope::fence;
        use rever_tools_debug::intercept::{InterceptRule, InterceptState, Mode, Stage};
        use std::collections::BTreeMap;
        // A public host that never resolves: a rule answers what the fence lets through.
        const SITE: &str = "http://watched.test/";
        let _serial = crate::intercept::fence_serial();
        // The way there starts on this computer, which no fence holds.
        let away = plain_site().0.replace("[::ffff:7f00:1]", "127.0.0.1");
        let html = format!(
            "<!doctype html><script>if (location.pathname == '/') {{\
              for (const address of ['/cart/clear?call', '{away}away?{SITE}cart/clear?led'])\
                fetch(address, {{ mode: 'no-cors' }}).catch(function () {{}});\
              for (const tag of ['iframe', 'img', 'script']) {{\
                const part = document.createElement(tag);\
                part.src = '/cart/clear?' + tag;\
                document.documentElement.append(part);\
              }}\
            }} else if (location.pathname == '/remove-background') {{\
              const there = '/en/remove-background' + location.search;\
              if (location.search == '?script') location.replace(there);\
              else if (location.search == '?part') fetch('/cart/clear?of-start').catch(function () {{}});\
              else document.write(\"<meta http-equiv=refresh content='0;url=\" + there + \"'>\");\
            }}</script>"
        );
        let rules = Arc::new(InterceptState::default());
        rules.set_rules(vec![InterceptRule {
            id: "page".to_owned(),
            url_pattern: format!("{SITE}*"),
            mode: Mode::Modify,
            stage: Stage::Request,
            modify_headers: Some(vec![("content-type".to_owned(), "text/html".to_owned())]),
            replace_body: Some(html),
        }]);
        let asked = Arc::new(Mutex::new(BTreeMap::new()));
        let note = asked.clone();
        page.engine.on_resource_load(crate::intercept::on_load(
            rules,
            crate::intercept::Held::default(),
            move |patch| {
                let path = patch.url.unwrap().replace(SITE, "/");
                // Servo asks for the icon by itself, at any time after the page is done.
                if path != "/favicon.ico" {
                    note.lock().unwrap().insert(path, patch.status.is_none());
                }
            },
        ));
        fence::set_own_site_scan(Some(fence::OwnSiteScan::Held));
        rever_scope::scope::set_scan_target(Some(SITE));
        fence::acquire_fence();
        let parts = ["call", "led", "iframe", "img", "script"];
        let found = [true, false].map(|of_the_scan| {
            asked.lock().unwrap().clear();
            let size = PhysicalSize::new(400, 300);
            page.tab = page.engine.open(Url::parse(SITE).unwrap(), size).unwrap();
            page.shown = None;
            if of_the_scan {
                fence::add_scan_tab(page.engine.webview_u64(page.tab).unwrap());
            }
            let came = |path: &str| asked.lock().unwrap().contains_key(path);
            page.spin(|_| {
                parts
                    .iter()
                    .all(|kind| came(&format!("/cart/clear?{kind}")))
            });
            page.evaluate("location.href = '/account/delete'; 1");
            page.spin(|_| came("/account/delete"));
            page.engine.close(page.tab);
            asked.lock().unwrap().clone()
        });
        let block = block_of(&format!("{SITE}account/delete"));
        // The page such a scan was started at goes on by itself, not by a redirect.
        let ways = [
            ("script", "/en/remove-background?script"),
            ("meta", "/en/remove-background?meta"),
            ("part", "/cart/clear?of-start"),
        ];
        let went_on = ways.map(|(way, there)| {
            let start = format!("{SITE}remove-background?{way}");
            rever_scope::scope::set_scan_target(Some(&start));
            let size = PhysicalSize::new(400, 300);
            page.tab = page.engine.open(Url::parse(&start).unwrap(), size).unwrap();
            page.shown = None;
            fence::add_scan_tab(page.engine.webview_u64(page.tab).unwrap());
            page.spin(|_| asked.lock().unwrap().contains_key(there));
            page.engine.close(page.tab);
            asked.lock().unwrap()[there]
        });
        fence::release_fence();
        rever_scope::scope::set_scan_target(None);
        fence::set_own_site_scan(None);
        page.engine.on_resource_load(|_, _| {});
        let held = |kinds: [bool; 5], leaves| -> BTreeMap<String, bool> {
            let parts = parts.iter().map(|kind| format!("/cart/clear?{kind}"));
            let rest = [
                ("/".to_owned(), false),
                ("/account/delete".to_owned(), leaves),
            ];
            parts.zip(kinds).chain(rest).collect()
        };
        let of_the_scan = held([true, true, true, false, false], true);
        assert_eq!(found, [of_the_scan, held([false; 5], false)]);
        let reason = fence::FenceReason::DestructivePath;
        assert_eq!(block, Some(("GET".to_owned(), reason)));
        assert_eq!(went_on, [false, false, true], "held after the start page");
    }

    /// A site on this computer that keeps the path of every request it gets.
    fn listening_site() -> (String, Arc<Mutex<Vec<String>>>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let paths = Arc::new(Mutex::new(Vec::new()));
        let seen = paths.clone();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let seen = seen.clone();
                std::thread::spawn(move || {
                    let mut part = [0; 4096];
                    let read = stream.read(&mut part).unwrap_or(0);
                    let head = String::from_utf8_lossy(&part[..read]).into_owned();
                    if let Some(path) = head.split(' ').nth(1) {
                        seen.lock().unwrap().push(path.to_owned());
                    }
                    let answer =
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                    let _ = stream.write_all(answer);
                });
            }
        });
        (address, paths)
    }

    /// What a modify rule holds does not wait for ever: it goes on after a while and with
    /// its rule, and it is cancelled with its page and its tab. Nothing of it is left.
    fn a_held_request_is_let_go_by_time_rule_page_and_tab(page: &mut Headless) {
        use crate::intercept::{Decision, HOLD, Held, on_load};
        use rever_core::traffic::TrafficStore;
        use rever_tools_debug::intercept::{InterceptRule, InterceptState, Mode, Stage};
        use std::time::Instant;
        let _serial = crate::intercept::fence_serial();
        let (site, arrived) = listening_site();
        let state = Arc::new(InterceptState::default());
        state.set_rules(vec![InterceptRule {
            id: "hold".to_owned(),
            url_pattern: format!("{site}/held/*"),
            mode: Mode::Modify,
            stage: Stage::Request,
            modify_headers: None,
            replace_body: None,
        }]);
        let traffic = Rc::new(Mutex::new(TrafficStore::default()));
        let rows = traffic.clone();
        let held = Held::new(page.engine.page_loads.clone());
        page.engine
            .on_resource_load(on_load(state.clone(), held.clone(), move |patch| {
                rows.lock().unwrap().upsert(patch, 1);
            }));
        let sends = |paths: &[&str]| {
            let calls = paths.iter().map(|path| {
                format!(
                    "fetch('{site}/held/{path}', {{ mode: 'no-cors' }}).catch(function () {{}});"
                )
            });
            format!(
                "<!doctype html><script>{}</script>",
                calls.collect::<String>()
            )
        };
        page.open(&sends(&["decided", "late", "left"]));
        assert!(
            page.spin(|_| state.pending().len() == 3),
            "{:?}",
            state.pending()
        );
        let id_of = |path: &str| {
            let pending = state.pending();
            let found = pending.iter().find(|held| held.url.ends_with(path));
            found.map(|held| held.request_id.clone())
        };
        let decided = |id: &str, decision| held.decide(&state, &traffic, id, decision);
        // In time, with the page there, all of them wait.
        assert!(held.overdue(Instant::now()).is_empty());
        let id = id_of("decided").unwrap();
        let kept_back = || traffic.lock().unwrap().get(&id).unwrap().kept_back();
        assert!(kept_back());
        assert!(decided(&id, Decision::Continue));
        assert!(!decided(&id, Decision::Continue), "it was held twice");
        assert!(!kept_back(), "its row waits for what the engine sends");
        // Nobody decided for a minute.
        let due = held.overdue(Instant::now() + HOLD);
        assert_eq!(due.len(), 2);
        let goes_on = |(_, what): &(String, Decision)| matches!(what, Decision::Continue);
        assert!(due.iter().all(goes_on));
        assert!(decided(&id_of("late").unwrap(), Decision::Continue));
        let came = |path: &str| arrived.lock().unwrap().iter().any(|p| p.ends_with(path));
        assert!(
            page.spin(|_| came("decided") && came("late")),
            "{arrived:?}"
        );

        // Another page in the tab: what the one before it sent goes with it.
        let next = page.dir.0.join("held-next.html");
        std::fs::write(&next, sends(&["of-the-next"])).unwrap();
        page.engine
            .load(page.tab, Url::from_file_path(&next).unwrap());
        page.spin(|_| id_of("of-the-next").is_some() && !held.overdue(Instant::now()).is_empty());
        let left = id_of("left").unwrap();
        let of_page = held.overdue(Instant::now());
        assert!(
            matches!(&of_page[..], [(id, Decision::Fail)] if *id == left),
            "{} due",
            of_page.len()
        );
        assert!(decided(&left, Decision::Fail));

        // And the tab.
        page.engine.close(page.tab);
        let of_tab = held.overdue(Instant::now());
        assert!(
            matches!(&of_tab[..], [(_, Decision::Fail)]),
            "{} due",
            of_tab.len()
        );
        for (id, decision) in of_tab {
            assert!(decided(&id, decision));
        }
        assert!(held.overdue(Instant::now() + HOLD).is_empty() && state.pending().is_empty());
        // A request made after them has arrived: they would have too.
        let free =
            format!("<!doctype html><script>fetch('{site}/free', {{ mode: 'no-cors' }});</script>");
        page.open(&free);
        assert!(page.spin(|_| came("/free")), "{arrived:?}");
        assert!(!came("left") && !came("of-the-next"), "{arrived:?}");
        page.engine.close(page.tab);
        state.set_rules(Vec::new());
        page.engine.on_resource_load(|_, _| {});
    }

    /// Forms as Rails and Laravel write them, and a link that its script sends as a form.
    const FORMS_PAGE: &str = "<!doctype html>\
        <form method=post action=/items/1><input type=hidden name=_method value=delete>\
        <button id=one>x</button></form>\
        <form method=post action='/items/2?from=list' id=two><input name=action value=x>\
        <input type=hidden name=_method value=DELETE></form>\
        <form method=post action=/items/3><input name=title value=a><button id=three>x</button>\
        <button id=four name=_method value=delete formaction=/items/4>x</button></form>\
        <form method=post action=/items/5 id=five><input type=hidden name=_method value=patch>\
        </form><a id=six data-method=delete href=/items/6>x</a>\
        <script>document.addEventListener('click', function (event) {\
        const link = event.target.closest('a[data-method]'); if (!link) return;\
        event.preventDefault(); const form = document.createElement('form');\
        form.method = 'post'; form.action = link.href;\
        form.innerHTML = '<input name=_method value=' + link.dataset.method + '><input type=submit>';\
        document.body.appendChild(form); form.lastChild.click(); });\
        window.at = function (id) { return document.getElementById(id) };\
        const root = document.body.appendChild(document.createElement('div')).attachShadow({ mode: 'open' });\
        root.innerHTML = '<form method=post action=/items/11><input name=_method value=delete></form>';\
        </script>";

    /// The hook knows what a form or a call of a scan's page carries, and holds what deletes.
    fn a_form_that_deletes_is_held_in_a_tab_of_the_scan(page: &mut Headless) {
        use rever_scope::fence;
        use rever_tools_debug::intercept::{InterceptRule, InterceptState, Mode, Stage};
        let _serial = crate::intercept::fence_serial();
        let _own = crate::scan::own_hosts_for_test(&["forms.test"]);
        install_editors();
        // The hosts never resolve: a rule answers what the fence lets go.
        let rules = Arc::new(InterceptState::default());
        let rule = |site: &str| InterceptRule {
            id: site.to_owned(),
            url_pattern: format!("{site}*"),
            mode: Mode::Modify,
            stage: Stage::Request,
            modify_headers: Some(vec![("content-type".to_owned(), "text/html".to_owned())]),
            replace_body: Some(FORMS_PAGE.to_owned()),
        };
        rules.set_rules(vec![rule("http://forms.test/"), rule("http://user.test/")]);
        let posts = Rc::new(RefCell::new(Vec::new()));
        let noted = posts.clone();
        page.engine.on_resource_load(crate::intercept::on_load(
            rules.clone(),
            crate::intercept::Held::default(),
            move |patch| {
                if patch.method.as_deref() == Some("POST") {
                    let went = patch.status == Some(200);
                    noted
                        .borrow_mut()
                        .push((patch.url.unwrap_or_default(), went));
                }
            },
        ));
        let yes = fence::OwnSiteScan::Forms("http://forms.test/".to_owned());
        fence::set_own_site_scan(Some(yes.clone()));
        let size = PhysicalSize::new(400, 300);
        let start = Url::parse("http://forms.test/start").unwrap();
        page.tab = page.engine.open(start, size).unwrap();
        page.shown = None;
        page.engine.enrol_scan_tab(page.tab, None);
        let cases = [
            ("at('one').click()", "1", false),
            ("at('two').submit()", "2?from=list", false),
            ("at('three').click()", "3", true),
            ("at('four').click()", "4", false),
            ("at('five').requestSubmit()", "5", true),
            ("at('six').click()", "6", false),
            (
                "fetch('/items/7', { method: 'POST', body: new URLSearchParams('_method=delete') })",
                "7",
                false,
            ),
            (
                "const x = new XMLHttpRequest(); x.open('POST', '/items/8'); x.send('a=1&_method=delete')",
                "8",
                false,
            ),
            (
                "fetch('/items/9', { method: 'POST', body: '{\"_method\": \"DELETE\"}' })",
                "9",
                false,
            ),
            (
                "fetch('/items/10', { method: 'POST', body: 'a=1' })",
                "10",
                true,
            ),
            ("root.querySelector('form').submit()", "11", false),
            (
                "fetch(new Request('/items/12', { method: 'POST', body: '_method=delete' }))",
                "12",
                false,
            ),
            (
                "navigator.sendBeacon('/items/13', '_method=delete')",
                "13",
                false,
            ),
            (
                "fetch('/items/14', { method: 'POST', body: new URLSearchParams('action=delete&id=1') })",
                "14",
                false,
            ),
        ];
        let mut wrong = Vec::new();
        let mut round = 0;
        let mut press = |page: &mut Headless, script: &str, path: &str, goes: bool| {
            posts.borrow_mut().clear();
            // A new document each time.
            round += 1;
            let again = Url::parse(&format!("http://forms.test/list?round={round}")).unwrap();
            let ready = format!("String(location.href === '{again}' && !!window.at)");
            page.engine.load(page.tab, again);
            wrong.extend(answers(page, &ready, "true").err());
            page.evaluate(&format!("{script}; 1"));
            page.spin(|_| !posts.borrow().is_empty());
            let want = (format!("http://forms.test/items/{path}"), goes);
            if *posts.borrow() != [want] {
                wrong.push(format!("{script}: {:?}", posts.borrow()));
            }
        };
        for (script, path, goes) in cases {
            press(page, script, path, goes);
        }
        // The scan is over.
        fence::set_own_site_scan(None);
        press(page, "at('one').click()", "1", true);
        // Next to a Red Team scan the user's own tab goes on: a beacon names no tab.
        fence::set_own_site_scan(Some(yes));
        fence::judge_tools();
        page.engine.enrol_scan_tab(page.tab, None);
        let start = Url::parse("http://user.test/").unwrap();
        let own = page.engine.open(start, size).unwrap();
        for (tab, path, goes) in [(page.tab, "15", false), (own, "16", true)] {
            page.tab = tab;
            wrong.extend(answers(page, "String(!!window.at)", "true").err());
            posts.borrow_mut().clear();
            let address = format!("http://forms.test/items/{path}");
            page.evaluate(&format!(
                "navigator.sendBeacon('{address}', '_method=delete'); 1"
            ));
            page.spin(|_| !posts.borrow().is_empty());
            if *posts.borrow() != [(address, goes)] {
                wrong.push(format!("beacon {path}: {:?}", posts.borrow()));
            }
            page.engine.close(tab);
        }
        fence::set_own_site_scan(None);
        page.engine.on_resource_load(|_, _| {});
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// What reached [`plain_site`]: `METHOD path` and the body.
    type Hits = Arc<Mutex<Vec<(String, String)>>>;

    /// The head and the body of the request on `stream`.
    fn read_request(stream: &mut std::net::TcpStream) -> (String, String) {
        use std::io::Read;
        let wait = std::time::Duration::from_secs(2);
        stream.set_read_timeout(Some(wait)).unwrap();
        let (mut request, mut part) = (Vec::new(), [0; 65536]);
        loop {
            let read = stream.read(&mut part).unwrap_or(0);
            request.extend_from_slice(&part[..read]);
            let text = String::from_utf8_lossy(&request);
            let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
            let lower = head.to_ascii_lowercase();
            let length = lower.lines().find_map(|line| {
                let length = line.strip_prefix("content-length:")?;
                length.trim().parse::<usize>().ok()
            });
            let whole = if lower.contains("transfer-encoding: chunked") {
                body.ends_with("0\r\n\r\n")
            } else {
                text.contains("\r\n\r\n") && body.len() >= length.unwrap_or(0)
            };
            if read == 0 || whole {
                return (head.to_owned(), body.to_owned());
            }
        }
    }

    /// A small site on this computer under a name no rule takes for this computer. It sends
    /// a post on with its method and its body, and one page on to the sign-out.
    fn plain_site() -> (String, Hits) {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Hits::default();
        let seen = hits.clone();
        let answer = move |mut stream: std::net::TcpStream| {
            let (head, body) = read_request(&mut stream);
            let mut line = head.split(' ');
            let (Some(method), Some(address)) = (line.next(), line.next()) else {
                return;
            };
            seen.lock()
                .unwrap()
                .push((format!("{method} {address}"), body));
            let (path, kind) = address.split_once('?').unwrap_or((address, ""));
            let head = match path {
                "/notes" => format!("307 Moved\r\nLocation: /orders?{kind}"),
                "/leave" => format!("302 Found\r\nLocation: /logout?{kind}"),
                "/drafts" => format!("307 Moved\r\nLocation: /drafts/new?{kind}"),
                "/away" => format!("302 Found\r\nLocation: {kind}"),
                _ => "200 OK\r\nContent-Type: text/html".to_owned(),
            };
            let page = "<!doctype html><title>made-up</title>";
            let answer = format!(
                "HTTP/1.1 {head}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
                page.len()
            );
            let _ = stream.write_all(answer.as_bytes());
        };
        std::thread::spawn(move || {
            // A thread each: Servo may open a connection it sends nothing on.
            for stream in listener.incoming().flatten() {
                let answer = answer.clone();
                std::thread::spawn(move || answer(stream));
            }
        });
        (format!("http://[::ffff:7f00:1]:{port}/"), hits)
    }

    /// Start a scan with the user's yes on [`plain_site`], with a page of it in the scan's
    /// tab and the app's hook on what that sends. The key of the tab, the site and what
    /// reached it.
    fn scan_of_a_plain_site(
        page: &mut Headless,
    ) -> (u64, String, Hits, crate::scan::LabHostsForTest) {
        use rever_scope::fence;
        let (site, hits) = plain_site();
        let own = rever_scope::owned::owned_key(&site).unwrap();
        let own = crate::scan::own_hosts_for_test(&[&own]);
        install_editors();
        page.engine.on_resource_load(crate::intercept::on_load(
            Arc::default(),
            crate::intercept::Held::default(),
            |_| {},
        ));
        fence::set_own_site_scan(Some(fence::OwnSiteScan::Forms(site.clone())));
        SEEN.lock().unwrap().clear();
        page.tab = page
            .engine
            .open(Url::parse(&site).unwrap(), PhysicalSize::new(400, 300))
            .unwrap();
        page.shown = None;
        let key = page.engine.webview_u64(page.tab).unwrap();
        fence::add_scan_tab(key);
        wait_for_load(page, key);
        (key, site, hits, own)
    }

    fn wait_for_load(page: &mut Headless, key: u64) {
        let loaded = |page: &Headless| {
            let state = page.engine.page_loads.get(key);
            state.is_some_and(|state| !state.loading)
        };
        assert!(page.spin(loaded), "the page did not load");
    }

    /// `leave` sends the page of `key` to an address that is held. True when `held` says so and
    /// the navigation is over: until its 204 is there Servo drops the next one without a word.
    fn leave_and_be_held(
        page: &mut Headless,
        key: u64,
        leave: impl FnOnce(&mut Headless),
        held: impl Fn() -> bool,
    ) -> bool {
        let state = |page: &Headless| page.engine.page_loads.get(key).unwrap();
        let before = state(page).navigations;
        leave(page);
        page.spin(|page| {
            let now = state(page);
            held() && now.navigations > before && !now.loading
        })
    }

    /// Method and reason of the block of `url`.
    fn block_of(url: &str) -> Option<(String, rever_scope::fence::FenceReason)> {
        let blocks = rever_scope::fence::get_fence_blocks();
        let block = blocks.into_iter().find(|block| block.url == url);
        block.map(|block| (block.method, block.reason))
    }

    /// Submit a form of the page's own with the hidden `fields`.
    fn submit(page: &mut Headless, path: &str, kind: &str, fields: &[(&str, &str)]) {
        let inputs: String = fields
            .iter()
            .map(|(name, value)| format!("<input name={name} value={value}>"))
            .collect();
        page.evaluate(&format!(
            "document.body.innerHTML = '<form method=post enctype=\"{kind}\" \
            action=\"{path}\">{inputs}</form>'; document.forms[0].submit(); 1"
        ));
    }

    /// The hook knows what a write of a scan's page carries before it goes out: what deletes
    /// or cannot be read stays here, and a sign-in, a file and a search arrive whole.
    fn a_page_write_is_judged_by_what_it_carries(page: &mut Headless) {
        use rever_scope::fence;
        const URLENCODED: &str = "application/x-www-form-urlencoded";
        const MULTIPART: &str = "multipart/form-data";
        let _serial = crate::intercept::fence_serial();
        let (key, site, hits, own) = scan_of_a_plain_site(page);
        let came = |line: &str| {
            let hits = hits.lock().unwrap();
            let hit = hits.iter().find(|(hit, _)| hit == line);
            hit.map(|(_, body)| body.clone())
        };
        // The time that the hook waits for a body is not the time of the other requests.
        page.evaluate(
            "window.post = (path, body, headers) => fetch(path, { method: 'POST', body, headers, \
              duplex: 'half' }).catch(function () {});\
            post('/endless', new ReadableStream({ start() {} }));\
            setTimeout(() => fetch('/meanwhile').catch(function () {}), 200); 1",
        );
        let meanwhile = page.spin(|_| came("GET /meanwhile").is_some());
        let meanwhile = meanwhile && block_of(&format!("{site}endless")).is_none();
        page.evaluate(
            "const form = new FormData(); form.append('title', 'made-up');\
            const gone = new FormData(); gone.append('_method', 'delete');\
            const deletes = JSON.stringify({ query: 'mutation { deleteAccount }' });\
            post('/login?call', new URLSearchParams({ user: 'made-up', password: 'x' }));\
            post('/files', new Blob(['made-up '.repeat(300000)]));\
            post('/titles', form);\
            post('/graphql', JSON.stringify({ query: '{ notes { id } }' }));\
            post('/notes/7', '_method=DELETE');\
            post('/notes/8', gone);\
            post('/api/query', deletes);\
            post('/graphql?named', deletes, { 'x-apollo-operation-name': 'Save' });\
            let drops = 0;\
            post('/drops', new ReadableStream({ async pull(body) {\
              await new Promise((done) => setTimeout(done, 500));\
              if (++drops > 10) body.close(); else body.enqueue(new Uint8Array([97]));\
            } }));\
            const xhr = new XMLHttpRequest(); xhr.open('POST', '/blocking', false);\
            xhr.send('made-up'); 1",
        );
        let sent = ["/login?call", "/files", "/titles", "/graphql", "/blocking"];
        let held = [
            "notes/7",
            "notes/8",
            "api/query",
            "graphql?named",
            "endless",
            "drops",
        ];
        let calls = page.spin(|_| {
            sent.iter()
                .all(|path| came(&format!("POST {path}")).is_some())
                && held
                    .iter()
                    .all(|path| block_of(&format!("{site}{path}")).is_some())
        });
        let forms = [
            ("notes/9", URLENCODED, vec![("_method", "delete")]),
            (
                "notes/10",
                MULTIPART,
                vec![("a", "b"), ("_method", "DELETE")],
            ),
        ]
        .map(|(path, kind, fields)| {
            let submit = |page: &mut Headless| submit(page, &format!("/{path}"), kind, &fields);
            let held = || block_of(&format!("{site}{path}")).is_some();
            leave_and_be_held(page, key, submit, held)
        });
        let kinds = [("/login?plain", URLENCODED), ("/login?parts", MULTIPART)];
        let signed_in = kinds.map(|(path, kind)| {
            submit(page, path, kind, &[("user", "made-up"), ("password", "x")]);
            let there = page.spin(|_| came(&format!("POST {path}")).is_some());
            wait_for_load(page, key);
            (there, page.evaluate("location.search"))
        });
        let bodies = [sent.as_slice(), &["/login?plain", "/login?parts"]]
            .concat()
            .into_iter()
            .map(|path| came(&format!("POST {path}")).unwrap_or_default())
            .collect::<Vec<_>>();
        fence::set_own_site_scan(None);
        drop(own);
        page.engine.on_resource_load(|_, _| {});
        let lines: Vec<String> = hits
            .lock()
            .unwrap()
            .iter()
            .map(|hit| hit.0.clone())
            .collect();
        assert!(
            calls && forms == [true; 2],
            "{forms:?} {lines:#?} {:#?}",
            fence::get_fence_blocks()
        );
        assert!(meanwhile, "a body that has no end held up another request");
        for path in [held.as_slice(), &["notes/9", "notes/10"]].concat() {
            assert!(!lines.contains(&format!("POST /{path}")), "{path} went out");
            let post = Some(("POST".to_owned(), fence::FenceReason::Mutation));
            assert_eq!(block_of(&format!("{site}{path}")), post);
        }
        assert_eq!(
            signed_in,
            ["plain", "parts"].map(|kind| (true, format!("Ok(String(\"?{kind}\"))")))
        );
        assert_eq!(bodies[0], "user=made-up&password=x");
        assert_eq!(bodies[1].matches("made-up ").count(), 300_000);
        assert!(bodies[2].contains("name=\"title\"\r\n\r\nmade-up"));
        assert_eq!(bodies[3], r#"{"query":"{ notes { id } }"}"#);
        assert_eq!(bodies[4], "made-up");
        assert_eq!(bodies[5], "user=made-up&password=x");
        assert!(bodies[6].contains("name=\"user\"\r\n\r\nmade-up"));
        // What was held is a row with its body, as any held request.
        let rows = SEEN.lock().unwrap();
        let row = rows.iter().find(|row| row.url == format!("{site}notes/7"));
        let row = row.unwrap();
        assert_eq!(row.request_post_data.as_deref(), Some("_method=DELETE"));
        for row in rows.iter() {
            let headers = row.request_headers.as_ref().unwrap();
            let ours = headers.keys().find(|name| name.starts_with("x-rever"));
            assert_eq!(ours, None, "{row:?}");
        }
        drop(rows);
        page.engine.close(page.tab);
    }

    /// The user's own tab stays theirs next to a Red Team scan, also when the agent of the
    /// chat acts in it, until a session of the scan does. That session hears what was held.
    fn a_tab_is_the_scans_once_a_session_of_it_acts_there(page: &mut Headless) {
        use crate::app::tab_control::WorkTabs;
        use crate::bridge::{Command, Target};
        use rever_scope::{fence, own_send::held_since};
        use rever_tools_api::caller::{AgentId, add_scan_session};
        let _serial = crate::intercept::fence_serial();
        let (_, site, hits, own) = scan_of_a_plain_site(page);
        // Its tab is the user's in a scan that starts now.
        fence::set_own_site_scan(None);
        fence::set_own_site_scan(Some(fence::OwnSiteScan::Held));
        fence::judge_tools();
        add_scan_session(900_021, Some(7));
        let session = AgentId::own("pid:900021:7");
        let chat = AgentId::own("pid:900022:7");
        let script = {
            let (answer, _) = futures::channel::oneshot::channel();
            let target = Some(Target::Index(0));
            Command::EvaluateIn(target, None, "post()".to_owned(), answer)
        };
        let posts = |page: &mut Headless, path: &str| {
            page.evaluate(&format!(
                "fetch('/{path}', {{ method: 'POST', body: 'x' }}).catch(function () {{}}); 1"
            ));
            let (line, url) = (format!("POST /{path}"), format!("{site}{path}"));
            let came = || hits.lock().unwrap().iter().any(|hit| hit.0 == line);
            page.spin(|_| came() || block_of(&url).is_some());
            (came(), block_of(&url).is_some())
        };
        let works = |page: &Headless, agent: &AgentId| {
            let mut tabs = WorkTabs::default();
            tabs.works_in(&page.engine, page.tab, &script, Some(agent));
            tabs.enrol(&page.engine);
        };
        let users = posts(page, "users");
        works(page, &chat);
        let chats = posts(page, "chats");
        works(page, &session);
        let sessions = posts(page, "sessions");
        // So does a window that page opens, where the session did not act yet.
        let last = |page: &Headless| page.engine.pages.last().map(|page| page.id);
        let (opener, before) = (page.tab, last(page));
        page.evaluate("window.open('/window'); 1");
        assert!(page.spin(|page| last(page) != before), "no window");
        page.tab = last(page).unwrap();
        let key = page.engine.webview_u64(page.tab).unwrap();
        wait_for_load(page, key);
        let window = posts(page, "from-window");
        page.engine.close(page.tab);
        page.tab = opener;
        let heard = [&session, &chat].map(|agent| held_since(0, agent.as_str()).len());
        // A tab it opens is the scan's from its first page on.
        let old = page.tab;
        page.tab = page
            .engine
            .open(Url::parse(&site).unwrap(), PhysicalSize::new(400, 300))
            .unwrap();
        page.shown = None;
        let mut tabs = WorkTabs::default();
        tabs.opened(page.tab, Some(&session));
        tabs.enrol(&page.engine);
        let key = page.engine.webview_u64(page.tab).unwrap();
        wait_for_load(page, key);
        let opened = posts(page, "opened");
        fence::set_own_site_scan(None);
        drop(own);
        page.engine.on_resource_load(|_, _| {});
        page.engine.close(old);
        page.engine.close(page.tab);
        let (went, held) = ((true, false), (false, true));
        assert_eq!(
            [users, chats, sessions, window, opened],
            [went, went, held, held, held]
        );
        assert_eq!(heard, [2, 0]);
    }

    /// The hook sees where a redirect leads, for a call of a page and for the page itself: a
    /// post that is sent on to the orders and a read that leads to the sign-out end there.
    /// One with nothing against it arrives as before.
    fn a_redirect_is_judged_by_the_address_it_leads_to(page: &mut Headless) {
        use rever_scope::fence;
        const FORM: &str = "application/x-www-form-urlencoded";
        let _serial = crate::intercept::fence_serial();
        let (key, site, hits, own) = scan_of_a_plain_site(page);
        let came = |line: &str, body: &str| {
            let hits = hits.lock().unwrap();
            hits.iter().any(|hit| hit.0 == line && hit.1 == body)
        };
        let held = |path: &str| block_of(&format!("{site}{path}"));
        page.evaluate(
            "fetch('/notes?call', { method: 'POST', body: 'made-up' }).catch(function () {});\
            fetch('/leave?call').catch(function () {});\
            fetch('/drafts?call', { method: 'POST', body: 'made-up' }).catch(function () {}); 1",
        );
        let calls = page.spin(|_| {
            came("POST /drafts/new?call", "made-up")
                && held("orders?call").is_some()
                && held("logout?call").is_some()
        });
        // What a tool fetches from the page stays in the scope. The page itself goes anywhere.
        let (other, others) = plain_site();
        let fetch = format!("{site}away?{other}tool");
        let fetch = rever_scope::scope::PageFetch::new(key, &fetch);
        let sign_out = rever_scope::scope::PageFetch::new(key, &format!("{site}leave?tool"));
        rever_scope::scope::set_scope(&[&site]);
        page.evaluate(&format!(
            "for (const path of ['/away?{other}tool', '/away?{other}page', '/leave?tool'])\
              fetch(path).catch(function () {{}}); 1"
        ));
        let went = |line: &str| others.lock().unwrap().iter().any(|hit| hit.0 == line);
        let led = page.spin(|_| {
            fetch.stopped().is_some() && sign_out.stopped().is_some() && went("GET /page")
        });
        let (stopped, signs_out) = (fetch.stopped(), sign_out.stopped());
        rever_scope::scope::clear_scope();
        let left_the_scope = went("GET /tool");
        let post = |page: &mut Headless| submit(page, "/notes?page", FORM, &[("a", "made-up")]);
        let posted = leave_and_be_held(page, key, post, || held("orders?page").is_some());
        let leave = |page: &mut Headless| {
            page.evaluate("location.href = '/leave?page'; 1");
        };
        let left = leave_and_be_held(page, key, leave, || held("logout?page").is_some());
        let asked = page.engine.page_loads.get(key).unwrap().asked;
        submit(page, "/drafts?page", FORM, &[("a", "made-up")]);
        let moved = page.spin(|_| came("POST /drafts/new?page", "a=made-up"));
        wait_for_load(page, key);
        let shows = page.evaluate("location.href");
        let asked = page.engine.page_loads.get(key).unwrap().asked - asked;
        let blocks = ["call", "page"].map(|kind| {
            let orders = held(&format!("orders?{kind}"));
            (orders, held(&format!("logout?{kind}")))
        });
        let rows = SEEN.lock().unwrap().clone();
        fence::set_own_site_scan(None);
        drop(own);
        page.engine.on_resource_load(|_, _| {});
        let lines = hits.lock().unwrap().clone();
        assert!(calls && posted && left && moved, "{blocks:?} {lines:#?}");
        assert!(led && !left_the_scope, "{stopped:?} {signs_out:?}");
        let said = |to: String| format!("The site redirects to {to}, and that was not followed.");
        let start = said(format!("{other}tool")) + " Out of scope: ";
        assert!(stopped.unwrap().starts_with(&start));
        assert_eq!(signs_out, Some(said(format!("{site}logout"))));
        let order = Some(("POST".to_owned(), fence::FenceReason::Mutation));
        let sign_out = Some(("GET".to_owned(), fence::FenceReason::AuthInvalidation));
        assert_eq!(blocks, [(); 2].map(|()| (order.clone(), sign_out.clone())));
        for (line, _) in &lines {
            let went_through = line.contains("/orders") || line.contains("/logout");
            assert!(!went_through, "{lines:#?}");
        }
        // The first address was asked for, with what it was sent.
        assert!(came("POST /notes?call", "made-up") && came("POST /notes?page", "a=made-up"));
        for kind in ["call", "page"] {
            assert!(came(&format!("GET /leave?{kind}"), ""));
            // The held row is the one of the address that was not reached.
            let url = format!("{site}orders?{kind}");
            let row = rows.iter().find(|row| row.url == url).unwrap();
            let body = row.request_post_data.as_deref().unwrap_or_default();
            assert!(row.request_id.starts_with(crate::intercept::HOOK_ID));
            assert!(row.method == "POST" && body.contains("made-up"), "{row:?}");
            assert_eq!(row.status, Some(204));
        }
        assert_eq!(shows, format!("Ok(String(\"{site}drafts/new?page\"))"));
        // Both addresses of the last page were the page's own, which a tool waits for.
        assert_eq!(asked, 2);
        page.engine.close(page.tab);
    }

    /// What an agent sets off in a page stays out of what the user excluded, also behind a
    /// redirect and in a window of the page. The user goes there as before.
    fn an_agent_does_not_click_past_the_rules_of_the_user(page: &mut Headless) {
        use rever_scope::fence::{self, FenceReason};
        use rever_scope::scope_rules::{ScopeRules, clear_rules, set_rules};
        let _serial = crate::intercept::fence_serial();
        let (_, site, hits, own) = scan_of_a_plain_site(page);
        // No scan: the tab is the user's, and the agent of the chat works in it.
        fence::set_own_site_scan(None);
        set_rules(ScopeRules {
            include: Vec::new(),
            exclude: vec!["*/logout*".to_owned()],
        });
        let last = |page: &Headless| page.engine.pages.last().map(|page| page.id);
        let before = last(page);
        let clicks = [
            ("location.href = '/logout?goes'; 1", "logout?goes"),
            ("fetch('/leave?led').catch(function () {}); 1", "logout?led"),
            ("window.open('/logout?window'); 1", "logout?window"),
            ("new Image().src = '/logout?picture'; 1", "logout?picture"),
            ("navigator.sendBeacon('/logout?beacon'); 1", "logout?beacon"),
        ];
        let held = clicks.map(|(script, path)| {
            let url = format!("{site}{path}");
            page.engine.agent_acts(page.tab, None);
            page.evaluate(script);
            page.spin(|_| block_of(&url).is_some());
            block_of(&url).map(|(_, reason)| reason)
        });
        page.engine.user_acts(page.tab);
        page.evaluate("fetch('/logout?user').catch(function () {}); 1");
        let users = || {
            let hits = hits.lock().unwrap();
            hits.iter().any(|hit| hit.0 == "GET /logout?user")
        };
        let users = page.spin(|_| users());
        clear_rules();
        drop(own);
        page.engine.on_resource_load(|_, _| {});
        if let Some(window) = last(page).filter(|_| last(page) != before) {
            page.engine.close(window);
        }
        page.engine.close(page.tab);
        assert_eq!(held, [Some(FenceReason::OutOfScope); 5]);
        assert!(users, "{:?}", hits.lock().unwrap());
        let sent = hits.lock().unwrap().clone();
        for (_, path) in clicks {
            assert!(!sent.iter().any(|hit| hit.0.contains(path)), "{sent:?}");
        }
    }

    fn cursor_none_is_reported(page: &mut Headless) {
        page.open(
            "<!doctype html><body style='margin:0'>\
            <div style='width:320px;height:120px;background:#3d2f5c;cursor:none'></div>",
        );
        // Laid out and painted: a pointer that moves earlier is over nothing yet.
        let painted = |page: &Headless| page.shown_pixel(100, 30) == Some([61, 47, 92, 255]);
        assert!(page.spin(painted), "the box was never shown");
        let point = servo::WebViewPoint::Device(euclid::Point2D::new(100.0, 30.0));
        let moved = InputEvent::MouseMove(servo::MouseMoveEvent::new(point));
        page.engine.input(page.tab, moved);
        assert!(
            page.spin(|page| page.engine.cursor(page.tab) == servo::Cursor::None),
            "the page's `cursor: none` did not arrive"
        );
        // The box paints nothing new under the pointer: this event is what redraws the
        // window with the new cursor.
        assert!(page.cursor_events > 0);
    }

    fn animation_behind_a_slow_stylesheet_starts_at_its_first_keyframe(page: &mut Headless) {
        const WHITE: [u8; 4] = [255; 4];
        const GREEN: [u8; 4] = [31, 111, 58, 255];
        // Shorter than the animation: without the servo-script patch the first color
        // shown is the one 0.7s into the animation, which is nearly green.
        let sheet = slow_stylesheet(std::time::Duration::from_millis(700));
        page.open(&format!(
            "<!doctype html><link rel=stylesheet href='{sheet}'><style>\
            @keyframes to-green {{ from {{ background-color: #9b2c2c; }} to {{ background-color: #1f6f3a; }} }}\
            #anim {{ width: 320px; height: 60px; background-color: #9b2c2c; animation: to-green 1s forwards; }}\
            </style><div id=anim></div><script>window.ev = [];\
            ['animationstart', 'animationend'].forEach(function (name) {{\
              document.getElementById('anim').addEventListener(name, function () {{ window.ev.push(name); }});\
            }});</script>"
        ));
        let painted = |page: &Headless| page.shown_pixel(100, 30).filter(|color| *color != WHITE);
        assert!(
            page.spin(|page| painted(page).is_some()),
            "the box was never shown"
        );
        let [red, green, ..] = painted(page).unwrap();
        assert!(
            red > green,
            "the box was first shown as {:?}: the animation ran before the page was shown",
            painted(page)
        );
        assert!(
            page.spin(|page| painted(page) == Some(GREEN)),
            "no last keyframe"
        );
        // `forwards`: the last keyframe stays once the animation has ended.
        let later = std::time::Instant::now();
        page.spin(|_| later.elapsed().as_millis() > 300);
        assert_eq!(painted(page), Some(GREEN));
        assert_eq!(
            page.evaluate(
                "getComputedStyle(document.getElementById('anim')).backgroundColor + ' ' + window.ev"
            ),
            r#"Ok(String("rgb(31, 111, 58) animationstart,animationend"))"#
        );
    }

    /// The animation frames the page's script counts per second.
    fn ticks_per_second(page: &mut Headless) -> u128 {
        let count = |page: &mut Headless| {
            let text = page.evaluate("String(window.ticks)");
            text.trim_matches(|c: char| !c.is_ascii_digit())
                .parse::<u128>()
                .unwrap()
        };
        let started = std::time::Instant::now();
        let before = count(page);
        page.spin(|_| started.elapsed().as_millis() > 1000);
        (count(page) - before) * 1000 / started.elapsed().as_millis()
    }

    /// More ticks than a slowed page's, by more than two such counts differ. No fixed
    /// number: a loaded machine paints less.
    fn clearly_more(ticks: u128, slowed: u128) -> bool {
        ticks * 2 > slowed * 3
    }

    /// The bytes of the script heap that the page opened last has from the system.
    fn script_heap(page: &mut Headless) -> usize {
        use servo::profile_traits::mem::MemoryReportResult;
        let address = page.engine.page(page.tab).unwrap().webview.url().unwrap();
        let answer = Arc::new(Mutex::new(None));
        let slot = answer.clone();
        let answered = servo_base::generic_channel::GenericCallback::new(
            move |result: Result<MemoryReportResult, _>| {
                let Ok(result) = result else { return };
                let bytes = result
                    .results
                    .into_iter()
                    .flat_map(|process| process.reports)
                    .filter(|report| {
                        matches!(report.path.as_slice(), [url, .., heap, kind]
                            if url.contains(address.as_str())
                                && heap == "gc-heap"
                                && kind != "decommitted")
                            || matches!(report.path.as_slice(), [url, .., heap]
                                if url.contains(address.as_str()) && heap == "malloc-heap")
                    })
                    .map(|report| report.size)
                    .sum();
                *slot.lock().unwrap() = Some(bytes);
            },
        )
        .unwrap();
        page.engine.servo.create_memory_report(answered);
        assert!(
            page.spin(|_| answer.lock().unwrap().is_some()),
            "no memory report"
        );
        answer.lock().unwrap().take().unwrap()
    }

    /// CanvasKit empties an array and fills it again for each call, and the engine takes the
    /// old buffers back only in a full collection. With 128 MB of WebAssembly memory it waited
    /// for 243 MB of them, and it kept all that memory from the system for as long as the page
    /// was open.
    fn the_script_heap_goes_back_to_the_system_while_a_page_runs(page: &mut Headless) {
        page.open(
            r"<!doctype html><script>
            const memory = new WebAssembly.Memory({initial: 2048}), list = [];
            let turns = 0;
            // 448 bytes for each round of the loop, 8 MB for each turn, 272 MB in all.
            const turn = () => {
                for (let i = 0; i < 18000; i++) { list.length = 1; for (let j = 0; j < 29; j++) list.push(j); }
                if (++turns < 34) setTimeout(turn, 50); else window.first = 'done';
            };
            turn();
            </script>",
        );
        assert_eq!(first_read(page), r#"Ok(String("done"))"#);
        let heap = script_heap(page) >> 20;
        assert!(heap < 128, "the script heap holds {heap} MB");
        page.engine.close(page.tab);
    }

    /// 25 MB of the same garbage are too little for the engine to collect by itself. After
    /// 250 MB it has just collected, but kept the memory, as the collections came fast. The
    /// page does nothing for five seconds each time, and then the memory has to go back.
    fn the_script_heap_goes_back_to_the_system_at_rest(page: &mut Headless) {
        page.open(
            r"<!doctype html><script>
            const list = [];
            const turn = left => {
                for (let i = 0; i < 20000; i++) { list.length = 1; for (let j = 0; j < 29; j++) list.push(j); }
                if (left > 1) setTimeout(turn, 50, left - 1); else window.first = 'done';
            };
            window.first = 'ready';
            </script>",
        );
        assert_eq!(first_read(page), r#"Ok(String("ready"))"#);
        for turns in [3, 30] {
            page.evaluate(&format!("window.first = 0; turn({turns})"));
            assert_eq!(first_read(page), r#"Ok(String("done"))"#);
            let before = script_heap(page) >> 20;
            assert!(before >= 24 || turns == 30, "only {before} MB");
            let started = std::time::Instant::now();
            let mut heap = before;
            while heap >= 16 && started.elapsed() < std::time::Duration::from_secs(10) {
                let asked = std::time::Instant::now();
                page.spin(|_| asked.elapsed() > std::time::Duration::from_millis(500));
                heap = script_heap(page) >> 20;
            }
            assert!(
                heap < 16,
                "after {turns} turns the script heap still holds {heap} of {before} MB"
            );
        }
        page.engine.close(page.tab);
    }

    /// `texImage2D`, `texSubImage2D` and `texImage3D` with an array, with and without an offset
    /// into it. The page uploads, reads the texture back and compares with the bytes that the
    /// specification names. CanvasKit passes its whole heap for every glyph, so the size of
    /// the array must not matter for the time either.
    fn a_texture_upload_reads_only_its_bytes_from_the_offset(page: &mut Headless) {
        page.open(
            r"<!doctype html><script>
            const g = document.createElement('canvas').getContext('webgl2'), wrong = [];
            const heap = new Uint8Array(200).map((_, i) => i + 1), heap16 = new Uint16Array(100).map((_, i) => i % 31);
            const settings = ['UNPACK_ALIGNMENT', 'UNPACK_ROW_LENGTH', 'UNPACK_SKIP_ROWS', 'UNPACK_SKIP_PIXELS'];
            const texture = (inner, w, h) => {
                g.bindTexture(g.TEXTURE_2D, g.createTexture());
                g.texStorage2D(g.TEXTURE_2D, 1, inner, w, h);
            };
            const read = (w, h) => {
                g.bindFramebuffer(g.FRAMEBUFFER, g.createFramebuffer());
                g.framebufferTexture2D(g.FRAMEBUFFER, g.COLOR_ATTACHMENT0, g.TEXTURE_2D, g.getParameter(g.TEXTURE_BINDING_2D), 0);
                const out = new Uint8Array(w * h * 4);
                g.readPixels(0, 0, w, h, g.RGBA, g.UNSIGNED_BYTE, out);
                return out;
            };
            // Without an offset the array itself starts at the first byte.
            const uploads = {
                'texSubImage2D with an offset': (w, h, array, offset) => g.texSubImage2D(g.TEXTURE_2D, 0, 0, 0, w, h, g.RED, g.UNSIGNED_BYTE, array, offset),
                'texSubImage2D': (w, h, array, offset) => g.texSubImage2D(g.TEXTURE_2D, 0, 0, 0, w, h, g.RED, g.UNSIGNED_BYTE, array.subarray(offset)),
                'texImage2D with an offset': (w, h, array, offset) => g.texImage2D(g.TEXTURE_2D, 0, g.R8, w, h, 0, g.RED, g.UNSIGNED_BYTE, array, offset),
                'texImage2D': (w, h, array, offset) => g.texImage2D(g.TEXTURE_2D, 0, g.R8, w, h, 0, g.RED, g.UNSIGNED_BYTE, array.subarray(offset)),
            };
            // One byte for each pixel. `layout` is alignment, row length, skipped rows and pixels.
            const red = (name, offset, w, h, fits, layout = [4, 0, 0, 0], flip = false) => Object.keys(uploads).forEach(upload => {
                g.bindTexture(g.TEXTURE_2D, g.createTexture());
                g.texImage2D(g.TEXTURE_2D, 0, g.R8, w, h, 0, g.RED, g.UNSIGNED_BYTE, null);
                settings.forEach((key, i) => g.pixelStorei(g[key], layout[i]));
                g.pixelStorei(g.UNPACK_FLIP_Y_WEBGL, flip);
                uploads[upload](w, h, heap, offset);
                const error = g.getError(), [align, length, rows, pixels] = layout;
                const stride = Math.ceil((length || w) / align) * align, out = read(w, h), want = [];
                for (let y = 0; y < h; y++) for (let x = 0; x < w; x++)
                    want.push(fits ? heap[offset + (rows + (flip ? h - 1 - y : y)) * stride + pixels + x] : 0);
                const got = want.map((_, i) => out[i * 4]);
                if (error !== (fits ? 0 : g.INVALID_OPERATION) || '' + got !== '' + want) wrong.push([upload, name, error, got, want].join(' / '));
            });
            red('start', 0, 4, 4, true);
            red('middle', 101, 4, 4, true);
            red('ends with the array', 200 - 16, 4, 4, true);
            red('one byte too far', 200 - 15, 4, 4, false);
            // Rows of 3 bytes padded to 4: the last one needs no padding.
            red('padded rows end with the array', 200 - 11, 3, 3, true);
            red('padded rows one byte too far', 200 - 10, 3, 3, false);
            red('flipped', 200 - 11, 3, 3, true, [4, 0, 0, 0], true);
            // Rows of 7 in the array, one row and two pixels skipped: 8 + 2 * 8 + 2 + 3 bytes.
            red('row length and skips', 200 - 29, 3, 3, true, [4, 7, 1, 2]);
            red('row length one byte too far', 200 - 28, 3, 3, false, [4, 7, 1, 2]);
            settings.forEach((key, i) => g.pixelStorei(g[key], [1, 0, 0, 0][i]));
            g.pixelStorei(g.UNPACK_FLIP_Y_WEBGL, false);
            // Two layers of two rows with 3 bytes, padded to `align`. The last row needs no padding.
            const layers = (array, align = 4) => {
                g.pixelStorei(g.UNPACK_ALIGNMENT, align);
                g.texImage3D(g.TEXTURE_3D, 0, g.R8, 3, 2, 2, 0, g.RED, g.UNSIGNED_BYTE, array);
            };
            for (const [offset, fits] of [[0, true], [101, true], [200 - 15, true], [200 - 14, false]]) {
                const volume = g.createTexture(), got = [], want = [];
                g.bindTexture(g.TEXTURE_3D, volume);
                layers(null);
                layers(heap.subarray(offset));
                const error = g.getError();
                g.bindFramebuffer(g.FRAMEBUFFER, g.createFramebuffer());
                for (let row = 0; row < 4; row++) {
                    g.framebufferTextureLayer(g.FRAMEBUFFER, g.COLOR_ATTACHMENT0, volume, 0, row >> 1);
                    const out = new Uint8Array(12);
                    g.readPixels(0, row & 1, 3, 1, g.RGBA, g.UNSIGNED_BYTE, out);
                    for (let x = 0; x < 3; x++) got.push(out[x * 4]), want.push(fits ? heap[offset + row * 4 + x] : 0);
                }
                if (error !== (fits ? 0 : g.INVALID_OPERATION) || '' + got !== '' + want) wrong.push(['texImage3D ' + offset, error, got, want].join(' / '));
            }
            // 4 GiB, which a count in 32 bits takes for nothing. Without data there would be that
            // many zeros to make, so it is refused. No depth is no error and no data.
            const float = (...data) => g.texImage2D(g.TEXTURE_2D, 0, g.RGBA32F, 16384, 16384, 0, g.RGBA, g.FLOAT, ...data);
            const deep = data => g.texImage3D(g.TEXTURE_3D, 0, g.R8, 2048, 2048, 1024, 0, g.RED, g.UNSIGNED_BYTE, data);
            const flat = data => g.texImage3D(g.TEXTURE_3D, 0, g.R8, 3, 2, 0, 0, g.RED, g.UNSIGNED_BYTE, data);
            for (const [name, call, error] of [
                ['texImage2D without data', () => float(null), g.OUT_OF_MEMORY],
                ['texImage2D', () => float(new Float32Array(4)), g.INVALID_OPERATION],
                ['texImage2D with an offset', () => float(new Float32Array(4), 1), g.INVALID_OPERATION],
                ['texImage3D without data', () => deep(null), g.OUT_OF_MEMORY],
                ['texImage3D', () => deep(heap), g.INVALID_OPERATION],
                ['texImage3D of no depth without data', () => flat(null), 0],
                ['texImage3D of no depth', () => flat(heap), 0],
            ]) {
                g.bindTexture(g.TEXTURE_2D, g.createTexture());
                call();
                const got = g.getError();
                if (got !== error) wrong.push(['size of ' + name, got, error].join(' / '));
            }
            g.pixelStorei(g.UNPACK_ALIGNMENT, 1);
            // The offset counts elements: two bytes each here.
            for (const [offset, fits] of [[0, true], [40, true], [96, true], [97, false], [4294967295, false]]) {
                texture(g.RGB565, 2, 2);
                g.texSubImage2D(g.TEXTURE_2D, 0, 0, 0, 2, 2, g.RGB, g.UNSIGNED_SHORT_5_6_5, heap16, offset);
                const error = g.getError(), out = read(2, 2);
                const got = [0, 1, 2, 3].map(i => out[i * 4 + 2] >> 3), want = [0, 1, 2, 3].map(i => fits ? heap16[offset + i] & 31 : 0);
                if (error !== (fits ? 0 : g.INVALID_OPERATION) || '' + got !== '' + want) wrong.push(['16 bit ' + offset, error, got, want].join(' / '));
            }
            // RGB9_E5 packs three components and their exponent into four bytes. It cannot be read
            // back, so a shader draws it. The red of element i is i / 256, which the shader scales.
            const packed = new Uint32Array(40).map((_, i) => 16 * 2 ** 27 + i), program = g.createProgram();
            for (const [type, source] of [
                [g.VERTEX_SHADER, 'void main() { gl_Position = vec4(ivec2(gl_VertexID & 1, gl_VertexID >> 1) * 4 - 1, 0, 1); }'],
                [g.FRAGMENT_SHADER, 'precision highp float; uniform highp sampler2D t; out vec4 c; void main() { c = texelFetch(t, ivec2(gl_FragCoord), 0) * 256. / 255.; }'],
            ]) {
                const shader = g.createShader(type);
                g.shaderSource(shader, '#version 300 es\n' + source);
                g.compileShader(shader);
                g.attachShader(program, shader);
            }
            g.linkProgram(program);
            for (const [offset, fits, flip] of [[0, true, false], [24, true, false], [24, true, true], [25, false, false]]) {
                texture(g.RGB9_E5, 4, 4);
                const source = g.getParameter(g.TEXTURE_BINDING_2D);
                g.pixelStorei(g.UNPACK_FLIP_Y_WEBGL, flip);
                g.texSubImage2D(g.TEXTURE_2D, 0, 0, 0, 4, 4, g.RGB, g.UNSIGNED_INT_5_9_9_9_REV, packed, offset);
                const error = g.getError();
                texture(g.RGBA8, 4, 4);
                read(4, 4);
                g.bindTexture(g.TEXTURE_2D, source);
                g.viewport(0, 0, 4, 4);
                g.useProgram(program);
                g.drawArrays(g.TRIANGLES, 0, 3);
                const out = new Uint8Array(64);
                g.readPixels(0, 0, 4, 4, g.RGBA, g.UNSIGNED_BYTE, out);
                const got = [...packed.slice(0, 16)].map((_, i) => out[i * 4]);
                const want = got.map((_, i) => fits ? offset + (flip ? i ^ 12 : i) : 0);
                if (error !== (fits ? 0 : g.INVALID_OPERATION) || '' + got !== '' + want) wrong.push(['RGB9_E5 ' + offset, flip, error, got, want].join(' / '));
            }
            g.pixelStorei(g.UNPACK_FLIP_Y_WEBGL, false);
            texture(g.RGBA8, 1, 1);
            const view = new DataView(new ArrayBuffer(4));
            g.texSubImage2D(g.TEXTURE_2D, 0, 0, 0, 1, 1, g.RGBA, g.UNSIGNED_BYTE, view, 0);
            if (g.getError() !== g.INVALID_OPERATION) wrong.push('texSubImage2D takes a DataView');
            g.bindTexture(g.TEXTURE_2D, g.createTexture());
            g.texImage2D(g.TEXTURE_2D, 0, g.RGBA, 1, 1, 0, g.RGBA, g.UNSIGNED_BYTE, view, 0);
            if (g.getError() !== g.INVALID_OPERATION) wrong.push('texImage2D takes a DataView');
            // The lowest of five runs counts, so that a busy machine does not fail it.
            const large = new Uint8Array(64 << 20), time = upload => Math.min(...[1, 2, 3, 4, 5].map(() => {
                const start = performance.now();
                for (let i = 0; i < 10; i++) {
                    upload();
                    g.finish();
                }
                return performance.now() - start;
            }));
            uploads['texImage3D'] = (w, h, array, offset) => layers(array.subarray(offset), 1);
            while (g.getError());
            for (const name in uploads) {
                g.bindTexture(g.TEXTURE_2D, g.createTexture());
                g.texImage2D(g.TEXTURE_2D, 0, g.R8, 4, 4, 0, g.RED, g.UNSIGNED_BYTE, null);
                const [before, all] = [large.length - 16, 0].map(offset => time(() => uploads[name](4, 4, large, offset)));
                if (all > 10 * before + 5) wrong.push(`${name}: 64 MB behind the upload take ${all} ms, none ${before} ms`);
                if (g.getError()) wrong.push(`${name}: the upload that is timed fails`);
            }
            window.first = wrong.join('; ') || 'right';
            </script>",
        );
        assert_eq!(first_read(page), r#"Ok(String("right"))"#);
    }

    fn a_slowed_page_ticks_less_until_input(page: &mut Headless) {
        page.open(
            "<!doctype html><style>@keyframes turn { to { transform: rotate(360deg); } }\
            #box { width: 80px; height: 80px; background: #1f6f3a; animation: turn 3s linear infinite; }\
            </style><div id=box></div><script>window.ticks = 0;\
            (function tick() { window.ticks++; requestAnimationFrame(tick); })();</script>",
        );
        assert!(page.spin(|page| {
            page.shown_pixel(40, 40)
                .is_some_and(|color| color[1] == 111)
        }));
        // The pointer stays on the page: Servo then looks at the cursor with every frame,
        // and each look made the script thread start a frame of its own (servo-script patch).
        let point = servo::WebViewPoint::Device(euclid::Point2D::new(200.0, 200.0));
        let moved = InputEvent::MouseMove(servo::MouseMoveEvent::new(point));
        page.engine.input(page.tab, moved.clone());
        page.engine.set_slow_frames(page.tab, true);
        let used = ticks_per_second(page);

        let input = std::time::Instant::now();
        page.spin(|_| input.elapsed() > INPUT_FULL_RATE);
        page.engine.set_slow_frames(page.tab, true);
        let slowed = ticks_per_second(page);
        assert!((1..=15).contains(&slowed), "{slowed} ticks while slowed");
        assert!(
            clearly_more(used, slowed),
            "slowed within a moment of input: {used} ticks and {slowed}"
        );

        page.engine.input(page.tab, moved);
        let used = ticks_per_second(page);
        assert!(
            clearly_more(used, slowed),
            "{used} ticks after input and {slowed} while slowed"
        );

        page.engine.close(page.tab);
    }

    fn an_animation_shorter_than_a_frame_keeps_moving(page: &mut Headless) {
        page.open(
            "<!doctype html><style>@keyframes grow { from { width: 0; } to { width: 100px; } }\
            #box { height: 80px; background: #1f6f3a; animation: grow 5ms linear infinite; }\
            </style><div id=box></div>",
        );
        // One iteration a frame, it fell behind for good and stood at its full width, as
        // one under 100ms would in a slowed page (stylo patch).
        let mut widths = std::collections::BTreeSet::new();
        let moves = (0..500).any(|_| {
            let width = page.evaluate("getComputedStyle(document.getElementById('box')).width");
            // An answer before the box is there is an error.
            if width.contains("px") {
                widths.insert(width);
            }
            widths.len() > 3
        });
        assert!(moves, "the box stood still: {widths:?}");
        page.engine.close(page.tab);
    }

    fn a_tab_that_is_not_painted_keeps_its_page_and_paints_again(page: &mut Headless) {
        const PURPLE: [u8; 4] = [61, 47, 92, 255];
        const VIEWPORT: &str = "innerWidth + 'x' + innerHeight";
        page.open(
            "<!doctype html><body style='margin:0'>\
            <div style='width:100vw;height:100vh;background:#3d2f5c'></div>",
        );
        let painted = |page: &Headless| page.shown_pixel(390, 290) == Some(PURPLE);
        assert!(page.spin(painted), "the box was never shown");

        let parked = |page: &Headless| page.engine.page(page.tab).unwrap().context.parked();
        page.engine.set_painting(page.tab, false);
        assert!(parked(page), "the surfaces were not given back");
        // Nothing to read: the surfaces went back, and reading would make them again.
        assert!(page.engine.frame(page.tab).is_none());
        assert!(page.engine.frame_bgra(page.tab).is_none());
        #[cfg(target_os = "macos")]
        assert!(page.engine.frame_surface(page.tab).is_none());
        // The page is alive and as large as it was: only the surfaces shrank.
        assert_eq!(page.evaluate(VIEWPORT), r#"Ok(String("400x300"))"#);

        // The window is resized while the tab is behind another.
        page.engine.resize(page.tab, PhysicalSize::new(500, 200));
        assert_eq!(
            page.engine.size(page.tab),
            Some(PhysicalSize::new(500, 200))
        );
        answers(page, VIEWPORT, "500x200").unwrap();

        assert!(
            parked(page),
            "a resize made surfaces for a tab nobody looks at"
        );

        page.shown = None;
        page.engine.set_painting(page.tab, true);
        assert!(!parked(page));
        let painted_again = |page: &Headless| {
            page.shown.as_ref().is_some_and(|image| {
                image.dimensions() == (500, 200) && image.get_pixel(490, 190).0 == PURPLE
            })
        };
        assert!(
            page.spin(painted_again),
            "no frame of the new size after painting again: {:?}",
            page.shown.as_ref().map(|image| image.dimensions())
        );
    }

    #[test]
    fn web_features_are_enabled() {
        let mut p = servo::Preferences::default();
        enable_web_features(&mut p);
        assert!(p.dom_fontface_enabled);
        assert!(p.dom_indexeddb_enabled);
        assert!(p.dom_webgl2_enabled);
        assert!(p.dom_visual_viewport_enabled);
        assert!(p.dom_intersection_observer_enabled);
        assert!(p.dom_adoptedstylesheet_enabled);
        assert!(p.layout_css_font_variations_enabled);
        assert!(p.dom_storage_manager_api_enabled);
        assert!(p.dom_cookiestore_enabled);
        assert!(p.dom_web_animations_enabled);
        assert!(p.dom_offscreen_canvas_enabled);
        assert!(p.dom_async_clipboard_enabled);
        assert!(p.dom_exec_command_enabled);
        assert!(p.dom_notification_enabled);
        assert!(p.layout_css_container_queries_enabled);
        assert!(p.layout_css_columns_enabled);
        assert!(p.layout_css_aspect_ratio_enabled);
    }

    #[test]
    fn debugging_server_starts_only_on_request() {
        assert!(!debugging_server_wanted(None));
        assert!(!debugging_server_wanted(Some("")));
        assert!(!debugging_server_wanted(Some("0")));
        assert!(debugging_server_wanted(Some("1")));
    }

    #[test]
    fn profile_ua_and_platform_token_match() {
        // 테이블이 존재하는 이유가 이 정합성이다: UA 문자열 안의 플랫폼 토큰이
        // platform 필드(실제 크롬이 같은 UA에서 내는 navigator.platform)와 어긋나면
        // 지문 불일치가 탐지의 단서가 된다.
        for profile in USER_AGENT_PROFILES {
            let expected = match profile.platform {
                "Win32" => "Windows NT 10.0; Win64",
                "MacIntel" => "Macintosh; Intel Mac OS X",
                other => panic!("unknown platform token: {other}"),
            };
            assert!(
                profile.user_agent.contains(expected),
                "{} does not match its platform {}",
                profile.user_agent,
                profile.platform
            );
        }
    }

    #[test]
    fn profile_chrome_version_and_skin_are_consistent() {
        // Chrome 버전 토큰은 하나뿐이어야 하고 Safari 토큰은 항상 마지막에 온다:
        // 실제 크롬 UA의 고정 형태다.
        for profile in USER_AGENT_PROFILES {
            let chrome = profile.user_agent.matches("Chrome/").count();
            assert_eq!(chrome, 1, "{}", profile.user_agent);
            assert!(
                profile.user_agent.ends_with("Safari/537.36"),
                "{}",
                profile.user_agent
            );
        }
    }
}
