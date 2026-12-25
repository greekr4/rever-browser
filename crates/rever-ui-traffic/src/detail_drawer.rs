//! The request the traffic list has open. The host shows it as a tab in the chat
//! column; this view only follows the shared [`TrafficState`] and passes on what the
//! detail asks for. The host closes it on Escape while it is on screen.
//!
//! A new request id builds a new detail view, and the tab the user picked carries over
//! to it (the Electron drawer went back to the overview every time). So does the answer to
//! the open request, when it was opened before that came.

use std::sync::{Arc, Mutex, PoisonError};

use gpui::{Context, Empty, Entity, EventEmitter, Subscription, Window, prelude::*};
use rever_core::traffic::{StoredRequest, TrafficStore};
use rever_ui_kit::i18n::Lang;
use rever_ui_kit::theme::ThemeMode;

use crate::store::TrafficState;
use crate::traffic_detail_drawer::{Tab, TrafficDetailDrawer, TrafficDetailDrawerEvent};

/// What the drawer asks of its host.
#[derive(Clone, Debug, PartialEq)]
pub enum DetailDrawerEvent {
    /// Put this text in the chat composer ("Send to chat").
    PushDraft(String),
    /// Load this request (by id) into the repeater ("Send to repeater").
    SendToRepeater(String),
    /// Copy this request (by id) as a curl line ("Copy as cURL").
    CopyCurl(String),
    /// Copy the address of this request (by id) ("Copy URL").
    CopyUrl(String),
    /// Another request was opened: bring the detail to the front.
    Opened,
}

struct Shown {
    request_id: String,
    view: Entity<TrafficDetailDrawer>,
}

pub struct DetailDrawer {
    store: Arc<Mutex<TrafficStore>>,
    state: Entity<TrafficState>,
    shown: Option<Shown>,
    /// The tab the user picked last, kept while nothing is open.
    last_tab: Tab,
    lang: Lang,
    theme_mode: ThemeMode,
    _subscription: Subscription,
}

impl EventEmitter<DetailDrawerEvent> for DetailDrawer {}

impl DetailDrawer {
    pub fn new(
        store: Arc<Mutex<TrafficStore>>,
        state: Entity<TrafficState>,
        lang: Lang,
        theme_mode: ThemeMode,
        cx: &mut Context<Self>,
    ) -> Self {
        let subscription = cx.observe(&state, |this, _, cx| this.follow_state(true, cx));
        let mut drawer = Self {
            store,
            state,
            shown: None,
            last_tab: Tab::Overview,
            lang,
            theme_mode,
            _subscription: subscription,
        };
        // A drawer rebuilt for a new language or theme does not ask to come forward.
        drawer.follow_state(false, cx);
        drawer
    }

    /// The open request's view, if any.
    pub fn content(&self) -> Option<&Entity<TrafficDetailDrawer>> {
        self.shown.as_ref().map(|shown| &shown.view)
    }

    /// Tell how the copy of `request_id` went, if that request is still the open one.
    pub fn show_note(
        &mut self,
        request_id: &str,
        note: Result<String, String>,
        cx: &mut Context<Self>,
    ) {
        if let Some(shown) = self.shown.as_ref().filter(|s| s.request_id == request_id) {
            shown.view.update(cx, |view, cx| view.show_note(note, cx));
        }
    }

    pub fn close(&mut self, cx: &mut Context<Self>) {
        if self.state.read(cx).detail_id.is_some() {
            self.state.update(cx, |state, cx| {
                state.close_detail();
                cx.notify();
            });
        }
    }

    /// Whether the request `shown` was opened on its way and got its answer since.
    fn answered_since(&self, shown: &Shown, cx: &Context<Self>) -> bool {
        let answer = |row: &StoredRequest| (row.status, row.completed_at);
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        let now = store.get(&shown.request_id).map(answer);
        // A row that left the store stays as it was shown.
        now.is_some() && now != shown.view.read(cx).request().map(answer)
    }

    /// Show what the shared state says is open.
    fn follow_state(&mut self, announce: bool, cx: &mut Context<Self>) {
        let Some(request_id) = self.state.read(cx).detail_id.clone() else {
            if let Some(shown) = self.shown.take() {
                self.last_tab = shown.view.read(cx).wanted_tab();
                cx.notify();
            }
            return;
        };
        let same = self.shown.as_ref().filter(|s| s.request_id == request_id);
        if same.is_some_and(|shown| !self.answered_since(shown, cx)) {
            return;
        }
        // The open request got its answer: that asks for no attention.
        let announce = announce && same.is_none();
        let tab = self
            .shown
            .as_ref()
            .map_or(self.last_tab, |shown| shown.view.read(cx).wanted_tab());
        let (lang, theme_mode) = (self.lang, self.theme_mode);
        let view = cx.new(|_| TrafficDetailDrawer::new(&self.store, &request_id, lang, theme_mode));
        view.update(cx, |view, cx| view.keep_tab(tab, cx));
        cx.subscribe(
            &view,
            |this, _, event: &TrafficDetailDrawerEvent, cx| match event {
                TrafficDetailDrawerEvent::PushDraft(text) => {
                    cx.emit(DetailDrawerEvent::PushDraft(text.clone()))
                }
                TrafficDetailDrawerEvent::SendToRepeater(id) => {
                    cx.emit(DetailDrawerEvent::SendToRepeater(id.clone()))
                }
                TrafficDetailDrawerEvent::CopyCurl(id) => {
                    cx.emit(DetailDrawerEvent::CopyCurl(id.clone()))
                }
                TrafficDetailDrawerEvent::CopyUrl(id) => {
                    cx.emit(DetailDrawerEvent::CopyUrl(id.clone()))
                }
                TrafficDetailDrawerEvent::Close => this.close(cx),
            },
        )
        .detach();
        self.shown = Some(Shown { request_id, view });
        if announce {
            cx.emit(DetailDrawerEvent::Opened);
        }
        cx.notify();
    }
}

impl Render for DetailDrawer {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        match &self.shown {
            Some(shown) => shown.view.clone().into_any_element(),
            None => Empty.into_any_element(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui::{Modifiers, TestAppContext, VisualTestContext};
    use rever_core::traffic::RequestPatch;
    use std::cell::RefCell;
    use std::rc::Rc;

    struct Opened<'a> {
        drawer: Entity<DetailDrawer>,
        state: Entity<TrafficState>,
        events: Rc<RefCell<Vec<DetailDrawerEvent>>>,
        cx: &'a mut VisualTestContext,
    }

    /// The drawer alone in a window over a store holding requests `r1`, `r2` and
    /// `r3`; only `r3` has no body. With `detail` the drawer is made already open.
    fn open<'a>(detail: Option<&str>, cx: &'a mut TestAppContext) -> Opened<'a> {
        let mut store = TrafficStore::default();
        for id in ["r1", "r2", "r3"] {
            store.upsert(
                RequestPatch {
                    request_id: id.into(),
                    url: Some(format!("https://api.test/{id}")),
                    method: Some("GET".into()),
                    resource_type: Some("XHR".into()),
                    status: Some(200),
                    response_body: (id != "r3").then(|| r#"{"ok":true}"#.to_owned()),
                    ..RequestPatch::default()
                },
                1_000,
            );
        }
        let store = Arc::new(Mutex::new(store));
        let state = cx.new(|_| TrafficState {
            detail_id: detail.map(str::to_owned),
            ..TrafficState::default()
        });
        let (drawer, cx) = cx.add_window_view({
            let state = state.clone();
            move |_, cx| DetailDrawer::new(store, state, Lang::En, ThemeMode::Light, cx)
        });
        let events = Rc::new(RefCell::new(Vec::new()));
        cx.update(|_, cx| {
            let events = events.clone();
            cx.subscribe(&drawer, move |_, event: &DetailDrawerEvent, _| {
                events.borrow_mut().push(event.clone())
            })
            .detach();
        });
        Opened {
            drawer,
            state,
            events,
            cx,
        }
    }

    impl Opened<'_> {
        fn click(&mut self, selector: &'static str) {
            let at = self
                .cx
                .debug_bounds(selector)
                .unwrap_or_else(|| panic!("{selector} is not on screen"))
                .center();
            self.cx.simulate_click(at, Modifiers::none());
        }

        fn show(&mut self, id: &str) {
            self.state.update(self.cx, |state, cx| {
                state.open_detail(id);
                cx.notify();
            });
            self.cx.run_until_parked();
        }

        fn detail(&mut self) -> Option<String> {
            self.state
                .read_with(self.cx, |state, _| state.detail_id.clone())
        }

        fn shown(&mut self) -> Option<String> {
            self.drawer.read_with(self.cx, |drawer, _| {
                drawer.shown.as_ref().map(|shown| shown.request_id.clone())
            })
        }

        fn tab(&mut self) -> Option<Tab> {
            self.drawer.read_with(self.cx, |drawer, cx| {
                drawer.content().map(|content| content.read(cx).tab())
            })
        }

        fn opened(&mut self) -> usize {
            self.events
                .borrow()
                .iter()
                .filter(|event| **event == DetailDrawerEvent::Opened)
                .count()
        }
    }

    #[gpui::test]
    fn draws_nothing_until_a_request_opens(cx: &mut TestAppContext) {
        let mut t = open(None, cx);
        assert_eq!(t.shown(), None);
        assert!(t.cx.debug_bounds("detail-close").is_none());
        t.show("r1");
        assert_eq!(t.shown(), Some("r1".into()));
        assert_eq!(t.tab(), Some(Tab::Overview));
    }

    #[gpui::test]
    fn opening_another_request_asks_to_come_forward(cx: &mut TestAppContext) {
        let mut t = open(None, cx);
        t.show("r1");
        assert_eq!(t.opened(), 1);
        t.show("r1");
        assert_eq!(t.opened(), 1);
        t.show("r2");
        assert_eq!(t.opened(), 2);
    }

    #[gpui::test]
    fn the_answer_to_the_open_request_shows_when_it_comes(cx: &mut TestAppContext) {
        let mut t = open(None, cx);
        let store = t.drawer.read_with(t.cx, |drawer, _| drawer.store.clone());
        let patch = |id: &str| RequestPatch {
            request_id: id.into(),
            ..RequestPatch::default()
        };
        let sent = RequestPatch {
            url: Some("https://api.test/slow".into()),
            method: Some("POST".into()),
            request_post_data: Some("a=1".into()),
            ..patch("slow")
        };
        store.lock().unwrap().upsert(sent, 1_000);
        t.show("slow");
        t.click("headers");
        let status = |t: &mut Opened| {
            t.drawer.read_with(t.cx, |drawer, cx| {
                let view = drawer.content().unwrap().read(cx);
                view.request().unwrap().status
            })
        };
        assert_eq!(status(&mut t), None);
        // Another row changes the list: the open detail is left alone.
        let before = t
            .drawer
            .read_with(t.cx, |drawer, _| drawer.content().cloned());
        store.lock().unwrap().upsert(patch("r1"), 1_001);
        t.show("slow");
        let after = t
            .drawer
            .read_with(t.cx, |drawer, _| drawer.content().cloned());
        assert_eq!(before, after);
        let answer = RequestPatch {
            status: Some(201),
            completed_at: Some(2_000),
            response_body: Some("{}".into()),
            ..patch("slow")
        };
        store.lock().unwrap().upsert(answer, 2_000);
        // The list has changed, and with it the state the drawer follows.
        t.show("slow");
        assert_eq!(status(&mut t), Some(201));
        assert_eq!((t.tab(), t.opened()), (Some(Tab::Headers), 1));
        // A row that leaves the store stays on screen as it was.
        store.lock().unwrap().clear();
        t.show("slow");
        assert_eq!(status(&mut t), Some(201));
    }

    #[gpui::test]
    fn a_drawer_made_open_does_not_ask_to_come_forward(cx: &mut TestAppContext) {
        let mut t = open(Some("r1"), cx);
        assert_eq!(t.shown(), Some("r1".into()));
        assert_eq!(t.opened(), 0);
    }

    #[gpui::test]
    fn the_close_button_closes_the_detail(cx: &mut TestAppContext) {
        let mut t = open(Some("r1"), cx);
        t.click("detail-close");
        t.cx.run_until_parked();
        assert_eq!(t.detail(), None);
        assert_eq!(t.shown(), None);
    }

    #[gpui::test]
    fn the_picked_tab_follows_to_the_next_request(cx: &mut TestAppContext) {
        let mut t = open(Some("r1"), cx);
        t.click("headers");
        t.show("r2");
        assert_eq!(t.shown(), Some("r2".into()));
        assert_eq!(t.tab(), Some(Tab::Headers));
        // Showing the same request again keeps the view and its tab.
        t.show("r2");
        assert_eq!(t.tab(), Some(Tab::Headers));
    }

    #[gpui::test]
    fn the_body_tab_waits_out_a_request_without_a_body(cx: &mut TestAppContext) {
        let mut t = open(Some("r1"), cx);
        t.click("body");
        t.show("r2");
        assert_eq!(t.tab(), Some(Tab::Body));
        // The kept tab shows r2's body, not dashes.
        assert!(t.cx.debug_bounds("json-pretty").is_some());
        // r3 has nothing for the body tab: its overview shows instead.
        t.show("r3");
        assert_eq!(t.tab(), Some(Tab::Overview));
        // The next request with a body is back on the body tab.
        t.show("r1");
        assert_eq!(t.tab(), Some(Tab::Body));
    }

    #[gpui::test]
    fn the_picked_tab_survives_a_close(cx: &mut TestAppContext) {
        let mut t = open(Some("r1"), cx);
        t.click("body");
        t.click("detail-close");
        t.cx.run_until_parked();
        t.show("r2");
        assert_eq!(t.tab(), Some(Tab::Body));
    }

    #[gpui::test]
    fn send_to_chat_passes_the_draft_up(cx: &mut TestAppContext) {
        let mut t = open(Some("r1"), cx);
        t.click("detail-send");
        assert_eq!(
            *t.events.borrow(),
            [DetailDrawerEvent::PushDraft(
                "Analyze this request: GET https://api.test/r1 (id: r1, status: 200)\n\nQuestion: "
                    .into()
            )]
        );
    }

    #[gpui::test]
    fn copy_buttons_pass_the_request_id_up_and_the_note_finds_its_request(cx: &mut TestAppContext) {
        let mut t = open(Some("r1"), cx);
        t.click("detail-copy-curl");
        t.click("detail-copy-url");
        assert_eq!(
            *t.events.borrow(),
            [
                DetailDrawerEvent::CopyCurl("r1".into()),
                DetailDrawerEvent::CopyUrl("r1".into()),
            ]
        );
        // The answer of r1's copy comes when r2 is open already.
        t.show("r2");
        let note = |id: &'static str, t: &mut Opened| {
            t.drawer.update(t.cx, |drawer, cx| {
                drawer.show_note(id, Ok("copied".into()), cx)
            });
            t.cx.run_until_parked();
            t.cx.debug_bounds("detail-note").is_some()
        };
        assert!(!note("r1", &mut t));
        assert!(note("r2", &mut t));
    }
}
