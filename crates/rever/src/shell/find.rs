//! Find in page (Cmd+F): the bar over the page and the script that searches for it.

use std::cell::{Cell, RefCell};
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::rc::Rc;
use std::time::{Duration, Instant};

use futures::channel::oneshot;
use gpui::{App, Context, Entity, FocusHandle, Focusable, WeakEntity, Window, prelude::*};
use rever_ui_chrome::find_in_page::{COUNT_LIMIT, FindBar, FindHost, FindOptions, FindResult};
use rever_ui_chrome::ui::Look;
use rever_ui_menus::ui::LookFn;
use serde_json::json;
use servo::JSValue;

use super::Browser;
use crate::app::{Tab, TabKind};
use crate::engine::TabId;

/// Marks a match with the page's selection. Its arguments are the ones of
/// [`Search::script`] and it answers `[number, total, place]`, or `true` when the page is
/// too large for one piece.
const FIND: &str = include_str!("find.js");

/// Runs the next piece of [`FIND`] and answers as it does. `null` when the page was loaded
/// anew since: nothing waits there. `rest` is the name the search has in the page.
fn go_on(rest: &str) -> String {
    format!(
        "(() => {{ const next = document[Symbol.for('{rest}')]; return next ? next() : null; }})()"
    )
}

/// The name of what waits in the page between two pieces. No page can know it before.
fn new_rest() -> String {
    format!("{:016x}", RandomState::new().build_hasher().finish())
}

/// How long a search may hold the page at a time, in milliseconds.
const PIECE: u32 = 40;

/// A search ends without a count after so many pieces or so much time: a page can answer
/// for ever that there is more.
const PIECES: u32 = 500;
const LONGEST: Duration = Duration::from_secs(30);

/// One search with [`FIND`].
#[derive(Clone, Debug, PartialEq)]
struct Search {
    query: String,
    /// How many matches to go on, back when negative. 0 searches for a new text and
    /// `None` ends the search.
    step: Option<i32>,
    /// Where the search stands, from the answer before.
    place: Option<f64>,
}

impl Search {
    /// The text goes in as a JSON string, so nothing in it is code. `covered` is the
    /// height of the page, in its own pixels, that is hidden at its lower edge, and
    /// `piece` the time after which the search stops for the page and waits as `rest`.
    fn script(&self, covered: f32, piece: u32, rest: &str) -> String {
        let Self { query, step, place } = self;
        let query = json!(query);
        let (step, place) = (json!(step), json!(place));
        format!("({FIND})({query}, {step}, {place}, {COUNT_LIMIT}, {covered}, {piece}, '{rest}')")
    }
}

/// The page's answer to [`FIND`] and [`go_on`].
#[derive(Clone, Copy, Debug, PartialEq)]
enum Answer {
    /// The count, and where the search stands.
    Found(FindResult, f64),
    /// The search has more pieces to go.
    Paused,
    /// Another page is in the tab since the last piece.
    Lost,
}

/// `None` for anything the script does not say.
fn parse(answer: &JSValue) -> Option<Answer> {
    let items = match answer {
        JSValue::Array(items) => items,
        JSValue::Boolean(true) => return Some(Answer::Paused),
        JSValue::Null => return Some(Answer::Lost),
        _ => return None,
    };
    let [
        JSValue::Number(active),
        JSValue::Number(total),
        JSValue::Number(place),
    ] = items.as_slice()
    else {
        return None;
    };
    let result = FindResult {
        active: *active as u32,
        total: *total as u32,
    };
    Some(Answer::Found(result, *place))
}

type Answered = Box<dyn FnOnce(Result<JSValue, String>)>;

/// Runs a search in a tab's page, or without one the next piece of the last search. The
/// name is the one of [`new_rest`].
type RunSearch = Rc<dyn Fn(TabId, String, Option<Search>, Answered, &mut App)>;

/// The search of the shown tab, from its first text to the end of the search.
struct Running {
    tab: TabId,
    /// The text and the steps sent last.
    query: String,
    step: i32,
    place: Option<f64>,
    /// The number of the run the page has not answered yet.
    run: Option<u64>,
    /// What was asked for meanwhile: the newest text and the steps since.
    waiting: Option<(String, i32)>,
    /// The count in the bar may be of an older text.
    old_count: bool,
    /// What waits in the page goes by this name ([`new_rest`]).
    rest: String,
    /// How often the page was asked for the last text or step, and since when.
    pieces: u32,
    since: Instant,
}

/// What the bar asks of the pages.
#[derive(Clone)]
struct PageFind {
    run: RunSearch,
    bar: WeakEntity<FindBar>,
    /// Without one the selection of the page is the user's.
    running: Rc<RefCell<Option<Running>>>,
    /// The number of the last run of any search.
    runs: Rc<Cell<u64>>,
}

impl PageFind {
    fn send(&self, query: String, step: i32, cx: &mut App) {
        if let Some(now) = self.running.borrow_mut().as_mut() {
            (now.query, now.step) = (query, step);
            (now.pieces, now.since) = (0, Instant::now());
        }
        self.search(cx);
    }

    /// Search the page from its start.
    fn search(&self, cx: &mut App) {
        let search = self.running.borrow().as_ref().map(|now| Search {
            query: now.query.clone(),
            step: Some(now.step),
            place: now.place,
        });
        if search.is_some() {
            self.ask(search, cx);
        }
    }

    /// Run `search`, or the next piece of the one that is under way.
    fn ask(&self, search: Option<Search>, cx: &mut App) {
        let run = self.runs.get() + 1;
        let (tab, rest) = match self.running.borrow_mut().as_mut() {
            Some(now) => {
                now.run = Some(run);
                now.pieces += 1;
                (now.tab, now.rest.clone())
            }
            None => return,
        };
        self.runs.set(run);
        let (answer, answered) = oneshot::channel();
        let done = move |result: Result<JSValue, String>| {
            let _ = answer.send(result.ok().as_ref().and_then(parse));
        };
        (self.run)(tab, rest, search, Box::new(done), cx);
        let this = self.clone();
        cx.spawn(async move |cx| {
            let answer = answered.await.ok().flatten();
            cx.update(|cx| this.answered(run, answer, cx));
        })
        .detach();
    }

    /// `answer` is `None` when the page could not be searched.
    fn answered(&self, run: u64, answer: Option<Answer>, cx: &mut App) {
        let mut running = self.running.borrow_mut();
        // An older run was of a search that ended since.
        let Some(now) = running.as_mut().filter(|now| now.run == Some(run)) else {
            return;
        };
        now.run = None;
        // With a newer text in the bar the search ends here and its count is not shown.
        let newer = matches!(&now.waiting, Some((query, _)) if *query != now.query);
        let count = match answer {
            Some(Answer::Found(count, place)) => {
                now.place = Some(place);
                Some(count)
            }
            Some(Answer::Paused | Answer::Lost) => None,
            None => Some(FindResult {
                active: 0,
                total: 0,
            }),
        };
        let more = !newer && now.pieces < PIECES && now.since.elapsed() < LONGEST;
        let goes_on = more && answer == Some(Answer::Paused);
        let again = more && answer == Some(Answer::Lost);
        let next = if goes_on || again {
            None
        } else {
            now.waiting.take()
        };
        let old_count = std::mem::take(&mut now.old_count);
        let tab = now.tab;
        drop(running);
        let count = count.filter(|_| !newer);
        if count.is_some() || old_count {
            let _ = self.bar.update(cx, |bar, cx| {
                bar.found_in_page(&bar_id(tab), count, cx);
            });
        }
        if goes_on {
            self.ask(None, cx);
        } else if again {
            self.search(cx);
        } else if let Some((query, step)) = next {
            self.send(query, step, cx);
        }
    }
}

/// The id the bar knows a tab by.
fn bar_id(tab: TabId) -> String {
    tab.0.to_string()
}

impl FindHost for PageFind {
    /// The window names only tabs that have a page (see [`Browser::show_find_of`]).
    fn has_page(&self, _: &str, _: &App) -> bool {
        true
    }

    fn find_in_page(&self, id: &str, query: &str, options: Option<FindOptions>, cx: &mut App) {
        let Ok(tab) = id.parse().map(TabId) else {
            return;
        };
        let step = match options {
            Some(options) if options.find_next && options.forward => 1,
            Some(options) if options.find_next => -1,
            _ => 0,
        };
        let mut running = self.running.borrow_mut();
        let now = match running.take().filter(|now| now.tab == tab) {
            Some(now) => running.insert(now),
            None => running.insert(Running {
                tab,
                query: String::new(),
                step: 0,
                place: None,
                run: None,
                waiting: None,
                old_count: false,
                rest: new_rest(),
                pieces: 0,
                since: Instant::now(),
            }),
        };
        now.old_count |= step == 0;
        if now.run.is_some() {
            // A search walks through the whole page. Typing faster than that must not
            // line up one walk for each letter.
            let steps = now.waiting.take().map_or(0, |(_, steps)| steps);
            let steps = if step == 0 { 0 } else { steps + step };
            now.waiting = Some((query.to_owned(), steps));
            return;
        }
        drop(running);
        self.send(query.to_owned(), step, cx);
    }

    fn stop_find_in_page(&self, _: &str, cx: &mut App) {
        let Some(Running {
            tab, query, rest, ..
        }) = self.running.take()
        else {
            return;
        };
        let end = Search {
            query,
            step: None,
            place: None,
        };
        (self.run)(tab, rest, Some(end), Box::new(|_| {}), cx);
    }
}

fn find_bar(run: RunSearch, look: LookFn, cx: &mut App) -> Entity<FindBar> {
    let look = Rc::new(move |cx: &App| {
        let look = look(cx);
        Look {
            theme_mode: look.theme_mode,
            lang: look.lang,
        }
    });
    cx.new(|cx| {
        let host = PageFind {
            run,
            bar: cx.weak_entity(),
            running: Rc::default(),
            runs: Rc::default(),
        };
        FindBar::new(Rc::new(host), look, cx)
    })
}

/// A bar that closed while its field had the keyboard gives it to `next`. Whether it did.
fn return_focus(
    bar: &Entity<FindBar>,
    next: &FocusHandle,
    window: &mut Window,
    cx: &mut App,
) -> bool {
    let returned = !bar.read(cx).state().open && bar.focus_handle(cx).is_focused(window);
    if returned {
        window.focus(next, cx);
    }
    returned
}

/// Cmd+G and Cmd+Shift+G. They are the page's own keys while the bar is closed.
fn step(bar: &Entity<FindBar>, forward: bool, cx: &mut App) {
    if bar.read(cx).state().open {
        bar.update(cx, |bar, cx| bar.step(forward, cx));
    } else {
        cx.propagate();
    }
}

impl Browser {
    /// The bar of the window. `front` is the tab shown first.
    pub(crate) fn new_find_bar(
        front: &Tab,
        look: LookFn,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Entity<FindBar> {
        let this = cx.weak_entity();
        let run: RunSearch = Rc::new(
            move |tab: TabId,
                  rest: String,
                  search: Option<Search>,
                  answered: Answered,
                  cx: &mut App| {
                let this = this.clone();
                // A tab switch closes the bar in the middle of an update of the window.
                cx.defer(move |cx| {
                    let _ = this.update(cx, |this, _| {
                        // The bottom panel lies over the page unless it is docked.
                        let panel = if this.panel_docked {
                            0.0
                        } else {
                            this.panel_drawn
                        };
                        let covered = panel / this.engine.page_zoom(tab);
                        let script = match search {
                            Some(search) => search.script(covered, PIECE, &rest),
                            None => go_on(&rest),
                        };
                        this.engine.evaluate(tab, script, answered);
                    });
                });
            },
        );
        let bar = find_bar(run, look, cx);
        Self::show_find_of(&bar, front, cx);
        cx.observe_in(&bar, window, |this, bar, window, cx| {
            if return_focus(&bar, &this.page_focus, window, cx) {
                this.find_escaped = true;
            }
        })
        .detach();
        bar
    }

    /// `tab` is shown now: a search in the tab before it ends.
    pub(crate) fn show_find_of(bar: &Entity<FindBar>, tab: &Tab, cx: &mut App) {
        let id = (tab.kind == TabKind::Web).then(|| bar_id(tab.id));
        bar.update(cx, |bar, cx| bar.set_active_tab(id, cx));
    }

    /// Whether a page is on the screen for the bar to lie over.
    fn page_in_sight(&self) -> bool {
        let covered = self.spaces_open || (self.chat_expanded && !self.chat_collapsed);
        self.tabs[self.active].kind == TabKind::Web && !covered
    }

    pub(super) fn open_find(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.page_in_sight() {
            self.find.update(cx, |bar, cx| bar.open(window, cx));
        }
    }

    pub(super) fn step_find(&mut self, forward: bool, cx: &mut Context<Self>) {
        step(&self.find, forward, cx);
    }

    /// Right after a tab came to the front that the user did not pick: what is being typed
    /// into the bar that closed with it must not go on in that page, which is where the
    /// keyboard goes otherwise once this update of the window ends.
    pub(crate) fn hold_find_keys(&self, window: &mut Window, cx: &mut App) {
        return_focus(&self.find, &self.root_focus, window, cx);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::VecDeque;

    use gpui::{KeyDownEvent, TestAppContext, VisualTestContext, div};
    use rever_ui_kit::i18n::Lang;
    use rever_ui_kit::theme::ThemeMode;

    use super::*;
    use crate::engine::tests::{Headless, first_read};
    use crate::shell::shortcuts::{FindInPage, FindNext, FindPrevious, bind_keys};

    /// Stands in for the pages: keeps what was run in them and answers in order. Without
    /// an answer left a search waits in `held`.
    #[derive(Default)]
    struct Pages {
        ran: RefCell<Vec<(u32, Search)>>,
        /// The name of what waits, of each run.
        rests: RefCell<Vec<String>>,
        /// How many pieces were run after the first one of a search.
        went_on: Cell<u32>,
        answers: RefCell<VecDeque<[f64; 3]>>,
        held: RefCell<Vec<Answered>>,
    }

    impl Pages {
        /// The searches since the last look, as tab, text, step and place.
        fn searches(&self) -> Vec<(u32, String, Option<i32>, Option<f64>)> {
            let ran = self.ran.take().into_iter();
            ran.map(|(tab, search)| (tab, search.query, search.step, search.place))
                .collect()
        }

        /// Answer the search that has waited longest.
        fn answer(&self, said: Result<JSValue, String>, cx: &mut VisualTestContext) {
            let answered = self.held.borrow_mut().remove(0);
            answered(said);
            cx.run_until_parked();
        }
    }

    /// The page has more to search.
    const PAUSED: Result<JSValue, String> = Ok(JSValue::Boolean(true));

    fn search(
        query: &str,
        step: Option<i32>,
        place: Option<f64>,
    ) -> (u32, String, Option<i32>, Option<f64>) {
        (1, query.to_owned(), step, place)
    }

    fn answer(numbers: [f64; 3]) -> Result<JSValue, String> {
        Ok(JSValue::Array(numbers.map(JSValue::Number).to_vec()))
    }

    /// The window as far as the bar needs it: the page, the bar over it and the shortcuts.
    struct Shell {
        bar: Entity<FindBar>,
        root: FocusHandle,
        page: FocusHandle,
        /// The keys the page got.
        page_keys: Vec<String>,
    }

    impl Render for Shell {
        fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
            div()
                .size_full()
                .relative()
                .track_focus(&self.root)
                .on_action(cx.listener(|this, _: &FindInPage, window, cx| {
                    this.bar.update(cx, |bar, cx| bar.open(window, cx))
                }))
                .on_action(cx.listener(|this, _: &FindNext, _, cx| step(&this.bar, true, cx)))
                .on_action(cx.listener(|this, _: &FindPrevious, _, cx| step(&this.bar, false, cx)))
                .child(
                    div()
                        .size_full()
                        .track_focus(&self.page)
                        .on_key_down(cx.listener(|this, event: &KeyDownEvent, _, _| {
                            this.page_keys.push(event.keystroke.key.clone());
                        })),
                )
                .child(self.bar.clone())
        }
    }

    /// A window that shows tab 1 with the keyboard in the page.
    fn shell(cx: &mut TestAppContext) -> (Entity<Shell>, Rc<Pages>, &mut VisualTestContext) {
        cx.update(rever_ui_kit::text_input::bind_keys);
        cx.update(bind_keys);
        let pages = Rc::new(Pages::default());
        let run: RunSearch = Rc::new({
            let pages = pages.clone();
            move |tab: TabId, rest, search: Option<Search>, answered: Answered, _: &mut App| {
                pages.rests.borrow_mut().push(rest);
                match search {
                    None => pages.went_on.set(pages.went_on.get() + 1),
                    Some(search) => {
                        let ends = search.step.is_none();
                        pages.ran.borrow_mut().push((tab.0, search));
                        if ends {
                            return;
                        }
                    }
                }
                match pages.answers.borrow_mut().pop_front() {
                    Some(numbers) => answered(answer(numbers)),
                    None => pages.held.borrow_mut().push(answered),
                }
            }
        });
        let look: LookFn = Rc::new(|_| rever_ui_menus::ui::Look {
            theme_mode: ThemeMode::Light,
            lang: Lang::En,
        });
        let (shell, cx) = cx.add_window_view(|window, cx| {
            let bar = find_bar(run, look, cx);
            cx.observe_in(&bar, window, |this: &mut Shell, bar, window, cx| {
                return_focus(&bar, &this.page, window, cx);
            })
            .detach();
            let page = cx.focus_handle();
            window.focus(&page, cx);
            Shell {
                bar,
                root: cx.focus_handle(),
                page,
                page_keys: Vec::new(),
            }
        });
        show_tab(&shell, 1, cx);
        (shell, pages, cx)
    }

    fn show_tab(shell: &Entity<Shell>, tab: u32, cx: &mut VisualTestContext) {
        let bar = shell.read_with(cx, |shell, _| shell.bar.clone());
        bar.update(cx, |bar, cx| {
            bar.set_active_tab(Some(bar_id(TabId(tab))), cx)
        });
        cx.run_until_parked();
    }

    fn press(keys: &str, cx: &mut VisualTestContext) {
        cx.simulate_keystrokes(keys);
        cx.run_until_parked();
    }

    /// Whether the bar is open, and its count.
    fn shown(shell: &Entity<Shell>, cx: &mut VisualTestContext) -> (bool, String) {
        shell.read_with(cx, |shell, cx| {
            let state = shell.bar.read(cx).state();
            (state.open, state.count_label())
        })
    }

    fn page_has_keyboard(shell: &Entity<Shell>, cx: &mut VisualTestContext) -> bool {
        shell.update_in(cx, |shell, window, _| shell.page.is_focused(window))
    }

    #[gpui::test]
    fn cmd_f_searches_what_is_typed_and_cmd_g_goes_round(cx: &mut TestAppContext) {
        let (shell, pages, cx) = shell(cx);
        pages.answers.borrow_mut().extend([
            [1.0, 5.0, 0.0],
            [1.0, 2.0, 0.0],
            [2.0, 2.0, 70.0],
            [1.0, 2.0, 30.0],
            [2.0, 2.0, 70.0],
            [1.0, 1.0, 70.0],
        ]);
        press("secondary-f", cx);
        assert_eq!(shown(&shell, cx), (true, String::new()));
        press("a", cx);
        press("n", cx);
        assert_eq!(shown(&shell, cx), (true, "1/2".to_owned()));
        press("secondary-g", cx);
        assert_eq!(shown(&shell, cx), (true, "2/2".to_owned()));
        // Past the end the page answers with the first match again.
        press("enter", cx);
        assert_eq!(shown(&shell, cx), (true, "1/2".to_owned()));
        press("secondary-shift-g", cx);
        assert_eq!(shown(&shell, cx), (true, "2/2".to_owned()));
        // The text is selected when the bar is open already: typing replaces it.
        press("secondary-f", cx);
        press("b", cx);
        assert_eq!(
            pages.searches(),
            [
                search("a", Some(0), None),
                search("an", Some(0), Some(0.0)),
                search("an", Some(1), Some(0.0)),
                search("an", Some(1), Some(70.0)),
                search("an", Some(-1), Some(30.0)),
                search("b", Some(0), Some(70.0)),
            ]
        );
    }

    #[gpui::test]
    fn cmd_g_is_a_key_of_the_page_while_the_bar_is_closed(cx: &mut TestAppContext) {
        let (shell, pages, cx) = shell(cx);
        press("secondary-g", cx);
        press("secondary-shift-g", cx);
        assert_eq!(shown(&shell, cx), (false, String::new()));
        assert_eq!(pages.searches(), []);
        let keys = shell.read_with(cx, |shell, _| shell.page_keys.clone());
        assert_eq!(keys, ["g", "g"]);
    }

    #[gpui::test]
    fn escape_ends_the_search_and_gives_the_keyboard_to_the_page(cx: &mut TestAppContext) {
        let (shell, pages, cx) = shell(cx);
        pages.answers.borrow_mut().push_back([1.0, 2.0, 0.0]);
        press("secondary-f", cx);
        assert!(!page_has_keyboard(&shell, cx));
        press("a", cx);
        pages.searches();
        press("escape", cx);
        assert!(!shown(&shell, cx).0);
        assert!(page_has_keyboard(&shell, cx));
        assert_eq!(pages.searches(), [search("a", None, None)]);
        // Without a search the selection is the user's own and nothing is run.
        press("secondary-f", cx);
        press("escape", cx);
        assert_eq!(pages.searches(), []);
    }

    #[gpui::test]
    fn a_tab_switch_ends_the_search_of_the_tab_that_is_left(cx: &mut TestAppContext) {
        let (shell, pages, cx) = shell(cx);
        press("secondary-f", cx);
        press("a", cx);
        assert_eq!(pages.searches(), [search("a", Some(0), None)]);
        show_tab(&shell, 2, cx);
        assert!(!shown(&shell, cx).0);
        assert!(page_has_keyboard(&shell, cx));
        assert_eq!(pages.searches(), [search("a", None, None)]);
        // The other tab starts a search of its own, whatever the first one still answers.
        press("secondary-f", cx);
        press("enter", cx);
        pages.answer(answer([3.0, 9.0, 400.0]), cx);
        assert_eq!(shown(&shell, cx), (true, String::new()));
        assert_eq!(pages.searches(), [(2, "a".to_owned(), Some(1), None)]);
    }

    #[gpui::test]
    fn typing_faster_than_the_page_answers_sends_only_the_newest_text(cx: &mut TestAppContext) {
        let (shell, pages, cx) = shell(cx);
        press("secondary-f", cx);
        press("a", cx);
        press("p", cx);
        press("p", cx);
        press("enter", cx);
        press("enter", cx);
        assert_eq!(pages.searches(), [search("a", Some(0), None)]);
        pages.answers.borrow_mut().push_back([3.0, 4.0, 90.0]);
        pages.answer(answer([1.0, 9.0, 0.0]), cx);
        assert_eq!(pages.searches(), [search("app", Some(2), Some(0.0))]);
        assert_eq!(shown(&shell, cx), (true, "3/4".to_owned()));
    }

    #[gpui::test]
    fn the_count_of_an_older_text_is_not_shown_for_a_newer_one(cx: &mut TestAppContext) {
        let (shell, pages, cx) = shell(cx);
        press("secondary-f", cx);
        press("a", cx);
        press("b", cx);
        pages.answer(answer([1.0, 9.0, 0.0]), cx);
        assert_eq!(shown(&shell, cx), (true, String::new()));
        pages.answer(answer([1.0, 2.0, 0.0]), cx);
        assert_eq!(shown(&shell, cx), (true, "1/2".to_owned()));
    }

    #[gpui::test]
    fn an_answer_to_a_search_that_ended_is_dropped(cx: &mut TestAppContext) {
        let (shell, pages, cx) = shell(cx);
        press("secondary-f", cx);
        press("a", cx);
        press("escape", cx);
        press("secondary-f", cx);
        press("enter", cx);
        pages.searches();
        pages.answer(answer([3.0, 9.0, 400.0]), cx);
        assert_eq!(shown(&shell, cx), (true, String::new()));
        // The new search is still out: a step waits for it.
        press("enter", cx);
        assert_eq!(pages.searches(), []);
        pages.answer(answer([1.0, 9.0, 0.0]), cx);
        assert_eq!(shown(&shell, cx), (true, "1/9".to_owned()));
        assert_eq!(pages.searches(), [search("a", Some(1), Some(0.0))]);
    }

    #[gpui::test]
    fn a_long_search_goes_on_piece_by_piece(cx: &mut TestAppContext) {
        let (shell, pages, cx) = shell(cx);
        pages.answers.borrow_mut().push_back([1.0, 9.0, 0.0]);
        press("secondary-f", cx);
        press("a", cx);
        press("b", cx);
        assert_eq!(shown(&shell, cx), (true, "1/9".to_owned()));
        pages.searches();
        // The page is large: the count of the text before goes with the first piece.
        pages.answer(PAUSED, cx);
        assert_eq!(shown(&shell, cx), (true, String::new()));
        press("enter", cx);
        pages.answer(PAUSED, cx);
        assert_eq!((pages.went_on.get(), pages.searches()), (2, vec![]));
        // The step that was asked for meanwhile comes after the last piece. While that is
        // searched the count stays, it is of the same text.
        pages.answer(answer([1.0, 2.0, 30.0]), cx);
        assert_eq!(pages.searches(), [search("ab", Some(1), Some(30.0))]);
        pages.answer(PAUSED, cx);
        assert_eq!(shown(&shell, cx), (true, "1/2".to_owned()));
        pages.answer(answer([2.0, 2.0, 60.0]), cx);
        assert_eq!(shown(&shell, cx), (true, "2/2".to_owned()));
    }

    /// A page can put a function of its own where the rest of a search waits, or delete it.
    #[gpui::test]
    fn a_page_that_never_ends_a_search_is_not_asked_for_ever(cx: &mut TestAppContext) {
        let (shell, pages, cx) = shell(cx);
        press("secondary-f", cx);
        for (key, said) in [("a", JSValue::Boolean(true)), ("b", JSValue::Null)] {
            press(key, cx);
            let mut asked = 0;
            while !pages.held.borrow().is_empty() {
                asked += 1;
                assert!(asked <= PIECES, "{key}");
                pages.answer(Ok(said.clone()), cx);
            }
            assert_eq!((asked, shown(&shell, cx)), (PIECES, (true, String::new())));
        }
        // The next step is a search of its own.
        press("enter", cx);
        pages.answer(PAUSED, cx);
        pages.answer(answer([1.0, 2.0, 0.0]), cx);
        assert_eq!(shown(&shell, cx), (true, "1/2".to_owned()));
    }

    #[gpui::test]
    fn what_waits_in_the_page_has_another_name_in_each_search(cx: &mut TestAppContext) {
        let (_, pages, cx) = shell(cx);
        for key in ["a", "enter"] {
            press("secondary-f", cx);
            press(key, cx);
            pages.answer(PAUSED, cx);
            pages.answer(answer([1.0, 2.0, 0.0]), cx);
            press("escape", cx);
        }
        // The first piece, the rest and the end, which takes away what still waits.
        let rests = pages.rests.take();
        let [first, second] = [&rests[..3], &rests[3..]];
        assert!(first.iter().all(|rest| *rest == first[0]), "{rests:?}");
        assert!(second.iter().all(|rest| *rest == second[0]), "{rests:?}");
        assert_eq!((second.len(), first[0] == second[0]), (3, false));
    }

    #[gpui::test]
    fn a_newer_text_does_not_wait_for_the_rest_of_a_search(cx: &mut TestAppContext) {
        let (_, pages, cx) = shell(cx);
        press("secondary-f", cx);
        press("a", cx);
        press("b", cx);
        pages.answer(PAUSED, cx);
        let sent = [search("a", Some(0), None), search("ab", Some(0), None)];
        assert_eq!((pages.went_on.get(), pages.searches()), (0, sent.into()));
    }

    #[gpui::test]
    fn a_page_loaded_between_two_pieces_is_searched_from_its_start(cx: &mut TestAppContext) {
        let (shell, pages, cx) = shell(cx);
        press("secondary-f", cx);
        press("a", cx);
        pages.answer(PAUSED, cx);
        pages.answer(Ok(JSValue::Null), cx);
        let sent = [search("a", Some(0), None), search("a", Some(0), None)];
        assert_eq!((pages.went_on.get(), pages.searches()), (1, sent.into()));
        pages.answer(answer([1.0, 3.0, 0.0]), cx);
        assert_eq!(shown(&shell, cx), (true, "1/3".to_owned()));
    }

    #[gpui::test]
    fn typing_does_not_go_on_in_a_page_that_came_to_the_front_by_itself(cx: &mut TestAppContext) {
        let (shell, _, cx) = shell(cx);
        let comes_to_the_front = |tab: u32, cx: &mut VisualTestContext| {
            shell.update_in(cx, |shell, window, cx| {
                let id = Some(bar_id(TabId(tab)));
                shell.bar.update(cx, |bar, cx| bar.set_active_tab(id, cx));
                return_focus(&shell.bar, &shell.root, window, cx);
            });
            cx.run_until_parked();
        };
        press("secondary-f", cx);
        press("a", cx);
        // Another tab closed: the shown one stays, and so does the keyboard in the bar.
        comes_to_the_front(1, cx);
        press("b", cx);
        let typed = shell.read_with(cx, |shell, cx| shell.bar.read(cx).state().query.clone());
        assert_eq!(typed, "ab");
        // The shown tab closed.
        comes_to_the_front(2, cx);
        press("c", cx);
        press("enter", cx);
        assert!(!shown(&shell, cx).0);
        let keys = shell.read_with(cx, |shell, _| shell.page_keys.clone());
        assert_eq!(keys, [""; 0]);
    }

    #[gpui::test]
    fn a_page_that_cannot_be_searched_shows_no_old_count(cx: &mut TestAppContext) {
        let (shell, pages, cx) = shell(cx);
        pages.answers.borrow_mut().push_back([3.0, 12.0, 0.0]);
        press("secondary-f", cx);
        press("a", cx);
        press("b", cx);
        pages.answer(Err("the page went away".to_owned()), cx);
        assert_eq!(shown(&shell, cx), (true, "0/0".to_owned()));
    }

    #[test]
    fn the_text_goes_into_the_script_as_data() {
        let text = "\"'\\ </script> ${x} `y` \u{2028}\n";
        let search = Search {
            query: text.to_owned(),
            step: Some(-1),
            place: None,
        };
        let script = search.script(12.5, 40, "rest");
        let arguments = &script[FIND.len() + 3..];
        let data = arguments
            .strip_suffix(", -1, null, 1000, 12.5, 40, 'rest')")
            .expect(arguments);
        assert_eq!(serde_json::from_str::<String>(data).unwrap(), text);
    }

    #[test]
    fn an_answer_that_is_no_count_is_dropped() {
        assert_eq!(parse(&JSValue::Undefined), None);
        assert_eq!(parse(&JSValue::Boolean(false)), None);
        let short = JSValue::Array(vec![JSValue::Number(1.0), JSValue::Number(1.0)]);
        assert_eq!(parse(&short), None);
    }

    const PAGE: &str = r##"<!doctype html><meta charset=utf-8><title>find</title>
<style>.gone { display: none } .unseen { visibility: hidden }</style>
<p>An <b>app</b><i>le</i> a day</p>
<p>한 그루와 하나</p>
<p>One line</p><p>next line</p>
<p>hidden <span class=gone>secret</span> <span class=unseen>secret</span> text</p>
<p>mid<span class=gone>xx</span>dle</p>
<p>He said "it's \n" &lt;/script&gt; ${x} `y`</p>
<p>오늘은 한<b>국어</b> 페이지를 찾습니다.</p>
<p>spread   over
   two&nbsp;lines</p>
<p>first<br>second</p>
<p>ΣΥΣΤΗΜΑ ΣΥΣ</p>
<details><summary>Short</summary>folded away</details>
<textarea>typed text</textarea>
<div id=host></div>
<iframe id=frame srcdoc="<p>top</p><div style='height:900px'></div><p>inside the frame</p>"></iframe>
<div style="height:2000px"></div>
<p id=low>far below APPLE</p>
<div id=box style="height:100px;overflow:auto"><pre id=log></pre></div>
<pre id=wide style="width:200px;overflow:auto"></pre>
<p id=long></p>
<script>
document.getElementById("host").attachShadow({ mode: "open" }).innerHTML = "<p>in the shadow</p>";
const lines = (from, to) => Array.from({ length: to - from }, (_, i) => "row " + (from + i)).join("\n");
document.getElementById("log").textContent = lines(0, 1500) + "\nneedle\n" + lines(1500, 2000);
document.getElementById("wide").textContent = "x ".repeat(400) + "thimble" + " x".repeat(400);
document.getElementById("long").textContent = "some words ".repeat(900) + "bobbin" + " more words".repeat(500);
window.first = "loaded";
</script>"##;

    /// Runs searches in a page as the app does.
    struct Finder {
        place: Option<f64>,
        covered: f32,
        piece: u32,
        /// How long the page took for each piece of the last search.
        took: Vec<Duration>,
    }

    impl Finder {
        fn new(piece: u32) -> Self {
            Self {
                place: None,
                covered: 0.0,
                piece,
                took: Vec::new(),
            }
        }

        fn find(&mut self, page: &mut Headless, query: &str, step: i32) -> (u32, u32) {
            let said = self.start(page, query, Some(step));
            self.finish(page, said)
        }

        /// The rest of a search whose last piece answered `said`.
        fn finish(&mut self, page: &mut Headless, mut said: String) -> (u32, u32) {
            while said == MORE {
                said = self.go_on(page);
            }
            let numbers: Vec<f64> = said
                .split("Number(")
                .skip(1)
                .filter_map(|part| part.split(')').next()?.parse().ok())
                .collect();
            let [active, total, place] = numbers[..] else {
                panic!("{said}");
            };
            self.place = Some(place);
            (active as u32, total as u32)
        }

        fn end(&mut self, page: &mut Headless, query: &str) {
            assert_eq!(self.start(page, query, None), "Ok(Null)");
            self.place = None;
        }

        /// The first piece of a search.
        fn start(&mut self, page: &mut Headless, query: &str, step: Option<i32>) -> String {
            let search = Search {
                query: query.to_owned(),
                step,
                place: self.place,
            };
            self.took.clear();
            self.evaluate(page, &search.script(self.covered, self.piece, "rest"))
        }

        fn go_on(&mut self, page: &mut Headless) -> String {
            self.evaluate(page, &go_on("rest"))
        }

        fn evaluate(&mut self, page: &mut Headless, script: &str) -> String {
            let started = Instant::now();
            let said = page.evaluate(script);
            self.took.push(started.elapsed());
            said
        }
    }

    /// What a page says that has more to search.
    const MORE: &str = "Ok(Boolean(true))";

    /// The text the page has selected, in itself or in its frame,
    /// without the hidden text and with white space as it is drawn.
    const MARKED: &str = "(String(getSelection()) ||\
        String(document.getElementById('frame').contentWindow.getSelection()))\
        .replace('xx', '').replace(/\\s+/g, ' ')";

    /// Whether the start of the selection is on the screen and inside of every box that
    /// scrolls around it. A mark put there for a moment has the rect a range does not have.
    const IN_SIGHT: &str = "(() => {\
        const frame = document.getElementById('frame').contentWindow;\
        const inner = getSelection().rangeCount ? window : frame;\
        const range = inner.getSelection().getRangeAt(0).cloneRange();\
        const mark = inner.document.createElement('span');\
        mark.textContent = '|';\
        range.insertNode(mark);\
        const { left, top } = mark.getBoundingClientRect();\
        let seen = left >= 0 && top >= 0 && left < inner.innerWidth && top < inner.innerHeight;\
        for (let at = mark.parentElement; at; at = at.parentElement) {\
            if (!/auto/.test(inner.getComputedStyle(at).overflow)) continue;\
            const box = at.getBoundingClientRect();\
            seen = seen && left >= box.left && top >= box.top && left < box.right && top < box.bottom;\
        }\
        const parent = mark.parentNode;\
        mark.remove();\
        parent.normalize();\
        if (inner === frame) {\
            const { top, bottom } = document.getElementById('frame').getBoundingClientRect();\
            seen = seen && top < innerHeight && bottom > 0;\
        }\
        return seen + ' ' + [left, top, scrollY].map(Math.round);\
    })()";

    /// What [`IN_SIGHT`] said: whether it is seen, then x, y and how far the page scrolled.
    fn sight(page: &mut Headless) -> (bool, [i32; 3]) {
        let said = page.evaluate(IN_SIGHT);
        let numbers: Vec<i32> = said
            .split([' ', ',', '"'])
            .filter_map(|part| part.parse().ok())
            .collect();
        let numbers = numbers.try_into().unwrap_or_else(|_| panic!("{said}"));
        (said.contains("true"), numbers)
    }

    /// Every kind of text of [`PAGE`], from a page without a selection on.
    fn finds_each_text(page: &mut Headless, finder: &mut Finder) {
        for (query, step, answer, marked) in [
            ("apple", 0, (1, 2), "apple"),
            ("apple", 1, (2, 2), "APPLE"),
            ("apple", 1, (1, 2), "apple"),
            ("apple", -1, (2, 2), "APPLE"),
            ("app", 0, (2, 2), "APP"),
            ("ΣΥΣ", 0, (1, 2), "ΣΥΣ"),
            ("συσ", 1, (2, 2), "ΣΥΣ"),
            ("συς", 0, (2, 2), "ΣΥΣ"),
            ("linenext", 0, (0, 0), ""),
            ("secret", 0, (0, 0), ""),
            ("middle", 0, (1, 1), "middle"),
            (
                "it's \\n\" </script> ${x} `Y`",
                0,
                (1, 1),
                "it's \\n\" </script> ${x} `y`",
            ),
            ("한국어", 0, (1, 1), "한국어"),
            ("spread over two lines", 0, (1, 1), "spread over two lines"),
            ("firstsecond", 0, (0, 0), ""),
            ("short", 0, (1, 1), "Short"),
            ("folded", 0, (0, 0), ""),
            ("typed", 0, (0, 0), ""),
            ("nothing like it", 0, (0, 0), ""),
            ("inside the frame", 0, (1, 1), "inside the frame"),
        ] {
            assert_eq!(finder.find(page, query, step), answer, "{query}");
            let selected = format!("Ok(String({marked:?}))");
            assert_eq!(page.evaluate(MARKED), selected, "{query}");
        }
        assert_eq!(finder.find(page, "in the shadow", 0), (1, 1));
        finder.end(page, "in the shadow");
    }

    /// The find script on real pages. Called by the one test that starts Servo.
    pub(crate) fn finds_text_on_a_page(page: &mut Headless) {
        page.open(PAGE);
        assert_eq!(first_read(page), r#"Ok(String("loaded"))"#);
        assert!(page.spin(|page| page.shown.is_some()), "never painted");
        const STATE: &str = "Object.keys(window).join() + document.documentElement.outerHTML.length\
            + Object.getOwnPropertySymbols(document).length";
        let untouched = page.evaluate(STATE);
        // Once in one piece and once with a stop at every element.
        for piece in [PIECE, 0] {
            finds_each_text(page, &mut Finder::new(piece));
            assert_eq!(page.evaluate(STATE), untouched, "the page was changed");
            page.evaluate(
                "for (const view of [window, document.getElementById('frame').contentWindow])\
                    view.getSelection().removeAllRanges(); scrollTo(0, 0)",
            );
        }
        let mut finder = Finder::new(0);
        assert_eq!(finder.start(page, "apple", Some(0)), MORE);
        assert_ne!(page.evaluate(STATE), untouched);
        finder.end(page, "apple");
        assert_eq!(page.evaluate(STATE), untouched, "the page was changed");
        let mut finder = Finder::new(PIECE);

        // A new text is searched from where the search began, not from the last mark: a
        // Korean syllable is no longer the one it was typed from.
        const NOTHING_SELECTED: &str = "getSelection().removeAllRanges(); scrollTo(0, 0)";
        page.evaluate(NOTHING_SELECTED);
        assert_eq!(finder.find(page, "하", 0).0, 1);
        assert_eq!(finder.find(page, "한", 0), (1, 2));

        // Servo paints the selection, so the match is seen: the corner of its first letter
        // is not white any more.
        finder.end(page, "한");
        page.evaluate(NOTHING_SELECTED);
        assert_eq!(finder.find(page, "apple", 0), (1, 2));
        let (seen, [x, y, scrolled]) = sight(page);
        assert!(seen && scrolled == 0, "the first match is at the top");
        let marked = page.spin(|page| {
            let shown = page.shown.as_ref();
            shown.is_some_and(|image| image.get_pixel(x as u32 + 1, y as u32 + 1).0 != [255; 4])
        });
        assert!(marked, "the match is not marked at {x},{y}");

        // The end takes the mark and keeps its place, and leaves another selection alone.
        finder.end(page, "apple");
        assert_eq!(page.evaluate(MARKED), r#"Ok(String(""))"#);
        assert_eq!(finder.find(page, "apple", 1), (2, 2));
        page.evaluate("getSelection().selectAllChildren(document.querySelector('p'))");
        finder.end(page, "apple");
        assert_eq!(page.evaluate(MARKED), r#"Ok(String("An apple a day"))"#);

        for query in [
            "far below",
            "needle",
            "thimble",
            "bobbin",
            "an apple",
            "inside the frame",
            "row 1999",
            "row 3",
        ] {
            assert!(finder.find(page, query, 0).0 > 0, "{query}");
            let (seen, place) = sight(page);
            assert!(seen, "{query}: {place:?}");
        }

        // A panel lies over the lower part of the page.
        page.evaluate(NOTHING_SELECTED);
        finder.find(page, "middle", 0);
        let (_, [_, y, _]) = sight(page);
        assert!(y > 100, "the text is in the lower part: {y}");
        page.evaluate(NOTHING_SELECTED);
        finder.covered = 200.0;
        finder.find(page, "middle", 0);
        let (seen, [_, y, _]) = sight(page);
        assert!(seen && y < 100, "behind the panel: {y}");
        finder.covered = 0.0;

        // The page changes itself: the marked node is gone and another one came.
        finder.end(page, "middle");
        page.evaluate(NOTHING_SELECTED);
        assert_eq!(finder.find(page, "apple", 0), (1, 2));
        assert_eq!(finder.find(page, "apple", 1), (2, 2));
        page.evaluate("document.getElementById('low').remove()");
        assert_eq!(finder.find(page, "apple", 1), (1, 1));
        page.evaluate("document.body.insertAdjacentHTML('beforeend', '<p>new apple</p>')");
        assert_eq!(finder.find(page, "apple", 1), (2, 2));

        // Another page in the same search, with more matches than are counted.
        page.open(
            "<!doctype html><div id=all></div><script>\
            document.getElementById('all').innerHTML = \
            Array.from({ length: 20000 }, (_, i) => `<p>word <b>${i}</b></p>`).join('');\
            window.first = 'loaded';</script>",
        );
        assert_eq!(first_read(page), r#"Ok(String("loaded"))"#);
        assert_eq!(finder.find(page, "word", 1), (1, 1_001));
        assert_eq!(finder.find(page, "word", -1), (1_000, 1_001));
        assert_eq!(finder.find(page, "word", 1), (1, 1_001));
        for piece in [u32::MAX, PIECE] {
            finder.piece = piece;
            assert_eq!(finder.find(page, "word 19999", 0), (1, 1));
            let took = &finder.took;
            eprintln!(
                "a search through 40,000 elements in {} piece(s): {:?}, the longest {:?}",
                took.len(),
                took.iter().sum::<Duration>(),
                took.iter().max().unwrap()
            );
        }
        // Another page is there when the rest of a search is asked for.
        finder.piece = 0;
        assert_eq!(finder.start(page, "word", Some(0)), MORE);
        page.evaluate("window.first = undefined; location.reload()");
        assert_eq!(first_read(page), r#"Ok(String("loaded"))"#);
        assert_eq!(finder.go_on(page), "Ok(Null)");

        // A form gives its fields for the names of what every node has.
        page.open(
            "<!doctype html><form>In the form<input name=localName><input name=childNodes>\
            <input name=parentElement><p>In the note</p><input name=parentNode>\
            <input name=nodeType></form><script>window.first = 'loaded'</script>",
        );
        assert_eq!(first_read(page), r#"Ok(String("loaded"))"#);
        for piece in [PIECE, 0] {
            let mut finder = Finder::new(piece);
            assert_eq!(finder.find(page, "in the form", 0), (1, 1));
            assert_eq!(finder.find(page, "in the note", 0), (1, 1));
            finder.end(page, "in the note");
        }

        // The names of files from a Mac hold a syllable letter by letter, and an accent
        // behind its letter. The search field gives each as one character.
        page.open(
            "<!doctype html><meta charset=utf-8><p>보고서 <b></b>.hwp, 보고</p><p>resume, \
            résumé Å 끝</p><script>const [file, cv] = document.querySelectorAll('p');\
            file.childNodes[0].data = '보고서 한'.normalize('NFD');\
            file.childNodes[1].textContent = '글'.normalize('NFD');\
            cv.textContent = cv.textContent.normalize('NFD') + '\u{f9da}';\
            window.first = 'loaded'</script>",
        );
        assert_eq!(first_read(page), r#"Ok(String("loaded"))"#);
        const LETTERS: &str = "String(getSelection()).length";
        for piece in [PIECE, 0] {
            page.evaluate("getSelection().removeAllRanges()");
            let mut finder = Finder::new(piece);
            for (query, answer, letters) in [
                ("한글.hwp", (1, 1), 10.0),
                // Written letter by letter itself, in a text that has it as one.
                ("\u{1107}\u{1169}\u{1100}\u{1169}", (1, 2), 4.0),
                ("고서", (1, 1), 4.0),
                ("하", (0, 0), 0.0),
                ("RÉSUMÉ", (1, 1), 8.0),
                ("resume", (1, 1), 6.0),
                // Behind others, and with a character that has two codes.
                ("Å 끝", (1, 1), 6.0),
                ("끝\u{6817}", (1, 1), 4.0),
            ] {
                assert_eq!(finder.find(page, query, 0), answer, "{query}");
                let marked = format!("Ok(Number({letters:?}))");
                assert_eq!(page.evaluate(LETTERS), marked, "{query}");
            }
            // The end of the search knows its mark.
            assert_eq!(finder.find(page, "한글", 0), (1, 1));
            finder.end(page, "한글");
            assert_eq!(page.evaluate(LETTERS), "Ok(Number(0.0))");
            // A step goes on from a match that is written letter by letter.
            page.evaluate("getSelection().removeAllRanges()");
            let mut finder = Finder::new(piece);
            for (step, at) in [(0, 1), (1, 2), (1, 1), (-1, 2)] {
                assert_eq!(finder.find(page, "보고", step), (at, 2), "{step}");
            }
        }

        finds_what_is_there_at_the_end_of_a_search_in_pieces(page);
    }

    /// A match that goes away while the search is under way is not counted and the others
    /// are, at whatever element the search was. One element is one piece here.
    fn finds_what_is_there_at_the_end_of_a_search_in_pieces(page: &mut Headless) {
        page.open(
            "<!doctype html><title>pieces</title><p id=one>needle <b>one</b></p>\
            <iframe id=frame srcdoc='<p>needle in the frame</p><p>more</p>'></iframe>\
            <p>needle three</p><script>const { one, frame } = window, word = one.firstChild;\
            const away = document.createElement('template');\
            window.first = 'loaded';</script>",
        );
        assert_eq!(first_read(page), r#"Ok(String("loaded"))"#);
        let mut finder = Finder::new(0);
        for (change, back) in [
            ("one.remove()", "document.body.prepend(one)"),
            ("away.content.append(one)", "document.body.prepend(one)"),
            ("one.style.display = 'none'", "one.style.display = ''"),
            ("word.remove()", "one.prepend(word)"),
            ("word.data = 'ready '", "word.data = 'needle '"),
            ("frame.remove()", "if (!frame.isConnected) one.after(frame)"),
        ] {
            let mut pieces = 1;
            loop {
                page.evaluate(back);
                let loaded = "!!frame.contentDocument?.querySelector('p + p')";
                assert!((0..2_000).any(|_| page.evaluate(loaded) == "Ok(Boolean(true))"));
                let mut said = finder.start(page, "needle", Some(0));
                for _ in 1..pieces {
                    if said == MORE {
                        said = finder.go_on(page);
                    }
                }
                if said != MORE {
                    break;
                }
                page.evaluate(change);
                assert_eq!(
                    finder.finish(page, said).1,
                    2,
                    "{change} after piece {pieces}"
                );
                pieces += 1;
            }
            assert!(pieces > 10, "only {pieces} pieces");
        }

        // The page draws the marked text anew meanwhile: the next match is the one behind it.
        let anew = "frame.contentDocument.querySelector('p').firstChild\
            .replaceWith('needle in the frame')";
        for pieces in 1..10 {
            page.evaluate(
                "[window, frame.contentWindow].forEach((view) => view.getSelection().removeAllRanges())",
            );
            finder.place = None;
            assert_eq!(finder.find(page, "needle", 0), (1, 3));
            assert_eq!(finder.find(page, "needle", 1), (2, 3));
            let mut said = finder.start(page, "needle", Some(1));
            for _ in 1..pieces {
                assert_eq!(said, MORE);
                said = finder.go_on(page);
            }
            page.evaluate(anew);
            let (active, total) = finder.finish(page, said);
            assert_eq!(active, total, "after piece {pieces}");
        }
    }
}
