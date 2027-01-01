//! The agent that needs no model: it walks through a page, or in the second round presses what
//! nobody pressed there, and it fills in the forms that plain values can fill. It calls the tools a model worker has, so that every rule of the scan holds for it
//! as well, and it goes on with what a press uncovers. The scan reads its calls and their
//! answers like those of any other session.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rever_control_server::as_tool_call;
use rever_scope::site_pause::SitePause;
use rever_tool_profile::external_access::READ_TOOLS;
use rever_tools_api::caller::{AgentId, as_action, as_own_agent};
use rever_tools_api::tool::{ToolContext, ToolRegistry};
use rever_tools_browser::browser::{OUTDATED, TICKS};
use rever_tools_browser::explore_ledger::{
    self, Unsent, is_cross, page_key, takes_away, takes_back, uncounted, without_count,
};
use rever_tools_browser::explore_share::ExploreShare;
use rever_tools_browser::languages::{code_of, language_named};
use rever_tools_browser::other_gestures::{
    GESTURES, PageState, escape, gesture, is_gesture, leave_field, page_state, page_text,
    text_for_field, time_of, word_shown,
};
use serde_json::{Value, json};

use super::probes::answer_of;
use crate::agent::AgentEvent;

/// Presses in a row that call nothing new after which it ends: a calendar or a tree uncovers
/// new controls without end. A page that has all screens of its site behind one address has as
/// many for each: what one of them does not call says nothing about the next.
const PRESSES: usize = 60;
/// Presses in a row of a control that shows the next part of something.
const NEXTS: usize = 10;
/// Strokes on a drawn surface after a press, on one page.
const STROKES: usize = 12;
/// Controls in a row that do not show again after which it ends: for each the page loads anew.
const LOST: usize = 20;
/// Presses after which the gestures are tried that open a sheet for an item: a long page may never
/// come to its end.
const EARLY: usize = 20;
/// Of those that one press showed, so many: it shows something else by now.
const LOST_TOGETHER: usize = 3;
/// Presses on one page at most, and on one with several screens at its address. That one ends when
/// each screen did.
const MOST_PRESSES: usize = 400;
const MOST_OF_SCREENS: usize = 5_000;
/// How often it looks for a control on a page that has just loaded, and how long it waits
/// before it looks again.
const LOOKS: usize = 3;
const LOOK_AGAIN: Duration = Duration::from_millis(700);
/// Buttons that did nothing and are pressed again after something was chosen in a list, and how
/// often on one page.
const IDLE: usize = 3;
const AGAIN: usize = 24;
/// How often it looks for the first screen of a page that loads anew.
const STARTS: usize = 8;
/// How long a page waits after the last key before it searches for what was typed.
const TYPED: Duration = Duration::from_millis(600);
/// The same for a page that saves what somebody writes.
const SAVED: Duration = Duration::from_millis(1200);
/// What the tool says when the page left nothing of a text in its field.
const THROWN_AWAY: &str = "the field is empty after the text";
/// Values for a slider, whose bounds nobody knows: it refuses one that is outside.
const SLIDES: [&str; 5] = ["1", "50", "10", "5", "100"];
/// Buttons of a form that it tries at most to send it.
const SENDERS: usize = 2;
/// What it searches for in a search box: the call is the same for any word.
const SEARCHED: &str = "test";

/// A control nobody pressed, and the press after which it showed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Open {
    pub(super) label: String,
    pub(super) after: Option<String>,
}

/// What a presser is there for.
#[derive(Clone, Debug)]
pub(crate) struct PressJob {
    pub(super) tab: usize,
    /// The page, which the tab has just loaded.
    pub(super) url: String,
    pub(super) open: Vec<Open>,
    /// The scan sends forms to the user's own site.
    pub(super) own_site: bool,
    /// It goes through the whole page and finds what is there itself.
    pub(super) walks: bool,
    /// A presser was on the page before.
    pub(super) again: bool,
    /// What takes something back waits: the scan still walks through its other pages.
    pub(super) first_round: bool,
    /// What it writes into a field for a text.
    pub(super) text: String,
    /// It presses what changes the language of the site, which is this one.
    pub(super) language: Option<String>,
    /// It only looks at the page.
    pub(super) glance: bool,
    /// It does nothing with the page while the site wants a pause.
    pub(super) pause: Arc<SitePause>,
}

/// The tab a presser works in.
pub(super) trait Hands {
    /// Call one of the scan's tools on the tab.
    fn call(&self, tool: &str, args: Value) -> Result<String, String>;
    /// The ref of a control in the last snapshot of the tab.
    fn find(&self, label: &str) -> Option<String>;
    /// The control that a ref stands for in that snapshot.
    fn label(&self, r: &str) -> Option<String>;
    /// Whether that snapshot was of the page the presser is there for.
    fn on_page(&self) -> bool;
    /// The controls of the page that nobody pressed and nobody was sent for.
    fn uncovered(&self) -> Vec<Open>;
    /// The forms of the page that nobody sent. Each comes once.
    fn unsent(&self) -> Vec<Unsent>;
    /// Whether `form` was sent by now.
    fn is_sent(&self, form: &Unsent) -> bool;
    /// Nobody filled these in: they are open again.
    fn give_back(&self, forms: &[Unsent]);
    /// How many addresses the presses on the page called so far.
    fn called(&self) -> usize;
    /// How many controls the page showed so far.
    fn known(&self) -> usize;
    /// The same for the control `label`, and with how many calls.
    fn calls_of(&self, label: &str) -> (usize, usize);
    /// How the page looks now.
    fn state(&self) -> PageState;
    /// The text of the page.
    fn text(&self) -> String;
    /// The entry of the menu that shows the screen with the control `label`, where the page has
    /// several at its address.
    fn screen_of(&self, label: &str) -> Option<String>;
    /// What an answer of the site had for a field like `label`: the code of a booking.
    fn known_value(&self, label: &str) -> Option<String>;
    /// `form` was filled in and called nothing. The page says `text` since.
    fn note_said(&self, form: &Unsent, text: &str);
    /// A press of `label` called nothing and the page says `text` since. Whether that says what is
    /// missing.
    fn note_missing(&self, label: &str, text: &str) -> bool;
    /// Whether a press of `label` would only do what others of its list did.
    fn repeats(&self, label: &str) -> bool;
    /// Whether the page says that a press of `label` only opens something.
    fn opens(&self, label: &str) -> bool;
    /// Whether `label` stands in the items of a list.
    fn is_row(&self, label: &str) -> bool;
    /// The same for one that brought up no form.
    fn takes_an_item(&self, label: &str) -> bool;
    /// The controls in the place of `label` in the other items of its list.
    fn in_its_place(&self, label: &str) -> Vec<String>;
    /// Whether the control `r` is switched off now.
    fn is_off(&self, r: &str) -> bool;
    /// Whether the page listens to the gesture `label` of an item: the right button, or a finger
    /// that stays.
    fn hears(&self, label: &str) -> bool;
    /// The presses that bring up what showed after a press of `label`, with it as the last.
    fn way(&self, label: &str) -> Vec<String>;
    /// Do one of the [`GESTURES`]. Whether something came of it, `None` when the page had nothing
    /// for it and for one that brought nothing on some other pages.
    fn gesture(&self, label: &str) -> Option<bool>;
    /// Something `came` of the last gesture `label`, or not.
    fn came_of(&self, label: &str, came: bool);
    /// A word that a search on the page finds.
    fn word(&self) -> Option<String>;
    /// What the field `r` takes in place of `text`, when it says so itself.
    fn fits(&self, r: &str, text: &str) -> Option<String>;
    /// Leave the field that has the focus.
    fn leave(&self);
    /// The page shows a layer that says it cannot be undone: the ref of what leaves it.
    fn way_out(&self) -> Option<Option<String>>;
    /// The Escape key.
    fn escape(&self);
    /// The language the site had before a press here changed it.
    fn other_language(&self) -> Option<String>;
    /// The ref of the control with the name of the language `lang`.
    fn ref_of_language(&self, lang: &str) -> Option<String>;
    /// The site stays in the language it has now.
    fn keep_language(&self);
    fn wait(&self, time: Duration);
}

/// A tab of the app.
struct ScanTab {
    context: Arc<ToolContext>,
    registry: ToolRegistry,
    share: Arc<ExploreShare>,
    tab: usize,
    page: Option<String>,
    own_site: bool,
    /// It is the first walk through the page.
    first: bool,
}

impl Hands for ScanTab {
    fn in_its_place(&self, label: &str) -> Vec<String> {
        let page = self.page.as_deref().unwrap_or_default();
        let others = self.share.with(|ledger| ledger.in_its_place(page, label));
        others.unwrap_or_default()
    }

    fn is_off(&self, r: &str) -> bool {
        self.share.is_off(self.tab, r)
    }

    fn hears(&self, label: &str) -> bool {
        let events: &[&str] = match explore_ledger::role_of(label) {
            "contextmenu" => &["contextmenu"],
            "hold" => &["touchstart", "pointerdown"],
            _ => &[],
        };
        self.share.hears(self.tab, events)
    }

    fn call(&self, name: &str, args: Value) -> Result<String, String> {
        let Some(tool) = self.registry.find(name) else {
            return Err(format!("no tool named {name}"));
        };
        // As a worker of the scan: the dialogs and the windows that a press opens are its own and
        // not the user's, and the page goes on by the press and not by itself.
        let agent = presser_on(self.tab);
        let call = as_tool_call(as_own_agent(agent, tool.call(&self.context, args)));
        if READ_TOOLS.contains(&name) {
            answer_of(call)
        } else {
            answer_of(as_action(call))
        }
    }

    fn find(&self, label: &str) -> Option<String> {
        self.share.ref_shown(self.tab, label)
    }

    fn label(&self, r: &str) -> Option<String> {
        self.share.label_shown(self.tab, r)
    }

    fn on_page(&self) -> bool {
        self.page.is_some() && self.share.page_shown(self.tab) == self.page
    }

    fn uncovered(&self) -> Vec<Open> {
        let Some(page) = &self.page else {
            return Vec::new();
        };
        let leads = self.share.with(|ledger| match self.first {
            true => ledger.first_controls(page, self.own_site),
            false => ledger.open_controls(Some(page), self.own_site),
        });
        let of_lead = |lead: explore_ledger::Lead| {
            let after = lead.after;
            lead.controls.into_iter().map(move |label| Open {
                label,
                after: after.clone(),
            })
        };
        leads.into_iter().flatten().flat_map(of_lead).collect()
    }

    fn unsent(&self) -> Vec<Unsent> {
        let page = self.page.as_deref().unwrap_or_default();
        let forms = self.share.with(|ledger| ledger.unsent(page, self.own_site));
        forms.unwrap_or_default()
    }

    fn is_sent(&self, form: &Unsent) -> bool {
        let page = self.page.as_deref().unwrap_or_default();
        self.share.with(|ledger| ledger.is_sent(page, form)) == Some(true)
    }

    fn give_back(&self, forms: &[Unsent]) {
        let page = self.page.as_deref().unwrap_or_default();
        self.share.with(|ledger| ledger.give_back(page, forms));
    }

    fn called(&self) -> usize {
        let page = self.page.as_deref().unwrap_or_default();
        self.share.with(|ledger| ledger.called(page)).unwrap_or(0)
    }

    fn known(&self) -> usize {
        let page = self.page.as_deref().unwrap_or_default();
        self.share.with(|ledger| ledger.known_on(page)).unwrap_or(0)
    }

    fn calls_of(&self, label: &str) -> (usize, usize) {
        let page = self.page.as_deref().unwrap_or_default();
        let calls = self.share.with(|ledger| ledger.calls_of(page, label));
        calls.unwrap_or_default()
    }

    fn state(&self) -> PageState {
        let state = run(page_state(&self.context, self.tab)).flatten();
        state.unwrap_or_default()
    }

    fn screen_of(&self, label: &str) -> Option<String> {
        let page = self.page.as_deref()?;
        self.share
            .with(|ledger| ledger.screen_of(page, label))
            .flatten()
    }

    fn known_value(&self, label: &str) -> Option<String> {
        self.share
            .with(|ledger| ledger.known_value(label))
            .flatten()
    }

    fn text(&self) -> String {
        let text = run(page_text(&self.context, self.tab)).flatten();
        text.unwrap_or_default()
    }

    fn note_said(&self, form: &Unsent, text: &str) {
        let page = self.page.as_deref().unwrap_or_default();
        self.share.with(|ledger| ledger.note_said(page, form, text));
    }

    fn note_missing(&self, label: &str, text: &str) -> bool {
        let page = self.page.as_deref().unwrap_or_default();
        let missing = self
            .share
            .with(|ledger| ledger.note_missing(page, label, text));
        missing == Some(true)
    }

    fn repeats(&self, label: &str) -> bool {
        let page = self.page.as_deref().unwrap_or_default();
        let repeats = self.share.with(|ledger| ledger.repeats(page, label));
        repeats.unwrap_or(false)
    }

    fn is_row(&self, label: &str) -> bool {
        let page = self.page.as_deref().unwrap_or_default();
        self.share.with(|ledger| ledger.is_row(page, label)) == Some(true)
    }

    fn takes_an_item(&self, label: &str) -> bool {
        let page = self.page.as_deref().unwrap_or_default();
        self.share.with(|ledger| ledger.takes_an_item(page, label)) == Some(true)
    }

    fn opens(&self, label: &str) -> bool {
        let page = self.page.as_deref().unwrap_or_default();
        self.share.with(|ledger| ledger.opens(page, label)) == Some(true)
    }

    fn way(&self, label: &str) -> Vec<String> {
        let page = self.page.as_deref().unwrap_or_default();
        let way = self.share.with(|ledger| ledger.way(page, label));
        way.unwrap_or_else(|| vec![label.to_owned()])
    }

    fn came_of(&self, label: &str, came: bool) {
        let page = self.page.as_deref().unwrap_or_default();
        self.share
            .with(|ledger| ledger.tried_gesture(page, label, came));
    }

    fn gesture(&self, label: &str) -> Option<bool> {
        let page = self.page.as_deref().unwrap_or_default();
        let idle = self
            .share
            .with(|ledger| ledger.gives_up_gesture(page, label));
        if idle == Some(true) && !self.hears(label) {
            return None;
        }
        let done = gesture(&self.context, self.tab, label);
        let done = as_tool_call(as_own_agent(presser_on(self.tab), done));
        run(as_action(done))?.ok()?
    }

    fn word(&self) -> Option<String> {
        run(word_shown(&self.context, self.tab)).flatten()
    }

    fn fits(&self, r: &str, text: &str) -> Option<String> {
        run(text_for_field(&self.context, self.tab, r, text)).flatten()
    }

    fn leave(&self) {
        run(leave_field(&self.context, self.tab));
    }

    fn way_out(&self) -> Option<Option<String>> {
        self.share.way_out(self.tab)
    }

    fn escape(&self) {
        run(escape(&self.context, self.tab));
    }

    fn other_language(&self) -> Option<String> {
        self.share.other_language(self.tab)
    }

    fn ref_of_language(&self, lang: &str) -> Option<String> {
        self.share.ref_of_language(self.tab, lang)
    }

    fn keep_language(&self) {
        self.share.keep_language(self.tab);
    }

    fn wait(&self, time: Duration) {
        std::thread::sleep(time);
    }
}

/// What `work` gives, run here.
fn run<T>(work: impl Future<Output = T>) -> Option<T> {
    let mut runtime = tokio::runtime::Builder::new_current_thread();
    let runtime = runtime.enable_all().build().ok()?;
    Some(runtime.block_on(work))
}

/// Who the presser on the scan's tab `tab` is to the app.
pub(super) fn presser_on(tab: usize) -> AgentId {
    AgentId::own(&format!("presser:{tab}"))
}

/// A presser at work. Dropping it ends the work after the press that goes on.
pub(crate) struct Presser {
    stop: Arc<AtomicBool>,
    told: Arc<Mutex<Told>>,
}

#[derive(Default)]
struct Told {
    events: Vec<AgentEvent>,
    missed: Vec<String>,
}

impl Presser {
    /// Work on `job` with the tools of the app. `wake` is called when there is something new.
    pub(crate) fn start(
        job: PressJob,
        context: Arc<ToolContext>,
        registry: fn() -> ToolRegistry,
        wake: impl Fn() + Send + 'static,
    ) -> Self {
        let hands = move |job: &PressJob| ScanTab {
            share: context.state::<ExploreShare>(),
            registry: registry(),
            tab: job.tab,
            page: page_key(&job.url),
            own_site: job.own_site,
            first: job.walks && job.first_round,
            context,
        };
        Self::with_hands(job, hands, wake)
    }

    fn with_hands<H: Hands>(
        job: PressJob,
        hands: impl FnOnce(&PressJob) -> H + Send + 'static,
        wake: impl Fn() + Send + 'static,
    ) -> Self {
        let this = Self {
            stop: Arc::default(),
            told: Arc::default(),
        };
        let (stop, told) = (this.stop.clone(), this.told.clone());
        std::thread::spawn(move || {
            let tell = |event: AgentEvent| {
                lock(&told).events.push(event);
                wake();
            };
            let work = AssertUnwindSafe(|| {
                let hands = hands(&job);
                press(&hands, &job, &stop, &tell)
            });
            match std::panic::catch_unwind(work) {
                Ok(missed) => {
                    lock(&told).missed = missed;
                    tell(AgentEvent::Done);
                }
                Err(_) => tell(AgentEvent::Failed("an internal error".to_owned())),
            }
        });
        this
    }

    /// What it did since the last call.
    pub(super) fn drain(&self) -> Vec<AgentEvent> {
        std::mem::take(&mut lock(&self.told).events)
    }

    /// The controls it did not find on the page, once it is done.
    pub(super) fn missed(&self) -> Vec<String> {
        lock(&self.told).missed.clone()
    }

    /// One that did all this already, for tests of the scan.
    #[cfg(test)]
    pub(super) fn told(events: Vec<AgentEvent>, missed: Vec<String>) -> Self {
        Self {
            stop: Arc::default(),
            told: Arc::new(Mutex::new(Told { events, missed })),
        }
    }
}

impl Drop for Presser {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn lock(told: &Mutex<Told>) -> MutexGuard<'_, Told> {
    told.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What is left to do on a page. One screen of it is finished before the next one: what the
/// latest press brought up, its forms and the windows they open come before what was there
/// earlier.
#[derive(Default)]
struct Left {
    open: Vec<Open>,
    /// Those that did not show.
    unseen: Vec<Open>,
    forms: Vec<Unsent>,
    /// The presses in the order in which something first showed after them.
    order: Vec<Option<String>>,
    /// The controls in the items of a list.
    rows: HashSet<String>,
}

/// A thing of [`Left`], by its place there.
#[derive(Clone, Copy)]
enum Item {
    Control(usize),
    Form(usize),
}

impl Left {
    fn note(&mut self, after: &Option<String>) {
        if !self.order.contains(after) {
            self.order.push(after.clone());
        }
    }

    fn add(&mut self, controls: &mut Vec<Open>, mut forms: Vec<Unsent>) {
        for control in controls.drain(..) {
            // The question before something is deleted is not answered.
            let asks = control.after.as_deref().is_some_and(takes_away);
            if !asks && !self.open.contains(&control) {
                self.note(&control.after);
                self.open.push(control);
            }
        }
        for form in &forms {
            self.note(&form.after);
        }
        self.forms.append(&mut forms);
    }

    /// What to do next, the first one first. `last`: the last press.
    fn items(&self, last: &Option<String>) -> Vec<Item> {
        // What closes something comes behind what showed with it. What takes something back is at
        // the very end, and what deletes behind that: others can need what is there.
        let key = |after: &Option<String>, back: (bool, bool), turn: u8| {
            let of_last = last.is_some() && after == last;
            let shown = self.order.iter().position(|press| press == after);
            (back, !of_last, Reverse(shown), turn)
        };
        let controls = self.open.iter().enumerate().map(|(at, control)| {
            let Open { label, after } = control;
            // The rows of a list do what the first ones did, and the buttons of the screen each
            // do something else.
            let turn = match closes(label) {
                true => 3,
                false if self.rows.contains(label) => 2,
                false => 0,
            };
            let back = (takes_away(label), takes_back(label));
            (key(after, back, turn), Item::Control(at))
        });
        let forms = self.forms.iter().enumerate();
        let forms = forms.map(|(at, form)| (key(&form.after, (false, false), 1), Item::Form(at)));
        let mut items: Vec<_> = controls.chain(forms).collect();
        items.sort_by_key(|(key, _)| *key);
        items.into_iter().map(|(_, item)| item).collect()
    }
}

/// Press what `job` names and what that uncovers. Returns what did not show.
fn press(
    hands: &dyn Hands,
    job: &PressJob,
    stop: &AtomicBool,
    tell: &dyn Fn(AgentEvent),
) -> Vec<String> {
    let mut worker = Worker {
        hands,
        job,
        tell,
        stop,
        fresh: true,
        waited: false,
        last: None,
        since: Vec::new(),
        aside: Vec::new(),
        forms: Vec::new(),
        strokes: Vec::new(),
        first: Vec::new(),
        idle: Vec::new(),
        again: 0,
    };
    worker.look();
    if job.glance {
        hands.wait(LOOK_AGAIN);
        return Vec::new();
    }
    let mut left = Left::default();
    left.note(&None);
    let mut found = job.open.clone();
    let mut gestures = GESTURES
        .iter()
        .filter(|label| job.walks && !job.again && may_do(label, job.own_site));
    if job.walks {
        found.append(&mut hands.uncovered());
        // A page can load what it shows after it is there.
        if found.is_empty() {
            hands.wait(LOOK_AGAIN);
            worker.look();
        }
    }
    // What was not there does not count as a press.
    let (mut called, mut lost) = (hands.called(), 0);
    let mut lost_after: HashMap<Option<String>, usize> = HashMap::new();
    // The presses in a row that called nothing new, on each screen of the page.
    let mut in_vain: HashMap<Option<String>, usize> = HashMap::new();
    let mut here: Option<String> = None;
    let mut presses = 0;
    let mut early = ["hold \"0\"", "contextmenu \"0\""].to_vec();
    early.retain(|label| job.walks && !job.again && may_do(label, job.own_site));
    // What was switched off when it came up. It can wake up after any press.
    let mut off: Vec<Open> = Vec::new();
    // What stands on a screen that is done.
    let (mut cut, mut cut_forms): (Vec<Open>, Vec<Unsent>) = (Vec::new(), Vec::new());
    // What nobody here may press, for an agent.
    let mut not_ours: Vec<Open> = Vec::new();
    let mut missing: Vec<Open> = Vec::new();
    loop {
        worker.leave_layer();
        found.append(&mut hands.uncovered());
        found.append(&mut worker.aside);
        // What stands in a form of the user's own site is theirs.
        let forms = match job.own_site {
            true => Vec::new(),
            false => hands.unsent(),
        };
        worker.forms.extend(forms.iter().cloned());
        if worker.fresh && worker.first.is_empty() {
            let first = found.iter().filter(|control| control.after.is_none());
            let first = first.filter(|control| hands.find(&control.label).is_some());
            worker.first = first.take(6).map(|control| control.label.clone()).collect();
        }
        let rows = found.iter().filter(|control| hands.is_row(&control.label));
        left.rows.extend(rows.map(|control| control.label.clone()));
        left.add(&mut found, forms);
        left.open.retain(|control| !hands.repeats(&control.label));
        // One address can have many screens, and each calls something of its own.
        let now = hands.called();
        if now > called {
            in_vain.remove(&here);
        }
        called = now;
        let screens = in_vain.keys().any(Option::is_some) || here.is_some();
        let done = |screen: &Option<String>| in_vain.get(screen).is_some_and(|n| *n >= PRESSES);
        let most = match screens {
            true => MOST_OF_SCREENS,
            false => MOST_PRESSES,
        };
        let ends = presses >= most || lost >= LOST || !screens && done(&None);
        if ends || worker.stopped() {
            break;
        }
        not_ours.extend(
            left.open
                .extract_if(.., |control| !worker.may(&control.label)),
        );
        let awake = off.iter().position(|control| {
            let r = worker.shown(control);
            r.is_some_and(|r| !hands.is_off(&r))
        });
        if let Some(at) = awake {
            left.open.push(off.remove(at));
        }
        if presses >= EARLY
            && let Some(label) = early.pop()
            && hands.on_page()
            && hands.hears(label)
            && worker.gesture(label)
        {
            continue;
        }
        let items = left.items(&worker.last);
        let woke = awake.map(|_| Item::Control(left.open.len() - 1));
        let first = woke.iter().chain(&items);
        let mut shown = first.cloned().find_map(|item| match item {
            Item::Control(at) => Some((item, worker.shown(&left.open[at])?)),
            Item::Form(at) => worker
                .is_near(&left.forms[at])
                .then(|| (item, String::new())),
        });
        // A control that did not show before can be there by now.
        if shown.is_none() {
            let there = |control: &Open| worker.shown(control);
            if let Some(at) = left
                .unseen
                .iter()
                .position(|control| there(control).is_some())
            {
                left.open.push(left.unseen.remove(at));
                let at = left.open.len() - 1;
                shown = worker.shown(&left.open[at]).map(|r| (Item::Control(at), r));
            }
        }
        let (next, r) = match (shown, items.first()) {
            (Some((Item::Form(at), _)), _) | (None, Some(&Item::Form(at))) => {
                let form = left.forms.remove(at);
                let screen = form
                    .after
                    .as_deref()
                    .and_then(|after| hands.screen_of(after));
                if done(&screen) {
                    cut_forms.push(form);
                    continue;
                }
                worker.fill(&form);
                here = screen;
                *in_vain.entry(here.clone()).or_default() += 1;
                presses += 1;
                continue;
            }
            (Some((Item::Control(at), r)), _) => (left.open.remove(at), r),
            (None, Some(&Item::Control(at))) => {
                let next = left.open.remove(at);
                match worker.reach(&next) {
                    Some(r) => (next, r),
                    None => {
                        let times = lost_after.entry(next.after.clone()).or_default();
                        *times += 1;
                        if *times >= LOST_TOGETHER && next.after.is_some() {
                            let same = |control: &mut Open| control.after == next.after;
                            left.unseen.extend(left.open.extract_if(.., same));
                        }
                        left.unseen.push(next);
                        lost += 1;
                        presses += 1;
                        continue;
                    }
                }
            }
            // At last what no control of the page tells of.
            (None, None) => {
                if job.walks && !job.again && !hands.on_page() {
                    worker.load();
                }
                match hands.on_page() && gestures.any(|label| worker.gesture(label)) {
                    true => continue,
                    false => break,
                }
            }
        };
        let screen = hands.screen_of(&next.label);
        if done(&screen) {
            cut.push(next);
            continue;
        }
        if hands.is_off(&r) {
            off.push(next);
            continue;
        }
        here = screen;
        *in_vain.entry(here.clone()).or_default() += 1;
        lost_after.remove(&next.after);
        (presses, lost) = (presses + 1, 0);
        let before = hands.state();
        let (text, (_, made)) = (hands.text(), hands.calls_of(&next.label));
        let known = hands.known();
        worker.press(&next.label, &r);
        worker.look();
        worker.speak_as_before(&r);
        let now = worker.go_on(&next.label, before);
        // A button that called nothing and brought a sentence about what is missing is not done.
        if now.mark != before.mark && hands.on_page() && hands.calls_of(&next.label).1 == made {
            let says = new_lines(&text, &hands.text());
            if hands.note_missing(&next.label, &says) {
                missing.push(next.clone());
            }
        }
        let button = matches!(
            explore_ledger::role_of(&next.label),
            "button" | "clickable" | "generic"
        );
        let nothing = hands.calls_of(&next.label).1 == made && hands.known() == known;
        let nothing = nothing && hands.on_page() && !hands.takes_an_item(&next.label);
        if button && nothing && !closes(&next.label) && !takes_back(&next.label) {
            worker.idle.push(next.label.clone());
        }
        if now.mark != before.mark {
            worker.press_others(&next.label, &r);
        }
        if job.walks && now.surface && now.mark != before.mark && hands.on_page() {
            worker.stroke(&next.label);
        }
    }
    // What the limit cut is open work, for somebody else.
    left.forms.append(&mut cut_forms);
    hands.give_back(&left.forms);
    // Its links are read from the tab.
    if job.walks && !worker.stopped() && !hands.on_page() {
        let _ = worker.call("browser_navigate", json!({ "url": job.url }));
        worker.look();
    }
    let left = left.open.into_iter().chain(left.unseen);
    let left = left.chain(cut).chain(off).chain(not_ours).chain(missing);
    left.map(|control| control.label).collect()
}

/// Whether the presser does the gesture `label`. On the user's own site only the pointer rests
/// on something: nothing says what comes of the others.
fn may_do(label: &str, own_site: bool) -> bool {
    !own_site || explore_ledger::role_of(label) == "hover"
}

/// Whether the control `label` shows the next part of something, so that a second press shows
/// yet another one.
fn goes_on(label: &str) -> bool {
    const NEXT: [&str; 10] = [
        "next",
        "older",
        "forward",
        "weiter",
        "suivant",
        "siguiente",
        "\u{bb}",
        "\u{203a}",
        "\u{2192}",
        "\u{25b6}",
    ];
    // Next and more in Korean.
    const KOREAN: [&str; 3] = [
        "\u{b2e4}\u{c74c}",
        "\u{b354} \u{bcf4}\u{ae30}",
        "\u{b354}\u{bcf4}\u{ae30}",
    ];
    let label = without_count(label).to_lowercase();
    let name = label.split_once(' ').map_or("", |(_, name)| name);
    let name = name.trim_matches('"');
    let words: Vec<&str> = name.split_whitespace().collect();
    // `More options` opens a menu.
    words.len() < 4
        && (words.iter().any(|word| NEXT.contains(word))
            || words.last() == Some(&"more")
            || KOREAN.iter().any(|word| name.contains(word)))
}

/// Whether the control `label` closes what the last press opened. What else stands there comes
/// first.
fn closes(label: &str) -> bool {
    let label = without_count(label).to_lowercase();
    let name = label.split_once(' ').map_or("", |(_, name)| name);
    let first = name.trim_matches('"').split([' ', '"']).next();
    is_cross(&label)
        || matches!(
            first,
            Some("cancel" | "close" | "dismiss" | "\u{cde8}\u{c18c}" | "\u{b2eb}\u{ae30}")
        )
}

/// What a person writes into the field `label` who only wants to see what it sends: `text`,
/// or what its name or its kind asks for.
fn value_for(label: &str, text: &str) -> String {
    let in_a_week = || {
        let now = std::time::SystemTime::now();
        let since = now.duration_since(std::time::UNIX_EPOCH);
        let at = since.map_or(0, |since| since.as_millis() as u64) + 7 * 24 * 60 * 60 * 1000;
        let day = rever_core::time::to_iso_string(at);
        day.and_then(|day| Some(day.get(..10)?.to_owned()))
            .unwrap_or_else(|| "2030-01-15".to_owned())
    };
    match explore_ledger::role_of(label) {
        "spinbutton" => return "1".to_owned(),
        "Date" => return in_a_week(),
        "DateTime" => return format!("{}T10:30", in_a_week()),
        "InputTime" => return "10:30".to_owned(),
        _ => {}
    }
    // The names in Korean are mail, phone and mobile, address of a page, date and day, time,
    // amount, count, price, number and age.
    const KINDS: [(&[&str], &str); 5] = [
        (
            &[
                "email",
                "mail",
                "\u{c774}\u{ba54}\u{c77c}",
                "\u{ba54}\u{c77c}",
            ],
            "test@example.com",
        ),
        (
            &[
                "phone",
                "mobile",
                "tel",
                "\u{c804}\u{d654}",
                "\u{d734}\u{b300}",
            ],
            "010-0000-0000",
        ),
        (
            &["url", "link", "website", "webhook", "\u{b9c1}\u{d06c}"],
            "https://example.com",
        ),
        (&["time", "\u{c2dc}\u{ac04}", "\u{c2dc}\u{ac01}"], "10:30"),
        (
            &[
                "age",
                "amount",
                "count",
                "number",
                "price",
                "qty",
                "quantity",
                "size",
                "total",
                "\u{ae08}\u{c561}",
                "\u{c218}\u{b7c9}",
                "\u{ac00}\u{aca9}",
                "\u{c778}\u{c6d0}",
                "\u{b098}\u{c774}",
            ],
            "1",
        ),
    ];
    let label = label.to_lowercase();
    let words: Vec<&str> = label.split(|c: char| !c.is_alphanumeric()).collect();
    let names = |names: &[&str]| {
        let named = |name: &&str| words.contains(name) || !name.is_ascii() && label.contains(name);
        names.iter().any(named)
    };
    if names(&["date", "day", "\u{b0a0}\u{c9dc}", "\u{c77c}\u{c790}"]) {
        return in_a_week();
    }
    let kind = KINDS.iter().find(|(kind, _)| names(kind));
    kind.map_or(text, |(_, value)| value).to_owned()
}

/// What a page says `now` and did not say `before`, in one line and a sentence or two.
fn new_lines(before: &str, now: &str) -> String {
    let had: HashSet<&str> = before.lines().map(str::trim).collect();
    let lines = now.lines().map(str::trim);
    let new = lines.filter(|line| !line.is_empty() && !had.contains(line));
    let new: Vec<&str> = new.take(4).collect();
    new.join(" / ").chars().take(240).collect()
}

/// What goes into the field `label` when the page did not take `had`: a longer text with a number
/// in it, a larger number, a day in the past, as a birthday is one. `None` when there is nothing else to try.
fn other_value(label: &str, had: &str, text: &str) -> Option<String> {
    if had == text {
        return Some(format!(
            "{text} 12, and some more words that say what it is about"
        ));
    }
    match (explore_ledger::role_of(label), had) {
        ("Date" | "DateTime", _) => Some(format!("1990-05-15{}", had.get(10..)?)),
        (_, "1") => Some("25".to_owned()),
        (_, "010-0000-0000") => Some("01000000000".to_owned()),
        _ => None,
    }
}

/// Whether the box `label` is one a form asks for before it goes: it agrees to something.
fn agrees(label: &str) -> bool {
    // Agree and consent, terms, and confirm in Korean.
    const NAMES: [&str; 8] = [
        "accept",
        "agree",
        "confirm",
        "terms",
        "understand",
        "\u{b3d9}\u{c758}",
        "\u{c57d}\u{ad00}",
        "\u{d655}\u{c778}",
    ];
    let label = label.to_lowercase();
    NAMES.iter().any(|name| label.contains(name))
}

struct Worker<'a> {
    hands: &'a dyn Hands,
    job: &'a PressJob,
    tell: &'a dyn Fn(AgentEvent),
    stop: &'a AtomicBool,
    /// The page is as it loaded.
    fresh: bool,
    /// It had its time to show what it loads.
    waited: bool,
    /// The last press.
    last: Option<String>,
    /// The presses since the page loaded.
    since: Vec<String>,
    /// What showed while a form was filled in.
    aside: Vec<Open>,
    /// The forms of the page so far.
    forms: Vec<Unsent>,
    /// The press before each stroke on a drawn surface.
    strokes: Vec<String>,
    /// Some of what the page showed when it had loaded.
    first: Vec<String>,
    /// The buttons that did nothing when they were pressed: they can wait for a choice.
    idle: Vec<String>,
    /// How often one of them was pressed again.
    again: usize,
}

impl Worker<'_> {
    /// The user stopped the scan, or its turn is over: from here on nothing is done any more.
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    /// Whether the presser may press `label`. On the user's own site it has a list of what it
    /// may do and not of what it may not: no word of a button says that it is harmless.
    fn may(&self, label: &str) -> bool {
        match is_gesture(label) {
            true => may_do(label, self.job.own_site),
            false => !self.job.own_site || self.hands.opens(label),
        }
    }

    /// Call a tool of the scan on the tab.
    fn call(&self, tool: &str, args: Value) -> Result<String, String> {
        match args["ref"].as_str() {
            None => self.tell_and_call(tool, args),
            Some(r) => self.on_ref(r, |r| {
                let mut args = args.clone();
                args["ref"] = json!(r);
                self.tell_and_call(tool, args)
            }),
        }
    }

    /// `call` with the ref `r`. The page can change after the snapshot that `r` is of: then it
    /// is called once more, with what has the same name in a new one.
    fn on_ref(
        &self,
        r: &str,
        call: impl Fn(&str) -> Result<String, String>,
    ) -> Result<String, String> {
        let label = self.hands.label(r);
        let mut said = call(r);
        // A clock does not count any more, and in the next snapshot it has another name.
        if said.as_ref().is_err_and(|error| error.contains(TICKS)) {
            said = call(r);
        }
        if !said.as_ref().is_err_and(|error| error.contains(OUTDATED)) {
            return said;
        }
        self.look();
        match label.and_then(|label| self.hands.find(&label)) {
            Some(r) => call(&r),
            None => said,
        }
    }

    /// Call the tool, and tell the scan as a model's session does.
    fn tell_and_call(&self, tool: &str, mut args: Value) -> Result<String, String> {
        // A look at the page asks the site for nothing.
        if tool != "browser_snapshot" {
            self.job.pause.wait(|| self.stopped());
        }
        if self.stopped() {
            return Err("the scan was stopped".to_owned());
        }
        args["tab"] = json!(format!("t{}", self.job.tab));
        let command = format!(
            "revb call {tool} '{}'",
            args.to_string().replace('\'', "'\\''")
        );
        let called = AgentEvent::ToolCall("Bash".to_owned(), json!({ "command": command }));
        (self.tell)(called);
        let result = self.hands.call(tool, args);
        let (Ok(text) | Err(text)) = &result;
        (self.tell)(AgentEvent::ToolResult("Bash".to_owned(), text.clone()));
        result
    }

    /// Read the whole page, without what it hides.
    fn look(&self) {
        let _ = self.call("browser_snapshot", json!({ "belowFold": true }));
    }

    /// The ref of `control` when the page shows it now.
    fn shown(&self, control: &Open) -> Option<String> {
        let here = self.hands.on_page();
        here.then(|| self.hands.find(&control.label)).flatten()
    }

    /// Load the page anew.
    fn load(&mut self) {
        let _ = self.call("browser_navigate", json!({ "url": self.job.url }));
        (self.fresh, self.waited, self.last) = (true, false, None);
        self.since.clear();
        self.look();
        // An application takes its time until its first screen is there.
        for _ in 0..STARTS {
            let there = |label: &String| self.hands.find(label).is_some();
            if self.first.is_empty() || self.first.iter().any(there) || self.stopped() {
                break;
            }
            self.hands.wait(LOOK_AGAIN);
            self.look();
        }
    }

    /// Bring up `control` with the presses that lead to it. Its ref, when it shows.
    fn reach(&mut self, control: &Open) -> Option<String> {
        let after = control.after.as_ref();
        let way = after.map(|after| self.way(after)).unwrap_or_default();
        if !self.fresh || !self.hands.on_page() {
            // The menu that leads there can be on the page now.
            let shows = |step: &String| !is_gesture(step) && self.hands.find(step).is_some();
            let from = way.iter().rposition(shows);
            let from = from.filter(|_| self.hands.on_page());
            if let Some(from) = from
                && self.go(&way[from..])
                && let Some(r) = self.hands.find(&control.label)
            {
                return Some(r);
            }
            self.load();
        }
        self.go(&way)
            .then(|| self.wait_for(&control.label))
            .flatten()
    }

    /// The presses that bring up what showed after `label`, with it as the last. Before a stroke
    /// comes the press that it was tried after.
    fn way(&self, label: &str) -> Vec<String> {
        let mut way = self.hands.way(label);
        let first = way
            .first()
            .filter(|first| explore_ledger::role_of(first) == "stroke");
        let nth = first.and_then(|first| first.split('"').nth(1)?.parse::<usize>().ok());
        let before = nth.and_then(|nth| self.strokes.get(nth.checked_sub(1)?));
        if let Some(before) = before {
            way.splice(0..0, self.hands.way(before));
        }
        way
    }

    /// Press `label` again as long as it shows another part of something: the next pictures of a
    /// strip, older messages. What comes at the end can be a call of its own. `before`: how the
    /// page looked before the first press. Returns how it looks after the last one.
    /// Two presses in vain are enough, which call nothing and show nothing new to press.
    fn go_on(&mut self, label: &str, before: PageState) -> PageState {
        let mut now = self.hands.state();
        let mut looks = vec![before.mark, now.mark];
        let (mut known, mut in_vain) = (self.hands.known(), 0);
        let times = if goes_on(label) { NEXTS } else { 0 };
        for _ in 0..times {
            let (called, made) = self.hands.calls_of(label);
            let shows = self.hands.on_page() && before.mark != now.mark;
            let shows = shows && self.may(label) && !self.stopped();
            let Some(r) = shows.then(|| self.hands.find(label)).flatten() else {
                break;
            };
            self.press(label, &r);
            self.look();
            now = self.hands.state();
            // It calls what it called before, or the page is one that was there.
            let (now_called, now_made) = self.hands.calls_of(label);
            let same = now_made > made && now_called == called;
            let now_known = self.hands.known();
            in_vain = match now_called > called || now_known > known {
                true => 0,
                false => in_vain + 1,
            };
            known = now_known;
            if same || in_vain > 1 || looks.contains(&now.mark) {
                break;
            }
            looks.push(now.mark);
        }
        now
    }

    /// A press of `label`, at `r` in an item of a list, changed the page: it can have put the item
    /// into a basket or a comparison. Some of these do nothing with one alone, so two more go in.
    fn press_others(&mut self, label: &str, r: &str) {
        let label = uncounted(label);
        if takes_back(label) || !self.hands.takes_an_item(label) {
            return;
        }
        let mut had = vec![r.to_owned()];
        let others = self.hands.in_its_place(label);
        self.wake();
        for nth in 2..=3 {
            // The one that was pressed can have another name now.
            let mut names = vec![label.to_owned(), format!("{label} #{nth}")];
            names.extend(others.get(nth - 2).cloned());
            let here = self.hands.on_page() && self.may(label) && !self.stopped();
            let mut others = names.iter().filter_map(|name| self.hands.find(name));
            let next = others.find(|other| !had.contains(other));
            let Some(r) = next.filter(|_| here) else {
                break;
            };
            self.press(label, &r);
            self.look();
            had.push(r);
            self.wake();
        }
    }

    /// Something was chosen in a list. Press the buttons again that did nothing before: `Compare`
    /// wants two.
    fn wake(&mut self) {
        for label in self.idle.clone().into_iter().rev().take(IDLE) {
            let there = self.hands.on_page() && !self.stopped() && self.again < AGAIN;
            let r = there.then(|| self.hands.find(&label)).flatten();
            let Some(r) = r.filter(|r| !self.hands.is_off(r) && self.may(&label)) else {
                continue;
            };
            let (made, known) = (self.hands.calls_of(&label).1, self.hands.known());
            self.press(&label, &r);
            self.look();
            self.again += 1;
            if self.hands.calls_of(&label).1 > made || self.hands.known() > known {
                self.idle.retain(|idle| *idle != label);
            }
        }
    }

    /// A press of `label` changed a page on which something is drawn: it can wait for somebody to
    /// draw an area, as the tools of Leaflet.draw and Mapbox GL Draw do.
    fn stroke(&mut self, label: &str) {
        if self.strokes.len() < STROKES && may_do("stroke \"0\"", self.job.own_site) {
            self.strokes.push(label.to_owned());
            self.gesture(&format!("stroke \"{}\"", self.strokes.len()));
        }
    }

    /// Press each of the `steps`. False when one does not show.
    fn go(&mut self, steps: &[String]) -> bool {
        steps.iter().all(|step| {
            let r = self.may(step).then(|| self.wait_for(step)).flatten();
            r.is_some_and(|r| {
                self.press(step, &r);
                self.look();
                true
            })
        })
    }

    /// Whether the page shows `form` now.
    fn shows(&self, form: &Unsent) -> bool {
        let first = form.fields.first();
        self.hands.on_page() && first.is_some_and(|first| self.hands.find(first).is_some())
    }

    /// Close a layer that says it cannot be undone. Nothing in it is pressed but what leaves it, and
    /// on the user's own site nothing at all: there the Escape key or a new load ends it.
    fn leave_layer(&mut self) {
        for _ in 0..2 {
            let Some(out) = self.hands.way_out().filter(|_| !self.stopped()) else {
                return;
            };
            match out.filter(|_| !self.job.own_site) {
                Some(r) => {
                    let _ = self.call("browser_click", json!({ "ref": r }));
                }
                None => {
                    self.hands.escape();
                    self.hands.wait(LOOK_AGAIN);
                }
            }
            self.look();
        }
        if self.hands.way_out().is_some() && !self.stopped() {
            self.load();
        }
    }

    /// When the last press, at `r`, changed the language of the site, put it back: every page
    /// would show its controls once more under other names.
    fn speak_as_before(&mut self, r: &str) {
        let before = self.hands.other_language().or(self.job.language.clone());
        let Some(lang) = before.filter(|_| !self.stopped()) else {
            return;
        };
        // On the user's own site nobody presses a button to take back what a tab did.
        if self.job.own_site {
            return self.hands.keep_language();
        }
        (self.fresh, self.last) = (false, None);
        // By its name. The control that was pressed is a switch between two, or it opens a list
        // with the name.
        for at in [None, Some(r), None] {
            let at = at.map(str::to_owned);
            let Some(at) = at.or_else(|| self.hands.ref_of_language(&lang)) else {
                continue;
            };
            let options = self.options(&at);
            let code = code_of(&lang);
            let is_it = |option: &&String| language_named(option) == Some(code.as_str());
            let _ = match options.iter().find(is_it).or(options.first()) {
                Some(option) => {
                    let args = json!({ "ref": at, "values": [option] });
                    self.call("browser_select_option", args)
                }
                None => self.call("browser_click", json!({ "ref": at })),
            };
            self.hands.wait(LOOK_AGAIN);
            self.look();
            if self.hands.other_language().is_none() {
                return;
            }
        }
        self.load();
        if self.hands.other_language().is_some() {
            self.hands.keep_language();
        }
    }

    fn did(&mut self, label: &str) {
        (self.fresh, self.waited) = (false, false);
        self.last = Some(label.to_owned());
        self.since.push(label.to_owned());
    }

    /// Do one of the [`GESTURES`] and see what came of it. False when the page has nothing for
    /// it.
    fn gesture(&mut self, label: &str) -> bool {
        self.job.pause.wait(|| self.stopped());
        if self.stopped() {
            return false;
        }
        let (before, called) = (self.hands.state(), self.hands.called());
        match self.hands.gesture(label) {
            Some(true) => {}
            Some(false) => {
                self.hands.came_of(label, false);
                return false;
            }
            None => return false,
        }
        self.did(label);
        self.hands.wait(time_of(label));
        self.look();
        let changed = self.hands.state().mark != before.mark;
        self.hands
            .came_of(label, changed || self.hands.called() > called);
        true
    }

    /// Whether the page shows `form` now, and no other one that came up later lies over it.
    fn is_near(&self, form: &Unsent) -> bool {
        let came_up = |form: &Unsent| match &form.after {
            Some(after) => {
                let at = self.since.iter().rposition(|press| press == after);
                at.map(|at| at + 1)
            }
            None => Some(0),
        };
        let Some(at) = came_up(form).filter(|_| self.shows(form)) else {
            return false;
        };
        let later = |other: &&Unsent| came_up(other).is_some_and(|other| other > at);
        !self
            .forms
            .iter()
            .filter(later)
            .any(|other| self.shows(other))
    }

    /// The ref of a control of a form at work. Its page changes while it is filled in.
    fn ref_of(&self, label: &str) -> Option<String> {
        self.hands.find(label).or_else(|| {
            self.look();
            self.hands.find(label)
        })
    }

    /// Fill `form` in with plain values and send it. What it asks for beside them is for a
    /// model: the scan sends one for a form that was not sent.
    fn fill(&mut self, form: &Unsent) {
        let Some(first) = form.fields.first() else {
            return;
        };
        if !self.is_near(form) {
            let first = Open {
                label: first.clone(),
                after: form.after.clone(),
            };
            if self.reach(&first).is_none() {
                return;
            }
        }
        (self.fresh, self.waited) = (false, false);
        for (at, field) in form.fields.iter().enumerate() {
            if self.stopped() {
                return;
            }
            let Some(r) = self.ref_of(field) else {
                continue;
            };
            // Where no button sends them, each field is one of its own: the Enter key sends it,
            // or the page takes it when it has not changed for a moment.
            let alone = form.senders.is_empty();
            // A site can have given a code for what the field looks up.
            let known = self.hands.known_value(field);
            let plain = known.unwrap_or_else(|| value_for(field, &self.job.text));
            // One that searches or narrows a list gets what is in the list.
            let word = || self.hands.word().unwrap_or_else(|| plain.clone());
            // On the user's own site every text says that the scan wrote it.
            let searches = alone && plain == self.job.text && !self.job.own_site;
            let text = match searches {
                // The lines of a sheet take words or numbers, and nothing says which.
                true if at % 2 == 1 => "1".to_owned(),
                true => word(),
                false => plain.clone(),
            };
            let text = self.hands.fits(&r, &text).unwrap_or(text);
            self.type_into(&r, &text, alone);
            if alone {
                self.hands.leave();
                self.hands.wait(SAVED);
            }
        }
        let mut picked = false;
        for choice in &form.choices {
            let role = explore_ledger::role_of(choice);
            let press = match role {
                "checkbox" => agrees(choice),
                // The first one of a group.
                "radio" => !std::mem::replace(&mut picked, true),
                _ => true,
            };
            let press = press && !self.stopped();
            let Some(r) = press.then(|| self.ref_of(choice)).flatten() else {
                continue;
            };
            let option = (role == "combobox").then(|| self.other_option(&r));
            if let Some(Some(option)) = option {
                let args = json!({ "ref": r, "values": [option] });
                let _ = self.call("browser_select_option", args);
                continue;
            }
            let typed = option.is_some() && {
                let word = self.hands.word();
                let word = word.as_deref().unwrap_or(SEARCHED);
                let args = json!({ "ref": r, "text": word, "submit": false });
                self.call("browser_type", args).is_ok()
            };
            match typed {
                true => self.hands.wait(TYPED),
                false => {
                    let _ = self.call("browser_click", json!({ "ref": r }));
                }
            }
            if option.is_some() {
                // A list of the page's own shows its choices now.
                self.look();
                self.aside.append(&mut self.hands.uncovered());
                let is_choice = |open: &Open| explore_ledger::role_of(&open.label) == "option";
                let first = self.aside.iter().position(is_choice);
                let first = first.map(|at| self.aside.remove(at).label);
                if let Some(r) = first.and_then(|label| self.hands.find(&label)) {
                    let _ = self.call("browser_click", json!({ "ref": r }));
                }
                self.aside.retain(|open| !is_choice(open));
            }
        }
        let before = self.hands.text();
        let called = self.hands.called();
        if !self.send(form) {
            self.fill_again(form);
        }
        self.look();
        // It did not go, and what the page says about it is for the agent that gets it.
        if self.hands.called() == called && !form.senders.is_empty() && !self.stopped() {
            let says = new_lines(&before, &self.hands.text());
            self.hands.note_said(form, &says);
        }
    }

    /// Press what can send `form`. Whether it went.
    fn send(&mut self, form: &Unsent) -> bool {
        for sender in form.senders.iter().take(SENDERS) {
            if self.stopped() {
                break;
            }
            let Some(r) = self.ref_of(sender) else {
                continue;
            };
            self.press(sender, &r);
            self.look();
            if !self.shows(form) || self.hands.is_sent(form) {
                return true;
            }
        }
        form.senders.is_empty()
    }

    /// The page did not send `form`: a text can be too short for it, a number too small, or one
    /// more box has to be ticked. No attribute of a field says so, so other values go in once.
    fn fill_again(&mut self, form: &Unsent) {
        for field in &form.fields {
            let had = value_for(field, &self.job.text);
            let other = other_value(field, &had, &self.job.text);
            let Some(other) = other.filter(|_| !self.stopped()) else {
                continue;
            };
            if let Some(r) = self.hands.find(field) {
                let text = self.hands.fits(&r, &other).unwrap_or(other);
                self.type_into(&r, &text, false);
            }
        }
        let is_box =
            |choice: &&String| explore_ledger::role_of(choice) == "checkbox" && !agrees(choice);
        if let Some(r) = form
            .choices
            .iter()
            .find(is_box)
            .and_then(|choice| self.hands.find(choice))
        {
            let _ = self.call("browser_click", json!({ "ref": r }));
        }
        self.send(form);
    }

    fn wait_for(&mut self, label: &str) -> Option<String> {
        if is_gesture(label) {
            return Some(String::new());
        }
        for look in 0..LOOKS {
            if let Some(r) = self.hands.find(label) {
                return Some(r);
            }
            // What was not there after the wait does not come.
            if self.waited || look + 1 == LOOKS || self.stopped() {
                break;
            }
            self.hands.wait(LOOK_AGAIN);
            self.look();
        }
        self.waited = true;
        None
    }

    /// Type `text` into the field `r`, with the Enter key behind it when `submit` says so and
    /// the field takes one: many search while somebody types and have no form to send.
    fn type_into(&self, r: &str, text: &str, submit: bool) {
        let write = |text: &str, submit: bool| {
            let args = json!({ "ref": r, "text": text, "submit": submit });
            self.call("browser_type", args)
        };
        let refused = |said: &str| said.starts_with("Skipped");
        let mut said = write(text, submit);
        if submit && !said.as_ref().is_ok_and(|said| !refused(said)) {
            said = write(text, false);
        }
        // A field for digits throws a word away.
        if said.is_err_and(|error| error.contains(THROWN_AWAY)) {
            let _ = write("1", submit);
        }
    }

    /// Press the control `label`, or do what it is there for.
    fn press(&mut self, label: &str, r: &str) {
        if is_gesture(label) {
            self.gesture(label);
            return;
        }
        self.did(label);
        let click = || self.call("browser_click", json!({ "ref": r }));
        let _ = match explore_ledger::role_of(label) {
            "searchbox" | "textbox" => {
                let word = self.hands.word();
                self.type_into(r, word.as_deref().unwrap_or(SEARCHED), true);
                return self.hands.wait(TYPED);
            }
            "slider" => {
                let slides = |value: &&str| {
                    let args = json!({ "ref": r, "text": value, "submit": false });
                    self.call("browser_type", args).is_ok()
                };
                if SLIDES.iter().any(slides) {
                    return;
                }
                click()
            }
            "combobox" => match self.other_option(r) {
                Some(option) => {
                    let args = json!({ "ref": r, "values": [option] });
                    self.call("browser_select_option", args)
                }
                // A field that suggests something while somebody types. Its choices show next.
                None => {
                    let word = self.hands.word();
                    let word = word.as_deref().unwrap_or(SEARCHED);
                    let args = json!({ "ref": r, "text": word, "submit": false });
                    let typed = self.call("browser_type", args);
                    if typed.is_ok_and(|said| !said.starts_with("Skipped")) {
                        return self.hands.wait(TYPED);
                    }
                    click()
                }
            },
            _ => click(),
        };
    }

    /// An option of the list `r` that is not its first one, which mostly stands for all, and of
    /// languages one that the site does not have. `None` when the control is no list of the
    /// browser's own.
    fn other_option(&self, r: &str) -> Option<String> {
        let options = self.options(r);
        let own = self.job.language.as_deref().map(code_of);
        let other = |option: &&String| {
            let language = language_named(option);
            own.is_some() && language.is_some() && language != own.as_deref()
        };
        let other = options.iter().find(other);
        other.or(options.get(1)).or(options.first()).cloned()
    }

    /// The options of the list `r`. None for a control that is no list of the browser's own.
    fn options(&self, r: &str) -> Vec<String> {
        // No option has this name, and the answer names those there are.
        let ask = |r: &str| {
            let args = json!({
                "tab": format!("t{}", self.job.tab), "ref": r, "values": ["\u{1}"],
            });
            self.hands.call("browser_select_option", args)
        };
        if self.stopped() {
            return Vec::new();
        }
        let said = self.on_ref(r, ask).err();
        let said = said.unwrap_or_default();
        let options = said
            .split_once("options: ")
            .map_or("", |(_, options)| options);
        let options = options.split(" | ").map(str::trim);
        let options = options.filter(|option| !option.is_empty());
        options.map(str::to_owned).collect()
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use rever_tools_api::tool::{BoxFuture, Browser, TabInfo, Tool, ToolDef};
    use rever_tools_api::utils::{ToolResult, ok};

    use super::*;

    /// A control of a small site: what it is, the press that shows it (it is there from the
    /// start without one), and whether a press of it leads to another page.
    type Control = (&'static str, Option<&'static str>, bool);

    /// A page that shows what the last press brought up and nothing else, like a window over
    /// it, and all of it again when it loads.
    struct Site {
        controls: Vec<Control>,
        state: RefCell<State>,
        /// What each press uncovers when nobody was sent for it.
        uncovers: Vec<Open>,
        /// What would only do what others did.
        repeats: Vec<&'static str>,
        /// It takes a form only when it is filled in a second time.
        refuses: bool,
        /// What puts the item it stands in into something.
        takes: Vec<&'static str>,
        /// What only opens something, on the user's own site.
        opens: Option<Vec<&'static str>>,
        /// How many things are done before the user stops the scan.
        stops_after: usize,
        stop: AtomicBool,
        /// Its search box has no form around it.
        no_form: bool,
        /// The form nobody sent, and those that came back.
        form: RefCell<Vec<Unsent>>,
        back: RefCell<Vec<Unsent>>,
        /// What each press calls that no other does.
        calls: bool,
        /// Something is drawn on it.
        surface: bool,
        /// What its lists show.
        word: Option<&'static str>,
        walks: bool,
        /// It has a screen for each first letter of a name, all at its address.
        screens: bool,
        /// Its lists are fields that suggest something while somebody types.
        suggests: bool,
        /// A control that is off until the other one was pressed.
        off: Option<(&'static str, &'static str)>,
        /// The press that opens a layer that cannot be undone, and what leaves it.
        layer: Option<(&'static str, Option<&'static str>)>,
        /// The controls after which it speaks another language, and the one that puts that back.
        languages: Option<(&'static str, &'static str)>,
        /// How many calls its page changes before, so that their refs are refused.
        moves: Cell<usize>,
        /// What changes there is a clock in the names. The same ref works from then on, and no
        /// later snapshot has the names of the first one.
        ticks: bool,
        pause: Arc<SitePause>,
    }

    #[derive(Default)]
    struct State {
        /// The last press, or that the tab left the page.
        pressed: Option<&'static str>,
        away: bool,
        shown: Vec<&'static str>,
        done: Vec<String>,
    }

    impl Site {
        fn of(controls: &[Control]) -> Self {
            Self {
                controls: controls.to_vec(),
                state: RefCell::default(),
                uncovers: Vec::new(),
                repeats: Vec::new(),
                refuses: false,
                takes: Vec::new(),
                opens: None,
                stops_after: usize::MAX,
                stop: AtomicBool::new(false),
                no_form: false,
                form: RefCell::default(),
                back: RefCell::default(),
                calls: false,
                surface: false,
                word: None,
                walks: false,
                screens: false,
                off: None,
                suggests: false,
                languages: None,
                layer: None,
                moves: Cell::new(0),
                ticks: false,
                pause: Arc::new(SitePause::new("https://b.test/")),
            }
        }

        fn job(&self, open: &[(&str, Option<&str>)]) -> PressJob {
            let open = open.iter().map(|(label, after)| Open {
                label: (*label).to_owned(),
                after: after.map(str::to_owned),
            });
            PressJob {
                tab: 3,
                url: "https://b.test/list".to_owned(),
                open: open.collect(),
                own_site: self.opens.is_some(),
                walks: self.walks,
                again: false,
                first_round: true,
                text: "rever test".to_owned(),
                language: None,
                glance: false,
                pause: self.pause.clone(),
            }
        }

        fn work(&self, open: &[(&str, Option<&str>)]) -> (Vec<String>, Vec<String>) {
            let missed = press(self, &self.job(open), &self.stop, &|_| ());
            (std::mem::take(&mut self.state.borrow_mut().done), missed)
        }
    }

    impl Hands for Site {
        fn call(&self, tool: &str, args: Value) -> Result<String, String> {
            let mut state = self.state.borrow_mut();
            assert_eq!(args["tab"], "t3");
            let name = args["ref"].as_str().and_then(|r| r[1..].parse().ok());
            let name = name.map(|at: usize| self.controls[at]);
            if name.is_some() && self.moves.get() > 0 {
                self.moves.set(self.moves.get() - 1);
                state.done.push("refused".to_owned());
                let clock = if self.ticks { TICKS } else { "" };
                return Err(format!("ref \"r0\" {OUTDATED}: its row changed. {clock}"));
            }
            match tool {
                "browser_snapshot" => {
                    let shown = self.controls.iter().filter(|(label, after, _)| {
                        // The press that opened a window stays below it.
                        *after == state.pressed && state.pressed != Some(*label)
                    });
                    let shown: Vec<_> = shown.map(|control| control.0).collect();
                    // A press that shows nothing leaves the page as it is.
                    if !shown.is_empty() || state.away {
                        state.shown = shown;
                    }
                    let ticked = self.ticks && state.done.iter().any(|did| did == "refused");
                    if state.away || ticked {
                        state.shown.clear();
                    }
                }
                "browser_navigate" => {
                    (state.pressed, state.away) = (None, false);
                    state.done.push("load".to_owned());
                }
                "browser_select_option" if args["values"] == json!(["\u{1}"]) => {
                    let list = name.is_some_and(|(label, ..)| label.starts_with("combobox"));
                    let list = list && !self.suggests;
                    let options = "no option matched — options: All | Open | Closed";
                    return Err(if list { options } else { "no list" }.to_owned());
                }
                "browser_type" if self.no_form && args["submit"] == true => {
                    return Err("ref is not inside a <form>".to_owned());
                }
                _ => {
                    let (label, _, leads_away) = name.unwrap();
                    (state.pressed, state.away) = (Some(label), leads_away);
                    let with = args.get("text").or(args.get("values"));
                    let with = with.map(|with| format!(" with {with}")).unwrap_or_default();
                    state.done.push(format!("{label}{with}"));
                }
            }
            if state.done.len() >= self.stops_after {
                self.stop.store(true, Ordering::Relaxed);
            }
            Ok(String::new())
        }

        fn find(&self, label: &str) -> Option<String> {
            let state = self.state.borrow();
            let mut named = (0..self.controls.len()).filter(|&at| self.controls[at].0 == label);
            // Where its page changed, the last one of a name took the place of the first.
            let at = match state.done.iter().any(|did| did == "refused") {
                true => named.last(),
                false => named.next(),
            };
            let shown = state.shown.contains(&label);
            at.filter(|_| shown).map(|at| format!("r{at}"))
        }

        fn label(&self, r: &str) -> Option<String> {
            let at: usize = r[1..].parse().ok()?;
            Some(self.controls[at].0.to_owned())
        }

        fn on_page(&self) -> bool {
            !self.state.borrow().away
        }

        fn uncovered(&self) -> Vec<Open> {
            let state = self.state.borrow();
            let found = self.uncovers.iter();
            let found = found.filter(|open| open.after.as_deref() == state.pressed);
            found
                .filter(|open| !state.done.contains(&open.label))
                .cloned()
                .collect()
        }

        fn unsent(&self) -> Vec<Unsent> {
            self.form.take()
        }

        fn is_sent(&self, form: &Unsent) -> bool {
            let done = &self.state.borrow().done;
            let pressed = |sender: &String| done.iter().filter(|did| *did == sender).count();
            let enough = 1 + usize::from(self.refuses);
            form.senders.iter().any(|sender| pressed(sender) >= enough)
        }

        fn give_back(&self, forms: &[Unsent]) {
            self.back.borrow_mut().extend_from_slice(forms);
        }

        fn called(&self) -> usize {
            if self.calls {
                self.state.borrow().done.len()
            } else {
                0
            }
        }

        fn known(&self) -> usize {
            0
        }

        fn calls_of(&self, label: &str) -> (usize, usize) {
            let done = &self.state.borrow().done;
            let pressed = done.iter().filter(|did| *did == label).count();
            // Its first press sets off something of the page, its third one calls something, and
            // so do those behind it.
            (1 + usize::from(pressed > 2), 1 + pressed.saturating_sub(2))
        }

        fn state(&self) -> PageState {
            let state = self.state.borrow();
            let strokes = |did: &&String| !did.starts_with("stroke");
            PageState {
                surface: self.surface,
                mark: state.done.iter().filter(strokes).count() as i64,
            }
        }

        fn screen_of(&self, label: &str) -> Option<String> {
            let name = label.split('"').nth(1).filter(|_| self.screens)?;
            Some(name[..1].to_owned())
        }

        fn known_value(&self, label: &str) -> Option<String> {
            label.contains("Booking").then(|| "ABC-1234".to_owned())
        }

        fn text(&self) -> String {
            String::new()
        }

        fn note_said(&self, _: &Unsent, _: &str) {}

        fn note_missing(&self, _: &str, _: &str) -> bool {
            false
        }

        fn came_of(&self, _: &str, _: bool) {}

        fn gesture(&self, label: &str) -> Option<bool> {
            let own = self
                .controls
                .iter()
                .find(|control| control.1 == Some(label));
            if let Some((_, Some(label), _)) = own {
                let mut state = self.state.borrow_mut();
                state.pressed = Some(label);
                state.done.push((*label).to_owned());
            }
            own.is_some().then_some(true)
        }

        fn word(&self) -> Option<String> {
            self.word.map(str::to_owned)
        }

        fn fits(&self, r: &str, _: &str) -> Option<String> {
            let label = self.controls[r[1..].parse::<usize>().unwrap()].0;
            label.contains("digits").then(|| "12".to_owned())
        }

        fn leave(&self) {}

        fn way_out(&self) -> Option<Option<String>> {
            let (opens, out) = self.layer?;
            let open = self.state.borrow().pressed == Some(opens);
            open.then(|| out.and_then(|out| self.find(out)))
        }

        fn escape(&self) {
            let mut state = self.state.borrow_mut();
            state.pressed = None;
            state.done.push("escape".to_owned());
        }

        fn other_language(&self) -> Option<String> {
            let (other, _) = self.languages?;
            let now = self.state.borrow().pressed;
            (now == Some(other)).then(|| "en".to_owned())
        }

        fn ref_of_language(&self, lang: &str) -> Option<String> {
            assert_eq!(lang, "en");
            self.find(self.languages?.1)
        }

        fn keep_language(&self) {
            self.state.borrow_mut().done.push("keep".to_owned());
        }

        fn repeats(&self, label: &str) -> bool {
            self.repeats.contains(&label)
        }

        fn is_row(&self, _: &str) -> bool {
            false
        }

        fn in_its_place(&self, _: &str) -> Vec<String> {
            Vec::new()
        }

        fn hears(&self, _: &str) -> bool {
            self.surface
        }

        fn is_off(&self, r: &str) -> bool {
            let label = r[1..].parse().ok().map(|at: usize| self.controls[at].0);
            let (off, wakes) = self.off.unwrap_or_default();
            label == Some(off) && !self.state.borrow().done.iter().any(|did| did == wakes)
        }

        fn takes_an_item(&self, label: &str) -> bool {
            self.takes.contains(&label)
        }

        fn opens(&self, label: &str) -> bool {
            self.opens
                .as_ref()
                .is_some_and(|opens| opens.contains(&label))
        }

        fn way(&self, label: &str) -> Vec<String> {
            let mut way = vec![label.to_owned()];
            while let Some(before) = self
                .controls
                .iter()
                .find(|control| control.0 == way[0])
                .and_then(|control| control.1)
            {
                way.insert(0, before.to_owned());
            }
            way
        }

        fn wait(&self, _: Duration) {}
    }

    const MENU: &str = "button \"Menu\"";
    const EXPORT: &str = "menuitem \"Export\"";
    const AS_FILE: &str = "button \"As a file\"";
    const OTHER: &str = "button \"Other\"";

    #[test]
    fn a_press_that_the_page_was_ahead_of_is_done_once_more_and_not_a_third_time() {
        for (moves, did) in [(1, &["refused", OTHER][..]), (2, &["refused", "refused"])] {
            let site = Site::of(&[(OTHER, None, false)]);
            site.moves.set(moves);
            let (done, _) = site.work(&[(OTHER, None)]);
            assert_eq!(done, did);
        }
    }

    #[test]
    fn a_control_with_a_clock_in_its_name_is_pressed_by_the_same_ref() {
        let mut site = Site::of(&[(OTHER, None, false)]);
        site.moves.set(1);
        site.ticks = true;
        assert_eq!(site.work(&[(OTHER, None)]).0, ["refused", OTHER]);
    }

    #[test]
    fn the_options_of_a_list_are_asked_for_once_more_when_the_page_changed() {
        const LIST: &str = "combobox \"State\"";
        let site = Site::of(&[(LIST, None, false)]);
        site.moves.set(1);
        let (done, _) = site.work(&[(LIST, None)]);
        assert_eq!(done, ["refused", "combobox \"State\" with [\"Open\"]"]);
    }

    #[test]
    fn one_that_walks_finds_the_controls_itself_and_ends_on_its_page() {
        for (walks, did) in [(false, &[OTHER][..]), (true, &[OTHER, "load"])] {
            let mut site = Site::of(&[(OTHER, None, true)]);
            site.uncovers = vec![Open {
                label: OTHER.to_owned(),
                after: None,
            }];
            site.walks = walks;
            assert_eq!(site.work(&[]).0, did);
        }
    }

    #[test]
    fn a_layer_that_cannot_be_undone_is_closed_and_the_walk_goes_on() {
        const DROP: &str = "button \"Drop the project\"";
        const KEEP: &str = "button \"Keep it\"";
        // On the user's own site only what opens something is pressed, there as anywhere.
        let own = Some(vec![DROP, OTHER]);
        for (out, opens, left) in [
            (Some(KEEP), None, KEEP),
            (None, None, "escape"),
            (Some(KEEP), own, "escape"),
        ] {
            let controls = [
                (DROP, None, false),
                (KEEP, Some(DROP), false),
                (OTHER, None, false),
            ];
            let mut site = Site::of(&controls);
            (site.layer, site.opens) = (Some((DROP, out)), opens);
            let did = site.work(&[(DROP, None), (OTHER, None)]).0;
            assert_eq!(did[..2], [DROP, left]);
            assert_eq!(did.last().unwrap(), OTHER);
        }
    }

    #[test]
    fn a_press_that_changes_the_language_is_taken_back() {
        const DE: &str = "button \"Deutsch\"";
        const EN: &str = "button \"English\"";
        // The page shows the name of the other one then, or it does not and loads anew.
        for (back, did) in [
            (EN, [DE, EN, "load", OTHER]),
            ("button \"None\"", [DE, DE, "load", OTHER]),
        ] {
            let controls = [
                (DE, None, false),
                (EN, Some(DE), false),
                (OTHER, None, false),
            ];
            let mut site = Site::of(&controls);
            site.languages = Some((DE, back));
            assert_eq!(site.work(&[(DE, None), (OTHER, None)]).0, did);
        }
    }

    #[test]
    fn a_form_is_filled_in_with_plain_values_and_sent_after_the_controls() {
        const NAME: &str = "textbox \"Name\"";
        const MAIL: &str = "textbox \"E-mail\"";
        const COUNT: &str = "spinbutton \"Count\"";
        const AGREE: &str = "checkbox \"I agree to the terms\"";
        const NEWS: &str = "checkbox \"Tell me more\"";
        const KIND: &str = "combobox \"Kind\"";
        const SAVE: &str = "button \"Save\"";
        let here = Some(MENU);
        let mut controls = vec![(MENU, None, false), (OTHER, None, false)];
        let form = [NAME, MAIL, COUNT, AGREE, NEWS, KIND, SAVE];
        controls.extend(form.map(|label| (label, here, false)));
        let site = Site::of(&controls);
        let own = |labels: &[&str]| labels.iter().map(|label| (*label).to_owned()).collect();
        site.form.borrow_mut().push(Unsent {
            fields: own(&[NAME, MAIL, COUNT]),
            choices: own(&[AGREE, NEWS, KIND]),
            senders: own(&[SAVE, OTHER]),
            after: Some(MENU.to_owned()),
            ..Unsent::default()
        });
        assert_eq!(
            site.work(&[(OTHER, None)]).0,
            [
                OTHER,
                MENU,
                &format!("{NAME} with \"rever test\""),
                &format!("{MAIL} with \"test@example.com\""),
                &format!("{COUNT} with \"1\""),
                AGREE,
                &format!("{KIND} with [\"Open\"]"),
                SAVE
            ]
        );
    }

    #[test]
    fn what_a_page_says_about_a_form_is_what_was_not_there_before() {
        let before = "Orders\nTitle\nSave";
        let now = "Orders\n Title \nThe title is too short.\n\nSave\nTry again";
        assert_eq!(
            new_lines(before, now),
            "The title is too short. / Try again"
        );
        assert_eq!(new_lines(before, before), "");
        assert_eq!(new_lines("", &"word ".repeat(100)).chars().count(), 240);
    }

    #[test]
    fn a_field_for_a_code_gets_the_one_that_the_site_gave() {
        const BOOKING: &str = "textbox \"Booking number\"";
        const FIND: &str = "button \"Find\"";
        let site = Site::of(&[(BOOKING, None, false), (FIND, None, false)]);
        site.form.borrow_mut().push(Unsent {
            fields: vec![BOOKING.to_owned()],
            senders: vec![FIND.to_owned()],
            ..Unsent::default()
        });
        let typed = format!("{BOOKING} with \"ABC-1234\"");
        assert_eq!(site.work(&[]).0, [typed, FIND.to_owned()]);
    }

    #[test]
    fn a_form_that_did_not_go_gets_other_values_once() {
        const TITLE: &str = "textbox \"Title\"";
        const COUNT: &str = "spinbutton \"Count\"";
        const MAIL: &str = "textbox \"E-mail\"";
        const DAILY: &str = "checkbox \"Daily\"";
        const SAVE: &str = "button \"Save\"";
        let labels = [TITLE, COUNT, MAIL, DAILY, SAVE];
        let own = |labels: &[&str]| labels.iter().map(|label| (*label).to_owned()).collect();
        for refuses in [false, true] {
            let mut site = Site::of(&labels.map(|label| (label, None, false)));
            site.refuses = refuses;
            site.form.borrow_mut().push(Unsent {
                fields: own(&[TITLE, COUNT, MAIL]),
                choices: own(&[DAILY]),
                senders: own(&[SAVE]),
                ..Unsent::default()
            });
            let did = site.work(&[]).0;
            assert_eq!(
                did.iter().filter(|did| *did == SAVE).count(),
                1 + usize::from(refuses)
            );
            let typed = |what: &str| did.iter().filter(|did| did.starts_with(what)).count();
            let twice = 1 + usize::from(refuses);
            assert_eq!([typed(TITLE), typed(COUNT), typed(MAIL)], [twice, twice, 1]);
            assert_eq!(did.contains(&DAILY.to_owned()), refuses, "{did:?}");
        }
        assert_eq!(
            other_value("DateTime \"Born\"", "2026-12-30T10:30", "x").as_deref(),
            Some("1990-05-15T10:30")
        );
    }

    #[test]
    fn what_a_right_press_brings_up_is_pressed_too() {
        const MENU_PRESS: &str = "contextmenu \"0\"";
        const PIN: &str = "menuitem \"Pin\"";
        const COPY: &str = "menuitem \"Copy\"";
        let by = Some(MENU_PRESS);
        let mut site = Site::of(&[(OTHER, None, false), (PIN, by, true), (COPY, by, false)]);
        site.walks = true;
        site.uncovers = [OTHER, PIN, COPY]
            .map(|label| Open {
                label: label.to_owned(),
                after: (label != OTHER).then(|| MENU_PRESS.to_owned()),
            })
            .into();
        let did = site.work(&[]).0;
        assert_eq!(did, [OTHER, MENU_PRESS, PIN, "load", MENU_PRESS, COPY]);
    }

    #[test]
    fn fields_that_nothing_sends_and_a_slider_are_used_one_by_one() {
        const CITY: &str = "textbox \"City\"";
        const COUNT: &str = "spinbutton \"Count\"";
        const CODE: &str = "textbox \"Code of digits\"";
        const LINE: &str = "textbox \"Line four\"";
        const VOLUME: &str = "slider \"Volume\"";
        let mut site = Site::of(&[
            (VOLUME, None, false),
            (CITY, None, false),
            (COUNT, None, false),
            (CODE, None, false),
            (LINE, None, false),
        ]);
        site.word = Some("Bonn");
        site.form.borrow_mut().push(Unsent {
            fields: [CITY, COUNT, CODE, LINE].map(str::to_owned).into(),
            ..Unsent::default()
        });
        let did = site.work(&[(VOLUME, None)]).0;
        let all = [
            format!("{VOLUME} with \"1\""),
            format!("{CITY} with \"Bonn\""),
            format!("{COUNT} with \"1\""),
            format!("{CODE} with \"12\""),
            format!("{LINE} with \"1\""),
        ];
        assert_eq!(did, all);
    }

    #[test]
    fn on_the_users_own_site_only_what_shows_something_is_done_beside_a_press() {
        let done: Vec<&str> = GESTURES
            .into_iter()
            .filter(|label| may_do(label, true))
            .collect();
        assert_eq!(done, ["hover \"0\""]);
        assert!(GESTURES.iter().all(|label| may_do(label, false)));
    }

    #[test]
    fn what_takes_something_back_is_pressed_after_the_others() {
        const CROSS: &str = "button \"Take out\"";
        const ON: &str = "button \"Go on\"";
        const CLEAR: &str = "button \"Clear all\"";
        const REMOVE: &str = "button \"Remove\"";
        let all = [REMOVE, CROSS, CLEAR, ON];
        let site = Site::of(&all.map(|label| (label, None, false)));
        let did = site.work(&all.map(|label| (label, None))).0;
        assert_eq!(did, [ON, CROSS, CLEAR, REMOVE]);
        for label in [
            "button \"Cancel\"",
            "button \"Close window\"",
            "button \"\u{d7}\" #2",
        ] {
            assert!(closes(label) && !takes_back(label), "{label}");
        }
        for label in [
            "button \"Closed orders\"",
            "button \"More\"",
            "button \"Extra\"",
        ] {
            assert!(!closes(label) && !takes_back(label), "{label}");
        }
    }

    #[test]
    fn a_field_gets_the_value_its_name_asks_for() {
        for (label, value) in [
            ("textbox \"Title of the page\"", "x"),
            ("textbox \"Phone\"", "010-0000-0000"),
            ("textbox \"Unit price\"", "1"),
            ("textbox \"Webhook URL\"", "https://example.com"),
            ("InputTime \"From\"", "10:30"),
            (
                "textbox \"\u{c774}\u{ba54}\u{c77c}\u{c744} \u{c785}\u{b825}\"",
                "test@example.com",
            ),
        ] {
            assert_eq!(value_for(label, "x"), value, "{label}");
        }
        let day = value_for("Date \"Start\"", "x");
        assert_eq!(
            (day.len(), value_for("textbox \"Due date\"", "x")),
            (10, day)
        );
    }

    #[test]
    fn what_a_press_uncovers_is_pressed_before_the_page_goes_on() {
        let mut site = Site::of(&[
            (MENU, None, false),
            (OTHER, None, false),
            (EXPORT, Some(MENU), false),
        ]);
        site.uncovers = vec![Open {
            label: EXPORT.to_owned(),
            after: Some(MENU.to_owned()),
        }];
        let (done, missed) = site.work(&[(MENU, None), (OTHER, None)]);
        // The menu covers the page, so that loads once more.
        assert_eq!(done, [MENU, EXPORT, "load", OTHER]);
        assert!(missed.is_empty(), "{missed:?}");
    }

    #[test]
    fn the_way_to_a_control_is_pressed_again() {
        let site = Site::of(&[
            (MENU, None, false),
            (EXPORT, Some(MENU), false),
            (AS_FILE, Some(EXPORT), false),
        ]);
        let (done, missed) = site.work(&[(AS_FILE, Some(EXPORT))]);
        assert_eq!(done, [MENU, EXPORT, AS_FILE]);
        assert!(missed.is_empty(), "{missed:?}");
    }

    #[test]
    fn a_press_that_leads_away_brings_the_presser_back() {
        let site = Site::of(&[(MENU, None, true), (OTHER, None, false)]);
        let (done, _) = site.work(&[(MENU, None), (OTHER, None)]);
        assert_eq!(done, [MENU, "load", OTHER]);
    }

    #[test]
    fn a_control_that_does_not_show_is_named_unless_a_press_brings_it_up() {
        let site = Site::of(&[(OTHER, None, false), (EXPORT, Some(OTHER), false)]);
        // Nobody knows what brings the first two up.
        let (done, missed) = site.work(&[(AS_FILE, None), (EXPORT, None), (OTHER, None)]);
        assert_eq!(done, [OTHER, EXPORT, "load"]);
        assert_eq!(missed, [AS_FILE]);
    }

    #[test]
    fn what_deletes_goes_last_and_its_question_stays_open() {
        const DELETE: &str = "button \"Delete\"";
        let mut site = Site::of(&[
            (DELETE, None, false),
            (AS_FILE, Some(DELETE), false),
            (MENU, None, false),
            (OTHER, None, false),
        ]);
        site.uncovers = vec![Open {
            label: AS_FILE.to_owned(),
            after: Some(DELETE.to_owned()),
        }];
        site.repeats = vec![MENU];
        let (done, missed) = site.work(&[(DELETE, None), (MENU, None), (OTHER, None)]);
        assert_eq!(done, [OTHER, DELETE]);
        assert!(missed.is_empty(), "{missed:?}");
    }

    #[test]
    fn a_search_box_is_searched_and_another_option_of_a_list_is_taken() {
        let (search, list) = ("searchbox \"Find\"", "combobox \"State\"");
        for no_form in [false, true] {
            let mut site = Site::of(&[(search, None, false), (list, None, false)]);
            site.no_form = no_form;
            let (done, _) = site.work(&[(search, None), (list, None)]);
            assert_eq!(
                done,
                [
                    format!("{search} with \"test\""),
                    format!("{list} with [\"Open\"]")
                ]
            );
        }
    }

    #[test]
    fn a_word_is_typed_into_a_list_that_suggests() {
        const TOWN: &str = "combobox \"Town\"";
        let mut site = Site::of(&[(TOWN, None, false)]);
        site.suggests = true;
        assert_eq!(
            site.work(&[(TOWN, None)]).0,
            [format!("{TOWN} with \"test\"")]
        );
    }

    #[test]
    fn on_the_users_own_site_only_what_opens_something_is_pressed() {
        const TAB: &str = "tab \"History\"";
        const ITEM: &str = "button \"Frobnicate\"";
        let others = [
            ITEM,
            "button \"Empty trash\"",
            "button \"Reset\"",
            "button \"Change photo\"",
            "checkbox \"Mail me\"",
            "radio \"Public\"",
            "switch \"Two steps\"",
            "slider \"Volume\"",
            "combobox \"Role\"",
            "searchbox \"Find\"",
            "clickable \"Row\"",
            "link \"Archive\"",
        ];
        let mut controls: Vec<Control> = vec![(MENU, None, false), (TAB, None, false)];
        controls.extend(others.map(|label| (label, None, false)));
        // It stands behind a press that is not allowed, too.
        controls.push((EXPORT, Some(ITEM), false));
        let mut site = Site::of(&controls);
        site.opens = Some(vec![MENU, TAB, EXPORT]);
        let mut open: Vec<_> = controls.iter().map(|control| (control.0, None)).collect();
        open.last_mut().unwrap().1 = Some(ITEM);
        let (did, missed) = site.work(&open);
        let pressed: Vec<&String> = did.iter().filter(|did| *did != "load").collect();
        assert_eq!(pressed, [MENU, TAB]);
        // An agent gets the exact list of the others.
        for label in others.iter().chain([&EXPORT]) {
            assert!(
                missed.iter().any(|left| left == label),
                "{label} in {missed:?}"
            );
        }
    }

    #[test]
    fn nothing_is_done_after_the_user_stopped_the_scan() {
        const NAME: &str = "textbox \"Name\"";
        const TEAM: &str = "textbox \"Team\"";
        const AGREE: &str = "checkbox \"I agree\"";
        const SAVE: &str = "button \"Save\"";
        let labels = [NAME, TEAM, AGREE, SAVE];
        for (after, did) in [
            (1, vec!["Name"]),
            (2, vec!["Name", "Team"]),
            (3, vec!["Name", "Team", "I agree"]),
        ] {
            let mut site = Site::of(&labels.map(|label| (label, None, false)));
            site.stops_after = after;
            let own = |labels: &[&str]| labels.iter().map(|label| (*label).to_owned()).collect();
            site.form.borrow_mut().push(Unsent {
                fields: own(&[NAME, TEAM]),
                choices: own(&[AGREE]),
                senders: own(&[SAVE]),
                ..Unsent::default()
            });
            let done = site.work(&[]).0;
            let done: Vec<&str> = done
                .iter()
                .map(|did| did.split('"').nth(1).unwrap_or(did))
                .collect();
            assert_eq!(done, did);
        }
        // Neither the next control nor the way back to the page.
        let mut site = Site::of(&[(MENU, None, true), (OTHER, None, false)]);
        (site.walks, site.stops_after) = (true, 1);
        assert_eq!(site.work(&[(MENU, None), (OTHER, None)]).0, [MENU]);
    }

    #[test]
    fn a_page_that_uncovers_without_end_ends() {
        let mut site = Site::of(&[(MENU, None, false), (EXPORT, Some(MENU), false)]);
        site.uncovers = (0..500)
            .map(|n| Open {
                label: format!("button \"{n}\""),
                after: Some(MENU.to_owned()),
            })
            .collect();
        let (_, missed) = site.work(&[(MENU, None)]);
        assert!(missed.len() > 400);
    }

    #[test]
    fn a_screen_that_calls_nothing_new_does_not_end_the_others_at_its_address() {
        let label = |n: usize| -> &'static str {
            let screen = if n < 70 { "A" } else { "B" };
            format!("button \"{screen}{n}\"").leak()
        };
        let controls: Vec<Control> = (0..140).map(|n| (label(n), None, false)).collect();
        let open: Vec<_> = controls.iter().map(|control| (control.0, None)).collect();
        for (screens, done) in [(true, 2 * PRESSES), (false, PRESSES)] {
            let mut site = Site::of(&controls);
            site.screens = screens;
            let (did, missed) = site.work(&open);
            let pressed = did.iter().filter(|did| *did != "load").count();
            assert_eq!((pressed, missed.len()), (done, 140 - done), "{screens}");
        }
    }

    #[test]
    fn a_page_with_many_screens_is_gone_through_as_long_as_it_calls_something_new() {
        let label = |n: usize| -> &'static str { format!("button \"{n}\"").leak() };
        let controls: Vec<Control> = (0..150).map(|n| (label(n), None, false)).collect();
        let open: Vec<_> = controls.iter().map(|control| (control.0, None)).collect();
        for (calls, done) in [(true, 150), (false, PRESSES)] {
            let mut site = Site::of(&controls);
            site.calls = calls;
            site.form.borrow_mut().push(Unsent {
                fields: vec!["textbox \"Name\"".to_owned()],
                after: Some(controls[149].0.to_owned()),
                ..Unsent::default()
            });
            let (did, missed) = site.work(&open);
            let pressed = did.iter().filter(|did| *did != "load").count();
            assert!(pressed >= done && missed.len() <= 150 - done, "{calls}");
            // The form that was cut is open again.
            assert_eq!(site.back.borrow().len(), usize::from(!calls), "{calls}");
        }
    }

    #[test]
    fn what_shows_the_next_part_is_pressed_until_it_calls_the_same_again() {
        const NEXT: &str = "button \"Next\"";
        let site = Site::of(&[(NEXT, None, false), (OTHER, None, false)]);
        let did = site.work(&[(NEXT, None), (OTHER, None)]).0;
        assert_eq!(did, [NEXT, NEXT, NEXT, NEXT, OTHER]);
        for (name, goes) in [
            ("Next page", true),
            ("Load more", true),
            ("More", true),
            ("\u{b2e4}\u{c74c}", true),
            ("More options", false),
            ("Say what happens next in the story", false),
            ("Save", false),
        ] {
            assert_eq!(goes_on(&format!("button \"{name}\"")), goes, "{name}");
        }
    }

    #[test]
    fn what_puts_an_item_into_something_is_pressed_for_three_items() {
        const COMPARE: &str = "button \"Compare\"";
        const SECOND: &str = "button \"Compare\" #2";
        const THIRD: &str = "button \"Compare\" #3";
        const FOURTH: &str = "button \"Compare\" #4";
        let all = [COMPARE, SECOND, THIRD, FOURTH, OTHER];
        for (takes, did) in [
            (vec![COMPARE], vec![COMPARE, SECOND, THIRD, OTHER]),
            (Vec::new(), vec![COMPARE, OTHER]),
        ] {
            let mut site = Site::of(&all.map(|label| (label, None, false)));
            site.takes = takes;
            assert_eq!(site.work(&[(COMPARE, None), (OTHER, None)]).0, did);
        }
    }

    #[test]
    fn a_press_beside_something_drawn_is_followed_by_a_stroke() {
        const STROKE: &str = "stroke \"1\"";
        const KEEP: &str = "button \"Keep area\"";
        const HOW: &str = "button \"How\"";
        let by = Some(STROKE);
        let controls = [(MENU, None, false), (KEEP, by, true), (HOW, by, false)];
        let mut site = Site::of(&controls);
        (site.walks, site.surface) = (true, true);
        site.uncovers = vec![
            Open {
                label: MENU.to_owned(),
                after: None,
            },
            Open {
                label: KEEP.to_owned(),
                after: by.map(str::to_owned),
            },
            Open {
                label: HOW.to_owned(),
                after: by.map(str::to_owned),
            },
        ];
        let did = site.work(&[]).0;
        // The way to what a stroke brought up begins with the press before it.
        let first = [MENU, STROKE, KEEP, "load", MENU, STROKE, HOW];
        assert_eq!(did[..7], first, "{did:?}");
    }

    #[test]
    fn one_screen_is_finished_before_the_next() {
        const NEXT: &str = "button \"Next screen\"";
        const NEW: &str = "button \"New\"";
        const PRINT: &str = "button \"Print\"";
        const CLOSE: &str = "button \"Close\"";
        const NAME: &str = "textbox \"Name\"";
        let of = |after: Option<&str>, labels: &[&str]| -> Vec<Open> {
            let open = |label: &&str| Open {
                label: (*label).to_owned(),
                after: after.map(str::to_owned),
            };
            labels.iter().map(open).collect()
        };
        let mut left = Left::default();
        let form = Unsent {
            fields: vec![NAME.to_owned()],
            after: Some(MENU.to_owned()),
            ..Unsent::default()
        };
        left.add(&mut of(None, &[NEXT, "button \"Delete\""]), Vec::new());
        left.add(&mut of(Some(MENU), &[CLOSE, NEW, PRINT]), vec![form]);
        left.add(&mut of(Some(NEW), &[AS_FILE]), Vec::new());
        let named = |last: Option<&str>| -> Vec<String> {
            let items = left.items(&last.map(str::to_owned)).into_iter();
            let name = |item| match item {
                Item::Control(at) => left.open[at].label.clone(),
                Item::Form(at) => left.forms[at].fields[0].clone(),
            };
            items.map(name).collect()
        };
        let all = [AS_FILE, NEW, PRINT, NAME, CLOSE, NEXT, "button \"Delete\""];
        assert_eq!(named(None), all);
        let of_menu = [NEW, PRINT, NAME, CLOSE, AS_FILE, NEXT, "button \"Delete\""];
        assert_eq!(named(Some(MENU)), of_menu);
    }

    #[test]
    fn a_button_that_is_off_is_pressed_as_soon_as_it_wakes_up() {
        const UNDO: &str = "button \"Undo it\"";
        const ADD: &str = "button \"Put in\"";
        let mut site = Site::of(&[
            (UNDO, None, false),
            (ADD, None, false),
            (OTHER, None, false),
        ]);
        site.off = Some((UNDO, ADD));
        let open = [(UNDO, None), (ADD, None), (OTHER, None)];
        assert_eq!(
            site.work(&open),
            (
                vec![ADD.to_owned(), UNDO.to_owned(), OTHER.to_owned()],
                vec![]
            )
        );
        // What never wakes up is told.
        site.off = Some((UNDO, "nothing"));
        let (did, missed) = site.work(&open);
        assert_eq!((did.len(), missed), (2, vec![UNDO.to_owned()]));
    }

    #[test]
    fn a_page_that_is_only_looked_at_gets_no_press() {
        for (glance, presses) in [(true, 0), (false, 1)] {
            let site = Site::of(&[(MENU, None, false)]);
            let label = MENU.to_owned();
            let job = PressJob {
                tab: 3,
                url: "https://b.test/list".to_owned(),
                open: vec![Open { label, after: None }],
                own_site: false,
                walks: true,
                again: false,
                first_round: true,
                text: String::new(),
                language: None,
                glance,
                pause: site.pause.clone(),
            };
            press(&site, &job, &site.stop, &|_| ());
            let did = std::mem::take(&mut site.state.borrow_mut().done);
            assert_eq!(did.iter().filter(|did| *did == MENU).count(), presses);
        }
    }

    /// Lets the site of `pause` want one of `secs`.
    fn begin(pause: &SitePause, secs: &str) {
        pause.answered(rever_scope::site_pause::Answer {
            url: "https://b.test/list",
            sent_ms: rever_scope::site_pause::now_ms(),
            status: 429,
            retry_after: Some(secs),
            is_page: false,
        });
        assert!(pause.is_on());
    }

    #[test]
    fn nothing_is_pressed_while_the_site_wants_a_pause() {
        let open = [(MENU, None)];
        let site = Site::of(&[(MENU, None, false)]);
        begin(&site.pause, "1");
        let since = std::time::Instant::now();
        assert_eq!(site.work(&open).0, [MENU]);
        assert!(since.elapsed() > Duration::from_millis(900));

        // Nor a gesture, and a stop ends the wait at once.
        let mut site = Site::of(&[(OTHER, Some(GESTURES[0]), false)]);
        site.walks = true;
        begin(&site.pause, "60");
        let since = std::time::Instant::now();
        std::thread::scope(|threads| {
            let stop = &site.stop;
            threads.spawn(|| {
                std::thread::sleep(Duration::from_millis(300));
                stop.store(true, Ordering::Relaxed);
            });
            let job = PressJob {
                tab: 3,
                url: "https://b.test/list".to_owned(),
                open: Vec::new(),
                own_site: false,
                walks: true,
                again: false,
                first_round: true,
                text: String::new(),
                language: None,
                glance: false,
                pause: site.pause.clone(),
            };
            press(&site, &job, stop, &|_| ());
        });
        assert!(since.elapsed() < Duration::from_secs(9));
        assert_eq!(site.state.borrow().done, Vec::<String>::new());
    }

    #[test]
    fn a_press_held_by_a_pause_goes_once_to_what_has_its_name_afterwards() {
        let site = Site::of(&[(OTHER, None, false), (OTHER, None, false)]);
        site.moves.set(1);
        begin(&site.pause, "1");
        let clicks = RefCell::new(Vec::new());
        let job = site.job(&[(OTHER, None)]);
        press(&site, &job, &site.stop, &|event| match event {
            AgentEvent::ToolCall(_, input) => {
                let command = input["command"].as_str().unwrap_or_default();
                if command.contains("browser_click") {
                    let r = ["r0", "r1"].into_iter().find(|r| command.contains(r));
                    clicks.borrow_mut().push((r, site.pause.is_on()));
                }
            }
            // The site wants another pause before the second try.
            AgentEvent::ToolResult(_, text) if text.contains(OUTDATED) => begin(&site.pause, "1"),
            _ => (),
        });
        assert_eq!(clicks.take(), [(Some("r0"), false), (Some("r1"), false)]);
        assert_eq!(site.state.borrow().done, ["refused", OTHER]);
    }

    #[test]
    fn a_presser_that_comes_back_makes_no_gestures() {
        for (again, makes) in [(false, true), (true, false)] {
            let mut site = Site::of(&[(OTHER, Some(GESTURES[0]), false)]);
            site.walks = true;
            let job = PressJob {
                tab: 3,
                url: "https://b.test/list".to_owned(),
                open: Vec::new(),
                own_site: false,
                walks: true,
                again,
                first_round: true,
                text: String::new(),
                language: None,
                glance: false,
                pause: site.pause.clone(),
            };
            press(&site, &job, &site.stop, &|_| ());
            let did = std::mem::take(&mut site.state.borrow_mut().done);
            let made = did.iter().any(|did| GESTURES.contains(&did.as_str()));
            assert_eq!(made, makes, "{did:?}");
        }
    }

    #[test]
    fn the_scan_hears_of_each_call_and_its_answer() {
        let told = RefCell::new(Vec::new());
        let site = Site::of(&[(MENU, None, true), (OTHER, None, false)]);
        let open = |label: &str| Open {
            label: label.to_owned(),
            after: None,
        };
        let job = PressJob {
            tab: 3,
            url: "https://b.test/it's".to_owned(),
            open: vec![open(MENU), open(OTHER)],
            own_site: false,
            walks: false,
            again: false,
            first_round: true,
            text: String::new(),
            language: None,
            glance: false,
            pause: site.pause.clone(),
        };
        press(&site, &job, &AtomicBool::new(false), &|event| {
            told.borrow_mut().push(event);
        });
        let calls: Vec<_> = told
            .borrow()
            .iter()
            .filter_map(|event| match event {
                AgentEvent::ToolCall(_, input) => {
                    rever_tool_profile::risky_tools::own_cli_call(input["command"].as_str()?)
                }
                _ => None,
            })
            .collect();
        let snapshot = json!({ "tab": "t3", "belowFold": true });
        let click = json!({ "tab": "t3", "ref": "r0" });
        let back = json!({ "tab": "t3", "url": "https://b.test/it's" });
        assert_eq!(
            calls[..4],
            [
                ("browser_snapshot".to_owned(), Some(snapshot.clone())),
                ("browser_click".to_owned(), Some(click)),
                ("browser_snapshot".to_owned(), Some(snapshot)),
                ("browser_navigate".to_owned(), Some(back)),
            ]
        );
        assert_eq!(told.borrow().len(), 2 * calls.len());
    }

    /// A tool that says whether it is called as one that acts.
    struct SaysActing(&'static str);

    impl Tool for SaysActing {
        fn def(&self) -> ToolDef {
            ToolDef::new(self.0, "Says it.", json!({ "type": "object" }))
        }

        fn call<'a>(&'a self, _: &'a ToolContext, _: Value) -> BoxFuture<'a, ToolResult> {
            Box::pin(async { ok(rever_tools_api::caller::acting().to_string()) })
        }
    }

    #[test]
    fn a_press_acts_in_its_tab_and_a_look_does_not() {
        let mut registry = ToolRegistry::default();
        let tools = [
            ("browser_click", "true"),
            ("browser_navigate", "true"),
            ("browser_snapshot", "false"),
        ];
        for (name, _) in tools {
            registry.register(SaysActing(name));
        }
        let tab = ScanTab {
            context: Arc::new(ToolContext::for_tests()),
            registry,
            share: Arc::default(),
            tab: 3,
            page: None,
            own_site: false,
            first: true,
        };
        for (name, acts) in tools {
            assert_eq!(tab.call(name, json!({})), Ok(acts.to_owned()), "{name}");
        }
    }

    /// Tab 3, whose page says whether it is asked by a call that acts.
    struct PageSaysActing;

    impl Browser for PageSaysActing {
        fn tabs(&self) -> BoxFuture<'_, Result<Vec<TabInfo>, String>> {
            let tab = TabInfo {
                number: 3,
                ..TabInfo::default()
            };
            Box::pin(async { Ok(vec![tab]) })
        }

        fn for_tab_number(&self, _: u32) -> Option<Arc<dyn Browser>> {
            Some(Arc::new(Self))
        }

        fn evaluate<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Value, String>> {
            Box::pin(async { Ok(rever_tools_api::caller::acting().into()) })
        }
    }

    #[test]
    fn a_gesture_acts_in_its_tab_like_a_press() {
        let browser = Arc::new(PageSaysActing);
        let context = ToolContext::new(Arc::default(), browser, std::env::temp_dir());
        let share = context.state::<ExploreShare>();
        share.start();
        share.add_worker(0, 3);
        let tab = ScanTab {
            context: Arc::new(context),
            registry: ToolRegistry::default(),
            share,
            tab: 3,
            page: None,
            own_site: false,
            first: true,
        };
        assert_eq!(tab.gesture("dblclick \"0\""), Some(true));
    }
}
