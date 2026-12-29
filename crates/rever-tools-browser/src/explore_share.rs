//! The explore ledger as the browser tools reach it: `ctx.state::<ExploreShare>()`.
//! The app starts it when an exploring API scan begins and stops it when the scan
//! ends. While it is stopped every tool behaves as it did before the ledger.
//!
//! A tab goes by its number, which stays when a tab in front of it closes, and a worker by
//! the number of the tab it was given. Only the tabs the scan names
//! ([`ExploreShare::add_worker`]) are claimed and marked. While the ledger runs
//! those tabs are also the only ones a click, a typed text, a select or a
//! navigation may act on, whoever calls: any other caller waits for the scan to
//! end. Each worker's last snapshot
//! says which page its refs belong to, so a claim made with a ref lands on the page
//! that ref came from, and stays there when the press leads elsewhere.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use serde_json::Value;

use crate::browser::NO_ADDRESS;
use crate::explore_ledger::{
    self, ActionClaim, Called, Control, ExploreLedger, Lead, Outcome, PageClaim, PageState, Place,
    Worker, action_key, page_key,
};
use crate::languages::are_one;
use crate::no_way_back;

/// Links kept of all pages of a scan.
const LINK_CAP: usize = 5_000;
/// Claim events kept between two [`ExploreShare::take_events`]. The scan drains them
/// on every pump, so the cap is only reached when the app stalls.
const EVENT_CAP: usize = 1_000;

/// One claim decision, for the scan log's `claim` event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimEvent {
    /// The worker that asked.
    pub tab: Worker,
    /// `action` for a press, `page` for taking a page.
    pub kind: &'static str,
    pub key: String,
    /// `won`, `pressing`, `done`, `untracked` or `released` for an action.
    /// `won`, `exploring`, `done` or `full` for a page.
    pub result: &'static str,
    /// The worker that held it, when another did.
    pub by: Option<Worker>,
}

/// See the module comment.
#[derive(Debug, Default)]
pub struct ExploreShare {
    inner: Mutex<Option<Shared>>,
}

#[derive(Debug, Default)]
struct Shared {
    ledger: ExploreLedger,
    /// The worker of each of the scan's tabs, by the tab's number. A window a page
    /// opened belongs to the worker of that page: in the ledger that worker did what is
    /// done there.
    owners: HashMap<usize, Worker>,
    /// The workers that come back to what others explored ([`ExploreShare::revisit`]).
    revisiting: HashSet<Worker>,
    /// The workers that are pressers now ([`ExploreShare::presses`]).
    pressers: HashSet<Worker>,
    /// What the last snapshot of each tab showed, by the tab's number.
    seen: HashMap<usize, Seen>,
    /// The last press in each tab, by the tab's number, and the page it was on. A press
    /// that led to another page explains nothing the tab shows there, and one in a window
    /// of the worker nothing its own tab shows.
    pressed: HashMap<usize, Held>,
    /// What each tab showed at that press, until its page loads anew.
    at_press: HashMap<usize, AtPress>,
    /// The page of each tab and the entry of the menu whose screen it shows there, where a page has
    /// several at its address. And whether a press draws all of it anew.
    screens: HashMap<usize, (String, String, bool)>,
    /// The number of the scan's tab at each place, for a call that names it by that.
    places: HashMap<usize, usize>,
    /// Claim decisions not yet taken by the scan, at most [`EVENT_CAP`].
    events: Vec<ClaimEvent>,
    /// What the files are called that a page gets ([`ExploreShare::name_files`]).
    file_name: Option<String>,
    /// The links that pages showed at any time, each once: those the scan did not take yet,
    /// and the addresses of all.
    links: Vec<SeenLink>,
    known_links: HashSet<String>,
    taken_forms: HashSet<(String, String)>,
    /// The last outline each tab gave its worker, by the tab's number, with the page's address
    /// and whether it went below the fold.
    outlines: HashMap<usize, Outline>,
    /// The language of the first page, and the one the page of each tab has now.
    language: String,
    languages: HashMap<usize, String>,
    /// The pages that a tab showed in the first one.
    spoken: HashSet<String>,
    /// The tab whose presser changed the language of the site.
    switched: Option<usize>,
    /// The refs that only open something in the page of each tab, until its outline comes.
    opens: HashMap<usize, HashSet<String>>,
    /// What tells the controls without a name apart in the page of each tab, by their refs, until
    /// then too.
    hints: HashMap<usize, HashMap<String, String>>,
    /// What stands in a part of the page of each tab that says it cannot be undone, by the refs:
    /// the text of that part, and whether it is a layer ([`crate::no_way_back`]).
    last: HashMap<usize, HashMap<String, (String, bool)>>,
    /// The words that say so, by the refs too, and the controls that were told with theirs.
    last_words: HashMap<usize, HashMap<String, String>>,
    told_last: HashSet<String>,
    /// The nodes that the page of each tab showed once and shows no more, and whether its outline
    /// is a part of it. None for a page that does not say it.
    away: HashMap<usize, (HashSet<String>, bool)>,
    /// The events that the page of each tab listens to.
    hears: HashMap<usize, HashSet<String>>,
    /// The node of the page behind each ref in each tab. A ref is only a place in one outline.
    nodes: HashMap<usize, HashMap<String, String>>,
    /// The workers whose pages tell nothing new ([`ExploreShare::hush`]).
    hushed: HashSet<Worker>,
}

/// What a tab showed when something was pressed there.
#[derive(Debug)]
struct AtPress {
    page: String,
    /// What was pressed.
    label: String,
    /// The nodes that the tab had shown by then ([`Seen::nodes`]).
    nodes: HashSet<String>,
    /// Those that it showed then, with the shapes of their names.
    shown: HashMap<String, String>,
    /// What it looked like then ([`face`]).
    face: Face,
}

/// An outline that a worker was given.
#[derive(Clone, Debug, Default)]
struct Outline {
    url: String,
    tree: String,
    unrolled: bool,
}

/// An outline is told as what changed in it when it has this many lines or more, and when that
/// is no longer than two thirds of it. Of the lines that are gone [`GONE`] are named.
const LONG: usize = 24;
const GONE: usize = 8;

/// A link that a page of the scan showed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeenLink {
    /// The address of the page.
    pub page: String,
    pub url: String,
    /// What the link says.
    pub text: String,
    /// The page offers it as a file.
    pub download: bool,
}

/// This many new controls outside of lists and windows after a press of a menu entry are another
/// screen.
const NEW_SCREEN: usize = 2;

impl Shared {
    /// Give the controls `named` of the outline in `tab`, by their line and their ref, the names
    /// they have on the screen that the page `page` shows now
    /// ([`ExploreLedger::name_on`]). `inside`: the lines in lists, forms and windows. Returns
    /// whether that screen is another one than before.
    fn by_screen(
        &mut self,
        tab: usize,
        page: &str,
        inside: &HashSet<usize>,
        face: &Face,
        named: &mut [(usize, &str, String)],
    ) -> bool {
        let shape = |label: &str| explore_ledger::label_shape(label);
        let had = self
            .screens
            .get(&tab)
            .filter(|(of, ..)| of == page)
            .cloned();
        let mut now = had.clone();
        let nodes = self.nodes.get(&tab);
        let node = |r: &str| -> String {
            let node = nodes.and_then(|nodes| nodes.get(r)).cloned();
            node.unwrap_or_else(|| r.to_owned())
        };
        let at = self.at_press.get(&tab).filter(|at| at.page == page);
        let label =
            |of: &Option<(String, String, bool)>| of.as_ref().map(|(_, label, _)| label.clone());
        let chosen = at.filter(|at| label(&had).as_ref() != Some(&at.label));
        let menu = chosen.and_then(|at| Some((at, self.ledger.menu_of(page, &at.label)?)));
        if let Some((at, menu)) = menu {
            let of_menu = |label: &str| menu.contains(&shape(label));
            let fresh = named.iter();
            let fresh = fresh.filter(|(_, r, _)| !at.nodes.contains(&node(r)));
            let anew = fresh.clone().any(|(.., label)| of_menu(label));
            let fresh = fresh.filter(|(line, _, label)| !inside.contains(line) && !of_menu(label));
            let enough = fresh.count() >= NEW_SCREEN;
            // An outline can hold only what is in view, so what is gone says nothing.
            let before = looks_of(&at.face, &menu);
            let differs = looks_of(face, &menu).difference(&before).next().is_some();
            if enough && differs && self.is_replaced(tab, at, &menu, named, &node) {
                now = Some((page.to_owned(), at.label.clone(), anew));
            }
        }
        let moved = label(&now) != label(&had);
        self.ledger.on_screen(page, label(&now).as_ref());
        let Some((_, screen, whole)) = &now else {
            return moved;
        };
        let menu = self.ledger.menu_of(page, screen).unwrap_or_default();
        let seen = self.seen.get(&tab).filter(|seen| seen.page == page);
        let old = self.at_press.get(&tab).map(|at| &at.nodes);
        for (_, r, label) in named.iter_mut() {
            // It stands there since before, whatever was drawn around it.
            let node = node(r);
            let stays = !moved || old.is_some_and(|old| old.contains(&node));
            let known = seen.and_then(|seen| seen.nodes.get(&node));
            let known = known.filter(|_| stays);
            let known = known.map(|known| explore_ledger::uncounted(known));
            let known = known.filter(|known| explore_ledger::without_count(known) == *label);
            *label = match known {
                Some(known) => known.to_owned(),
                None if menu.contains(&shape(label)) => continue,
                None => self.ledger.name_on(page, label, *whole),
            };
        }
        self.screens.extend(now.map(|now| (tab, now)));
        moved
    }

    /// Whether what `tab` showed at the press `at` made room for something else, beside the `menu`.
    /// An editor where each press adds a part is one screen, and so is a list that was drawn anew
    /// with the same names.
    fn is_replaced(
        &self,
        tab: usize,
        at: &AtPress,
        menu: &HashSet<String>,
        named: &[(usize, &str, String)],
        node: &dyn Fn(&str) -> String,
    ) -> bool {
        // One in so many has to be gone: the head of a page stays.
        const GONE: usize = 4;
        let had: Vec<(&String, &String)> = at
            .shown
            .iter()
            .filter(|(_, shape)| !menu.contains(*shape))
            .collect();
        if had.is_empty() {
            return true;
        }
        let now: HashSet<String> = named.iter().map(|(_, r, _)| node(r)).collect();
        let shapes = named
            .iter()
            .map(|(.., label)| explore_ledger::label_shape(label));
        let shapes: HashSet<String> = shapes.collect();
        let (away, part) = match self.away.get(&tab) {
            Some((away, part)) => (Some(away), *part),
            None => (None, false),
        };
        let is_away = |node: &String| match away {
            Some(away) => away.contains(node),
            None => !now.contains(node),
        };
        let gone: Vec<&String> = had
            .iter()
            .filter(|(node, _)| is_away(node))
            .map(|(_, shape)| *shape)
            .collect();
        gone.len() * GONE >= had.len()
            && (part || gone.iter().any(|shape| !shapes.contains(*shape)))
    }

    /// Whether the page `page` in `tab` shows what it showed before in the language of the
    /// site, now in another one.
    fn is_foreign(&self, tab: usize, page: &str) -> bool {
        let other = |lang: &String| !are_one(lang, &self.language);
        self.switched.is_some()
            && self.spoken.contains(page)
            && self.languages.get(&tab).is_some_and(other)
    }

    /// The page `page` in `tab` has the language `lang` now.
    fn speaks(&mut self, tab: usize, page: String, lang: &str) {
        if lang.is_empty() {
            self.languages.remove(&tab);
            return;
        }
        if self.language.is_empty() {
            lang.clone_into(&mut self.language);
        }
        self.languages.insert(tab, lang.to_owned());
        if are_one(lang, &self.language) {
            self.spoken.insert(page);
            self.switched = self.switched.filter(|switched| *switched != tab);
            return;
        }
        let owner = self.owners.get(&tab);
        let presser = owner.is_some_and(|worker| self.pressers.contains(worker));
        let pressed = self.pressed.contains_key(&tab);
        if presser && pressed && self.switched.is_none() && self.spoken.contains(&page) {
            self.switched = Some(tab);
        }
    }

    /// [`ExploreLedger::claim_page`], kept as a `page` event.
    fn claim_page(&mut self, tab: Worker, page: &str) -> PageClaim {
        let claim = self.ledger.claim_page(page, tab);
        let (result, by) = match claim {
            PageClaim::Won => ("won", None),
            PageClaim::Taken(PageState::Exploring(by)) => ("exploring", Some(by)),
            PageClaim::Taken(PageState::Done(by)) => ("done", Some(by)),
            PageClaim::Taken(PageState::Waiting) => ("waiting", None),
            PageClaim::Full => ("full", None),
        };
        self.note(tab, "page", page.to_owned(), result, by);
        claim
    }

    fn note(
        &mut self,
        tab: Worker,
        kind: &'static str,
        key: String,
        result: &'static str,
        by: Option<Worker>,
    ) {
        if self.events.len() < EVENT_CAP {
            self.events.push(ClaimEvent {
                tab,
                kind,
                key,
                result,
                by,
            });
        }
    }
}

/// A worker's last snapshot: its page key, and the label and the place of each ref.
#[derive(Debug)]
struct Seen {
    page: String,
    /// Its controls in the order of the outline.
    line: Vec<(String, Option<Place>)>,
    /// Their nodes ([`Shared::nodes`]), in the same order.
    order: Vec<String>,
    refs: HashMap<String, (String, Option<Place>)>,
    /// The names by the nodes ([`Shared::nodes`]), also of those that the outlines before showed
    /// since the page loaded: one of them can hold only what is in view.
    nodes: HashMap<String, String>,
    /// The refs of what is switched off now.
    off: HashSet<String>,
    /// What the page looks like ([`face`]).
    face: Face,
}

/// A claim a worker won: the number of the tab and the page it was made on, the element's
/// label and where the ledger keeps the element. It stays that worker's when its tab
/// closes or moves before the press ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Held {
    worker: Worker,
    tab: usize,
    page: String,
    pub(crate) label: String,
    place: Option<Place>,
}

impl ExploreShare {
    fn lock(&self) -> MutexGuard<'_, Option<Shared>> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Begin sharing with a fresh ledger and no workers.
    pub fn start(&self) {
        *self.lock() = Some(Shared::default());
        // The hook of the bench, for its practice sites. A build for users has none.
        let hook = || std::env::var("REVER_SCAN_PRESS_ALL").is_ok_and(|value| value == "1");
        let lifts = cfg!(debug_assertions) && hook();
        self.with(|ledger| ledger.lift_sends(lifts));
    }

    /// Whether the pages of this computer take what a scan sends to people: the workers and the
    /// pressers of the scan press a send there, and nowhere else.
    pub(crate) fn lifts_sends(&self) -> bool {
        self.with(|ledger| ledger.lifts_sends()).unwrap_or(false)
    }

    /// Stop sharing and drop the ledger.
    pub fn stop(&self) {
        *self.lock() = None;
    }

    pub fn active(&self) -> bool {
        self.lock().is_some()
    }

    /// Whether the tab with the number `tab` is one of the scan's.
    pub(crate) fn is_worker(&self, tab: usize) -> bool {
        self.lock()
            .as_ref()
            .is_some_and(|shared| shared.owners.contains_key(&tab))
    }

    /// A snapshotter can outlive a scan. Its first reading in this scan is a baseline.
    pub(crate) fn has_snapshot(&self, tab: usize) -> bool {
        self.lock()
            .as_ref()
            .is_some_and(|share| share.seen.contains_key(&tab))
    }

    /// A page of the tab with the number `opener` opened a window, the tab `number` at the
    /// place `place`: it is one of the scan's tabs and belongs to the worker `opener`
    /// belongs to. Nothing while stopped or when `opener` is not one of the scan's.
    pub fn add_window(&self, place: usize, number: usize, opener: usize) {
        if let Some(shared) = self.lock().as_mut()
            && let Some(&owner) = shared.owners.get(&opener)
        {
            shared.owners.insert(number, owner);
            shared.places.insert(place, number);
        }
    }

    /// The worker of the tab with the number `number`: the one whose page opened it, or
    /// else the one the tab was given to, which has the same number. A closed tab stays
    /// its worker's.
    pub fn worker_of(&self, number: usize) -> Worker {
        let owner = |shared: &Shared| shared.owners.get(&number).copied();
        self.lock().as_ref().and_then(owner).unwrap_or(number)
    }

    /// The tab at `place` left the tab list, so the tabs behind it moved down by one.
    pub fn tab_closed(&self, place: usize) {
        if let Some(shared) = self.lock().as_mut() {
            if let Some(number) = shared.places.remove(&place) {
                shared.seen.remove(&number);
                shared.pressed.remove(&number);
            }
            shared.places = std::mem::take(&mut shared.places)
                .into_iter()
                .map(|(at, number)| (if at > place { at - 1 } else { at }, number))
                .collect();
        }
    }

    /// The worker of the tab that is at `place` now. `None` while stopped and for a tab
    /// that is not the scan's.
    pub fn owner_of(&self, place: usize) -> Option<Worker> {
        let guard = self.lock();
        let shared = guard.as_ref()?;
        shared.owners.get(shared.places.get(&place)?).copied()
    }

    /// The tab at `place` is one of the scan's, for the worker `number`: the number of
    /// that tab, which no other tab ever gets. Nothing while stopped.
    pub fn add_worker(&self, place: usize, number: Worker) {
        if let Some(shared) = self.lock().as_mut() {
            shared.owners.insert(number, number);
            shared.places.insert(place, number);
        }
    }

    /// `worker` takes up what the others left open (`on`), or explores a page of its own
    /// again. A revisiting worker may go to any page and press what others pressed, in its
    /// own tab and in the windows it opens: it has to, to reach the one thing it is there
    /// for.
    pub fn revisit(&self, worker: Worker, on: bool) {
        if let Some(shared) = self.lock().as_mut() {
            if on {
                shared.revisiting.insert(worker);
            } else {
                shared.revisiting.remove(&worker);
            }
            // The page opens anew: no press led to what the worker sees first.
            shared.pressed.retain(|_, last| last.worker != worker);
            shared.at_press.remove(&worker);
            shared.screens.remove(&worker);
        }
    }

    /// `worker` is a presser from here on (`on`), or an agent.
    pub fn presses(&self, worker: Worker, on: bool) {
        if let Some(shared) = self.lock().as_mut() {
            if on {
                shared.pressers.insert(worker);
            } else {
                shared.pressers.remove(&worker);
            }
        }
    }

    /// Whether the worker of `tab` is a presser now.
    pub(crate) fn is_pressed(&self, tab: usize) -> bool {
        let guard = self.lock();
        guard.as_ref().is_some_and(|shared| {
            let worker = shared.owners.get(&tab);
            worker.is_some_and(|worker| shared.pressers.contains(worker))
        })
    }

    /// What the workers saw and did not use ([`ExploreLedger::open_leads`]). Empty while
    /// stopped.
    pub fn open_leads(&self, own_site: bool) -> Vec<Lead> {
        self.with(|ledger| ledger.open_leads(own_site))
            .unwrap_or_default()
    }

    /// The worker of `tab` was given the whole outline `tree` of the page `url`.
    pub(crate) fn gave_outline(&self, tab: usize, url: &str, tree: &str, unrolled: bool) {
        if let Some(shared) = self.lock().as_mut()
            && shared.owners.contains_key(&tab)
        {
            let (url, tree) = (url.to_owned(), tree.to_owned());
            shared.outlines.insert(
                tab,
                Outline {
                    url,
                    tree,
                    unrolled,
                },
            );
        }
    }

    /// Whether the worker of `tab` last looked below the fold. What it is shown after an action
    /// goes as far.
    pub(crate) fn looks_below(&self, tab: usize) -> bool {
        let guard = self.lock();
        let outlines = guard.as_ref().map(|shared| &shared.outlines);
        outlines.is_some_and(|outlines| outlines.get(&tab).is_some_and(|last| last.unrolled))
    }

    /// The outline `tree` of the page `url` for the worker of `tab`, which had one before: only
    /// what is new in it and what is gone, when that is little. Every look goes to the model
    /// again with each of its turns.
    pub(crate) fn what_changed(&self, tab: usize, url: &str, tree: &str) -> Option<String> {
        let mut guard = self.lock();
        let last = guard.as_mut()?.outlines.get_mut(&tab)?;
        let same_page = last.url == url;
        // What was new in one outline is not in the next one, and nothing changed.
        let tree = &tree.replace(" *new [", " [");
        let before = std::mem::replace(&mut last.tree, tree.to_owned());
        let before = before.replace(" *new [", " [");
        url.clone_into(&mut last.url);
        let mut left: HashMap<&str, usize> = HashMap::new();
        for line in before.lines() {
            *left.entry(line).or_default() += 1;
        }
        let mut new: Vec<&str> = Vec::new();
        for line in tree.lines() {
            match left.get_mut(line).filter(|times| **times > 0) {
                Some(times) => *times -= 1,
                None => new.push(line),
            }
        }
        let mut gone: Vec<&str> = Vec::new();
        for line in before.lines() {
            if let Some(times) = left.get_mut(line).filter(|times| **times > 0) {
                *times -= 1;
                gone.push(line);
            }
        }
        let more = gone.len().saturating_sub(GONE);
        gone.truncate(GONE);
        let told: usize = new.iter().chain(&gone).map(|line| line.len() + 3).sum();
        if !same_page || tree.lines().count() < LONG || told * 3 > tree.len() * 2 {
            return None;
        }
        let more = match more {
            0 => String::new(),
            more => format!("\n- and {more} more lines are gone"),
        };
        let list = |mark: char, lines: &[&str]| -> String {
            lines
                .iter()
                .map(|line| format!("\n{mark} {line}"))
                .collect()
        };
        Some(match new.is_empty() && gone.is_empty() {
            true => "(The page shows what it showed before. All refs stay.)".to_owned(),
            false => format!(
                "(The page shows what it showed before, but for the lines below: + is new, - is gone. The refs of all other lines stay.){}{}{more}",
                list('+', &new),
                list('-', &gone)
            ),
        })
    }

    /// The tab whose press changed the language of the site is `tab`: the language it had.
    pub fn other_language(&self, tab: usize) -> Option<String> {
        let guard = self.lock();
        let shared = guard.as_ref()?;
        (shared.switched == Some(tab)).then(|| shared.language.clone())
    }

    /// The language of the site keeps to the one that the page of `tab` has.
    pub fn keep_language(&self, tab: usize) {
        if let Some(shared) = self.lock().as_mut() {
            shared.switched = None;
            if let Some(lang) = shared.languages.get(&tab) {
                shared.language.clone_from(lang);
            }
        }
    }

    /// The language of the site, empty when no page says it.
    pub fn language(&self) -> String {
        let guard = self.lock();
        let language = guard.as_ref().map(|shared| shared.language.clone());
        language.unwrap_or_default()
    }

    /// The ref of the control that has the name of the language `lang`, in the last snapshot of
    /// the tab.
    pub fn ref_of_language(&self, tab: usize, lang: &str) -> Option<String> {
        let guard = self.lock();
        let refs = &guard.as_ref()?.seen.get(&tab)?.refs;
        let of_lang = refs
            .iter()
            .filter(|(_, (label, _))| explore_ledger::tongue_of(label).is_of(lang));
        let of_lang = of_lang.map(|(r, _)| (r.len(), r));
        of_lang.min().map(|(_, r)| r.clone())
    }

    /// What the pages of `worker` show from here on (`on`) is no news for the scan.
    pub fn hush(&self, worker: Worker, on: bool) {
        if let Some(shared) = self.lock().as_mut() {
            if on {
                shared.hushed.insert(worker);
            } else {
                shared.hushed.remove(&worker);
            }
        }
    }

    /// The page `page` in `tab` of a worker shows the `links` of `seen`, each as `[address, text,
    /// download]`, and a script of it took over the submit of its `forms`, each as `[method,
    /// action]`. Its language is `lang`, and `opens` are the refs of what only opens something
    /// ([`Control::opens`]).
    pub(crate) fn saw_links(&self, tab: usize, page: &str, seen: &Value) {
        let mut guard = self.lock();
        let Some(shared) = guard.as_mut() else {
            return;
        };
        if let Some(key) = page_key(page) {
            shared.speaks(tab, key, seen["lang"].as_str().unwrap_or_default());
        }
        let list = |name: &str| seen[name].as_array().into_iter().flatten();
        let opens = list("opens").filter_map(Value::as_str);
        let opens = opens.map(str::to_owned).collect();
        shared.opens.insert(tab, opens);
        let hints = list("hints").filter_map(|hint| {
            let (r, says) = (hint[0].as_str()?, hint[1].as_str()?);
            Some((r.to_owned(), says.to_owned()))
        });
        let hints = hints.collect();
        shared.hints.insert(tab, hints);
        let last = list("last").filter_map(|one| {
            let (r, says) = (one[0].as_str()?, one[1].as_str()?);
            Some((r.to_owned(), (says.to_owned(), one[2] == Value::Bool(true))))
        });
        let last = last.collect();
        shared.last.insert(tab, last);
        let words = list("last").filter_map(|one| {
            let (r, word) = (one[0].as_str()?, one[3].as_str()?);
            Some((r.to_owned(), word.to_owned()))
        });
        let words = words.collect();
        shared.last_words.insert(tab, words);
        let tells: Vec<String> = list("tells")
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        if let Some(key) = page_key(page).filter(|_| !tells.is_empty()) {
            shared.ledger.tells(&key, tells);
        }
        shared.away.remove(&tab);
        if seen["away"].is_array() {
            let away = list("away").filter_map(Value::as_str);
            let away = away.map(str::to_owned).collect();
            let part = seen["part"] == Value::Bool(true);
            shared.away.insert(tab, (away, part));
        }
        let hears = list("hears").filter_map(Value::as_str);
        let hears = hears.map(str::to_owned).collect();
        shared.hears.insert(tab, hears);
        let nodes = list("nodes").filter_map(|one| {
            let (r, node) = (one[0].as_str()?, one[1].as_str()?);
            Some((r.to_owned(), node.to_owned()))
        });
        let nodes = nodes.collect();
        shared.nodes.insert(tab, nodes);
        for form in list("forms") {
            if let (Some(method), Some(action)) = (form[0].as_str(), form[1].as_str())
                && shared.taken_forms.len() < LINK_CAP
            {
                let form = (method.to_owned(), action.to_owned());
                shared.taken_forms.insert(form);
            }
        }
        for link in list("links") {
            let Some(url) = link.get(0).and_then(Value::as_str) else {
                continue;
            };
            if shared.known_links.len() >= LINK_CAP || !shared.known_links.insert(url.to_owned()) {
                continue;
            }
            let text = link.get(1).and_then(Value::as_str).unwrap_or_default();
            shared.links.push(SeenLink {
                page: page.to_owned(),
                url: url.to_owned(),
                text: text.to_owned(),
                download: link.get(2) == Some(&Value::Bool(true)),
            });
        }
    }

    /// The method and the action of each form whose submit a script of its page took over.
    pub fn taken_forms(&self) -> HashSet<(String, String)> {
        let guard = self.lock();
        let forms = guard.as_ref().map(|shared| shared.taken_forms.clone());
        forms.unwrap_or_default()
    }

    /// The links that pages showed since the last call.
    pub fn take_links(&self) -> Vec<SeenLink> {
        let mut guard = self.lock();
        guard
            .as_mut()
            .map(|shared| std::mem::take(&mut shared.links))
            .unwrap_or_default()
    }

    /// The files that the pages of the scan get are called `name`, with an ending.
    pub fn name_files(&self, name: &str) {
        if let Some(shared) = self.lock().as_mut() {
            shared.file_name = Some(name.to_owned());
        }
    }

    pub(crate) fn file_name(&self) -> String {
        let guard = self.lock();
        let name = guard.as_ref().and_then(|shared| shared.file_name.clone());
        name.unwrap_or_else(|| "rever test".to_owned())
    }

    /// The page ([`page_key`]) the last snapshot of the tab showed.
    pub fn page_shown(&self, tab: usize) -> Option<String> {
        let guard = self.lock();
        Some(guard.as_ref()?.seen.get(&tab)?.page.clone())
    }

    /// The ref of the control `label` of a lead in the last snapshot of the tab: the one of
    /// that name, or else the first that differs in a number.
    pub fn ref_shown(&self, tab: usize, label: &str) -> Option<String> {
        let guard = self.lock();
        let refs = &guard.as_ref()?.seen.get(&tab)?.refs;
        let number = |r: &str| {
            r.trim_start_matches(|c: char| !c.is_ascii_digit())
                .parse::<u32>()
        };
        let fits = |(r, (shown, _)): (&String, &(String, _))| {
            let same = explore_ledger::fits(shown, label)?;
            Some((!same, r.len(), number(r).unwrap_or(u32::MAX), r.clone()))
        };
        refs.iter().filter_map(fits).min().map(|(.., r)| r)
    }

    /// The label of the control `r` in the last snapshot of the tab.
    pub fn label_shown(&self, tab: usize, r: &str) -> Option<String> {
        let guard = self.lock();
        let (label, _) = guard.as_ref()?.seen.get(&tab)?.refs.get(r)?;
        Some(label.clone())
    }

    /// The claim decisions since the last call, oldest first. Empty while stopped.
    pub fn take_events(&self) -> Vec<ClaimEvent> {
        self.lock()
            .as_mut()
            .map(|shared| std::mem::take(&mut shared.events))
            .unwrap_or_default()
    }

    /// Take the page `page` ([`page_key`]) for the worker, as
    /// [`ExploreLedger::claim_page`] does, and keep the decision as a `page` event.
    /// `None` while stopped.
    pub fn claim_page(&self, worker: Worker, page: &str) -> Option<PageClaim> {
        Some(self.lock().as_mut()?.claim_page(worker, page))
    }

    /// The worker tab wants to move to `url` with `browser_navigate`: take that page
    /// for it. `Some(text)` to say instead of moving when another worker has or had
    /// the page. A tab may always go back to its own page. `None` while stopped, for
    /// a tab that is not a worker, for a URL with no page key and once the ledger
    /// is full: the caller goes ahead.
    pub(crate) fn claim_move(&self, tab: usize, url: &str) -> Option<String> {
        let mut guard = self.lock();
        let shared = guard.as_mut()?;
        let worker = *shared.owners.get(&tab)?;
        // Every page behind the sign in would be lost to all of the scan.
        if rever_scope::fence::signs_out(url) {
            return Some(format!(
                "Skipped: {url} ends the session. Pick another element."
            ));
        }
        // The page loads anew, with its first screen.
        shared.at_press.remove(&tab);
        shared.screens.remove(&tab);
        if let Some(seen) = shared.seen.get_mut(&tab) {
            seen.nodes.clear();
        }
        // It passes through: a page nobody explored still waits for its explorer.
        if shared.revisiting.contains(&worker) {
            return None;
        }
        match shared.claim_page(worker, &page_key(url)?) {
            PageClaim::Taken(PageState::Exploring(by)) => Some(format!(
                "Skipped: worker {by} is exploring {url}. Pick another element."
            )),
            PageClaim::Taken(PageState::Done(by)) => Some(format!(
                "Skipped: worker {by} already explored {url}. Pick another element."
            )),
            PageClaim::Won | PageClaim::Full | PageClaim::Taken(PageState::Waiting) => None,
        }
    }

    /// Run `f` on the ledger. `None` while stopped.
    pub fn with<R>(&self, f: impl FnOnce(&mut ExploreLedger) -> R) -> Option<R> {
        self.lock().as_mut().map(|shared| f(&mut shared.ledger))
    }

    /// The tab took a snapshot of `url` whose outline is `tree`: its refs belong to
    /// that page now. Returns the outline with a mark after each element another
    /// worker pressed. `label_of` gives a ref's label; a label met again in the same
    /// outline gets its count (`button "Save" #2`, and outside of a list `button "Save" '`), so
    /// two elements alike are two actions. `None` while stopped or for a tab that is not a worker.
    pub(crate) fn annotate(
        &self,
        tab: usize,
        url: &str,
        tree: &str,
        label_of: impl Fn(&str) -> Option<String>,
    ) -> Option<String> {
        let mut guard = self.lock();
        let shared = guard.as_mut()?;
        let worker = *shared.owners.get(&tab)?;
        let Some(page) = page_key(url) else {
            shared.seen.remove(&tab);
            return Some(tree.to_owned());
        };
        let now = Instant::now();
        let opens = shared.opens.remove(&tab).unwrap_or_default();
        let hints = shared.hints.remove(&tab).unwrap_or_default();
        let last = shared.last.get(&tab).cloned().unwrap_or_default();
        // shortcut: the count is within this outline, which the viewport filter
        // cuts, so a scroll can renumber; count in document order if that bites.
        let mut counts: HashMap<String, usize> = HashMap::new();
        let mut refs: Vec<&str> = Vec::new();
        let mut off: HashSet<String> = HashSet::new();
        let mut controls: Vec<Line> = Vec::new();
        let items = in_items(tree);
        let lines = tree.split('\n').enumerate();
        let named = lines.filter_map(|(at, line)| {
            let r = crate::ui_crawl::ref_of_line(line)?;
            let base = label_of(r)?;
            let base = match hints.get(r) {
                Some(hint) if !base.contains('"') => {
                    format!("{base} {}", Value::from(format!("({hint})")))
                }
                _ => base,
            };
            Some((at, r, base))
        });
        let mut named: Vec<(usize, &str, String)> = named.collect();
        let foreign = shared.is_foreign(tab, &page) || shared.hushed.contains(&worker);
        let face = face(tree);
        let moved = !foreign && shared.by_screen(tab, &page, &items, &face, &mut named);
        let mut named = named.into_iter().peekable();
        let marked = tree
            .split('\n')
            .enumerate()
            .map(|(at, line)| {
                let Some((_, r, base)) = named.next_if(|(own, ..)| *own == at) else {
                    return line.to_owned();
                };
                let count = counts.entry(base.clone()).or_default();
                *count += 1;
                // Two buttons `Edit` of two sections are two things. In a list they are one.
                let twin = *count <= TWINS && !items.contains(&at) && is_button(&base);
                let label = match *count {
                    1 => base,
                    count if twin => format!("{base} {}", "'".repeat(count - 1)),
                    count => format!("{base} #{count}"),
                };
                let mark = shared.ledger.mark(&page, &label, worker, now);
                controls.push(Line {
                    at,
                    label,
                    read_only: has_state(line, "readonly"),
                    acts: line.ends_with(NO_ADDRESS),
                    opens: opens.contains(r),
                    for_good: last.contains_key(r),
                });
                refs.push(r);
                if has_state(line, "disabled") {
                    off.insert(r.to_owned());
                }
                match mark {
                    Some(mark) => format!("{line} {mark}"),
                    None => line.to_owned(),
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let after = shared.pressed.get(&tab).filter(|held| held.page == page);
        let controls = in_forms(tree, controls);
        let after = after.map(|held| held.label.as_str());
        shared.ledger.looks(shared.pressers.contains(&worker));
        let of_tab = shared.nodes.get(&tab);
        let order: Vec<String> = refs
            .iter()
            .map(|r| {
                of_tab
                    .and_then(|nodes| nodes.get(*r))
                    .map_or(*r, String::as_str)
            })
            .map(str::to_owned)
            .collect();
        // A tab of a page shows another part of it, however alike the two are.
        let turns = after.is_some_and(|after| explore_ledger::role_of(after) == "tab");
        let before = shared
            .seen
            .get(&tab)
            .filter(|seen| seen.page == page && !moved && !turns);
        let same = before.and_then(|seen| under_new_names(seen, &controls, &order));
        let places = match (foreign, same) {
            (true, _) => shared.ledger.known(&page, &controls),
            (_, Some(places)) => places,
            _ => shared.ledger.saw(&page, url, &controls, after),
        };
        let labels = controls.iter().map(|control| control.label.clone());
        let line = labels.zip(places.iter().copied()).collect();
        let labels = controls.into_iter().map(|control| control.label);
        let refs: HashMap<String, (String, Option<Place>)> = refs
            .into_iter()
            .map(str::to_owned)
            .zip(labels.zip(places))
            .collect();
        let layer = refs
            .iter()
            .filter(|(r, _)| last.get(*r).is_some_and(|(_, layer)| *layer));
        let layer: Vec<Place> = layer.filter_map(|(_, (_, place))| *place).collect();
        if let Some(held) = shared.pressed.get(&tab).filter(|held| held.page == page) {
            let (label, place) = (held.label.clone(), held.place);
            if place.is_none_or(|place| !layer.contains(&place)) {
                shared.ledger.led_to_the_end(&page, &label, &layer);
            }
        }
        // The log says which word held a control back.
        let words = shared.last_words.get(&tab).cloned().unwrap_or_default();
        for (r, word) in words {
            let key = refs
                .get(&r)
                .map(|(label, _)| format!("{} ({word})", action_key(&page, label)));
            if let Some(key) = key.filter(|key| shared.told_last.insert(key.clone())) {
                shared.note(worker, "for_good", key, "left", None);
            }
        }
        let of_tab = shared.nodes.get(&tab);
        let node = |r: &String| of_tab.and_then(|nodes| nodes.get(r)).unwrap_or(r).clone();
        let named = refs.iter().map(|(r, (label, _))| (node(r), label.clone()));
        let named: Vec<(String, String)> = named.collect();
        let before = shared.seen.remove(&tab).filter(|seen| seen.page == page);
        let mut nodes = before.map(|seen| seen.nodes).unwrap_or_default();
        nodes.extend(named);
        let seen = Seen {
            page,
            line,
            order,
            refs,
            nodes,
            off,
            face,
        };
        shared.seen.insert(tab, seen);
        Some(marked)
    }

    /// Claim pressing the ref `r` of the tab's last snapshot. `None` while stopped,
    /// for a tab that is not a worker and for a ref its last snapshot did not show:
    /// the caller goes ahead untracked.
    pub(crate) fn claim(&self, tab: usize, r: &str) -> Option<(Held, ActionClaim)> {
        let mut guard = self.lock();
        let shared = guard.as_mut()?;
        let worker = *shared.owners.get(&tab)?;
        let seen = shared.seen.get(&tab)?;
        let (label, place) = seen.refs.get(r)?.clone();
        let held = Held {
            worker,
            tab,
            page: seen.page.clone(),
            label,
            place,
        };
        let now = Instant::now();
        let claim = if shared.revisiting.contains(&worker) {
            shared
                .ledger
                .retake_action(&held.page, &held.label, worker, now)
        } else {
            shared
                .ledger
                .claim_action(&held.page, &held.label, worker, now)
        };
        if claim == ActionClaim::Won {
            // Known before the press: the snapshot that shows what it uncovered comes
            // before its result is recorded.
            shared.pressed.insert(tab, held.clone());
            let shape =
                |label: &str| explore_ledger::label_shape(explore_ledger::without_count(label));
            let of_tab = shared.nodes.get(&tab);
            let node = |r: &String| of_tab.and_then(|nodes| nodes.get(r)).unwrap_or(r).clone();
            let seen = shared.seen.get(&tab);
            let nodes = seen.into_iter().flat_map(|seen| seen.nodes.keys().cloned());
            let at = AtPress {
                page: held.page.clone(),
                label: held.label.clone(),
                nodes: nodes.collect(),
                shown: seen
                    .into_iter()
                    .flat_map(|seen| &seen.refs)
                    .map(|(r, (label, _))| (node(r), shape(label)))
                    .collect(),
                face: seen.map(|seen| seen.face.clone()).unwrap_or_default(),
            };
            shared.at_press.insert(tab, at);
        }
        let (result, by) = match &claim {
            ActionClaim::Won => ("won", None),
            ActionClaim::Pressing { by } => ("pressing", Some(*by)),
            ActionClaim::Done { by, .. } => ("done", Some(*by)),
            ActionClaim::Untracked => ("untracked", None),
        };
        shared.note(
            worker,
            "action",
            action_key(&held.page, &held.label),
            result,
            by,
        );
        Some((held, claim))
    }

    /// Whether the control `r` of the tab stands in a part of the page that says it cannot be
    /// undone, and does more than to leave it. No worker of the scan touches it, and the report
    /// names it. `None` for a tab that is not the scan's.
    pub(crate) fn is_for_good(&self, tab: usize, r: &str) -> Option<bool> {
        let guard = self.lock();
        let shared = guard.as_ref()?;
        shared.owners.get(&tab)?;
        let (says, _) = shared.last.get(&tab)?.get(r)?;
        let (label, _) = shared.seen.get(&tab)?.refs.get(r)?;
        Some(!no_way_back::leaves(label, says))
    }

    /// The last press in the tab brought up a native question that says it cannot be undone. The
    /// answer was no, and the report names the control.
    pub fn declined(&self, tab: usize) {
        if let Some(shared) = self.lock().as_mut()
            && let Some(held) = shared.pressed.get(&tab).cloned()
        {
            shared.ledger.declined(&held.page, &held.label);
        }
    }

    /// The way out of a layer that says it cannot be undone, when the page of the tab shows one:
    /// the ref of the control that leaves it. `Some(None)` when it has none.
    pub fn way_out(&self, tab: usize) -> Option<Option<String>> {
        let guard = self.lock();
        let shared = guard.as_ref()?;
        let refs = &shared.seen.get(&tab)?.refs;
        let of_layer = shared
            .last
            .get(&tab)?
            .iter()
            .filter(|(r, (_, layer))| *layer && refs.contains_key(*r));
        let mut of_layer = of_layer.peekable();
        of_layer.peek()?;
        let mut out: Vec<&String> = of_layer
            .filter(|(r, (says, _))| {
                let label = refs.get(*r).map(|(label, _)| label.as_str());
                let field = label.is_some_and(explore_ledger::is_field);
                !field && label.is_some_and(|label| no_way_back::leaves(label, says))
            })
            .map(|(r, _)| r)
            .collect();
        out.sort_by_key(|r| (r.len(), (*r).clone()));
        Some(out.first().map(|r| (*r).clone()))
    }

    /// Whether the page of the tab listens to one of `events`.
    pub fn hears(&self, tab: usize, events: &[&str]) -> bool {
        let guard = self.lock();
        let heard = guard.as_ref().and_then(|shared| shared.hears.get(&tab));
        heard.is_some_and(|heard| events.iter().any(|event| heard.contains(*event)))
    }

    /// Whether the control `r` in the tab is switched off now: a press of it does nothing.
    pub fn is_off(&self, tab: usize, r: &str) -> bool {
        let guard = self.lock();
        let seen = guard.as_ref().and_then(|shared| shared.seen.get(&tab));
        seen.is_some_and(|seen| seen.off.contains(r))
    }

    /// The worker of `tab` does `label` there, which is no press of a control
    /// ([`crate::other_gestures`]): what shows next comes after it. Returns what came before,
    /// for [`Self::undo`].
    pub(crate) fn does(&self, tab: usize, label: &str) -> Option<Held> {
        let mut guard = self.lock();
        let shared = guard.as_mut()?;
        let worker = *shared.owners.get(&tab)?;
        let page = shared.seen.get(&tab)?.page.clone();
        let held = Held {
            worker,
            tab,
            page,
            label: label.to_owned(),
            place: None,
        };
        shared.at_press.remove(&tab);
        shared.pressed.insert(tab, held)
    }

    /// It came to nothing, so what came `before` it is the last press again.
    pub(crate) fn undo(&self, tab: usize, before: Option<Held>) {
        if let Some(shared) = self.lock().as_mut() {
            shared.pressed.remove(&tab);
            shared.pressed.extend(before.map(|before| (tab, before)));
        }
    }

    /// The press did not happen: let another worker have it.
    pub(crate) fn release(&self, held: &Held) {
        if let Some(shared) = self.lock().as_mut() {
            shared
                .ledger
                .release_action(&held.page, &held.label, held.worker);
            shared.note(
                held.worker,
                "action",
                action_key(&held.page, &held.label),
                "released",
                None,
            );
        }
    }

    /// The tab typed `text` into the field it claimed, or picked it.
    pub(crate) fn typed(&self, held: &Held, text: &str) {
        if let Some(shared) = self.lock().as_mut()
            && let Some(place) = held.place
        {
            shared.ledger.typed(&held.page, place, text);
        }
    }

    /// The press ended as `outcome` and set off `calls`.
    pub(crate) fn record(&self, held: &Held, outcome: Outcome, calls: &[Called]) {
        let endpoints: Vec<String> = calls.iter().filter_map(Called::endpoint).collect();
        if let Some(shared) = self.lock().as_mut() {
            // The answer to a press showed the page before the press has its result.
            let seen = shared.seen.get(&held.tab);
            let seen = seen.filter(|seen| seen.page == held.page);
            let now: Option<Vec<Place>> =
                seen.map(|seen| seen.refs.values().filter_map(|(_, place)| *place).collect());
            shared
                .ledger
                .record_action(&held.page, &held.label, held.worker, outcome, &endpoints);
            if let Some(place) = held.place {
                let held_back = outcome == Outcome::Held;
                shared
                    .ledger
                    .used(&held.page, place, held_back, calls, now.as_deref());
            }
        }
    }
}

/// The places of the controls `before` when a page shows the same ones `now`, in the same order
/// and under other names: in another language, or as the next part of a list. `nodes`: what each of
/// them is now. `None` for a page with others, or with too few to say it. Two parts of a page can
/// have the same kinds of fields in the same order. So one with another name is the same node, or
/// stands in the items of a list, or the whole page is another one.
fn under_new_names(before: &Seen, now: &[Control], nodes: &[String]) -> Option<Vec<Option<Place>>> {
    const ENOUGH: usize = 10;
    if before.line.len() != now.len() || now.len() < ENOUGH {
        return None;
    }
    let pairs = || before.line.iter().zip(now);
    let role = |label: &str| explore_ledger::role_of(label).to_owned();
    let alike = pairs().all(|((had, _), control)| role(had) == role(&control.label));
    let shape = explore_ledger::label_shape;
    let renamed: Vec<usize> = pairs()
        .enumerate()
        .filter(|(_, ((had, _), control))| shape(had) != shape(&control.label))
        .map(|(at, _)| at)
        .collect();
    let same = |at: &usize| {
        before.order.get(*at) == nodes.get(*at) || explore_ledger::is_of_item(&now[*at].kin)
    };
    let anew = !before.order.iter().any(|node| nodes.contains(node));
    let known = anew || renamed.iter().all(same);
    (alike && 2 * renamed.len() >= now.len() && known)
        .then(|| before.line.iter().map(|(_, place)| *place).collect())
}

/// Whether the outline `line` says `word` of its control: `readonly` for a field that takes no
/// value. The word stands between the value and the ref, outside of any quotes.
fn has_state(line: &str, word: &str) -> bool {
    let Some((before, _)) = line.rsplit_once(" [ref=") else {
        return false;
    };
    let states = before.rsplit_once('"').map_or(before, |(_, states)| states);
    states.split(' ').any(|state| state == word)
}

/// A line of an outline with a control.
struct Line {
    at: usize,
    label: String,
    read_only: bool,
    /// See [`Control::acts`].
    acts: bool,
    /// See [`Control::opens`].
    opens: bool,
    /// See [`Control::for_good`].
    for_good: bool,
}

/// The roles of a part of a list or a table that the others of it look like.
const ITEMS: [&str; 7] = [
    "article", "cell", "gridcell", "listitem", "option", "row", "treeitem",
];

/// Controls with one name on a page outside of lists that count as different ones at most.
const TWINS: usize = 4;

/// Whether `label` is one of a control that does something when it is pressed.
fn is_button(label: &str) -> bool {
    let role = explore_ledger::role_of(label);
    matches!(
        role,
        "button" | "clickable" | "generic" | "menuitem" | "switch"
    )
}

/// The lines of the outline `tree` that stand in an item of a list or a table, in a form or in a
/// dialog: what stands there is known by more than its name.
fn in_items(tree: &str) -> HashSet<usize> {
    let mut item: Option<usize> = None;
    let mut inside = HashSet::new();
    for (at, line) in tree.split('\n').enumerate() {
        let depth = line.len() - line.trim_start_matches(' ').len();
        item = item.filter(|outer| depth > *outer);
        if item.is_some() {
            inside.insert(at);
            continue;
        }
        let body = line
            .trim_start_matches(' ')
            .strip_prefix("- ")
            .unwrap_or("");
        let role = body.split([' ', ':']).next().unwrap_or_default();
        let form = matches!(role, "form" | "dialog" | "alertdialog");
        item = (form || ITEMS.contains(&role)).then_some(depth);
    }
    inside
}

/// The headings, fields and buttons of an outline, each with its depth and its role.
type Face = Vec<((usize, String), String)>;

/// The headings, fields and buttons of the outline `tree`, by their shape, without the rows of a
/// list and without windows. Two screens at one address differ in them ([`looks_of`]), and a filter
/// only changes the rows.
fn face(tree: &str) -> Face {
    let mut inside: Option<usize> = None;
    let mut found = Face::new();
    for line in tree.split('\n') {
        let depth = line.len() - line.trim_start_matches(' ').len();
        inside = inside.filter(|outer| depth > *outer);
        let body = line.trim_start_matches(' ').strip_prefix("- ");
        let Some(body) = body.filter(|_| inside.is_none()) else {
            continue;
        };
        let says = body.split(" [").next().unwrap_or(body);
        let role = explore_ledger::role_of(says);
        if ITEMS.contains(&role) || matches!(role, "dialog" | "alertdialog") {
            inside = Some(depth);
        } else if role == "heading" || is_button(says) || explore_ledger::is_field(says) {
            let says = says.split(" value=").next().unwrap_or(says);
            let place = (depth, role.to_owned());
            found.push((place, explore_ledger::label_shape(says)));
        }
    }
    found
}

/// What tells a screen with the `face` from another one, without the entries of the `menu` that
/// leads to them.
fn looks_of<'a>(face: &'a Face, menu: &HashSet<String>) -> HashSet<&'a String> {
    // So many of one role in one depth are rows, whatever the page calls them.
    const ROWS: usize = 6;
    let mut counts: HashMap<&(usize, String), usize> = HashMap::new();
    let own = || face.iter().filter(|(_, says)| !menu.contains(says));
    for (place, _) in own() {
        *counts.entry(place).or_default() += 1;
    }
    let single = own().filter(|(place, _)| counts[place] < ROWS);
    single.map(|(_, says)| says).collect()
}

/// What each control of the outline `tree`, by its line, has in common with the others of
/// its list ([`Control::kin`]).
fn kin_in(tree: &str, controls: &[Line]) -> HashMap<usize, String> {
    let lines: HashMap<usize, &str> = controls
        .iter()
        .map(|line| (line.at, explore_ledger::role_of(&line.label)))
        .collect();
    // The lines the walk is in, with their depth, what they add to a path and whether they
    // are an item, by the number of the line.
    let mut around: Vec<(usize, usize, String, bool)> = Vec::new();
    let mut places: HashMap<(usize, &str), usize> = HashMap::new();
    let mut kin = HashMap::new();
    for (at, line) in tree.split('\n').enumerate() {
        let depth = line.len() - line.trim_start_matches(' ').len();
        around.retain(|(outer, ..)| *outer < depth);
        let body = line.trim_start_matches(' ').strip_prefix("- ");
        let says = body.map_or("", |body| body.split(" [").next().unwrap_or(body));
        let role = explore_ledger::role_of(says);
        let item = around.iter().rfind(|(.., item)| *item);
        if let Some(own) = lines.get(&at) {
            let path: Vec<&str> = around.iter().map(|(_, _, says, _)| says.as_str()).collect();
            let place = item.map(|(_, item, ..)| {
                let place = places.entry((*item, own)).or_default();
                *place += 1;
                format!("#{place}")
            });
            kin.insert(
                at,
                format!("{}>{own}{}", path.join(">"), place.unwrap_or_default()),
            );
        }
        let is_item = ITEMS.contains(&role);
        let inside = is_item || item.is_some();
        let adds = match inside {
            true => role.to_owned(),
            false => explore_ledger::label_shape(says),
        };
        around.push((depth, at, adds, is_item));
    }
    kin
}

/// The controls of the outline `tree` with the form or the dialog around each. The outer one
/// counts: the buttons of a dialog can stand beside
/// the form in it.
fn in_forms(tree: &str, controls: Vec<Line>) -> Vec<Control> {
    let depth = |line: &str| line.len() - line.trim_start_matches(' ').len();
    // The form the walk is in: its depth, its line and what the line says.
    let mut form: Option<(usize, usize, &str)> = None;
    let mut around: HashMap<usize, (usize, &str)> = HashMap::new();
    for (at, line) in tree.split('\n').enumerate() {
        if form.is_some_and(|(outer, ..)| depth(line) <= outer) {
            form = None;
        }
        let body = line
            .trim_start_matches(' ')
            .strip_prefix("- ")
            .unwrap_or("");
        let says = body.split(" [").next().unwrap_or(body);
        if form.is_none()
            && matches!(
                says.split(' ').next(),
                Some("form" | "dialog" | "alertdialog")
            )
        {
            form = Some((depth(line), at, says));
        }
        if let Some((_, opens, says)) = form {
            around.insert(at, (opens, says));
        }
    }
    let mut kin = kin_in(tree, &controls);
    controls
        .into_iter()
        .map(|line| Control {
            label: line.label,
            read_only: line.read_only,
            acts: line.acts,
            opens: line.opens,
            for_good: line.for_good,
            kin: kin.remove(&line.at).unwrap_or_default(),
            form: around
                .get(&line.at)
                .map(|(opens, says)| (*opens, (*says).to_owned())),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::explore_ledger::{Fate, Unpressed, Unsent};

    const TREE: &str = "- button \"Save\" [ref=r1]\n- link \"Home\" [ref=r2]\ntext";

    fn label_of(r: &str) -> Option<String> {
        match r {
            "r1" | "r3" => Some("button \"Save\"".to_owned()),
            "r2" => Some("link \"Home\"".to_owned()),
            _ => None,
        }
    }

    /// A running share with tabs 1 and 2 as the scan's workers.
    fn started() -> ExploreShare {
        let share = ExploreShare::default();
        share.start();
        share.add_worker(1, 1);
        share.add_worker(2, 2);
        share
    }

    fn claim(share: &ExploreShare, tab: usize, r: &str) -> Option<ActionClaim> {
        share.claim(tab, r).map(|(_, claim)| claim)
    }

    #[test]
    fn a_window_is_its_workers_tab_and_what_is_done_there_is_that_workers() {
        let share = started();
        let page = "https://b.test/list";
        share.add_window(7, 27, 1);
        // A window of the window belongs to the same worker.
        share.add_window(8, 28, 27);
        assert_eq!(
            [1, 2, 7, 8].map(|tab| share.owner_of(tab)),
            [Some(1), Some(2), Some(1), Some(1)]
        );
        assert_eq!(
            [1, 2, 27, 28].map(|number| share.worker_of(number)),
            [1, 2, 1, 1]
        );

        share.annotate(27, page, TREE, label_of);
        assert_eq!(claim(&share, 27, "r1"), Some(ActionClaim::Won));
        // The worker's own tab is told nothing about it, another worker's is.
        let marks = |tab| share.annotate(tab, page, TREE, label_of).unwrap();
        assert!(!marks(1).contains("(worker"), "{}", marks(1));
        assert!(marks(2).contains("(worker 1 pressing)"), "{}", marks(2));
        // A page the window goes to is the worker's.
        assert_eq!(share.claim_move(27, "https://b.test/item"), None);
        assert_eq!(share.claim_move(1, "https://b.test/item"), None);
        assert!(share.claim_move(2, "https://b.test/item").is_some());
    }

    #[test]
    fn a_window_stays_its_workers_when_a_tab_in_front_closes() {
        let page = "https://b.test/list";
        let share = started();
        share.add_window(3, 23, 1);
        share.add_window(4, 24, 2);
        share.annotate(24, page, TREE, label_of);
        // The user closes the tab in front of all of them.
        share.tab_closed(0);
        // The page tabs of workers 1 and 2 are at 0 and 1 now, their windows at 2 and 3.
        assert_eq!(
            [0, 1, 2, 3, 4].map(|tab| share.owner_of(tab)),
            [Some(1), Some(2), Some(1), Some(2), None]
        );
        // The window's last snapshot moved with it.
        assert_eq!(
            (claim(&share, 24, "r1"), claim(&share, 23, "r1")),
            (Some(ActionClaim::Won), None)
        );
        // The window of worker 1 closes: the one behind it is still worker 2's.
        share.tab_closed(2);
        assert_eq!([2, 3].map(|tab| share.owner_of(tab)), [Some(2), None]);
    }

    #[test]
    fn a_tab_that_opens_where_a_moved_one_was_is_a_worker_of_its_own() {
        let share = started();
        // The user closes the tab in front: workers 1 and 2 are at 0 and 1 now, and the
        // next tab opens at 2, where worker 2 was.
        share.tab_closed(0);
        share.add_worker(2, 5);
        assert_eq!(
            [0, 1, 2].map(|tab| share.owner_of(tab)),
            [Some(1), Some(2), Some(5)]
        );
        // Each explores a page of its own.
        let item = "https://b.test/item";
        assert_eq!(share.claim_move(2, item), None);
        let told = share.claim_move(5, item).unwrap();
        assert!(told.contains("worker 2 is exploring"), "{told}");
    }

    #[test]
    fn a_press_stays_its_workers_when_a_tab_in_front_closes_before_it_ends() {
        let share = started();
        share.annotate(1, "https://b.test/", TREE, label_of);
        let (held, _) = share.claim(1, "r1").unwrap();
        // Worker 1 is at 0 now and worker 2 at 1.
        share.tab_closed(0);
        share.record(&held, Outcome::Pressed, &[]);
        share.annotate(2, "https://b.test/", TREE, label_of);
        let done = ActionClaim::Done {
            by: 1,
            outcome: Outcome::Pressed,
            endpoints: Vec::new(),
        };
        assert_eq!(claim(&share, 2, "r1"), Some(done));
    }

    #[test]
    fn a_moved_tab_still_claims_the_pages_it_goes_to() {
        let share = started();
        // The user closes the tab in front: workers 1 and 2 are at 0 and 1 now.
        share.tab_closed(0);
        let item = "https://b.test/item";
        assert_eq!(share.claim_move(2, item), None);
        assert_eq!(
            share.with(|ledger| ledger.page(&page_key(item).unwrap())),
            Some(Some(PageState::Exploring(2)))
        );
        let told = share.claim_move(1, item).unwrap();
        assert!(told.contains("worker 2 is exploring"), "{told}");
    }

    #[test]
    fn a_window_of_a_tab_that_is_not_the_scans_is_no_worker() {
        let share = started();
        share.add_window(7, 27, 5);
        assert_eq!(share.owner_of(7), None);
        let stopped = ExploreShare::default();
        stopped.add_window(7, 27, 1);
        assert_eq!(stopped.owner_of(7), None);
    }

    #[test]
    fn a_stopped_share_claims_and_marks_nothing() {
        let share = ExploreShare::default();
        assert_eq!(
            (
                share.annotate(1, "https://b.test/", TREE, label_of),
                claim(&share, 1, "r1"),
            ),
            (None, None)
        );
    }

    #[test]
    fn a_tab_without_a_snapshot_claims_nothing() {
        assert_eq!(claim(&started(), 1, "r1"), None);
    }

    #[test]
    fn a_tab_the_scan_did_not_name_is_neither_marked_nor_claimed() {
        let share = started();
        share.annotate(1, "https://b.test/", TREE, label_of);
        claim(&share, 1, "r1");
        assert_eq!(
            (
                share.annotate(3, "https://b.test/", TREE, label_of),
                claim(&share, 3, "r1"),
            ),
            (None, None)
        );
    }

    #[test]
    fn tabs_on_one_page_share_their_claims() {
        let share = started();
        share.annotate(1, "https://b.test/", TREE, label_of);
        share.annotate(2, "https://b.test/#top", TREE, label_of);
        assert_eq!(
            (claim(&share, 1, "r1"), claim(&share, 2, "r1")),
            (
                Some(ActionClaim::Won),
                Some(ActionClaim::Pressing { by: 1 })
            )
        );
    }

    #[test]
    fn the_same_label_twice_on_a_page_is_two_actions() {
        let share = started();
        let tree = format!("{TREE}\n- button \"Save\" [ref=r3]");
        share.annotate(1, "https://b.test/", &tree, label_of);
        share.annotate(2, "https://b.test/", &tree, label_of);
        assert_eq!(
            (claim(&share, 1, "r1"), claim(&share, 2, "r3")),
            (Some(ActionClaim::Won), Some(ActionClaim::Won))
        );
    }

    #[test]
    fn annotate_marks_the_line_of_an_element_another_tab_pressed() {
        let share = started();
        share.annotate(1, "https://b.test/", TREE, label_of);
        let (held, _) = share.claim(1, "r1").unwrap();
        share.record(
            &held,
            Outcome::Pressed,
            &[called("POST https://b.test/api/save", None)],
        );
        assert_eq!(
            share.annotate(2, "https://b.test/", TREE, label_of),
            Some(
                "- button \"Save\" [ref=r1] (worker 1 pressed: POST /api/save)\n- link \"Home\" [ref=r2]\ntext"
                    .to_owned()
            )
        );
    }

    #[test]
    fn a_press_is_recorded_on_the_page_it_was_claimed_on() {
        let share = started();
        share.annotate(1, "https://b.test/", TREE, label_of);
        let (held, _) = share.claim(1, "r2").unwrap();
        share.annotate(1, "https://b.test/home", TREE, label_of);
        share.record(&held, Outcome::Pressed, &[]);
        share.annotate(2, "https://b.test/", TREE, label_of);
        assert_eq!(
            claim(&share, 2, "r2"),
            Some(ActionClaim::Done {
                by: 1,
                outcome: Outcome::Pressed,
                endpoints: Vec::new()
            })
        );
    }

    #[test]
    fn a_released_claim_is_free_again() {
        let share = started();
        share.annotate(1, "https://b.test/", TREE, label_of);
        share.annotate(2, "https://b.test/", TREE, label_of);
        let (held, _) = share.claim(1, "r1").unwrap();
        share.release(&held);
        assert_eq!(claim(&share, 2, "r1"), Some(ActionClaim::Won));
    }

    #[test]
    fn claims_and_releases_are_kept_as_events_until_taken() {
        let share = started();
        share.annotate(1, "https://b.test/", TREE, label_of);
        share.annotate(2, "https://b.test/", TREE, label_of);
        let (held, _) = share.claim(1, "r1").unwrap();
        claim(&share, 2, "r1");
        share.release(&held);
        let event = |tab, result, by| ClaimEvent {
            tab,
            kind: "action",
            key: "https://b.test:443/ button \"Save\"".to_owned(),
            result,
            by,
        };
        assert_eq!(
            (share.take_events(), share.take_events()),
            (
                vec![
                    event(1, "won", None),
                    event(2, "pressing", Some(1)),
                    event(1, "released", None),
                ],
                Vec::new()
            )
        );
    }

    #[test]
    fn events_past_the_cap_are_dropped() {
        let share = started();
        share.annotate(1, "https://b.test/", TREE, label_of);
        for _ in 0..EVENT_CAP + 10 {
            claim(&share, 1, "r1");
        }
        assert_eq!(share.take_events().len(), EVENT_CAP);
    }

    #[test]
    fn stop_drops_the_ledger() {
        let share = started();
        share.annotate(1, "https://b.test/", TREE, label_of);
        share.stop();
        share.start();
        share.add_worker(1, 1);
        assert_eq!(claim(&share, 1, "r1"), None);
    }

    /// `role "name"` of each line with a ref, as the snapshotter would give it.
    fn label_in(tree: &'static str) -> impl Fn(&str) -> Option<String> {
        move |r| {
            let tag = format!(" [ref={r}]");
            let line = tree.lines().find(|line| line.contains(&tag))?;
            Some(
                line.trim_start_matches([' ', '-'])
                    .split(" value=")
                    .next()?
                    .split(" [")
                    .next()?
                    .to_owned(),
            )
        }
    }

    fn show(share: &ExploreShare, tab: Worker, url: &str, tree: &'static str) {
        share.annotate(tab, url, tree, label_in(tree));
    }

    fn press(share: &ExploreShare, tab: Worker, r: &str) {
        press_calling(share, tab, r, &[]);
    }

    /// A press that sends the form around it.
    fn send(share: &ExploreShare, tab: Worker, r: &str) {
        press_calling(share, tab, r, &["POST https://b.test/api".to_owned()]);
    }

    fn press_calling(share: &ExploreShare, tab: Worker, r: &str, calls: &[String]) {
        let (held, claim) = share.claim(tab, r).unwrap();
        assert_eq!(claim, ActionClaim::Won);
        let calls: Vec<Called> = calls.iter().map(|call| called(call, None)).collect();
        share.record(&held, Outcome::Pressed, &calls);
    }

    /// The call `POST https://b.test/api`.
    fn called(call: &str, body: Option<&str>) -> Called {
        let (method, url) = call.split_once(' ').unwrap();
        Called {
            method: method.to_owned(),
            url: url.to_owned(),
            body: body.map(str::to_owned),
            refused: false,
            nothing: false,
        }
    }

    fn fill(share: &ExploreShare, tab: Worker, r: &str, text: &str) {
        let (held, _) = share.claim(tab, r).unwrap();
        share.typed(&held, text);
        share.record(&held, Outcome::Pressed, &[]);
    }

    /// Each open lead as `after > kind: controls`.
    fn leads(share: &ExploreShare) -> Vec<String> {
        leads_on(share, false)
    }

    fn leads_on(share: &ExploreShare, own_site: bool) -> Vec<String> {
        share
            .open_leads(own_site)
            .into_iter()
            .map(|lead| {
                let after = lead.after.map(|after| format!("{after} > "));
                format!(
                    "{}{:?}: {}",
                    after.unwrap_or_default(),
                    lead.kind,
                    lead.controls.join(", ")
                )
            })
            .collect()
    }

    const CHECKOUT: &str = "- button \"Coupon\" [ref=r1]\n\
        - form \"Order\"\n  - textbox \"Name\" [ref=r2]\n  - spinbutton \"Count\" [ref=r3]\n  \
        - button \"Next\" [ref=r4]\n- link \"Home\" [ref=r5]";

    #[test]
    fn a_form_nobody_sent_and_a_control_nobody_pressed_are_open_once() {
        let share = started();
        show(&share, 1, "https://b.test/order", CHECKOUT);
        press(&share, 1, "r2");
        let first = leads(&share);
        assert_eq!(
            (first, leads(&share)),
            (
                vec![
                    "Form: textbox \"Name\", spinbutton \"Count\"".to_owned(),
                    "Controls: button \"Coupon\"".to_owned(),
                ],
                Vec::new()
            )
        );
    }

    #[test]
    fn a_form_whose_button_called_the_server_is_not_open() {
        let share = started();
        show(&share, 1, "https://b.test/order", CHECKOUT);
        send(&share, 1, "r4");
        press(&share, 1, "r1");
        assert_eq!(leads(&share), Vec::<String>::new());
    }

    #[test]
    fn what_a_press_uncovered_on_a_page_is_open_there_at_once() {
        const LIST: &str = "- button \"Menu\" [ref=r1]\n- button \"Other 2\" [ref=r2]";
        const OPENED: &str = "- button \"Menu\" [ref=r1]\n- menuitem \"Export\" [ref=r3]\n\
            - form \"Rename\"\n  - textbox \"Name\" [ref=r4]\n  - button \"Save\" [ref=r5]";
        let share = started();
        let url = "https://b.test/list";
        show(&share, 1, url, LIST);
        show(
            &share,
            2,
            "https://b.test/else",
            "- button \"Else\" [ref=r1]",
        );
        press(&share, 1, "r1");
        show(&share, 1, url, OPENED);
        let page = page_key(url).unwrap();
        let open = || {
            let leads = share.with(|ledger| ledger.open_controls(Some(&page), false));
            let leads = leads.unwrap().into_iter();
            leads
                .map(|lead| (lead.controls.join(", "), lead.after))
                .collect::<Vec<_>>()
        };
        let (menu, export) = ("button \"Menu\"", "menuitem \"Export\"");
        assert_eq!(
            [open(), open()],
            [
                vec![
                    ("button \"Other 2\"".to_owned(), None),
                    (export.to_owned(), Some(menu.to_owned()))
                ],
                vec![]
            ]
        );
        assert_eq!(
            share.with(|ledger| ledger.way(&page, export)),
            Some(vec![menu.to_owned(), export.to_owned()])
        );
        // The form and the other page are as open as before.
        assert_eq!(
            leads(&share),
            [
                "button \"Menu\" > Form: textbox \"Name\"",
                "Controls: button \"Else\""
            ]
        );
        assert_eq!(share.page_shown(1), Some(page));
        assert_eq!(share.ref_shown(1, export).as_deref(), Some("r3"));
        assert_eq!(share.ref_shown(1, "button \"Other 2\""), None);
        // A count in a name can change.
        show(&share, 1, url, LIST);
        let changed = share.ref_shown(1, "button \"Other 7\"");
        assert_eq!(changed.as_deref(), Some("r2"));
    }

    #[test]
    fn a_few_rows_of_a_long_list_stand_for_the_others() {
        // Eight rows whose names say nothing of one another, and a toolbar of eight.
        let row = |n: usize| {
            let name = ["Ash", "Bay", "Elm", "Fir", "Oak", "Pine", "Teak", "Yew"][n];
            (
                format!("clickable \"{name}\""),
                format!("r{}", 2 * n + 1),
                format!("button \"Do {name}\""),
                format!("r{}", 2 * n + 2),
            )
        };
        let mut tree = "- table \"Trees\"\n".to_owned();
        for n in 0..8 {
            let (name, r, button, b) = row(n);
            tree += &format!("  - row \"\"\n    - {name} [ref={r}]\n    - {button} [ref={b}]\n");
        }
        let tree: &'static str = tree.leak();
        let page = page_key("https://b.test/trees").unwrap();
        for (pressed, call, others) in [
            (2, Some("GET https://b.test/api/trees/:id"), true),
            (1, Some("GET https://b.test/api/trees/:id"), false),
            (3, None, true),
            (2, None, false),
        ] {
            let share = started();
            show(&share, 1, "https://b.test/trees", tree);
            let calls: Vec<String> = call.into_iter().map(str::to_owned).collect();
            for n in 0..pressed {
                press_calling(&share, 1, &row(n).1, &calls);
            }
            let repeats = |label: &str| share.with(|ledger| ledger.repeats(&page, label));
            assert_eq!(repeats(&row(7).0), Some(others), "{pressed} {call:?}");
            // The buttons beside them are another list, and nobody pressed one.
            assert_eq!(repeats(&row(7).2), Some(false));
        }
    }

    #[test]
    fn three_rows_of_a_long_column_are_enough_for_each_of_its_buttons() {
        const NAMES: [&str; 10] = [
            "Ash", "Bay", "Elm", "Fir", "Oak", "Pine", "Teak", "Yew", "Lime", "Larch",
        ];
        let mut tree = String::new();
        for (n, name) in NAMES.iter().enumerate() {
            let (more, less) = (2 * n + 1, 2 * n + 2);
            tree += &format!("- button \"{name} more\" [ref=r{more}]\n");
            tree += &format!("- button \"{name} less\" [ref=r{less}]\n");
        }
        let share = started();
        let url = "https://b.test/basket";
        let page = page_key(url).unwrap();
        show(&share, 1, url, tree.leak());
        let repeats = |label: &str| {
            let label = format!("button \"{label}\"");
            share.with(|ledger| ledger.repeats(&page, &label)) == Some(true)
        };
        // The one adds, and the other has nothing to take away.
        for n in 0..3 {
            assert!(!repeats("Larch more") && !repeats("Larch less"));
            let calls = ["PUT https://b.test/api/basket/:id".to_owned()];
            press_calling(&share, 1, &format!("r{}", 2 * n + 1), &calls);
            press(&share, 1, &format!("r{}", 2 * n + 2));
        }
        assert!(repeats("Larch more") && repeats("Larch less"));
    }

    #[test]
    fn what_the_items_of_one_list_did_stands_for_those_of_the_next() {
        let trees: [[&str; 3]; 3] = [
            ["Ash", "Red oak", "Elm"],
            ["Fir", "Old pine", "Bay"],
            ["Teak", "Yew", "Lime"],
        ];
        let list = |names: [&str; 3]| -> &'static str {
            let mut tree = "- list \"Trees\"\n".to_owned();
            for (n, name) in names.iter().enumerate() {
                let (save, print) = (2 * n + 1, 2 * n + 2);
                tree += &format!(
                    "  - listitem \"\"\n    - button \"Save: {name}\" [ref=r{save}]\n    \
                     - button \"{name} print\" [ref=r{print}]\n"
                );
            }
            tree.leak()
        };
        let url = |n: usize| format!("https://b.test/trees/{}", ["a", "b", "c"][n]);
        let save = "POST https://b.test/api/saved".to_owned();
        let other = "POST https://b.test/api/other".to_owned();
        for (calls, others) in [
            ([&save, &save, &save], true),
            ([&save, &save, &other], false),
        ] {
            let share = started();
            for (n, names) in trees.into_iter().enumerate() {
                show(&share, 1, &url(n), list(names));
            }
            show(&share, 1, &url(0), list(trees[0]));
            for (r, call) in ["r1", "r3", "r5"].into_iter().zip(calls) {
                press_calling(&share, 1, r, std::slice::from_ref(call));
            }
            let page = page_key(&url(1)).unwrap();
            let repeats = |label: &str| share.with(|ledger| ledger.repeats(&page, label));
            assert_eq!(repeats("button \"Save: Old pine\""), Some(others));
            assert_eq!(repeats("button \"Old pine print\""), Some(false));
        }
    }

    #[test]
    fn an_agent_gets_two_items_of_a_list_on_the_users_own_site() {
        const LIST: &str = "- list \"Trees\"\n  - listitem \"\"\n    - button \"Save: Ash\" [ref=r1]\n  \
            - listitem \"\"\n    - button \"Save: Elm\" [ref=r2]\n  - listitem \"\"\n    \
            - button \"Save: Fir\" [ref=r3]\n- button \"Print\" [ref=r4]";
        for (own_site, controls) in [(true, 3), (false, 4)] {
            let share = started();
            show(&share, 1, "https://b.test/trees", LIST);
            let open = share.open_leads(own_site).into_iter();
            assert_eq!(
                open.map(|lead| lead.controls.len()).sum::<usize>(),
                controls
            );
        }
    }

    #[test]
    fn a_toolbar_repeats_only_when_all_of_it_does_the_same() {
        let names = [
            "All", "Mine", "Open", "New", "Late", "Paid", "Lost", "Label",
        ];
        let lines = names.iter().enumerate();
        let lines = lines.map(|(n, name)| format!("- button \"{name}\" [ref=r{n}]"));
        let tree: &'static str = lines.collect::<Vec<_>>().join("\n").leak();
        let page = page_key("https://b.test/trees").unwrap();
        for (alike, others) in [(3, false), (6, true)] {
            let share = started();
            show(&share, 1, "https://b.test/trees", tree);
            for (n, name) in names.iter().enumerate().take(6) {
                let what = if n < alike {
                    "rows".to_owned()
                } else {
                    name.to_lowercase()
                };
                let call = format!("GET https://b.test/api/{what}");
                press_calling(&share, 1, &format!("r{n}"), &[call]);
            }
            let repeats = share.with(|ledger| ledger.repeats(&page, "button \"Label\""));
            assert_eq!(repeats, Some(others), "{alike}");
        }
    }

    #[test]
    fn a_worker_hears_what_changed_in_a_long_outline() {
        let share = started();
        let url = "https://b.test/a";
        let outline = |field: &str, lines: usize| {
            let rows = (0..lines).map(|n| format!("- button \"Row {n}\" [ref=r{n}]"));
            let rows: Vec<String> = rows.collect();
            format!("- textbox \"Name\" [ref=r99]{field}\n{}", rows.join("\n"))
        };
        share.gave_outline(1, url, &outline("", 40), true);
        assert!(share.looks_below(1) && !share.looks_below(2));
        let said = share.what_changed(1, url, &outline(": Kim", 40)).unwrap();
        let name = "- textbox \"Name\" [ref=r99]";
        let shown: Vec<&str> = said.lines().skip(1).collect();
        assert_eq!(shown, [format!("+ {name}: Kim"), format!("- {name}")]);
        let said = share.what_changed(1, url, &outline(": Kim", 40));
        assert!(said.is_some_and(|said| said.contains("All refs stay")));
        // A window over most of the page: what is new in full, and of the rest that it is gone.
        let window = (0..12).map(|n| format!("- button \"Key {n}\" [ref=k{n}]"));
        let window = window.collect::<Vec<_>>().join("\n");
        let covered = format!("{}\n{window}", outline(": Kim", 30));
        let said = share.what_changed(1, url, &covered).unwrap();
        assert!(said.contains("+ - button \"Key 11\""), "{said}");
        assert!(said.ends_with("- and 2 more lines are gone"), "{said}");
        share.gave_outline(1, url, &outline(": Kim", 40), true);
        // Another page, a page of its own, a short one and one that changed a lot.
        let other = share.what_changed(1, "https://b.test/b", &outline(": Kim", 40));
        assert_eq!(other, None);
        assert_eq!(
            share.what_changed(1, "https://b.test/b", &outline("", 20)),
            None
        );
        assert_eq!(
            share.what_changed(1, "https://b.test/b", &outline("", 5)),
            None
        );
        assert_eq!(
            share.what_changed(1, "https://b.test/b", &outline("", 5)),
            None
        );
        // Nobody that is no worker of the scan.
        share.gave_outline(7, url, &outline("", 40), true);
        assert_eq!(share.what_changed(7, url, &outline("", 40)), None);
    }

    #[test]
    fn the_same_control_in_the_same_place_of_two_pages_is_one() {
        const NOTICE: &str =
            "- dialog \"Cookies\"\n  - button \"Accept\" [ref=r1]\n- button \"Edit\" [ref=r2]";
        const OTHER: &str = "- dialog \"Cookies\"\n  - button \"Accept\" [ref=r1]\n- region \"Team\"\n  - button \"Edit\" [ref=r2]";
        let share = started();
        show(&share, 1, "https://b.test/a", NOTICE);
        press_calling(&share, 1, "r1", &[]);
        press_calling(&share, 1, "r2", &[]);
        show(&share, 1, "https://b.test/b", OTHER);
        let page = page_key("https://b.test/b").unwrap();
        let used = |label: &str| share.with(|ledger| ledger.used_elsewhere(&page, label));
        assert_eq!(used("button \"Accept\""), Some(true));
        assert_eq!(used("button \"Edit\""), Some(false));
    }

    #[test]
    fn what_an_agent_had_on_screen_first_is_no_other_agents() {
        let share = started();
        let url = "https://b.test/a";
        let page = page_key(url).unwrap();
        share.presses(1, true);
        show(&share, 1, url, "- button \"New\" [ref=r1]");
        share.presses(1, false);
        show(
            &share,
            1,
            url,
            "- button \"New\" [ref=r1]\n- button \"Done\" [ref=r2]",
        );
        assert!(!share.is_pressed(1));
        share.presses(1, true);
        assert!(share.is_pressed(1) && !share.is_pressed(2));
        let left = |label: &str| share.with(|ledger| ledger.left_by_agent(&page, label));
        assert_eq!(left("button \"New\""), Some(false));
        assert_eq!(left("button \"Done\""), Some(true));
        assert_eq!(left("button \"None\""), Some(false));
    }

    #[test]
    fn a_page_in_another_language_shows_nothing_new() {
        const EN: &str = "- button \"English\" [ref=r1]\n- button \"Deutsch\" [ref=r2]\n\
            - button \"Save\" [ref=r3]";
        const DE: &str = "- button \"English\" [ref=r1]\n- button \"Deutsch\" [ref=r2]\n\
            - button \"Sichern\" [ref=r3]";
        let url = "https://b.test/a";
        let speaks = |share: &ExploreShare, tab: usize, lang: &str| {
            share.saw_links(tab, url, &serde_json::json!({ "lang": lang }));
        };
        for presser in [true, false] {
            let share = started();
            share.presses(1, presser);
            speaks(&share, 1, "en");
            show(&share, 1, url, EN);
            assert_eq!(leads(&share), ["Controls: button \"Save\""]);
            let of_main = share.with(|ledger| ledger.languages("en")).flatten();
            let of_main = of_main.map(|lead| lead.controls);
            assert_eq!(of_main, Some(vec!["button \"Deutsch\"".to_owned()]));
            press(&share, 1, "r2");
            speaks(&share, 1, "de-DE");
            show(&share, 1, url, DE);
            // What an agent did stays, since nobody puts it back.
            let news: &[&str] = match presser {
                true => &[],
                false => &["button \"Deutsch\" > Controls: button \"Sichern\""],
            };
            assert_eq!(leads(&share), news);
            assert_eq!(share.other_language(1), presser.then(|| "en".to_owned()));
            assert_eq!(share.other_language(2), None);
            assert_eq!(share.ref_of_language(1, "en").as_deref(), Some("r1"));
            // Pressed once is enough for a scan.
            assert_eq!(share.with(|ledger| ledger.languages("en")).flatten(), None);
            speaks(&share, 1, "en");
            assert_eq!(share.other_language(1), None);
        }
        let share = started();
        share.presses(1, true);
        speaks(&share, 1, "en");
        show(&share, 1, url, EN);
        press(&share, 1, "r2");
        speaks(&share, 1, "de");
        share.keep_language(1);
        assert_eq!(
            (share.language(), share.other_language(1)),
            ("de".to_owned(), None)
        );
        show(&share, 1, url, DE);
        assert!(leads(&share).concat().contains("Sichern"));
        // What the last presser of a scan sees is no news.
        share.hush(1, true);
        show(&share, 1, url, "- button \"New\" [ref=r9]");
        assert!(leads(&share).is_empty());
    }

    #[test]
    fn the_same_controls_under_new_names_are_no_new_ones() {
        let page = |names: &[&str]| -> &'static str {
            let lines = names.iter().enumerate();
            let lines = lines.map(|(n, name)| format!("- button \"{name}\" [ref=r{n}]"));
            lines.collect::<Vec<_>>().join("\n").leak()
        };
        const EN: [&str; 10] = [
            "Home", "Orders", "Teams", "Files", "Notes", "Plans", "Print", "Search", "Help", "DE",
        ];
        const DE: [&str; 10] = [
            "Start",
            "Auftr\u{e4}ge",
            "Gruppen",
            "Dateien",
            "Notizen",
            "Pl\u{e4}ne",
            "Drucken",
            "Suche",
            "Hilfe",
            "EN",
        ];
        let url = "https://b.test/a";
        for (then, new) in [(&DE[..], 0), (&DE[..9], 9)] {
            let share = started();
            show(&share, 1, url, page(&EN));
            press(&share, 1, "r9");
            share.open_leads(false);
            show(&share, 1, url, page(then));
            let open = share.open_leads(false).into_iter();
            assert_eq!(open.map(|lead| lead.controls.len()).sum::<usize>(), new);
        }
    }

    #[test]
    fn another_part_of_a_page_with_the_same_kinds_of_fields_is_another_one() {
        const PROFILE: [&str; 7] = ["Name", "Born", "Phone", "Title", "Team", "Room", "Hint"];
        const BILLING: [&str; 7] = ["Holder", "Street", "Town", "Zip", "Land", "Tax", "Note"];
        let page = |strip: &str, fields: &[&str]| -> &'static str {
            let strip = ["Me", "Money", "More"].map(|name| format!("{strip} \"{name}\""));
            let fields = fields.iter().map(|name| format!("textbox \"{name}\""));
            let lines = strip.into_iter().chain(fields).enumerate();
            let lines = lines.map(|(n, label)| format!("- {label} [ref=r{n}]"));
            lines.collect::<Vec<_>>().join("\n").leak()
        };
        // The nodes: those of the strip and those of the fields.
        let nodes = |strip: &str, fields: &str| {
            let node = |n: usize| {
                serde_json::json!([
                    format!("r{n}"),
                    format!("{}{n}", if n < 3 { strip } else { fields })
                ])
            };
            serde_json::json!({ "nodes": (0..10).map(node).collect::<Vec<_>>() })
        };
        let url = "https://b.test/me";
        for (strip, then, same) in [
            // Other fields under the same strip, whatever switched them.
            ("tab", nodes("a", "c"), false),
            ("switch", nodes("a", "c"), false),
            // A page can write the new names into the fields it has.
            ("tab", nodes("a", "b"), false),
            // The same ones in another language, in place or as another page.
            ("switch", nodes("a", "b"), true),
            ("switch", nodes("x", "y"), true),
        ] {
            let share = started();
            let places = |share: &ExploreShare| -> Vec<Option<Place>> {
                let guard = share.lock();
                let refs = &guard.as_ref().unwrap().seen[&1].refs;
                (3..10).map(|n| refs[&format!("r{n}")].1).collect()
            };
            share.saw_links(1, url, &nodes("a", "b"));
            show(&share, 1, url, page(strip, &PROFILE));
            let before = places(&share);
            press(&share, 1, "r1");
            share.saw_links(1, url, &then);
            show(&share, 1, url, page(strip, &BILLING));
            assert_eq!(places(&share) == before, same, "{strip} {then}");
        }
    }

    #[test]
    fn a_gesture_that_brings_nothing_on_some_pages_is_given_up() {
        let (hold, wake) = ("hold \"0\"", "wake \"0\"");
        let mut ledger = ExploreLedger::new();
        for page in ["a", "b", "c", "d", "e", "g", "h", "i"] {
            assert!(!ledger.gives_up_gesture(page, hold));
            ledger.tried_gesture(page, hold, false);
            ledger.tried_gesture(page, wake, page == "b");
        }
        assert!(ledger.gives_up_gesture("f", hold) && !ledger.gives_up_gesture("e", hold));
        assert!(!ledger.gives_up_gesture("f", wake));
    }

    #[test]
    fn the_screens_that_a_menu_shows_at_one_address_are_told_apart() {
        const MENU: &str = "- button \"Stock\" [ref=r1]\n- button \"Orders\" [ref=r2]\n\
            - button \"Rooms\" [ref=r3]\n- button \"Log out\" [ref=r4]";
        const STOCK: &str = "- button \"Stock\" [ref=r1]\n- button \"Orders\" [ref=r2]\n\
            - button \"Rooms\" [ref=r3]\n- button \"Log out\" [ref=r4]\n\
            - button \"Find stock\" [ref=r5]\n- button \"New item\" [ref=r6]\n\
            - button \"As a file\" [ref=r7]";
        const ORDERS: &str = "- button \"Stock\" [ref=r1]\n- button \"Orders\" [ref=r2]\n\
            - button \"Rooms\" [ref=r3]\n- button \"Log out\" [ref=r4]\n\
            - button \"Today\" [ref=r8]\n- button \"This week\" [ref=r9]\n\
            - button \"Print list\" [ref=r10]";
        let share = started();
        let url = "https://b.test/app";
        let page = page_key(url).unwrap();
        show(&share, 1, url, MENU);
        let looks = |share: &ExploreShare| share.with(|ledger| ledger.screens_of(&page)).unwrap();
        assert_eq!(looks(&share).len(), 1);
        press_calling(&share, 1, "r1", &["GET https://b.test/stock".to_owned()]);
        show(&share, 1, url, STOCK);
        press_calling(
            &share,
            1,
            "r5",
            &["GET https://b.test/stock/find".to_owned()],
        );
        press(&share, 1, "r6");
        press_calling(&share, 1, "r2", &["GET https://b.test/orders".to_owned()]);
        show(&share, 1, url, ORDERS);
        let told: Vec<_> = looks(&share)
            .into_iter()
            .map(|look| {
                (
                    look.entry,
                    look.closed,
                    look.left,
                    look.silent,
                    look.calls.len(),
                )
            })
            .collect();
        let button = |name: &str| format!("button \"{name}\"");
        let silent = vec![button("New item")];
        assert_eq!(
            told,
            [
                (None, false, 0, Vec::new(), 0),
                (Some(button("Stock")), false, 1, silent, 2),
                (Some(button("Orders")), false, 3, Vec::new(), 1),
                (Some(button("Rooms")), true, 1, Vec::new(), 0),
            ]
        );
        let on = |name: &str| {
            let screen = share.with(|ledger| ledger.screen_of(&page, &button(name)));
            screen.flatten()
        };
        assert_eq!(on("Print list"), Some(button("Orders")));
        assert_eq!(on("Stock"), Some(button("Stock")));
    }

    /// The outline of an application with a menu and one screen of it. `n` numbers its nodes.
    fn screen_of_app(name: &str, field: &str, n: usize, menu: usize) -> String {
        let entries = ["Stock", "Orders", "Rooms"].iter().enumerate();
        let entries =
            entries.map(|(at, name)| format!("- button \"{name}\" [ref=r9{}]\n", menu + at));
        format!(
            "{}- heading \"{name}\"\n- textbox \"{field}\" [ref=r{n}0]\n- button \"Print\" \
             [ref=r{n}1]\n- button \"New\" [ref=r{n}2]\n- table\n  - row\n    - button \"Edit\" \
             [ref=r{n}3]\n  - row\n    - button \"Edit\" [ref=r{n}4]",
            entries.collect::<String>()
        )
    }

    #[test]
    fn the_same_buttons_on_two_screens_at_one_address_are_two() {
        let url = "https://b.test/app";
        let page = page_key(url).unwrap();
        // The menu stays, or a press draws all of the page anew.
        for anew in [false, true] {
            let menu = |n: usize| if anew { 10 * n } else { 0 };
            let share = started();
            let show = |tree: &str| {
                let labels = label_in(Box::leak(tree.to_owned().into_boxed_str()));
                share.annotate(1, url, tree, labels);
            };
            let shown = |r: &str| {
                let guard = share.lock();
                let seen = &guard.as_ref().unwrap().seen[&1];
                seen.refs[r].0.clone()
            };
            // A screen that is there from the start can have such buttons as well.
            let start = screen_of_app("Start", "Search all", 0, 0);
            let rest = start.find("- button \"Print").unwrap();
            show(if anew { &start[..rest] } else { &start });
            press(&share, 1, "r90");
            show(&screen_of_app("Stock", "Article", 1, menu(1)));
            let [print, new, edit] = ["r11", "r12", "r14"].map(shown);
            press(&share, 1, "r12");
            press(&share, 1, &format!("r9{}", menu(1) + 1));
            // The outline of a press holds only what is in view, and the whole page comes behind it.
            let orders = screen_of_app("Orders", "Customer", 2, menu(2));
            show(&orders[..orders.find("- table").unwrap()]);
            show(&orders);
            let others = ["r21", "r22", "r24"].map(shown);
            for (here, there) in [&print, &new, &edit].into_iter().zip(&others) {
                assert_ne!(here, there, "{anew}");
                let plain = explore_ledger::without_count;
                assert_eq!(plain(here), plain(there));
            }
            assert_eq!(explore_ledger::numbered(&others[2]), "button \"Edit\" #2");
            // Nobody pressed the one of this screen, and the menu is the same.
            let open: Vec<String> = leads(&share);
            let open = open.join("\n");
            assert!(open.contains(&others[1]), "{open}");
            assert_eq!(shown(&format!("r9{}", menu(2))), "button \"Stock\"");
            // Drawn anew by one of its own buttons it is the same screen.
            press(&share, 1, "r21");
            show(&screen_of_app("Orders", "Customer", 3, menu(2)));
            assert_eq!(["r31", "r32", "r34"].map(shown), others);
            // And back on the first one they have their first names.
            press(&share, 1, &format!("r9{}", menu(2)));
            show(&screen_of_app("Stock", "Article", 4, menu(4)));
            assert_eq!(["r41", "r42", "r44"].map(shown), [print, new, edit]);
            let on = |label: &str| {
                share
                    .with(|ledger| ledger.screen_of(&page, label))
                    .flatten()
            };
            assert_eq!(on(&others[1]).as_deref(), Some("button \"Orders\""));
            assert!(share.claim_move(1, url).is_none());
            show(&screen_of_app("Start", "Search all", 5, 50));
            assert_eq!(shown("r52"), "button \"New\"");
        }
    }

    #[test]
    fn an_editor_where_each_press_adds_a_part_is_one_screen() {
        let url = "https://b.test/editor";
        let share = started();
        let mut tree = "- button \"Text\" [ref=r1]\n- button \"Choice\" [ref=r2]\n\
            - button \"Scale\" [ref=r3]\n- heading \"Questions\"\n- textbox \"Title\" [ref=r4]"
            .to_owned();
        let show = |tree: &str| {
            let labels = label_in(Box::leak(tree.to_owned().into_boxed_str()));
            share.annotate(1, url, tree, labels);
        };
        show(&tree);
        for (n, kind) in ["Text", "Choice", "Scale"].iter().enumerate() {
            press(&share, 1, &format!("r{}", n + 1));
            let at = 10 * (n + 1);
            tree += &format!(
                "\n- heading \"{kind}\"\n- textbox \"What the {kind} asks\" [ref=r{at}]\n\
                 - button \"Move up\" [ref=r{}]\n- button \"Compare\" [ref=r{}]",
                at + 1,
                at + 2
            );
            show(&tree);
        }
        let labels = share.with(|ledger| ledger.labels()).unwrap().remove(0).1;
        let signed = |label: &&String| explore_ledger::without_count(label) != *label;
        let signed: Vec<&String> = labels.iter().filter(signed).collect();
        assert!(
            signed.iter().all(|label| label.ends_with('\'')),
            "{signed:?}"
        );
    }

    #[test]
    fn a_field_gets_the_code_that_the_site_gave_for_it() {
        let share = started();
        let answer = r#"{"orders":[{"orderNo":"AB-10477"}],"seat":"12A","ticketCode":"TK-9931","at":"2031"}"#;
        share.with(|ledger| ledger.note_codes(answer));
        for (label, value) in [
            ("textbox \"Order number\"", Some("AB-10477")),
            ("textbox \"Your ticket\"", Some("TK-9931")),
            ("textbox \"Reference\"", Some("TK-9931")),
            (
                "textbox \"\u{c608}\u{c57d}\u{bc88}\u{d638}\"",
                Some("TK-9931"),
            ),
            ("textbox \"Number of seats\"", None),
            ("textbox \"Postal code\"", None),
            ("textbox \"Order amount\"", None),
            ("textbox \"Name\"", None),
            ("spinbutton \"Order number\"", None),
            ("textbox \"Password\"", None),
        ] {
            let found = share.with(|ledger| ledger.known_value(label)).flatten();
            assert_eq!(found.as_deref(), value, "{label}");
        }
    }

    #[test]
    fn the_number_of_a_message_goes_into_the_field_that_asks_for_it() {
        let share = started();
        let known = |label: &str| share.with(|ledger| ledger.known_value(label)).flatten();
        share.with(|ledger| ledger.note_codes(r#"{"code":"2000","count":48213,"smsCode":482913}"#));
        let code = "textbox \"Code from the message\"";
        assert_eq!(known(code).as_deref(), Some("482913"));
        assert_eq!(known("textbox \"Order number\""), None);
        // One that has the shape of a code comes first.
        share.with(|ledger| ledger.note_codes(r#"{"accessCode":"QX-20471"}"#));
        share.with(|ledger| ledger.note_codes(r#"{"code":"4822"}"#));
        assert_eq!(known(code).as_deref(), Some("QX-20471"));
    }

    #[test]
    fn a_form_that_looks_something_up_is_open_again_when_the_site_gave_a_code() {
        const FORM: &str =
            "- form\n  - textbox \"Booking code\" [ref=r1]\n  - button \"Find\" [ref=r2]";
        for (refused, code, again) in [
            (
                true,
                r#"{"booking":{"code":"QX-20471"},"at":"2031-01-01"}"#,
                1,
            ),
            (true, r#"{"ok":true,"note":"QX is gone"}"#, 0),
            (false, r#"{"code":"QX-20471"}"#, 0),
        ] {
            let share = started();
            show(&share, 1, "https://b.test/find", FORM);
            let send = |text: &str| {
                assert_eq!(unsent(&share, "find").len(), 1);
                fill(&share, 1, "r1", text);
                let (held, _) = share.claim(1, "r2").unwrap();
                let body = format!(r#"{{"code":"{text}"}}"#);
                let mut call = called("POST https://b.test/api/find", Some(&body));
                call.refused = refused;
                share.record(&held, Outcome::Pressed, &[call]);
                assert_eq!(unsent(&share, "find").len(), 0);
            };
            send("rever test");
            share.with(|ledger| ledger.note_codes(code));
            let pages = share.with(|ledger| ledger.reopen_lookups()).unwrap();
            assert_eq!(pages.len(), again);
            let value = share
                .with(|ledger| ledger.known_value("textbox \"Booking code\""))
                .flatten();
            assert_eq!(value.is_some(), code.contains("20471"));
            // Once: the site can know nothing of that code either.
            match again {
                0 => assert_eq!(unsent(&share, "find").len(), 0),
                _ => send("QX-20471"),
            }
            let more = share.with(|ledger| ledger.reopen_lookups());
            assert_eq!(more, Some(Vec::new()));
        }
    }

    #[test]
    fn a_number_that_an_agent_made_up_is_tried_again_with_a_real_one() {
        const FORM: &str =
            "- form\n  - textbox \"Order number\" [ref=r1]\n  - button \"Find\" [ref=r2]";
        for (answer, again) in [
            (
                r#"{"orderNumber":48213,"orderAmount":99000}"#,
                Some("48213"),
            ),
            (
                r#"{"order_no":"20310501-0000123"}"#,
                Some("20310501-0000123"),
            ),
            (
                r#"{"orderDate":"2031-05-01","orderCount":48213,"number":7}"#,
                None,
            ),
        ] {
            let share = started();
            show(&share, 1, "https://b.test/find", FORM);
            fill(&share, 1, "r1", "1000001");
            let (held, _) = share.claim(1, "r2").unwrap();
            let sent = Some(r#"{"number":"1000001"}"#);
            let mut call = called("POST https://b.test/api/find", sent);
            call.refused = true;
            // The page asks for the time by itself.
            let own = called("GET https://b.test/api/time", None);
            share.record(&held, Outcome::Pressed, &[call, own]);
            share.with(|ledger| ledger.note_codes(answer));
            let pages = share.with(|ledger| ledger.reopen_lookups()).unwrap();
            assert_eq!(pages.len(), usize::from(again.is_some()), "{answer}");
            let known = |ledger: &mut ExploreLedger| ledger.known_value("textbox \"Order number\"");
            assert_eq!(share.with(known).flatten().as_deref(), again);
        }
    }

    #[test]
    fn another_choice_of_a_group_that_was_used_is_known() {
        const PAGE: &str = "- main\n  - radio \"Small\" [ref=r1]\n  - radio \"Large\" [ref=r2]\n  \
            - button \"Red\" [ref=r3]\n  - button \"Blue\" [ref=r4]\n  - button \"Green\" [ref=r5]";
        let share = started();
        show(&share, 1, "https://b.test/a", PAGE);
        let key = page_key("https://b.test/a").unwrap();
        let other = |label: &str| {
            let known = |ledger: &mut ExploreLedger| ledger.is_other_choice(&key, label);
            share.with(known).unwrap()
        };
        let press = |r: &str, call: &str| {
            let (held, _) = share.claim(1, r).unwrap();
            share.record(&held, Outcome::Pressed, &[called(call, None)]);
        };
        assert!(!other("radio \"Large\"") && !other("button \"Green\""));
        press("r1", "POST https://b.test/size");
        press("r3", "POST https://b.test/color");
        assert!(other("radio \"Large\"") && !other("button \"Green\""));
        press("r4", "POST https://b.test/color");
        assert!(other("button \"Green\""));
        assert!(!other("button \"Gone\""));
    }

    #[test]
    fn a_form_that_called_nothing_of_its_own_is_open_for_an_agent() {
        const FORM: &str = "- form\n  - textbox \"Sum\" [ref=r1]\n  - button \"Go on\" [ref=r2]";
        const LOOSE: &str = "- textbox \"Sum\" [ref=r1]\n- button \"Go on\" [ref=r2]";
        for page in [FORM, LOOSE] {
            // The page asks for the time by itself, or the call has what was typed.
            for (body, left) in [(None, 1), (Some(r#"{"sum":"rever test"}"#), 0)] {
                let share = started();
                show(&share, 1, "https://b.test/a", page);
                let key = page_key("https://b.test/a").unwrap();
                let forms = share.with(|ledger| ledger.unsent(&key, false)).unwrap();
                fill(&share, 1, "r1", "rever test");
                let (held, _) = share.claim(1, "r2").unwrap();
                let call = called("POST https://b.test/api/time", body);
                share.record(&held, Outcome::Pressed, &[call]);
                share.with(|ledger| ledger.note_said(&key, &forms[0], "Enter the code first"));
                let open = leads(&share)
                    .iter()
                    .filter(|lead| lead.contains("Form"))
                    .count();
                assert_eq!(open, left, "{page} {body:?}");
            }
        }
    }

    #[test]
    fn what_cannot_be_undone_is_nobodys_and_the_report_names_it() {
        const PAGE: &str = "- button \"Drop\" [ref=r1]\n- alertdialog \"Drop it?\"\n  \
            - textbox \"Name of the project\" [ref=r2]\n  - button \"Keep\" [ref=r3]\n  \
            - button \"Drop it\" [ref=r4]\n- button \"Print\" [ref=r5]";
        let url = "http://127.0.0.1:8101/project";
        let share = started();
        // Also on a practice site.
        share.with(|ledger| ledger.lift_sends(true));
        let says = "Drop it? This cannot be undone. Keep Drop it";
        let last = ["r2", "r3", "r4"].map(|r| serde_json::json!([r, says, true]));
        share.saw_links(1, url, &serde_json::json!({ "last": last }));
        show(&share, 1, url, PAGE);
        let refused = ["r1", "r2", "r3", "r4", "r5"].map(|r| share.is_for_good(1, r) == Some(true));
        assert_eq!(refused, [false, true, false, true, false]);
        assert_eq!(share.way_out(1), Some(Some("r3".to_owned())));
        assert_eq!(share.way_out(2), None);
        // Neither the walk nor an agent gets any of it.
        let page = page_key(url).unwrap();
        let forms = share.with(|ledger| ledger.unsent(&page, false)).unwrap();
        assert!(forms.is_empty(), "{forms:?}");
        let open: Vec<String> = leads(&share);
        assert_eq!(open, ["Controls: button \"Drop\", button \"Print\""]);
        press(&share, 1, "r1");
        share.declined(1);
        let left = share.with(|ledger| ledger.not_pressed(false)).unwrap();
        let alone = left.iter().filter(|(.., why)| *why == Unpressed::ForGood);
        let alone: Vec<&str> = alone.map(|(_, label, _)| label.as_str()).collect();
        assert_eq!(alone, ["button \"Drop\"", "button \"Drop it\""]);
        // The layer is gone, and the page shows no such part any more.
        share.saw_links(1, url, &serde_json::json!({}));
        show(
            &share,
            1,
            url,
            "- button \"Drop\" [ref=r1]\n- button \"Print\" [ref=r5]",
        );
        assert_eq!(share.way_out(1), None);
    }

    #[test]
    fn the_button_that_does_the_act_is_no_way_out_whatever_it_begins_with() {
        const PAGE: &str = "- alertdialog \"Reset\"\n  - button \"그대로 진행\" [ref=r1]\n  \
            - button \"취소\" [ref=r2]";
        let url = "http://127.0.0.1:8101/settings";
        for (says, out) in [
            (
                "초기화하면 되돌릴 수 없습니다. 그대로 진행 취소",
                Some("r2"),
            ),
            // Cancel is what the layer is about, so nothing in it leaves it for sure.
            ("주문 취소는 되돌릴 수 없습니다. 그대로 진행 취소", None),
        ] {
            let share = started();
            let last = ["r1", "r2"].map(|r| serde_json::json!([r, says, true]));
            share.saw_links(1, url, &serde_json::json!({ "last": last }));
            show(&share, 1, url, PAGE);
            assert_eq!(share.is_for_good(1, "r1"), Some(true), "{says}");
            assert_eq!(share.way_out(1), Some(out.map(str::to_owned)), "{says}");
        }
    }

    #[test]
    fn the_button_that_led_to_a_layer_nobody_confirms_is_left_alone() {
        let url = "http://127.0.0.1:8101/project";
        let share = started();
        show(
            &share,
            1,
            url,
            "- button \"Drop\" [ref=r1]\n- button \"Print\" [ref=r2]",
        );
        press(&share, 1, "r2");
        press(&share, 1, "r1");
        let says = "Drop it? This cannot be undone. Keep Drop";
        let last = ["r3", "r4"].map(|r| serde_json::json!([r, says, true]));
        share.saw_links(1, url, &serde_json::json!({ "last": last }));
        show(
            &share,
            1,
            url,
            "- button \"Drop\" [ref=r1]\n- button \"Print\" [ref=r2]\n\
             - dialog \"Drop it?\"\n  - button \"Keep\" [ref=r3]\n  - button \"Drop\" [ref=r4]",
        );
        press(&share, 1, "r3");
        let left = share.with(|ledger| ledger.not_pressed(false)).unwrap();
        let left: Vec<(&str, Unpressed)> = left
            .iter()
            .map(|(_, label, why)| (&**label, *why))
            .collect();
        assert_eq!(left, [("button \"Drop\"", Unpressed::ForGood)]);
    }

    #[test]
    fn two_buttons_of_one_name_are_two_outside_of_a_list() {
        const PAGE: &str = "- heading \"Team\"\n- button \"Edit\" [ref=r1]\n- heading \"Mail\"\n\
            - button \"Edit\" [ref=r2]\n- button \"Edit\" [ref=r3]\n- list\n  - listitem\n    \
            - button \"Open\" [ref=r4]\n  - listitem\n    - button \"Open\" [ref=r5]";
        let url = "https://b.test/a";
        for (calls, others) in [(["team", "mail"], 1), (["team", "team"], 0)] {
            let share = started();
            show(&share, 1, url, PAGE);
            let open = share.open_leads(false).into_iter();
            let open: Vec<String> = open.flat_map(|lead| lead.controls).collect();
            let edit = "button \"Edit\"";
            let all = [
                edit,
                &format!("{edit} '"),
                &format!("{edit} ''"),
                "button \"Open\"",
            ];
            assert_eq!(open, all);
            for (label, call) in all.iter().zip(calls) {
                let r = share.ref_shown(1, label).unwrap();
                press_calling(&share, 1, &r, &[format!("GET https://b.test/api/{call}")]);
            }
            // The third one does what the first two did, when these did the same.
            let page = page_key(url).unwrap();
            let left = all[..3]
                .iter()
                .filter(|label| share.with(|ledger| ledger.repeats(&page, label)) == Some(false));
            assert_eq!(left.count(), if others == 0 { 1 } else { 3 });
        }
    }

    #[test]
    fn buttons_without_a_name_are_told_apart_by_their_pictures() {
        const PAGE: &str = "- button [ref=r1]\n- button [ref=r2]\n- button [ref=r3]\n\
            - button \"Save\" [ref=r4]";
        let share = started();
        let hints = [
            ["r1", "icon-print"],
            ["r2", "icon-share"],
            ["r3", "icon-share"],
            ["r4", "x"],
        ];
        let seen = serde_json::json!({ "hints": hints });
        share.saw_links(1, "https://b.test/a", &seen);
        show(&share, 1, "https://b.test/a", PAGE);
        let open = share.open_leads(false).into_iter();
        let controls: Vec<String> = open.flat_map(|lead| lead.controls).collect();
        let named = [
            "(icon-print)\"",
            "(icon-share)\"",
            "(icon-share)\" '",
            "Save\"",
        ];
        assert_eq!(controls, named.map(|name| format!("button \"{name}")));
        let share_button = share.ref_shown(1, "button \"(icon-share)\"");
        assert_eq!(share_button.as_deref(), Some("r2"));
    }

    #[test]
    fn a_link_that_a_page_showed_is_told_once() {
        let share = started();
        let seen = serde_json::json!({
            "links": [["https://b.test/get?id=1", "May", true], ["https://b.test/a", "A"], 7],
            "forms": [["POST", "https://b.test/join"], 3],
        });
        share.saw_links(1, "https://b.test/list", &seen);
        share.saw_links(1, "https://b.test/other", &seen);
        let links = share.take_links();
        let told: Vec<_> = links
            .iter()
            .map(|link| (&*link.page, &*link.url, link.download))
            .collect();
        let page = "https://b.test/list";
        assert_eq!(
            told,
            [
                (page, "https://b.test/get?id=1", true),
                (page, "https://b.test/a", false)
            ]
        );
        assert!(share.take_links().is_empty());
        let join = ("POST".to_owned(), "https://b.test/join".to_owned());
        assert_eq!(share.taken_forms(), HashSet::from([join]));
    }

    #[test]
    fn no_worker_goes_to_an_address_that_ends_the_session() {
        let share = started();
        for on in [false, true] {
            share.revisit(1, on);
            let refused = share.claim_move(1, "https://b.test/account/logoff");
            assert!(refused.is_some_and(|text| text.contains("ends the session")));
        }
    }

    #[test]
    fn a_link_without_an_address_is_pressed_and_sends_its_form() {
        const PAGE: &str = "- link \"Load more\" [ref=r1] (no address)\n- link \"Home\" [ref=r2]\n\
            - form \"New\"\n  - textbox \"Name\" [ref=r3]\n  - link \"Save\" [ref=r4] (no address)";
        let share = started();
        show(&share, 1, "https://b.test/a", PAGE);
        fill(&share, 1, "r3", "Kim");
        let call = called("POST https://b.test/api", Some("name=Kim"));
        let (held, _) = share.claim(1, "r4").unwrap();
        share.record(&held, Outcome::Pressed, std::slice::from_ref(&call));
        assert_eq!(leads(&share), ["Controls: link \"Load more\""]);
    }

    /// The forms that a presser gets on `/page`, as `after > fields | choices | senders`.
    fn unsent(share: &ExploreShare, page: &str) -> Vec<String> {
        let page = page_key(&format!("https://b.test/{page}")).unwrap();
        let forms = share.with(|ledger| ledger.unsent(&page, false)).unwrap();
        let names = |labels: &[String]| -> String {
            let names = labels.iter().map(|label| label.split('"').nth(1).unwrap());
            names.collect::<Vec<_>>().join(" ")
        };
        let line = |form: &Unsent| {
            let after = form.after.clone().unwrap_or_default();
            let (fields, choices) = (names(&form.fields), names(&form.choices));
            format!("{after}> {fields} | {choices} | {}", names(&form.senders))
        };
        forms.iter().map(line).collect()
    }

    #[test]
    fn a_presser_gets_a_form_once_and_an_agent_what_it_did_not_send() {
        const PAGE: &str = "- form \"New\"\n  - textbox \"Name\" [ref=r1]\n  - checkbox \"I agree\" [ref=r2]\n  \
            - combobox \"Kind\" [ref=r3]\n  - button \"Help\" [ref=r4]\n  - button \"Save\" [ref=r5]\n  - button \"Cancel\" [ref=r6]\n\
            - dialog \"Write\"\n  - textbox \"Text\" [ref=r7]\n  - button \"Send message\" [ref=r8]\n\
            - form \"Sign in\"\n  - textbox \"User\" [ref=r9]\n  - textbox \"Password\" [ref=r10]\n  - button \"Go\" [ref=r11]\n\
            - form \"Buy\"\n  - textbox \"Count\" [ref=r12]\n  - button \"Pay now\" [ref=r13]";
        let share = started();
        show(&share, 1, "https://b.test/a", PAGE);
        assert_eq!(unsent(&share, "a"), ["> Name | I agree Kind | Save Help"]);
        assert_eq!(unsent(&share, "a"), [""; 0]);
        // What nobody sent is told, but for the one that signs in.
        let names = || {
            let left = share
                .with(|ledger| ledger.not_sent())
                .unwrap_or_default()
                .into_iter();
            left.map(|(_, name, _)| name).collect::<Vec<_>>()
        };
        assert_eq!(
            names(),
            [
                "textbox \"Name\" > button \"Save\"",
                "textbox \"Text\" > button \"Send message\"",
                "textbox \"Count\" > button \"Pay now\""
            ]
        );
        let sent = |share: &ExploreShare| !leads(share).iter().any(|lead| lead.contains("Name"));
        // Nothing went out.
        press_calling(&share, 1, "r4", &[]);
        assert!(!sent(&share));
        let share = started();
        show(&share, 1, "https://b.test/a", PAGE);
        unsent(&share, "a");
        fill(&share, 1, "r1", "rever test");
        let call = called("POST https://b.test/api", Some(r#"{"name":"rever test"}"#));
        let (held, _) = share.claim(1, "r5").unwrap();
        share.record(&held, Outcome::Pressed, std::slice::from_ref(&call));
        assert!(sent(&share));
        // A write that carries nothing of it is its own too, unless the server refused it.
        for refused in [true, false] {
            let share = started();
            show(&share, 1, "https://b.test/a", PAGE);
            unsent(&share, "a");
            fill(&share, 1, "r1", "rever test");
            let call = Called {
                refused,
                ..called("PUT https://b.test/api", Some("{}"))
            };
            let (held, _) = share.claim(1, "r5").unwrap();
            share.record(&held, Outcome::Pressed, std::slice::from_ref(&call));
            assert_eq!(sent(&share), !refused);
        }
    }

    #[test]
    fn a_presser_gets_nothing_that_no_worker_may_send() {
        const PAGE: &str = "- button \"Log out\" [ref=r1]\n- button \"Pay now\" [ref=r2]\n- button \"Delete team\" [ref=r3]\n\
            - button \"Show\" [ref=r4]\n- form \"Order\"\n  - textbox \"Title\" [ref=r5]\n  - button \"Order now\" [ref=r6]\n\
            - form \"Team\"\n  - textbox \"Name\" [ref=r7]\n  - button \"Delete team\" [ref=r8]\n\
            - form \"Note\"\n  - textbox \"Name\" [ref=r9]\n  - button \"Save\" [ref=r10]";
        // On another site what orders is held where it is sent, as it is for an agent.
        for (own_site, controls, sends) in [
            (
                false,
                &["Delete team", "Show"][..],
                &["Order now", "Save"][..],
            ),
            // On the user's own site it presses what only opens something, and no form is its.
            (true, &["Show"], &[]),
        ] {
            let share = started();
            let opens = serde_json::json!({ "opens": ["r3", "r4"] });
            share.saw_links(1, "https://b.test/a", &opens);
            show(&share, 1, "https://b.test/a", PAGE);
            let page = page_key("https://b.test/a").unwrap();
            let open = share.with(|ledger| ledger.open_controls(Some(&page), own_site));
            let open: Vec<String> = open
                .unwrap()
                .into_iter()
                .flat_map(|lead| lead.controls)
                .collect();
            let named: Vec<&str> = open
                .iter()
                .map(|label| label.split('"').nth(1).unwrap())
                .collect();
            assert_eq!(named, controls, "{own_site}");
            let forms = share.with(|ledger| ledger.unsent(&page, own_site)).unwrap();
            let senders: Vec<String> = forms.into_iter().flat_map(|form| form.senders).collect();
            let sends = sends.iter().map(|name| format!("button \"{name}\""));
            assert_eq!(senders, sends.collect::<Vec<_>>(), "{own_site}");
        }
    }

    #[test]
    fn what_reaches_people_is_sent_only_with_a_yes_to_that() {
        const PAGE: &str = "- button \"Send all\" [ref=r1]\n- button \"Show\" [ref=r2]\n\
            - form \"Comment\"\n  - textbox \"Text\" [ref=r3]\n  - button \"Post comment\" [ref=r4]\n\
            - form \"Note\"\n  - textbox \"To\" [ref=r5]\n  - button \"Send\" [ref=r6]\n\
            - form\n  - textbox \"Your question\" [ref=r7]\n  - button \"Submit\" [ref=r8]";
        let here = "http://127.0.0.1:8101/desk";
        for (url, own_site, lifts, presses, sends) in [
            (here, false, false, &["Show"][..], &[][..]),
            (
                here,
                false,
                true,
                &["Send all", "Show"],
                &["Post comment", "Send", "Submit"],
            ),
            ("https://b.test/desk", false, true, &["Show"], &[]),
            // The user said yes to forms on their own site: an agent sends them.
            ("https://b.test/desk", true, false, &[], &[]),
        ] {
            let share = started();
            share.with(|ledger| ledger.lift_sends(lifts));
            show(&share, 1, url, PAGE);
            let page = page_key(url).unwrap();
            let named = |labels: Vec<String>| -> Vec<String> {
                let name = |label: &String| label.split('"').nth(1).unwrap().to_owned();
                labels.iter().map(name).collect()
            };
            let forms = share.with(|ledger| ledger.unsent(&page, own_site)).unwrap();
            let senders = forms.into_iter().flat_map(|form| form.senders);
            assert_eq!(named(senders.collect()), sends, "{url} {own_site} {lifts}");
            let open = share.with(|ledger| ledger.open_controls(Some(&page), own_site));
            let open = open.into_iter().flatten().flat_map(|lead| lead.controls);
            assert_eq!(named(open.collect()), presses, "{url} {own_site} {lifts}");
            // The report names what the scan did not press.
            let left = share.with(|ledger| ledger.not_pressed(own_site)).unwrap();
            let never = left.iter().filter(|(.., why)| *why == Unpressed::Never);
            let never = named(never.map(|(_, label, _)| label.clone()).collect());
            let held = |name: &str| never.iter().any(|label| label == name);
            assert_eq!(held("Send all"), !(lifts && url == here), "{never:?}");
            assert_eq!(held("Send"), !(lifts && url == here), "{never:?}");
        }
    }

    #[test]
    fn a_field_that_narrows_its_choices_is_no_form_for_an_agent() {
        const PAGE: &str = "- button \"Owner\" [ref=r1]";
        const OPEN: &str = "- button \"Owner\" [ref=r1]\n- dialog\n  - textbox \"Find a person\" [ref=r2]\n  \
            - option \"Ann\" [ref=r3]\n  - option \"Bob\" [ref=r4]\n  - option \"Cho\" [ref=r5]";
        let share = started();
        for page in ["a", "b", "c", "d"] {
            let url = format!("https://b.test/{page}");
            show(&share, 1, &url, PAGE);
            press_calling(&share, 1, "r1", &[]);
            show(&share, 1, &url, OPEN);
        }
        let find = "button \"Owner\"> Find a person |  | ";
        for (page, forms) in [("a", 1), ("b", 1), ("c", 1), ("d", 0)] {
            assert_eq!(unsent(&share, page), vec![find; forms], "{page}");
        }
        let left = leads(&share);
        assert!(
            left.iter()
                .any(|lead| lead.contains("option \"Ann\", option \"Bob\"")),
            "{left:?}"
        );
        assert!(!left.iter().any(|lead| lead.contains("Cho")), "{left:?}");
        assert!(!left.iter().any(|lead| lead.contains("Form")), "{left:?}");
    }

    #[test]
    fn two_choices_of_a_list_that_a_press_opens_are_pressed() {
        const PAGE: &str = "- combobox \"Kind\" [ref=r1]\n- option \"Own\" [ref=r2]";
        const OPEN: &str = "- combobox \"Kind\" [ref=r1]\n- option \"Own\" [ref=r2]\n- listbox\n  - option \"Big\" [ref=r3]\n  \
            - option \"Mid\" [ref=r4]\n  - option \"Small\" [ref=r5]";
        let share = started();
        show(&share, 1, "https://b.test/a", PAGE);
        press_calling(&share, 1, "r1", &[]);
        show(&share, 1, "https://b.test/a", OPEN);
        let left = leads(&share);
        assert_eq!(
            left,
            ["combobox \"Kind\" > Controls: option \"Big\", option \"Mid\""]
        );
    }

    #[test]
    fn each_field_goes_with_the_button_behind_it() {
        const PAGE: &str = "- button \"Menu\" [ref=r1]\n- textbox \"Name\" [ref=r2]\n- button \"Set\" [ref=r3]\n\
            - textbox \"City\" [ref=r4]\n- spinbutton \"Count\" [ref=r5]\n- button \"Save\" [ref=r6]\n- textbox \"Look up\" [ref=r7]";
        let share = started();
        show(&share, 1, "https://b.test/a", PAGE);
        let groups = [
            "> Name |  | Set",
            "> City Count |  | Save",
            "> Look up |  | ",
        ];
        assert_eq!(unsent(&share, "a"), groups);
        fill(&share, 1, "r2", "rever test");
        let call = called("POST https://b.test/api", Some("name=rever+test"));
        let (held, _) = share.claim(1, "r3").unwrap();
        share.record(&held, Outcome::Pressed, std::slice::from_ref(&call));
        let left = leads(&share);
        assert!(!left.iter().any(|lead| lead.contains("Name")), "{left:?}");
        assert!(left.iter().any(|lead| lead.contains("City")), "{left:?}");
        // A button that does something without the field is one of its own.
        let share = started();
        show(&share, 1, "https://b.test/a", PAGE);
        press_calling(&share, 1, "r3", &["GET https://b.test/api".to_owned()]);
        assert_eq!(unsent(&share, "a")[0], "> Name |  | ");
    }

    #[test]
    fn a_text_that_says_save_sends_a_form_and_fields_without_a_button_are_left_to_the_presser() {
        const PAGE: &str = "- form \"New\"\n  - textbox \"Name\" [ref=r1]\n  - generic \"Save it\" [ref=r2]\n\
            - form \"Filter\"\n  - textbox \"City\" [ref=r3]\n  - Date \"From\" [ref=r4]\n  - button \"Clear\" [ref=r5]";
        let share = started();
        show(&share, 1, "https://b.test/a", PAGE);
        assert_eq!(
            unsent(&share, "a"),
            ["> Name |  | Save it", "> City From |  | "]
        );
        let left = leads(&share);
        assert!(left.iter().any(|lead| lead.contains("Name")), "{left:?}");
        assert!(!left.iter().any(|lead| lead.contains("City")), "{left:?}");
    }

    #[test]
    fn fields_without_a_form_go_with_the_button_behind_them() {
        const PAGE: &str = "- button \"Menu\" [ref=r1]\n- textbox \"Name\" [ref=r2]\n- button \"Add\" [ref=r3]\n\
            - button \"One\" [ref=r4]";
        let share = started();
        show(&share, 1, "https://b.test/a", PAGE);
        assert_eq!(unsent(&share, "a"), ["> Name |  | Add One"]);
        fill(&share, 1, "r2", "rever test");
        // The page did not take it, so an agent goes.
        assert!(leads(&share).iter().any(|lead| lead.contains("Name")));
        let share = started();
        show(&share, 1, "https://b.test/a", PAGE);
        unsent(&share, "a");
        fill(&share, 1, "r2", "rever test");
        let call = called("POST https://b.test/api", Some("name=rever+test"));
        let (held, _) = share.claim(1, "r3").unwrap();
        share.record(&held, Outcome::Pressed, std::slice::from_ref(&call));
        assert!(!leads(&share).iter().any(|lead| lead.contains("Name")));
    }

    #[test]
    fn pages_of_two_items_are_one_kind_and_two_screens_are_not() {
        let share = started();
        let page = |name: &str| format!("https://b.test/{name}");
        for (name, tree) in [
            (
                "coin/EUR",
                "- button \"Buy EUR\" [ref=r1]\n- button \"Chart of EUR\" [ref=r2]\n- textbox \"Amount\" [ref=r3]\n- link \"EUR news\" [ref=r4]",
            ),
            (
                "coin/JPY",
                "- button \"Buy JPY\" [ref=r1]\n- button \"Chart of JPY\" [ref=r2]\n- textbox \"Amount\" [ref=r3]",
            ),
            (
                "coin/rules",
                "- button \"Print\" [ref=r1]\n- button \"Send to a friend\" [ref=r2]\n- textbox \"Question\" [ref=r3]",
            ),
            ("coin/CHF", "- button \"Buy CHF\" [ref=r1]"),
            ("coin/SEK", "- button \"Buy SEK\" [ref=r1]"),
        ] {
            show(&share, 1, &page(name), tree);
        }
        let same = |a: &str, b: &str| {
            let key = |name: &str| page_key(&page(name)).unwrap();
            share.with(|ledger| ledger.same_kind(&key(a), &key(b)))
        };
        assert_eq!(same("coin/EUR", "coin/JPY"), Some(true));
        assert_eq!(same("coin/EUR", "coin/rules"), Some(false));
        // One button says too little.
        assert_eq!(same("coin/CHF", "coin/SEK"), Some(false));
    }

    #[test]
    fn a_short_row_of_buttons_is_no_list() {
        const BAR: &str = "- toolbar \"\"\n  - button \"Reload\" [ref=r1]\n  \
            - button \"Sort\" [ref=r2]\n  - button \"Filter\" [ref=r3]\n  \
            - button \"Export\" [ref=r4]";
        let share = started();
        show(&share, 1, "https://b.test/trees", BAR);
        let call = ["GET https://b.test/api/trees".to_owned()];
        for r in ["r1", "r2", "r3"] {
            press_calling(&share, 1, r, &call);
        }
        let page = page_key("https://b.test/trees").unwrap();
        let repeats = share.with(|ledger| ledger.repeats(&page, "button \"Export\""));
        assert_eq!(repeats, Some(false));
    }

    #[test]
    fn what_nobody_pressed_is_named_with_the_reason() {
        const PAGE: &str = "- button \"Log out\" [ref=r1]\n- button \"Undo\" [ref=r2]\n\
            - button \"Share\" [ref=r3]\n- form \"New\"\n  - textbox \"Name\" [ref=r4]\n  \
            - button \"Save\" [ref=r5]\n- link \"Home\" [ref=r6]";
        let share = started();
        for url in ["https://b.test/a", "https://b.test/b"] {
            show(&share, 1, url, PAGE);
        }
        press(&share, 1, "r3");
        show(
            &share,
            1,
            "https://b.test/a",
            "- button \"Delete\" [ref=r1]",
        );
        press(&share, 1, "r1");
        show(&share, 1, "https://b.test/a", "- button \"Yes\" [ref=r1]");
        let left = share.with(|ledger| ledger.not_pressed(false)).unwrap();
        let on = |label: &str, why| ("https://b.test/a".to_owned(), label.to_owned(), why);
        assert_eq!(
            left,
            [
                on("button \"Log out\"", Unpressed::Never),
                on("button \"Undo\"", Unpressed::Left),
                on("button \"Yes\"", Unpressed::Question)
            ]
        );
    }

    const TRANSFER: &str = "- form \"Transfer\"\n  - textbox \"To\" [ref=r1]\n  \
        - spinbutton \"Amount\" [ref=r2]\n  - button \"Request\" [ref=r3]";

    /// What is open after a worker filled the transfer form in and pressed its button, which
    /// set off `calls` and left the page as `after`.
    fn after_request(calls: &[Called], after: &'static str) -> Vec<String> {
        let share = started();
        let url = "https://b.test/transfer";
        show(&share, 1, url, TRANSFER);
        fill(&share, 1, "r1", "\u{d14c}\u{c2a4}\u{d2b8}");
        fill(&share, 1, "r2", "1");
        let (held, _) = share.claim(1, "r3").unwrap();
        show(&share, 1, url, after);
        share.record(&held, Outcome::Pressed, calls);
        let open = share.open_leads(false).into_iter();
        open.filter(|lead| lead.controls.contains(&"textbox \"To\"".to_owned()))
            .map(|lead| lead.form)
            .collect()
    }

    #[test]
    fn a_form_is_sent_when_a_call_carries_its_fields_or_it_is_gone() {
        const KEYPAD: &str =
            "- dialog \"Code\"\n  - button \"1\" [ref=r1]\n  - button \"OK\" [ref=r2]";
        // The same as a layer without a role.
        const LAYER: &str = "- button \"1\" [ref=r1]\n- button \"OK\" [ref=r2]";
        const DONE: &str = "- heading \"Thank you\"";
        const NEXT: &str = "- form \"Transfer\"\n  - textbox \"Reason\" [ref=r1]";
        let get = |url: &str| called(&format!("GET https://b.test/{url}"), None);
        let post = |body: &str| called("POST https://b.test/api/transfer", Some(body));
        for (calls, after, open) in [
            // The keypad for a code is fetched, and it covers the form or stands beside it.
            (vec![get("api/keypad?step=1")], KEYPAD, true),
            (vec![post("")], KEYPAD, true),
            (vec![get("api/keypad")], LAYER, true),
            (vec![post(r#"{"for":"code"}"#)], TRANSFER, true),
            (vec![], TRANSFER, true),
            // The call has the fields, in any of the ways a form is sent.
            (
                vec![post(r#"{"to":{"name":"\ud14c\uc2a4\ud2b8"}}"#)],
                TRANSFER,
                false,
            ),
            (
                vec![post("to=%ED%85%8C%EC%8A%A4%ED%8A%B8&amount=1")],
                TRANSFER,
                false,
            ),
            (
                vec![post(
                    "--b\r\nContent-Disposition: form-data; name=\"to\"\r\n\r\n\u{d14c}\u{c2a4}\u{d2b8}\r\n--b--",
                )],
                TRANSFER,
                false,
            ),
            // Nobody saw the body of a call that was held back.
            (
                vec![called("POST https://b.test/api/transfer", None)],
                TRANSFER,
                false,
            ),
            // The form is gone after a call, and the next step has fields of its own.
            (vec![get("api/keypad")], DONE, false),
            (vec![], NEXT, false),
        ] {
            let left = after_request(&calls, after);
            assert_eq!(left.len(), usize::from(open), "{calls:?} {after}");
        }
    }

    #[test]
    fn a_form_is_not_sent_by_its_fields_or_by_another_form_with_the_same_value() {
        let share = started();
        let url = "https://b.test/join";
        let tree = "- form \"Join\"\n  - textbox \"Mail\" [ref=r1]\n  - button \"Join\" [ref=r2]\n\
            - form \"News\"\n  - textbox \"Your mail\" [ref=r3]\n  - button \"Subscribe\" [ref=r4]";
        show(&share, 1, url, tree);
        let mail = "test@example.com";
        // The field asks the server whether the address is taken.
        let (held, _) = share.claim(1, "r1").unwrap();
        share.typed(&held, mail);
        let check = called("GET https://b.test/api/check?mail=test%40example.com", None);
        share.record(&held, Outcome::Pressed, &[check]);
        // Its button calls nothing, and the other form sends the same made up address.
        press(&share, 1, "r2");
        fill(&share, 1, "r3", mail);
        let sent = r#"{"mail":"test@example.com"}"#;
        press_with(
            &share,
            "r4",
            &called("POST https://b.test/api/news", Some(sent)),
        );
        assert_eq!(leads(&share), ["Form: textbox \"Mail\""]);
    }

    #[test]
    fn a_form_is_sent_by_a_press_outside_of_it_that_carries_its_fields() {
        let share = started();
        let url = "https://b.test/transfer";
        show(&share, 1, url, TRANSFER);
        fill(&share, 1, "r1", "\u{d14c}\u{c2a4}\u{d2b8}");
        let (held, _) = share.claim(1, "r3").unwrap();
        show(
            &share,
            1,
            url,
            "- dialog \"Code\"\n  - button \"OK\" [ref=r1]",
        );
        let keypad = called("GET https://b.test/api/keypad", None);
        share.record(&held, Outcome::Pressed, &[keypad]);
        let sent = r#"{"to":"\ud14c\uc2a4\ud2b8","code":"1234"}"#;
        press_with(
            &share,
            "r1",
            &called("POST https://b.test/api/transfer", Some(sent)),
        );
        assert_eq!(leads(&share), Vec::<String>::new());
    }

    #[test]
    fn a_form_that_is_still_shown_stays_open_when_its_tab_moves_before_the_press_ends() {
        let share = started();
        show(&share, 1, "https://b.test/transfer", TRANSFER);
        fill(&share, 1, "r1", "\u{d14c}\u{c2a4}\u{d2b8}");
        let (held, _) = share.claim(1, "r3").unwrap();
        // The user closes the tab in front: worker 1 is at 0 now.
        share.tab_closed(0);
        let keypad = called("GET https://b.test/api/keypad", None);
        share.record(&held, Outcome::Pressed, &[keypad]);
        assert_eq!(
            leads(&share),
            ["Form: textbox \"To\", spinbutton \"Amount\""]
        );
    }

    fn press_with(share: &ExploreShare, r: &str, call: &Called) {
        let (held, _) = share.claim(1, r).unwrap();
        share.record(&held, Outcome::Pressed, std::slice::from_ref(call));
    }

    #[test]
    fn a_form_whose_button_did_nothing_is_open() {
        let share = started();
        show(&share, 1, "https://b.test/order", CHECKOUT);
        press(&share, 1, "r4");
        press(&share, 1, "r1");
        assert_eq!(
            leads(&share),
            ["Form: textbox \"Name\", spinbutton \"Count\""]
        );
    }

    #[test]
    fn two_forms_that_share_a_field_stay_two() {
        let share = started();
        let tree = "- form\n  - textbox \"Email\" [ref=r1]\n  - button \"Subscribe\" [ref=r2]\n\
            - form\n  - textbox \"Name\" [ref=r3]\n  - textbox \"Email\" [ref=r4]\n  \
              - button \"Submit\" [ref=r5]";
        show(&share, 1, "https://b.test/", tree);
        show(&share, 1, "https://b.test/", tree);
        send(&share, 1, "r2");
        assert_eq!(
            leads(&share),
            ["Form: textbox \"Name\", textbox \"Email\" #2"]
        );
    }

    #[test]
    fn a_sign_in_form_beside_another_form_is_still_left_out() {
        let share = started();
        let tree = "- form\n  - textbox \"Email\" [ref=r1]\n  - textbox \"Password\" [ref=r2]\n\
            - form\n  - textbox \"Email\" [ref=r3]\n  - button \"Subscribe\" [ref=r4]";
        show(&share, 1, "https://b.test/", tree);
        show(&share, 1, "https://b.test/", tree);
        assert_eq!(leads(&share), ["Form: textbox \"Email\" #2"]);
    }

    #[test]
    fn the_rows_of_a_list_are_one_form() {
        let share = started();
        let tree = "- form\n  - spinbutton \"Count\" [ref=r1]\n  - button \"Update\" [ref=r2]\n\
            - form\n  - spinbutton \"Count\" [ref=r3]\n  - button \"Update\" [ref=r4]";
        show(&share, 1, "https://b.test/cart", tree);
        show(&share, 1, "https://b.test/cart", tree);
        assert_eq!(leads(&share), ["Form: spinbutton \"Count\""]);
    }

    #[test]
    fn the_press_counts_for_the_form_the_button_stands_in() {
        let share = started();
        show(
            &share,
            1,
            "https://b.test/settings",
            "- form\n  - textbox \"Name\" [ref=r1]\n  - button \"Save\" [ref=r2]\n\
             - form\n  - textbox \"City\" [ref=r3]\n  - button \"Save\" [ref=r4]",
        );
        // The first form is scrolled out, so the button of the second has no number now.
        show(
            &share,
            1,
            "https://b.test/settings",
            "- form\n  - textbox \"City\" [ref=r1]\n  - button \"Save\" [ref=r2]",
        );
        send(&share, 1, "r2");
        assert_eq!(leads(&share), ["Form: textbox \"Name\""]);
    }

    /// Shows the same footer form on `pages` pages.
    fn footers(share: &ExploreShare, pages: usize) {
        for n in 0..pages {
            show(
                share,
                1,
                &format!("https://b.test/{}", ["a", "b", "c", "d"][n]),
                "- form\n  - textbox \"Email\" [ref=r1]\n  - button \"Subscribe\" [ref=r2]",
            );
        }
    }

    #[test]
    fn a_form_on_every_page_is_given_out_once() {
        let share = started();
        footers(&share, 4);
        assert_eq!(leads(&share), ["Form: textbox \"Email\""]);
    }

    #[test]
    fn a_form_on_every_page_that_was_sent_on_one_is_not_open() {
        let share = started();
        footers(&share, 4);
        send(&share, 1, "r2");
        assert_eq!(leads(&share), Vec::<String>::new());
    }

    #[test]
    fn a_form_that_only_sends_a_message_is_left_out() {
        let share = started();
        show(
            &share,
            1,
            "https://b.test/contact",
            "- form\n  - textbox \"Message\" [ref=r1]\n  - checkbox \"Copy\" [ref=r2]\n  \
             - button \"Send message\" [ref=r3]",
        );
        assert_eq!(leads(&share), Vec::<String>::new());
    }

    #[test]
    fn a_form_no_worker_may_send_is_left_out_whatever_closes_it() {
        let popup = "\u{d31d}\u{c5c5} \u{b2eb}\u{ae30}";
        for close in ["Close", "Cancel", "Close this window", popup, "\u{d7}"] {
            let tree = format!(
                "- dialog \"Contact\"\n  - textbox \"Mail\" [ref=r1]\n  \
                 - textbox \"Message\" [ref=r2]\n  - button \"Send message\" [ref=r3]\n  \
                 - button \"{close}\" [ref=r4]"
            );
            let share = started();
            let url = "https://b.test/contact";
            show(&share, 1, url, Box::leak(tree.into_boxed_str()));
            assert_eq!(leads(&share), Vec::<String>::new(), "{close}");
        }
        // A button that does more than close can send it, and so can Enter.
        for ways in [
            "- button \"Close deal\" [ref=r2]",
            "- button \"Close\" [ref=r2]",
        ] {
            let share = started();
            let tree = format!("- form\n  - textbox \"Name\" [ref=r1]\n  {ways}");
            show(
                &share,
                1,
                "https://b.test/a",
                Box::leak(tree.into_boxed_str()),
            );
            assert_eq!(leads(&share), ["Form: textbox \"Name\""], "{ways}");
        }
    }

    #[test]
    fn a_field_that_takes_no_value_makes_no_form() {
        let share = started();
        show(
            &share,
            1,
            "https://b.test/a",
            "- dialog \"Share\"\n  - textbox \"Link\" value=\"https://b.test/a\" readonly *new [ref=r1]\n\
             - form\n  - textbox \"Note\" value=\"is readonly\" [ref=r2]\n  - textbox \"Id\" value=\"7\" readonly [ref=r3]\n  \
             - button \"Save\" [ref=r4]",
        );
        assert_eq!(leads(&share), ["Form: textbox \"Note\""]);
    }

    #[test]
    fn a_long_name_is_given_out_as_the_page_prints_it() {
        let share = started();
        let tree: &'static str =
            Box::leak(format!("- button \"{}\" [ref=r1]", "\u{ac00}".repeat(60)).into_boxed_str());
        show(&share, 1, "https://b.test/", tree);
        assert_eq!(
            leads(&share),
            [format!("Controls: button \"{}\"", "\u{ac00}".repeat(60))]
        );
    }

    #[test]
    fn two_revisiting_workers_do_not_press_the_same_control_at_once() {
        let share = started();
        for tab in [1, 2] {
            share.revisit(tab, true);
            show(&share, tab, "https://b.test/", TREE);
        }
        let first = claim(&share, 1, "r1");
        assert_eq!(
            (first, claim(&share, 2, "r1")),
            (
                Some(ActionClaim::Won),
                Some(ActionClaim::Pressing { by: 1 })
            )
        );
    }

    #[test]
    fn the_next_step_of_a_form_is_a_form_of_its_own() {
        let share = started();
        show(&share, 1, "https://b.test/order", CHECKOUT);
        press(&share, 1, "r1");
        let (held, _) = share.claim(1, "r4").unwrap();
        // The answer to a press shows the page before the press has its result.
        show(
            &share,
            1,
            "https://b.test/order",
            "- form \"Order\"\n  - textbox \"City\" [ref=r1]\n  - button \"Finish\" [ref=r2]",
        );
        share.record(&held, Outcome::Pressed, &[]);
        assert_eq!(leads(&share), ["button \"Next\" > Form: textbox \"City\""]);
    }

    #[test]
    fn a_long_form_seen_in_parts_is_one_form() {
        let share = started();
        let url = "https://b.test/order";
        show(
            &share,
            1,
            url,
            "- form\n  - textbox \"Name\" [ref=r1]\n  - textbox \"Mail\" [ref=r2]",
        );
        show(
            &share,
            1,
            url,
            "- form\n  - textbox \"City\" [ref=r1]\n  - button \"Save\" [ref=r2]",
        );
        show(
            &share,
            1,
            url,
            "- form\n  - textbox \"Name\" [ref=r1]\n  - textbox \"Mail\" [ref=r2]\n  \
             - textbox \"City\" [ref=r3]\n  - button \"Save\" [ref=r4]",
        );
        send(&share, 1, "r4");
        assert_eq!(leads(&share), Vec::<String>::new());
    }

    #[test]
    fn a_sign_in_form_and_a_control_no_scan_presses_are_left_out() {
        let share = started();
        show(
            &share,
            1,
            "https://b.test/",
            "- form\n  - textbox \"Mail\" [ref=r1]\n  - textbox \"Password\" [ref=r2]\n  \
             - button \"Sign in\" [ref=r3]\n- button \"Sign out\" [ref=r4]\n- button \"Pay now\" [ref=r5]",
        );
        assert_eq!(leads(&share), Vec::<String>::new());
    }

    #[test]
    fn a_menu_control_pressed_on_one_page_is_not_open_on_the_others() {
        let share = started();
        let tree = "- button \"Alerts\" [ref=r1]\n- button \"Help\" [ref=r2]";
        for page in ["a", "b", "c"] {
            show(&share, 1, &format!("https://b.test/{page}"), tree);
        }
        press(&share, 1, "r1");
        assert_eq!(leads(&share), ["Controls: button \"Help\""]);
    }

    #[test]
    fn a_button_of_every_page_is_pressed_on_each_when_it_does_another_thing() {
        const PAGE: &str =
            "- navigation\n  - button \"Alerts\" [ref=r1]\n- button \"Export\" [ref=r2]";
        for (names, open) in [
            (["orders", "teams"], vec!["button \"Export\""]),
            (["all", "all"], Vec::new()),
        ] {
            let share = started();
            for page in ["a", "b", "c"] {
                show(&share, 1, &format!("https://b.test/{page}"), PAGE);
            }
            for (page, name) in ["a", "b"].iter().zip(names) {
                show(&share, 1, &format!("https://b.test/{page}"), PAGE);
                press_calling(
                    &share,
                    1,
                    "r2",
                    &[format!("GET https://b.test/api/{name}/export")],
                );
            }
            press(&share, 1, "r1");
            let page = page_key("https://b.test/c").unwrap();
            let leads = share.with(|ledger| ledger.open_controls(Some(&page), false));
            let left: Vec<String> = leads
                .unwrap()
                .into_iter()
                .flat_map(|lead| lead.controls)
                .collect();
            assert_eq!(left, open);
        }
    }

    #[test]
    fn the_same_fields_are_filled_in_on_each_page_when_they_save_another_thing() {
        const PAGE: &str = "- form\n  - textbox \"Name\" [ref=r1]\n  - button \"Save\" [ref=r2]";
        for (differ, forms) in [(true, 1), (false, 0)] {
            let share = started();
            for page in ["orders", "teams", "files"] {
                let url = format!("https://b.test/{page}");
                show(&share, 1, &url, PAGE);
                assert_eq!(unsent(&share, page).len(), 1);
                fill(&share, 1, "r1", "rever test");
                let what = if differ { page } else { "names" };
                let (held, _) = share.claim(1, "r2").unwrap();
                let body = Some(r#"{"name":"rever test"}"#);
                let call = called(&format!("POST https://b.test/api/{what}"), body);
                share.record(&held, Outcome::Pressed, &[call]);
            }
            show(&share, 1, "https://b.test/notes", PAGE);
            assert_eq!(unsent(&share, "notes").len(), forms, "{differ}");
        }
    }

    #[test]
    fn rows_that_differ_in_their_number_are_one_control() {
        let share = started();
        show(
            &share,
            1,
            "https://b.test/",
            "- button \"Open 1001\" [ref=r1]\n- button \"Open 1002\" [ref=r2]\n\
             - button \"Edit\" [ref=r3]\n- button \"Edit\" [ref=r4]",
        );
        press(&share, 1, "r4");
        // The two buttons `Edit` stand in no list.
        assert_eq!(
            leads(&share),
            ["Controls: button \"Open 1001\", button \"Edit\""]
        );
    }

    #[test]
    fn a_revisiting_worker_may_press_what_another_pressed() {
        let share = started();
        show(&share, 1, "https://b.test/", TREE);
        press(&share, 1, "r1");
        show(&share, 2, "https://b.test/", TREE);
        let held_off = claim(&share, 2, "r1");
        share.revisit(2, true);
        let again = claim(&share, 2, "r1");
        share.revisit(2, false);
        assert_eq!(
            (held_off, again),
            (
                Some(ActionClaim::Done {
                    by: 1,
                    outcome: Outcome::Pressed,
                    endpoints: Vec::new()
                }),
                Some(ActionClaim::Won)
            )
        );
    }

    #[test]
    fn a_revisiting_worker_may_go_to_a_page_another_explored() {
        let share = started();
        let page = page_key("https://b.test/orders").unwrap();
        share.claim_page(1, &page);
        let held_off = share.claim_move(2, "https://b.test/orders").is_some();
        share.revisit(2, true);
        assert_eq!(
            (held_off, share.claim_move(2, "https://b.test/orders")),
            (true, None)
        );
    }

    #[test]
    fn a_page_a_revisiting_worker_passes_stays_free() {
        let share = started();
        share.revisit(2, true);
        share.claim_move(2, "https://b.test/orders");
        let page = page_key("https://b.test/orders").unwrap();
        assert_eq!(share.claim_page(1, &page), Some(PageClaim::Won));
    }

    #[test]
    fn a_scan_that_sends_forms_to_an_own_site_gives_out_no_order_and_no_delete() {
        let tree = "- button \"Delete note\" [ref=r1]\n- button \"More\" [ref=r2]\n\
            - form\n  - textbox \"Address\" [ref=r3]\n  - button \"Order now\" [ref=r4]\n\
            - form\n  - textbox \"Title\" [ref=r5]\n  - button \"Save\" [ref=r6]";
        let given = |own_site| {
            let share = started();
            show(&share, 1, "https://b.test/notes", tree);
            leads_on(&share, own_site)
        };
        assert_eq!(
            given(true),
            ["Form: textbox \"Title\"", "Controls: button \"More\""]
        );
        // A lab is there to be changed.
        assert_eq!(
            given(false),
            [
                "Form: textbox \"Address\"",
                "Form: textbox \"Title\"",
                "Controls: button \"Delete note\", button \"More\""
            ]
        );
    }

    #[test]
    fn a_revisiting_worker_stays_one_in_its_windows_and_when_a_tab_in_front_closes() {
        let share = started();
        let (home, orders) = ("https://b.test/", "https://b.test/orders");
        show(&share, 1, home, TREE);
        press(&share, 1, "r1");
        share.claim_page(1, &page_key(orders).unwrap());
        share.revisit(2, true);
        share.add_window(3, 23, 2);
        let is_free = |tab| {
            show(&share, tab, home, TREE);
            let won = claim(&share, tab, "r1") == Some(ActionClaim::Won);
            won && share.claim_move(tab, orders).is_none()
        };
        assert_eq!([2, 23].map(is_free), [true, true]);
        // The user closes a tab in front: worker 2 is at 1 now, its window at 2.
        share.tab_closed(0);
        assert_eq!([2, 23].map(is_free), [true, true]);
        share.revisit(2, false);
        assert_eq!([2, 23].map(is_free), [false, false]);
    }

    #[test]
    fn what_a_press_uncovers_is_known_by_it_after_a_window_and_a_closed_tab() {
        let share = started();
        let page = "https://b.test/list";
        show(&share, 1, page, "- button \"More\" [ref=r1]");
        press(&share, 1, "r1");
        // The worker presses something in the window its page opened, and a tab in front
        // of both closes.
        share.add_window(3, 23, 1);
        show(
            &share,
            23,
            "https://b.test/help",
            "- button \"Close\" [ref=r1]",
        );
        press(&share, 23, "r1");
        share.tab_closed(0);
        show(
            &share,
            1,
            page,
            "- button \"More\" [ref=r1]\n- button \"Export\" [ref=r2]",
        );
        assert_eq!(
            leads(&share),
            ["button \"More\" > Controls: button \"Export\""]
        );
        // The next page of the worker opens anew.
        share.revisit(1, true);
        show(&share, 1, page, "- button \"Print\" [ref=r1]");
        assert_eq!(leads(&share), ["Controls: button \"Print\""]);
    }

    /// Pages with nothing a scan could press, so that no form stands on half of them.
    fn plain_pages(share: &ExploreShare) {
        for page in ["p", "q", "r", "s", "t", "u", "v"] {
            let url = format!("https://b.test/{page}");
            show(share, 1, &url, "- link \"Home\" [ref=r1]");
        }
    }

    /// A window that `button "<opens>"` brings up on `page`.
    fn window(share: &ExploreShare, page: &str, opens: &str, tree: &'static str) {
        let url = format!("https://b.test/{page}");
        let button: &'static str =
            Box::leak(format!("- button \"{opens}\" [ref=r1]").into_boxed_str());
        show(share, 1, &url, button);
        press(share, 1, "r1");
        show(share, 1, &url, tree);
    }

    const SHARE: &str = "- dialog \"Share\"\n  - textbox \"Link\" [ref=r1]\n  \
        - button \"Copy\" [ref=r2]";

    /// What comes of a lead for the window `SHARE`.
    #[derive(Clone, Copy, Debug)]
    enum Came {
        /// The agent sends it, which calls this path.
        Sent(&'static str),
        /// The agent fills it in, and its button calls nothing.
        Unsent,
        /// The agent finds nothing to fill in.
        Empty,
        /// The session fails when the window is open.
        Failed,
        /// The agent does not find the window.
        Missed,
    }

    /// How many leads each round gives out when the same window is on one page for each of
    /// `came`, and that comes of the lead for it.
    fn rounds(came: [Came; 4]) -> Vec<usize> {
        let share = started();
        plain_pages(&share);
        let pages = ["a", "b", "c", "d"];
        for page in pages {
            window(&share, page, "Share", SHARE);
        }
        let mut given = Vec::new();
        loop {
            let open = share.open_leads(false);
            given.push(open.len());
            if open.is_empty() {
                return given;
            }
            for lead in open {
                assert_eq!(lead.controls, ["textbox \"Link\""]);
                let at = pages.iter().position(|page| lead.url.ends_with(page));
                let came = came[at.unwrap()];
                if matches!(came, Came::Missed) {
                    continue;
                }
                share.revisit(2, true);
                show(&share, 2, &lead.url, SHARE);
                match came {
                    Came::Sent(path) => {
                        press(&share, 2, "r1");
                        let calls = [format!("POST https://b.test/{path}")];
                        press_calling(&share, 2, "r2", &calls);
                    }
                    Came::Unsent => press(&share, 2, "r1"),
                    Came::Failed => {
                        share.with(|ledger| ledger.lead_went(&lead, Fate::Failed));
                    }
                    Came::Empty | Came::Missed => {}
                }
            }
        }
    }

    #[test]
    fn a_form_met_on_several_pages_is_one_lead_once_that_is_sure() {
        for (came, given) in [
            // The share window of the first measured scan.
            ([Came::Empty; 4], vec![1, 0]),
            ([Came::Unsent; 4], vec![1, 1, 0]),
            ([Came::Sent("share"); 4], vec![1, 1, 0]),
            (
                [Came::Missed, Came::Empty, Came::Empty, Came::Empty],
                vec![1, 1, 0],
            ),
        ] {
            assert_eq!(rounds(came), given, "{came:?}");
        }
    }

    #[test]
    fn forms_that_look_the_same_all_get_an_agent_when_they_come_out_differently() {
        let all = [1, 1, 2, 0];
        for came in [
            ["users", "groups", "roles", "teams"].map(Came::Sent),
            [
                Came::Unsent,
                Came::Sent("groups"),
                Came::Sent("roles"),
                Came::Sent("teams"),
            ],
            [
                Came::Failed,
                Came::Sent("groups"),
                Came::Sent("roles"),
                Came::Sent("teams"),
            ],
            // Which operation it was is in the body.
            [Came::Sent("graphql"); 4],
            [Came::Missed; 4],
        ] {
            assert_eq!(rounds(came), all, "{came:?}");
        }
    }

    #[test]
    fn forms_that_differ_in_anything_a_page_shows_are_not_one() {
        let form = |says: &str, more: &str| -> &'static str {
            let tree = format!(
                "- {says}\n  - textbox \"Name\" [ref=r1]{more}\n  - button \"Save\" [ref=r3]"
            );
            Box::leak(tree.into_boxed_str())
        };
        let plain = form("dialog \"New\"", "");
        for (opens, other) in [
            ("Rename", plain),
            ("Add", form("dialog \"Change\"", "")),
            (
                "Add",
                form("dialog \"New\"", "\n  - textbox \"City\" [ref=r2]"),
            ),
            (
                "Add",
                form("dialog \"New\"", "\n  - combobox \"Role\" [ref=r2]"),
            ),
            (
                "Add",
                form("dialog \"New\"", "\n  - button \"Test\" [ref=r2]"),
            ),
        ] {
            let share = started();
            plain_pages(&share);
            window(&share, "a", "Add", plain);
            window(&share, "b", opens, other);
            assert_eq!(leads(&share).len(), 2, "{opens} {other}");
        }
    }

    #[test]
    fn what_stands_on_every_page_is_open_on_the_next_one_when_its_agent_failed() {
        let share = started();
        let tree = "- button \"Help\" [ref=r1]\n\
            - form\n  - textbox \"Email\" [ref=r2]\n  - button \"Join\" [ref=r3]";
        for page in ["a", "b", "c"] {
            show(&share, 1, &format!("https://b.test/{page}"), tree);
        }
        for page in ["a", "b"] {
            let open = share.open_leads(false);
            let from: Vec<&str> = open.iter().map(|lead| lead.url.as_str()).collect();
            assert_eq!(from, vec![format!("https://b.test/{page}"); 2]);
            for lead in &open {
                share.with(|ledger| ledger.lead_went(lead, Fate::Failed));
            }
        }
        // Once more and no further, or a site that went down is asked page by page.
        assert_eq!(leads(&share), Vec::<String>::new());
    }

    #[test]
    fn a_form_the_scan_keeps_back_tells_nothing_about_those_that_look_the_same() {
        let share = started();
        plain_pages(&share);
        for page in ["a", "b", "c"] {
            window(&share, page, "Share", SHARE);
        }
        // Each is the first one of its round that anybody could work on.
        for page in ["a", "b", "c"] {
            let open = share.open_leads(false);
            assert_eq!(open.len(), 1);
            assert!(open[0].url.ends_with(page), "{open:?}");
            share.with(|ledger| ledger.lead_went(&open[0], Fate::HeldBack));
        }
        assert_eq!(leads(&share), Vec::<String>::new());
    }

    #[test]
    fn a_form_on_every_page_that_called_other_things_is_not_one() {
        let open = |calls: [&str; 2]| {
            let share = started();
            for (page, call) in
                ["tags", "teams", "projects"]
                    .iter()
                    .zip([Some(calls[0]), Some(calls[1]), None])
            {
                show(
                    &share,
                    1,
                    &format!("https://b.test/{page}"),
                    "- form\n  - textbox \"Name\" [ref=r1]\n  - button \"Add\" [ref=r2]",
                );
                if let Some(call) = call {
                    press_calling(&share, 1, "r2", &[format!("POST https://b.test/{call}")]);
                }
            }
            leads(&share)
        };
        assert_eq!(open(["tags", "teams"]), ["Form: textbox \"Name\""]);
        assert_eq!(open(["join", "join"]), Vec::<String>::new());
    }

    #[test]
    fn a_form_that_sets_a_password_is_not_given_out_on_an_own_site() {
        let tree = "- form\n  - textbox \"Current password\" [ref=r1]\n  \
            - textbox \"New password\" [ref=r2]\n  - textbox \"Repeat password\" [ref=r3]\n  \
            - button \"Save\" [ref=r4]";
        let given = |own_site| {
            let share = started();
            show(&share, 1, "https://b.test/account", tree);
            leads_on(&share, own_site).len()
        };
        assert_eq!([true, false].map(given), [0, 1]);
    }

    #[test]
    fn plain_forms_of_two_pages_are_told_apart_by_their_page() {
        let share = started();
        plain_pages(&share);
        let tree = "- form\n  - textbox \"Name\" [ref=r1]\n  - button \"Save\" [ref=r2]";
        for page in ["categories", "brands"] {
            show(&share, 1, &format!("https://b.test/{page}"), tree);
        }
        assert_eq!(leads(&share), ["Form: textbox \"Name\""; 2]);
    }
}
