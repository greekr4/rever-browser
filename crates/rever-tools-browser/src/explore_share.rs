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

use crate::explore_ledger::{
    ActionClaim, Called, Control, ExploreLedger, Lead, Outcome, PageClaim, PageState, Place,
    Worker, action_key, page_key,
};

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
    /// What the last snapshot of each tab showed, by the tab's number.
    seen: HashMap<usize, Seen>,
    /// The last press in each tab, by the tab's number, and the page it was on. A press
    /// that led to another page explains nothing the tab shows there, and one in a window
    /// of the worker nothing its own tab shows.
    pressed: HashMap<usize, Held>,
    /// The number of the scan's tab at each place, for a call that names it by that.
    places: HashMap<usize, usize>,
    /// Claim decisions not yet taken by the scan, at most [`EVENT_CAP`].
    events: Vec<ClaimEvent>,
}

impl Shared {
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
    refs: HashMap<String, (String, Option<Place>)>,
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
        }
    }

    /// What the workers saw and did not use ([`ExploreLedger::open_leads`]). Empty while
    /// stopped.
    pub fn open_leads(&self, own_site: bool) -> Vec<Lead> {
        self.with(|ledger| ledger.open_leads(own_site))
            .unwrap_or_default()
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
    /// outline gets its count (`button "Save" #2`), so two elements alike are two
    /// actions. `None` while stopped or for a tab that is not a worker.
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
        // shortcut: the count is within this outline, which the viewport filter
        // cuts, so a scroll can renumber; count in document order if that bites.
        let mut counts: HashMap<String, usize> = HashMap::new();
        let mut refs: Vec<&str> = Vec::new();
        let mut controls: Vec<(usize, String, bool)> = Vec::new();
        let marked = tree
            .split('\n')
            .enumerate()
            .map(|(at, line)| {
                let Some((r, base)) = crate::ui_crawl::ref_of_line(line)
                    .and_then(|r| label_of(r).map(|label| (r, label)))
                else {
                    return line.to_owned();
                };
                let count = counts.entry(base.clone()).or_default();
                *count += 1;
                let label = if *count == 1 {
                    base
                } else {
                    format!("{base} #{count}")
                };
                let mark = shared.ledger.mark(&page, &label, worker, now);
                controls.push((at, label, is_read_only(line)));
                refs.push(r);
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
        let places = shared.ledger.saw(&page, url, &controls, after);
        let labels = controls.into_iter().map(|control| control.label);
        let refs = refs
            .into_iter()
            .map(str::to_owned)
            .zip(labels.zip(places))
            .collect();
        shared.seen.insert(tab, Seen { page, refs });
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

/// Whether the outline `line` is of a field that takes no value. The word stands between
/// the value and the ref, outside of any quotes.
fn is_read_only(line: &str) -> bool {
    let Some((before, _)) = line.rsplit_once(" [ref=") else {
        return false;
    };
    let states = before.rsplit_once('"').map_or(before, |(_, states)| states);
    states.split(' ').any(|state| state == "readonly")
}

/// The controls of the outline `tree`, each `(line, label, read only)`, with the form or the
/// dialog around it. The outer one counts: the buttons of a dialog can stand beside
/// the form in it.
fn in_forms(tree: &str, controls: Vec<(usize, String, bool)>) -> Vec<Control> {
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
    controls
        .into_iter()
        .map(|(at, label, read_only)| Control {
            label,
            read_only,
            form: around
                .get(&at)
                .map(|(opens, says)| (*opens, (*says).to_owned())),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::explore_ledger::Fate;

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
        assert_eq!(leads(&share), ["Controls: button \"Open 1001\""]);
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
