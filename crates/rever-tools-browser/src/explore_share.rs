//! The explore ledger as the browser tools reach it: `ctx.state::<ExploreShare>()`.
//! The app starts it when an exploring API scan begins and stops it when the scan
//! ends. While it is stopped every tool behaves as it did before the ledger.
//!
//! A worker is named by its tab, and only the tabs the scan names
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
    ActionClaim, ExploreLedger, Outcome, PageClaim, PageState, Worker, action_key, page_key,
};

/// Claim events kept between two [`ExploreShare::take_events`]. The scan drains them
/// on every pump, so the cap is only reached when the app stalls.
const EVENT_CAP: usize = 1_000;

/// One claim decision, for the scan log's `claim` event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimEvent {
    /// The tab that asked.
    pub tab: Worker,
    /// `action` for a press, `page` for taking a page.
    pub kind: &'static str,
    pub key: String,
    /// `won`, `pressing`, `done`, `untracked` or `released` for an action.
    /// `won`, `exploring`, `done` or `full` for a page.
    pub result: &'static str,
    /// The tab that held it, when another did.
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
    /// The scan's tabs that go by another number than their place: a window a page
    /// opened, by the number of the worker it belongs to, and a tab that moved, by the
    /// number its worker was started with. In the ledger that worker did what is done
    /// there.
    owners: HashMap<Worker, Worker>,
    /// The scan's tabs, by their place now.
    workers: HashSet<Worker>,
    /// What each worker's last snapshot showed.
    seen: HashMap<Worker, Seen>,
    /// Claim decisions not yet taken by the scan, at most [`EVENT_CAP`].
    events: Vec<ClaimEvent>,
}

impl Shared {
    /// The worker the tab belongs to: another one's for a window.
    fn owner_of(&self, tab: Worker) -> Worker {
        self.owners.get(&tab).copied().unwrap_or(tab)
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

/// A worker's last snapshot: its page key and the label of each ref.
#[derive(Debug)]
struct Seen {
    page: String,
    labels: HashMap<String, String>,
}

/// A claim a tab won: the page it was made on and the element's label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Held {
    page: String,
    pub(crate) label: String,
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

    pub(crate) fn is_worker(&self, tab: Worker) -> bool {
        self.lock()
            .as_ref()
            .is_some_and(|share| share.workers.contains(&tab))
    }

    /// A snapshotter can outlive a scan. Its first reading in this scan is a baseline.
    pub(crate) fn has_snapshot(&self, tab: Worker) -> bool {
        self.lock()
            .as_ref()
            .is_some_and(|share| share.seen.contains_key(&tab))
    }

    /// A page of the tab `opener` opened the window `tab`: it is one of the scan's tabs
    /// and belongs to the worker `opener` belongs to. Nothing while stopped or when
    /// `opener` is not one of the scan's.
    pub fn add_window(&self, tab: Worker, opener: Worker) {
        if let Some(shared) = self.lock().as_mut()
            && shared.workers.contains(&opener)
        {
            let owner = shared.owner_of(opener);
            shared.workers.insert(tab);
            shared.owners.insert(tab, owner);
        }
    }

    /// The tab at `index` left the tab list, so the tabs behind it moved down by one.
    pub fn tab_closed(&self, index: Worker) {
        if let Some(shared) = self.lock().as_mut() {
            let tabs = std::mem::take(&mut shared.workers);
            let owners = std::mem::take(&mut shared.owners);
            for tab in tabs.into_iter().filter(|tab| *tab != index) {
                let owner = owners.get(&tab).copied().unwrap_or(tab);
                let place = if tab > index { tab - 1 } else { tab };
                shared.workers.insert(place);
                if place != owner {
                    shared.owners.insert(place, owner);
                }
            }
            // The refs stay with the place, where another tab is now: its next snapshot
            // is a first one.
            shared.seen.retain(|tab, _| *tab < index);
        }
    }

    /// The worker the tab belongs to: the tab itself unless it is a window of another
    /// one ([`ExploreShare::add_window`]) or moved ([`ExploreShare::tab_closed`]).
    pub fn owner_of(&self, tab: Worker) -> Worker {
        self.lock()
            .as_ref()
            .map_or(tab, |shared| shared.owner_of(tab))
    }

    /// Whether the page of `worker` is at another place than its number says
    /// ([`ExploreShare::tab_closed`]): a tab that opens there gets the same number.
    pub fn moved(&self, worker: Worker) -> bool {
        self.lock().as_ref().is_some_and(|shared| {
            let is_its = |tab: &Worker| shared.owner_of(*tab) == worker;
            shared.workers.iter().any(is_its)
                && !(shared.workers.contains(&worker) && is_its(&worker))
        })
    }

    /// The tab is one of the scan's. Nothing while stopped.
    pub fn add_worker(&self, tab: Worker) {
        if let Some(shared) = self.lock().as_mut() {
            shared.workers.insert(tab);
        }
    }

    /// The claim decisions since the last call, oldest first. Empty while stopped.
    pub fn take_events(&self) -> Vec<ClaimEvent> {
        self.lock()
            .as_mut()
            .map(|shared| std::mem::take(&mut shared.events))
            .unwrap_or_default()
    }

    /// Take the page `page` ([`page_key`]) for the tab, as
    /// [`ExploreLedger::claim_page`] does, and keep the decision as a `page` event.
    /// `None` while stopped.
    pub fn claim_page(&self, tab: Worker, page: &str) -> Option<PageClaim> {
        Some(self.lock().as_mut()?.claim_page(tab, page))
    }

    /// The worker tab wants to move to `url` with `browser_navigate`: take that page
    /// for it. `Some(text)` to say instead of moving when another worker has or had
    /// the page. A tab may always go back to its own page. `None` while stopped, for
    /// a tab that is not a worker, for a URL with no page key and once the ledger
    /// is full: the caller goes ahead.
    pub(crate) fn claim_move(&self, tab: Worker, url: &str) -> Option<String> {
        let mut guard = self.lock();
        let shared = guard
            .as_mut()
            .filter(|shared| shared.workers.contains(&tab))?;
        let worker = shared.owner_of(tab);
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
        tab: Worker,
        url: &str,
        tree: &str,
        label_of: impl Fn(&str) -> Option<String>,
    ) -> Option<String> {
        let mut guard = self.lock();
        let shared = guard
            .as_mut()
            .filter(|shared| shared.workers.contains(&tab))?;
        let Some(page) = page_key(url) else {
            shared.seen.remove(&tab);
            return Some(tree.to_owned());
        };
        let now = Instant::now();
        let worker = shared.owner_of(tab);
        // shortcut: the count is within this outline, which the viewport filter
        // cuts, so a scroll can renumber; count in document order if that bites.
        let mut counts: HashMap<String, usize> = HashMap::new();
        let mut labels = HashMap::new();
        let marked = tree
            .split('\n')
            .map(|line| {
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
                labels.insert(r.to_owned(), label);
                match mark {
                    Some(mark) => format!("{line} {mark}"),
                    None => line.to_owned(),
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        shared.seen.insert(tab, Seen { page, labels });
        Some(marked)
    }

    /// Claim pressing the ref `r` of the tab's last snapshot. `None` while stopped,
    /// for a tab that is not a worker and for a ref its last snapshot did not show:
    /// the caller goes ahead untracked.
    pub(crate) fn claim(&self, tab: Worker, r: &str) -> Option<(Held, ActionClaim)> {
        let mut guard = self.lock();
        let shared = guard.as_mut()?;
        let (at, tab) = (tab, shared.owner_of(tab));
        let seen = shared.seen.get(&at)?;
        let held = Held {
            page: seen.page.clone(),
            label: seen.labels.get(r)?.clone(),
        };
        let claim = shared
            .ledger
            .claim_action(&held.page, &held.label, tab, Instant::now());
        let (result, by) = match &claim {
            ActionClaim::Won => ("won", None),
            ActionClaim::Pressing { by } => ("pressing", Some(*by)),
            ActionClaim::Done { by, .. } => ("done", Some(*by)),
            ActionClaim::Untracked => ("untracked", None),
        };
        shared.note(
            tab,
            "action",
            action_key(&held.page, &held.label),
            result,
            by,
        );
        Some((held, claim))
    }

    /// The tab's press did not happen: let another worker have it.
    pub(crate) fn release(&self, tab: Worker, held: &Held) {
        if let Some(shared) = self.lock().as_mut() {
            let tab = shared.owner_of(tab);
            shared.ledger.release_action(&held.page, &held.label, tab);
            shared.note(
                tab,
                "action",
                action_key(&held.page, &held.label),
                "released",
                None,
            );
        }
    }

    /// The tab's press ended as `outcome` and called `endpoints`.
    pub(crate) fn record(&self, tab: Worker, held: &Held, outcome: Outcome, endpoints: &[String]) {
        if let Some(shared) = self.lock().as_mut() {
            let tab = shared.owner_of(tab);
            shared
                .ledger
                .record_action(&held.page, &held.label, tab, outcome, endpoints);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        share.add_worker(1);
        share.add_worker(2);
        share
    }

    fn claim(share: &ExploreShare, tab: Worker, r: &str) -> Option<ActionClaim> {
        share.claim(tab, r).map(|(_, claim)| claim)
    }

    #[test]
    fn a_window_is_its_workers_tab_and_what_is_done_there_is_that_workers() {
        let share = started();
        let page = "https://b.test/list";
        share.add_window(7, 1);
        // A window of the window belongs to the same worker.
        share.add_window(8, 7);
        assert_eq!([1, 2, 7, 8].map(|tab| share.owner_of(tab)), [1, 2, 1, 1]);
        assert!(!share.moved(1));
        assert!(share.is_worker(7) && share.is_worker(8));

        share.annotate(7, page, TREE, label_of);
        assert_eq!(claim(&share, 7, "r1"), Some(ActionClaim::Won));
        // The worker's own tab is told nothing about it, another worker's is.
        let marks = |tab| share.annotate(tab, page, TREE, label_of).unwrap();
        assert!(!marks(1).contains("(worker"), "{}", marks(1));
        assert!(marks(2).contains("(worker 1 pressing)"), "{}", marks(2));
        // A page the window goes to is the worker's.
        assert_eq!(share.claim_move(7, "https://b.test/item"), None);
        assert_eq!(share.claim_move(1, "https://b.test/item"), None);
        assert!(share.claim_move(2, "https://b.test/item").is_some());
    }

    #[test]
    fn a_window_stays_its_workers_when_a_tab_in_front_closes() {
        let page = "https://b.test/list";
        let share = started();
        share.add_window(3, 1);
        share.add_window(4, 2);
        share.annotate(4, page, TREE, label_of);
        // The user closes the tab in front of all of them.
        share.tab_closed(0);
        // The page tabs of workers 1 and 2 are at 0 and 1 now, their windows at 2 and 3.
        assert_eq!([0, 1, 2, 3].map(|tab| share.owner_of(tab)), [1, 2, 1, 2]);
        assert_eq!(
            [1, 2, 3].map(|worker| share.moved(worker)),
            [true, true, false]
        );
        assert_eq!(
            [0, 1, 2, 3, 4].map(|tab| share.is_worker(tab)),
            [true, true, true, true, false]
        );
        // The refs of the window's last snapshot are for its old place.
        assert_eq!(
            (claim(&share, 3, "r1"), claim(&share, 4, "r1")),
            (None, None)
        );
        // The window of worker 1 closes: the one behind it is still worker 2's.
        share.tab_closed(2);
        assert_eq!((share.owner_of(2), share.is_worker(3)), (2, false));
        // A tab that opens at the end is a worker by its own number.
        share.add_worker(3);
        assert_eq!(share.owner_of(3), 3);
    }

    #[test]
    fn a_moved_tab_still_claims_the_pages_it_goes_to() {
        let share = started();
        // The user closes the tab in front: workers 1 and 2 are at 0 and 1 now.
        share.tab_closed(0);
        let item = "https://b.test/item";
        assert_eq!(share.claim_move(1, item), None);
        assert_eq!(
            share.with(|ledger| ledger.page(&page_key(item).unwrap())),
            Some(Some(PageState::Exploring(2)))
        );
        let told = share.claim_move(0, item).unwrap();
        assert!(told.contains("worker 2 is exploring"), "{told}");
    }

    #[test]
    fn a_window_of_a_tab_that_is_not_the_scans_is_no_worker() {
        let share = started();
        share.add_window(7, 5);
        assert!(!share.is_worker(7));
        assert_eq!(share.owner_of(7), 7);
        let stopped = ExploreShare::default();
        stopped.add_window(7, 1);
        assert_eq!(stopped.owner_of(7), 7);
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
            1,
            &held,
            Outcome::Pressed,
            &["POST https://b.test/api/save".to_owned()],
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
        share.record(1, &held, Outcome::Pressed, &[]);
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
        share.release(1, &held);
        assert_eq!(claim(&share, 2, "r1"), Some(ActionClaim::Won));
    }

    #[test]
    fn claims_and_releases_are_kept_as_events_until_taken() {
        let share = started();
        share.annotate(1, "https://b.test/", TREE, label_of);
        share.annotate(2, "https://b.test/", TREE, label_of);
        let (held, _) = share.claim(1, "r1").unwrap();
        claim(&share, 2, "r1");
        share.release(1, &held);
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
        share.add_worker(1);
        assert_eq!(claim(&share, 1, "r1"), None);
    }
}
