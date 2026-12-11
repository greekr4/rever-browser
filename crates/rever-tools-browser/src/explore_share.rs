//! The explore ledger as the browser tools reach it: `ctx.state::<ExploreShare>()`.
//! The app starts it when an exploring API scan begins and stops it when the scan
//! ends. While it is stopped every tool behaves as it did before the ledger.
//!
//! A worker is named by its tab, and only the tabs the scan names
//! ([`ExploreShare::add_worker`]) are claimed and marked: a chat or an outside agent
//! driving another tab meanwhile goes ahead as before. Each worker's last snapshot
//! says which page its refs belong to, so a claim made with a ref lands on the page
//! that ref came from, and stays there when the press leads elsewhere.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use crate::explore_ledger::{ActionClaim, ExploreLedger, Outcome, Worker, page_key};

/// See the module comment.
#[derive(Debug, Default)]
pub struct ExploreShare {
    inner: Mutex<Option<Shared>>,
}

#[derive(Debug, Default)]
struct Shared {
    ledger: ExploreLedger,
    /// The scan's tabs.
    workers: HashSet<Worker>,
    /// What each worker's last snapshot showed.
    seen: HashMap<Worker, Seen>,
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

    /// The tab is one of the scan's. Nothing while stopped.
    pub fn add_worker(&self, tab: Worker) {
        if let Some(shared) = self.lock().as_mut() {
            shared.workers.insert(tab);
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
                let mark = shared.ledger.mark(&page, &label, tab, now);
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
        let seen = shared.seen.get(&tab)?;
        let held = Held {
            page: seen.page.clone(),
            label: seen.labels.get(r)?.clone(),
        };
        let claim = shared
            .ledger
            .claim_action(&held.page, &held.label, tab, Instant::now());
        Some((held, claim))
    }

    /// The tab's press did not happen: let another worker have it.
    pub(crate) fn release(&self, tab: Worker, held: &Held) {
        if let Some(shared) = self.lock().as_mut() {
            shared.ledger.release_action(&held.page, &held.label, tab);
        }
    }

    /// The tab's press ended as `outcome` and called `endpoints`.
    pub(crate) fn record(&self, tab: Worker, held: &Held, outcome: Outcome, endpoints: &[String]) {
        if let Some(shared) = self.lock().as_mut() {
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
    fn stop_drops_the_ledger() {
        let share = started();
        share.annotate(1, "https://b.test/", TREE, label_of);
        share.stop();
        share.start();
        share.add_worker(1);
        assert_eq!(claim(&share, 1, "r1"), None);
    }
}
