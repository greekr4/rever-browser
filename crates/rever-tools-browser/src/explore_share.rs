//! The explore ledger as the browser tools reach it: `ctx.state::<ExploreShare>()`.
//! The app starts it when an exploring API scan begins and stops it when the scan
//! ends. While it is stopped every tool behaves as it did before the ledger.
//!
//! A worker is named by its tab. Each tab's last snapshot says which page its refs
//! belong to, so a claim made with a ref lands on the page that ref came from.

use std::collections::HashMap;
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
    /// `action` for a press, `page` for a move with `browser_navigate`.
    pub kind: &'static str,
    pub key: String,
    /// `won`, `pressing`, `done`, `untracked` or `released` for an action.
    /// `won`, `exploring` or `done` for a page.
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
    /// The page key of each tab's last snapshot.
    page_of: HashMap<Worker, String>,
    /// Claim decisions not yet taken by the scan, at most [`EVENT_CAP`].
    events: Vec<ClaimEvent>,
}

impl Shared {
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

impl ExploreShare {
    fn lock(&self) -> MutexGuard<'_, Option<Shared>> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Begin sharing with a fresh ledger.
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

    /// The claim decisions since the last call, oldest first. Empty while stopped.
    pub fn take_events(&self) -> Vec<ClaimEvent> {
        self.lock()
            .as_mut()
            .map(|shared| std::mem::take(&mut shared.events))
            .unwrap_or_default()
    }

    /// Run `f` on the ledger. `None` while stopped.
    pub fn with<R>(&self, f: impl FnOnce(&mut ExploreLedger) -> R) -> Option<R> {
        self.lock().as_mut().map(|shared| f(&mut shared.ledger))
    }

    /// The tab took a snapshot of `url` whose outline is `tree`: its refs belong to
    /// that page now. Returns the outline with a mark after each element another
    /// worker pressed. `label_of` gives a ref's label. `None` while stopped.
    pub(crate) fn annotate(
        &self,
        tab: Worker,
        url: &str,
        tree: &str,
        label_of: impl Fn(&str) -> Option<String>,
    ) -> Option<String> {
        let mut guard = self.lock();
        let shared = guard.as_mut()?;
        let Some(page) = page_key(url) else {
            shared.page_of.remove(&tab);
            return Some(tree.to_owned());
        };
        let now = Instant::now();
        let marked = tree
            .split('\n')
            .map(|line| {
                let mark = crate::ui_crawl::ref_of_line(line)
                    .and_then(&label_of)
                    .and_then(|label| shared.ledger.mark(&page, &label, tab, now));
                match mark {
                    Some(mark) => format!("{line} {mark}"),
                    None => line.to_owned(),
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        shared.page_of.insert(tab, page);
        Some(marked)
    }

    /// The tab wants to move to `url`: take that page for it. `Some(text)` to say
    /// instead of moving when another worker has or had the page. A tab may always
    /// go back to its own page. `None` while stopped, for a URL with no page key
    /// and once the ledger is full: the caller goes ahead untracked.
    pub(crate) fn claim_page(&self, tab: Worker, url: &str) -> Option<String> {
        let mut guard = self.lock();
        let shared = guard.as_mut()?;
        let page = page_key(url)?;
        let (result, by, text) = match shared.ledger.claim_page(&page, tab) {
            PageClaim::Won => ("won", None, None),
            PageClaim::Taken(PageState::Exploring(by)) => (
                "exploring",
                Some(by),
                Some(format!(
                    "Skipped: worker {by} is exploring {url}. Pick another element."
                )),
            ),
            PageClaim::Taken(PageState::Done(by)) => (
                "done",
                Some(by),
                Some(format!(
                    "Skipped: worker {by} already explored {url}. Pick another element."
                )),
            ),
            PageClaim::Full | PageClaim::Taken(PageState::Waiting) => return None,
        };
        shared.note(tab, "page", page, result, by);
        text
    }

    /// Claim pressing `label` on the tab's page. `None` while stopped or before
    /// the tab's page is known: the caller goes ahead untracked.
    pub(crate) fn claim(&self, tab: Worker, label: &str) -> Option<ActionClaim> {
        let mut guard = self.lock();
        let shared = guard.as_mut()?;
        let page = shared.page_of.get(&tab)?.clone();
        let claim = shared
            .ledger
            .claim_action(&page, label, tab, Instant::now());
        let (result, by) = match &claim {
            ActionClaim::Won => ("won", None),
            ActionClaim::Pressing { by } => ("pressing", Some(*by)),
            ActionClaim::Done { by, .. } => ("done", Some(*by)),
            ActionClaim::Untracked => ("untracked", None),
        };
        shared.note(tab, "action", action_key(&page, label), result, by);
        Some(claim)
    }

    /// The tab's press of `label` did not happen: let another worker have it.
    pub(crate) fn release(&self, tab: Worker, label: &str) {
        let mut guard = self.lock();
        if let Some(shared) = guard.as_mut()
            && let Some(page) = shared.page_of.get(&tab).cloned()
        {
            shared.ledger.release_action(&page, label, tab);
            shared.note(tab, "action", action_key(&page, label), "released", None);
        }
    }

    /// The tab's press of `label` ended as `outcome` and called `endpoints`.
    pub(crate) fn record(&self, tab: Worker, label: &str, outcome: Outcome, endpoints: &[String]) {
        let mut guard = self.lock();
        if let Some(shared) = guard.as_mut()
            && let Some(page) = shared.page_of.get(&tab).cloned()
        {
            shared
                .ledger
                .record_action(&page, label, tab, outcome, endpoints);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TREE: &str = "- button \"Save\" [ref=r1]\n- link \"Home\" [ref=r2]\ntext";

    fn label_of(r: &str) -> Option<String> {
        match r {
            "r1" => Some("button \"Save\"".to_owned()),
            "r2" => Some("link \"Home\"".to_owned()),
            _ => None,
        }
    }

    #[test]
    fn a_stopped_share_claims_and_marks_nothing() {
        let share = ExploreShare::default();
        assert_eq!(
            (
                share.annotate(1, "https://b.test/", TREE, label_of),
                share.claim(1, "button \"Save\""),
            ),
            (None, None)
        );
    }

    #[test]
    fn a_tab_without_a_snapshot_claims_nothing() {
        let share = ExploreShare::default();
        share.start();
        assert_eq!(share.claim(1, "button \"Save\""), None);
    }

    #[test]
    fn tabs_on_one_page_share_their_claims() {
        let share = ExploreShare::default();
        share.start();
        share.annotate(1, "https://b.test/", TREE, label_of);
        share.annotate(2, "https://b.test/#top", TREE, label_of);
        assert_eq!(
            (
                share.claim(1, "button \"Save\""),
                share.claim(2, "button \"Save\""),
            ),
            (
                Some(ActionClaim::Won),
                Some(ActionClaim::Pressing { by: 1 })
            )
        );
    }

    #[test]
    fn annotate_marks_the_line_of_an_element_another_tab_pressed() {
        let share = ExploreShare::default();
        share.start();
        share.annotate(1, "https://b.test/", TREE, label_of);
        share.claim(1, "button \"Save\"");
        share.record(
            1,
            "button \"Save\"",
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
    fn a_released_claim_is_free_again() {
        let share = ExploreShare::default();
        share.start();
        share.annotate(1, "https://b.test/", TREE, label_of);
        share.annotate(2, "https://b.test/", TREE, label_of);
        share.claim(1, "button \"Save\"");
        share.release(1, "button \"Save\"");
        assert_eq!(share.claim(2, "button \"Save\""), Some(ActionClaim::Won));
    }

    #[test]
    fn claims_and_releases_are_kept_as_events_until_taken() {
        let share = ExploreShare::default();
        share.start();
        share.annotate(1, "https://b.test/", TREE, label_of);
        share.annotate(2, "https://b.test/", TREE, label_of);
        share.claim(1, "button \"Save\"");
        share.claim(2, "button \"Save\"");
        share.release(1, "button \"Save\"");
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
        let share = ExploreShare::default();
        share.start();
        share.annotate(1, "https://b.test/", TREE, label_of);
        for n in 0..EVENT_CAP + 10 {
            share.claim(1, &format!("button \"b{n}\""));
        }
        assert_eq!(share.take_events().len(), EVENT_CAP);
    }

    #[test]
    fn stop_drops_the_ledger() {
        let share = ExploreShare::default();
        share.start();
        share.annotate(1, "https://b.test/", TREE, label_of);
        share.stop();
        share.start();
        assert_eq!(share.claim(1, "button \"Save\""), None);
    }
}
