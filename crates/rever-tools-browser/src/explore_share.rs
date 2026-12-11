//! The explore ledger as the browser tools reach it: `ctx.state::<ExploreShare>()`.
//! The app starts it when an exploring API scan begins and stops it when the scan
//! ends. While it is stopped every tool behaves as it did before the ledger.
//!
//! A worker is named by its tab. Each tab's last snapshot says which page its refs
//! belong to, so a claim made with a ref lands on the page that ref came from.

use std::collections::HashMap;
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
    /// The page key of each tab's last snapshot.
    page_of: HashMap<Worker, String>,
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

    /// Claim pressing `label` on the tab's page. `None` while stopped or before
    /// the tab's page is known: the caller goes ahead untracked.
    pub(crate) fn claim(&self, tab: Worker, label: &str) -> Option<ActionClaim> {
        let mut guard = self.lock();
        let shared = guard.as_mut()?;
        let page = shared.page_of.get(&tab)?.clone();
        Some(
            shared
                .ledger
                .claim_action(&page, label, tab, Instant::now()),
        )
    }

    /// The tab's press of `label` did not happen: let another worker have it.
    pub(crate) fn release(&self, tab: Worker, label: &str) {
        let mut guard = self.lock();
        if let Some(shared) = guard.as_mut()
            && let Some(page) = shared.page_of.get(&tab).cloned()
        {
            shared.ledger.release_action(&page, label, tab);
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
    fn stop_drops_the_ledger() {
        let share = ExploreShare::default();
        share.start();
        share.annotate(1, "https://b.test/", TREE, label_of);
        share.stop();
        share.start();
        assert_eq!(share.claim(1, "button \"Save\""), None);
    }
}
