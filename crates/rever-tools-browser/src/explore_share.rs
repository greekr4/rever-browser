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
    ActionClaim, Control, ExploreLedger, Lead, Outcome, PageClaim, PageState, Place, Worker,
    action_key, page_key,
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
    /// The scan's tabs.
    workers: HashSet<Worker>,
    /// The scan's tabs whose worker comes back to what others explored
    /// ([`ExploreShare::revisit`]).
    revisiting: HashSet<Worker>,
    /// What each worker's last snapshot showed.
    seen: HashMap<Worker, Seen>,
    /// Each worker's last press, and the page it was on. A press that led to another
    /// page explains nothing the tab shows there.
    pressed: HashMap<Worker, Held>,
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

/// A claim a tab won: the page it was made on, the element's label and where the ledger
/// keeps the element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Held {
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

    /// The tab is one of the scan's. Nothing while stopped.
    pub fn add_worker(&self, tab: Worker) {
        if let Some(shared) = self.lock().as_mut() {
            shared.workers.insert(tab);
        }
    }

    /// The worker in the tab takes up what the others left open (`on`), or explores a
    /// page of its own again. A revisiting worker may go to any page and press what
    /// others pressed: it has to, to reach the one thing it is there for.
    pub fn revisit(&self, tab: Worker, on: bool) {
        if let Some(shared) = self.lock().as_mut() {
            if on {
                shared.revisiting.insert(tab);
            } else {
                shared.revisiting.remove(&tab);
            }
            // The tab opens its page anew: no press led to what it shows first.
            shared.pressed.remove(&tab);
        }
    }

    /// What the workers saw and did not use ([`ExploreLedger::open_leads`]). Empty
    /// while stopped.
    pub fn open_leads(&self) -> Vec<Lead> {
        self.with(|ledger| ledger.open_leads(crate::browser::sends_pays_or_leaves))
            .unwrap_or_default()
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
        // It passes through: a page nobody explored still waits for its explorer.
        if shared.revisiting.contains(&tab) {
            return None;
        }
        match shared.claim_page(tab, &page_key(url)?) {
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
        // shortcut: the count is within this outline, which the viewport filter
        // cuts, so a scroll can renumber; count in document order if that bites.
        let mut counts: HashMap<String, usize> = HashMap::new();
        let mut refs: Vec<&str> = Vec::new();
        let mut controls: Vec<(usize, String)> = Vec::new();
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
                let mark = shared.ledger.mark(&page, &label, tab, now);
                controls.push((at, label));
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
    pub(crate) fn claim(&self, tab: Worker, r: &str) -> Option<(Held, ActionClaim)> {
        let mut guard = self.lock();
        let shared = guard.as_mut()?;
        let seen = shared.seen.get(&tab)?;
        let (label, place) = seen.refs.get(r)?.clone();
        let held = Held {
            page: seen.page.clone(),
            label,
            place,
        };
        let now = Instant::now();
        let claim = if shared.revisiting.contains(&tab) {
            shared
                .ledger
                .retake_action(&held.page, &held.label, tab, now)
        } else {
            shared
                .ledger
                .claim_action(&held.page, &held.label, tab, now)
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
            shared
                .ledger
                .record_action(&held.page, &held.label, tab, outcome, endpoints);
            if let Some(place) = held.place {
                let called = outcome == Outcome::Held || !endpoints.is_empty();
                shared.ledger.used(&held.page, place, called);
            }
        }
    }
}

/// The controls of the outline `tree`, each `(line, label)`, with the form or the
/// dialog around it. The outer one counts: the buttons of a dialog can stand beside
/// the form in it.
fn in_forms(tree: &str, controls: Vec<(usize, String)>) -> Vec<Control> {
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
        .map(|(at, label)| Control {
            label,
            form: around
                .get(&at)
                .map(|(opens, says)| (*opens, (*says).to_owned())),
        })
        .collect()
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

    /// `role "name"` of each line with a ref, as the snapshotter would give it.
    fn label_in(tree: &'static str) -> impl Fn(&str) -> Option<String> {
        move |r| {
            let tag = format!(" [ref={r}]");
            let line = tree.lines().find(|line| line.contains(&tag))?;
            Some(
                line.trim_start_matches([' ', '-'])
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

    fn press_calling(share: &ExploreShare, tab: Worker, r: &str, endpoints: &[String]) {
        let (held, claim) = share.claim(tab, r).unwrap();
        assert_eq!(claim, ActionClaim::Won);
        share.record(tab, &held, Outcome::Pressed, endpoints);
    }

    /// Each open lead as `after > kind: controls`.
    fn leads(share: &ExploreShare) -> Vec<String> {
        share
            .open_leads()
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
        share.record(1, &held, Outcome::Pressed, &[]);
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
}
