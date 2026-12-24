//! Where a scan worker acted on its tab: the element's box in the page's CSS pixels,
//! for the scan view to mark over the tab's picture. Nothing is drawn into the page.

use std::collections::{HashSet, VecDeque};
use std::sync::Mutex;

pub use rever_snapshot::snapshot::RefPoint;

/// Marks kept until the app takes them. Older ones go first.
const CAP: usize = 32;

pub(crate) const TYPE_MASK: &str = "••••••••";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkKind {
    Click,
    Type,
    ScrollUp,
    ScrollDown,
    Page,
}

/// One action of a worker on its tab.
#[derive(Clone, Debug, PartialEq)]
pub struct ActionMark {
    /// The tab's number.
    pub tab: usize,
    pub kind: MarkKind,
    /// The element's box and point in CSS pixels. Scrolls supply the viewport centre.
    pub point: RefPoint,
    /// A click target description or a fixed mask. Typed text never enters the queue.
    pub label: String,
    /// Gesture time in the same epoch milliseconds as traffic requests.
    pub at_ms: u64,
    /// The picture must already have been displayed when measurement began.
    pub measured_at: std::time::Instant,
    /// Existing viewport measurement, used to keep field masks in place.
    pub scroll_delta_y: f64,
}

impl ActionMark {
    /// Shared by the transient chip and the retained watch caption.
    pub fn caption(&self) -> String {
        match self.kind {
            MarkKind::Click => format!("Click {}", self.label),
            MarkKind::Type => format!("Type {TYPE_MASK}"),
            MarkKind::Page => String::new(),
            MarkKind::ScrollUp => "scroll up".to_owned(),
            MarkKind::ScrollDown => "scroll down".to_owned(),
        }
    }
}

/// Watch a Red Team tab, by its number, without adding it to the API exploration ledger.
pub fn watch_tab(ctx: &rever_tools_api::tool::ToolContext, tab: usize) {
    crate::gestures::snapshotter_for(ctx, Some(tab)).reset_scroll();
    crate::lock(&ctx.state::<ActionMarks>().watched).insert(tab);
}

/// The scan's tab with the number `tab` goes to another page. The previous target belongs
/// to the old document, even on a same-URL reload.
pub fn page_changed(ctx: &rever_tools_api::tool::ToolContext, tab: usize) {
    if ctx
        .state::<crate::explore_share::ExploreShare>()
        .is_worker(tab)
        || ctx.state::<ActionMarks>().watching(tab)
    {
        crate::gestures::snapshotter_for(ctx, Some(tab)).reset_scroll();
        ctx.state::<ActionMarks>().push(ActionMark {
            tab,
            kind: MarkKind::Page,
            point: RefPoint::default(),
            label: String::new(),
            at_ms: 0,
            measured_at: std::time::Instant::now(),
            scroll_delta_y: 0.,
        });
    }
}

/// The scan stopped sharing its pages: its marks go with it, so none waits for the
/// next scan.
pub fn stop_share(ctx: &rever_tools_api::tool::ToolContext) {
    ctx.state::<crate::explore_share::ExploreShare>().stop();
    ctx.state::<ActionMarks>().take();
}

/// The marks of the running scan's workers, taken by the app on each pump.
#[derive(Debug, Default)]
pub struct ActionMarks {
    queue: Mutex<VecDeque<ActionMark>>,
    watched: Mutex<HashSet<usize>>,
}

impl ActionMarks {
    pub(crate) fn watching(&self, tab: usize) -> bool {
        crate::lock(&self.watched).contains(&tab)
    }

    pub fn stop_watching(&self) {
        crate::lock(&self.watched).clear();
        crate::lock(&self.queue).clear();
    }

    pub fn push(&self, mark: ActionMark) {
        let mut marks = crate::lock(&self.queue);
        marks.push_back(mark);
        while marks.len() > CAP {
            marks.pop_front();
        }
    }

    /// The marks since the last call, oldest first.
    pub fn take(&self) -> Vec<ActionMark> {
        let mut marks = crate::lock(&self.queue);
        marks.drain(..).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mark(tab: usize) -> ActionMark {
        ActionMark {
            tab,
            kind: MarkKind::Click,
            point: RefPoint::default(),
            label: String::new(),
            at_ms: 0,
            measured_at: std::time::Instant::now(),
            scroll_delta_y: 0.,
        }
    }

    #[test]
    fn marks_are_taken_once_and_capped() {
        let marks = ActionMarks::default();
        for tab in 0..CAP + 2 {
            marks.push(mark(tab));
        }
        let taken = marks.take();
        assert_eq!((taken.len(), taken[0].tab, marks.take().len()), (CAP, 2, 0));
    }
}
