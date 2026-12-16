//! Where a scan worker acted on its tab: the element's box in the page's CSS pixels,
//! for the scan view to mark over the tab's picture. Nothing is drawn into the page.

use std::collections::VecDeque;
use std::sync::Mutex;

pub use rever_snapshot::snapshot::RefPoint;

/// Marks kept until the app takes them. Older ones go first.
const CAP: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkKind {
    Click,
    Type,
    ScrollUp,
    ScrollDown,
}

/// One action of a worker on its tab.
#[derive(Clone, Debug, PartialEq)]
pub struct ActionMark {
    /// The tab's `browser_tabs` index.
    pub tab: usize,
    pub kind: MarkKind,
    /// The element's box and point in CSS pixels. Scrolls supply the viewport centre.
    pub point: RefPoint,
    /// The element as `role "name"`.
    pub label: String,
    /// The text typed as the view may show it: dots for a secret field or one of no
    /// name. The raw text is never held.
    pub typed: Option<String>,
}

/// The scan stopped sharing its pages: its marks go with it, so none waits for the
/// next scan.
pub fn stop_share(ctx: &rever_tools_api::tool::ToolContext) {
    ctx.state::<crate::explore_share::ExploreShare>().stop();
    ctx.state::<ActionMarks>().take();
}

/// The marks of the running scan's workers, taken by the app on each pump.
#[derive(Debug, Default)]
pub struct ActionMarks(Mutex<VecDeque<ActionMark>>);

impl ActionMarks {
    pub fn push(&self, mark: ActionMark) {
        let mut marks = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        marks.push_back(mark);
        while marks.len() > CAP {
            marks.pop_front();
        }
    }

    /// The marks since the last call, oldest first.
    pub fn take(&self) -> Vec<ActionMark> {
        let mut marks = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
            typed: None,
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
