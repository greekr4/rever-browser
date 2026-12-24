//! A GPUI list that follows its end, as a log does: new rows scroll it only while the last
//! one is in view, and a reader keeps the row when older ones go.

use gpui::{FollowMode, ListState, px};

/// Empty the list. It follows its end from here on.
pub fn restart(list: &ListState) {
    list.reset(0);
    list.set_follow_mode(FollowMode::Tail);
}

/// Whether the last row the list knows stands at the bottom of the view.
pub fn at_end(list: &ListState) -> bool {
    let last = list.item_count().checked_sub(1);
    let bottom = list.viewport_bounds().bottom() + px(1.0);
    last.and_then(|last| list.bounds_for_item(last))
        .is_some_and(|last| last.bottom() <= bottom)
}

/// Tell the list that its first `gone` rows went and that it has `count` rows now, so that
/// heights and the place of a reader stay right. Only as the view is drawn: until then the
/// wheel counts in the rows of the last drawing.
pub fn sync(list: &ListState, gone: usize, count: usize) {
    // Whoever turned the wheel down to the last row drawn follows again, however many rows
    // came since.
    if at_end(list) {
        list.set_follow_mode(FollowMode::Tail);
    }
    let listed = list.item_count();
    let gone = gone.min(listed);
    list.splice(0..gone, 0);
    let kept = listed - gone;
    list.splice(kept..kept, count - kept);
}
