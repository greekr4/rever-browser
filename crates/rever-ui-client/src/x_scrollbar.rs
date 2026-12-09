//! A horizontal scrollbar under a div that scrolls sideways.
//!
//! GPUI draws no scrollbar of its own. Without one nothing shows that the rows or the
//! page go on to the right, and a mouse with a plain wheel has no way to get there.
//! The bar reads the scroll handle of the div when it is laid out, so it goes after the
//! div in the same parent: the handle then holds the sizes of this frame.

use std::cell::Cell;
use std::rc::Rc;

use gpui::{
    Bounds, DispatchPhase, HitboxBehavior, MouseButton, MouseDownEvent, MouseMoveEvent,
    MouseUpEvent, Pixels, Rgba, ScrollHandle, canvas, fill, point, prelude::*, px, size,
};

/// How high the bar is: the room a list leaves under its last row for it.
pub(crate) const BAR_H: f32 = 8.0;
/// The narrowest the thumb is drawn, so it can still be taken hold of.
const MIN_THUMB_W: f32 = 24.0;

/// Where the pointer holds the thumb while it is dragged, from the thumb's left edge.
/// Kept by the view: a drag lasts over many frames.
pub(crate) type Grab = Rc<Cell<Option<Pixels>>>;

/// The left edge and the width of the thumb in a track `track` wide, for a view `view`
/// wide that scrolls `max` further and is scrolled by `scrolled`. None when all fits.
pub(crate) fn thumb(track: f32, view: f32, max: f32, scrolled: f32) -> Option<(f32, f32)> {
    if max < 0.5 || track <= 0.0 || view <= 0.0 {
        return None;
    }
    let width = (track * view / (view + max)).clamp(MIN_THUMB_W.min(track), track);
    Some(((track - width) * (scrolled / max).clamp(0.0, 1.0), width))
}

/// How far the view is scrolled with the left edge of a thumb `width` wide at `left`.
fn scrolled_at(left: f32, track: f32, width: f32, max: f32) -> f32 {
    let room = track - width;
    if room <= 0.0 {
        return 0.0;
    }
    max * (left / room).clamp(0.0, 1.0)
}

/// The bar of the div that `handle` tracks: along the bottom edge of the parent, which
/// is positioned. It shows only while the content is wider than the div, and dragging
/// its thumb scrolls the div.
pub(crate) fn x_scrollbar(handle: &ScrollHandle, grab: &Grab, color: Rgba) -> impl IntoElement {
    let (measured, scrolled, grab) = (handle.clone(), handle.clone(), grab.clone());
    canvas(
        move |track, window, _| {
            let view = f32::from(measured.bounds().size.width);
            let max = f32::from(measured.max_offset().width);
            let at = -f32::from(measured.offset().x);
            let (left, width) = thumb(f32::from(track.size.width), view, max, at)?;
            let bounds = Bounds::new(
                point(track.left() + px(left), track.top()),
                size(px(width), track.size.height),
            );
            // A press on the thumb is not a press on the row under it.
            let hitbox = window.insert_hitbox(bounds, HitboxBehavior::BlockMouse);
            Some((bounds, hitbox, max))
        },
        move |track, thumb, window, _| {
            let Some((thumb, hitbox, max)) = thumb else {
                grab.set(None);
                return;
            };
            window.paint_quad(fill(thumb, color).corner_radii(px(BAR_H / 2.0)));
            let held = grab.clone();
            window.on_mouse_event(move |event: &MouseDownEvent, phase, window, cx| {
                if phase == DispatchPhase::Bubble
                    && event.button == MouseButton::Left
                    && hitbox.is_hovered(window)
                {
                    held.set(Some(event.position.x - thumb.left()));
                    cx.stop_propagation();
                }
            });
            // On the window and not on the thumb: the drag follows the pointer anywhere.
            let held = grab.clone();
            window.on_mouse_event(move |event: &MouseMoveEvent, phase, window, _| {
                let Some(at) = held.get().filter(|_| phase == DispatchPhase::Capture) else {
                    return;
                };
                if event.pressed_button != Some(MouseButton::Left) {
                    held.set(None);
                    return;
                }
                let left = f32::from(event.position.x - at - track.left());
                let to = scrolled_at(
                    left,
                    f32::from(track.size.width),
                    f32::from(thumb.size.width),
                    max,
                );
                scrolled.set_offset(point(px(-to), scrolled.offset().y));
                window.refresh();
            });
            window.on_mouse_event(move |_: &MouseUpEvent, phase, _, _| {
                if phase == DispatchPhase::Capture {
                    grab.set(None);
                }
            });
        },
    )
    .absolute()
    .left_0()
    .right_0()
    .bottom_0()
    .h(px(BAR_H))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thumb_shows_only_while_the_content_is_wider_and_follows_the_scroll() {
        // All of it fits: no bar.
        assert_eq!(thumb(300.0, 300.0, 0.0, 0.0), None);
        // Twice as wide as the view: half the track, at the left and then at the right.
        assert_eq!(thumb(300.0, 300.0, 300.0, 0.0), Some((0.0, 150.0)));
        assert_eq!(thumb(300.0, 300.0, 300.0, 300.0), Some((150.0, 150.0)));
        assert_eq!(thumb(300.0, 300.0, 300.0, 150.0), Some((75.0, 150.0)));
        // Far wider: the thumb keeps a width that can be held.
        assert_eq!(thumb(300.0, 300.0, 30_000.0, 0.0), Some((0.0, MIN_THUMB_W)));
    }

    #[test]
    fn dragged_thumb_scrolls_in_proportion_and_stops_at_both_ends() {
        assert_eq!(scrolled_at(75.0, 300.0, 150.0, 300.0), 150.0);
        assert_eq!(scrolled_at(-20.0, 300.0, 150.0, 300.0), 0.0);
        assert_eq!(scrolled_at(900.0, 300.0, 150.0, 300.0), 300.0);
        // A thumb as wide as its track has nowhere to go.
        assert_eq!(scrolled_at(10.0, 300.0, 300.0, 300.0), 0.0);
    }
}
