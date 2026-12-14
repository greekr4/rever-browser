//! Scrollbars for a div that scrolls.
//!
//! GPUI draws no scrollbar of its own. Without one nothing shows that a list or a
//! page goes on. A mouse with a plain wheel also has no way to scroll sideways. A bar
//! reads the scroll handle of the div when it is laid out. That is why it goes after
//! the div in the same parent: the handle then holds the sizes of this frame.

use std::cell::Cell;
use std::rc::Rc;

use gpui::{
    Axis, Bounds, DispatchPhase, HitboxBehavior, ListState, MouseButton, MouseDownEvent,
    MouseMoveEvent, MouseUpEvent, Pixels, Point, Rgba, ScrollHandle, Size, canvas, fill, point,
    prelude::*, px, size,
};

use crate::theme::Theme;

/// How thick a bar is: the room a list leaves for it past its last row or column.
pub const BAR: f32 = 8.0;
/// The shortest the thumb is drawn: short enough to fit and long enough to hold.
const MIN_THUMB: f32 = 24.0;

/// How far from the start of a thumb the pointer holds it while it is dragged.
type Grab = Rc<Cell<Option<Pixels>>>;

/// What a bar reads and moves: the scroll handle of a div or the state of a list.
/// Offsets are zero at the start and negative further on as a scroll handle has them.
pub trait Scrolled: Clone + 'static {
    fn view(&self) -> Size<Pixels>;
    fn furthest(&self) -> Size<Pixels>;
    fn scrolled(&self) -> Point<Pixels>;
    fn scroll_to(&self, offset: Point<Pixels>);
    /// The thumb was taken hold of or let go.
    fn held(&self, _held: bool) {}
}

impl Scrolled for ScrollHandle {
    fn view(&self) -> Size<Pixels> {
        self.bounds().size
    }

    fn furthest(&self) -> Size<Pixels> {
        self.max_offset().into()
    }

    fn scrolled(&self) -> Point<Pixels> {
        self.offset()
    }

    fn scroll_to(&self, offset: Point<Pixels>) {
        self.set_offset(offset);
    }
}

impl Scrolled for ListState {
    fn view(&self) -> Size<Pixels> {
        self.viewport_bounds().size
    }

    fn furthest(&self) -> Size<Pixels> {
        self.max_offset_for_scrollbar().into()
    }

    fn scrolled(&self) -> Point<Pixels> {
        self.scroll_px_offset_for_scrollbar()
    }

    fn scroll_to(&self, offset: Point<Pixels>) {
        self.set_offset_from_scrollbar(offset);
    }

    // A list measures its items as they come into view. Its length is held still
    // during a drag so the thumb stays under the pointer.
    fn held(&self, held: bool) {
        if held {
            self.scrollbar_drag_started();
        } else {
            self.scrollbar_drag_ended();
        }
    }
}

/// The scroll of one div or list and where each of its bars is held. Kept by the view:
/// a drag lasts over many frames.
#[derive(Clone, Default)]
pub struct Scroll<H = ScrollHandle> {
    /// What the div tracks: `div().track_scroll(&scroll.handle)`.
    pub handle: H,
    held_x: Grab,
    held_y: Grab,
}

impl<H: Scrolled> Scroll<H> {
    /// For what already has a handle: a uniform list has one and a list has its state.
    pub fn of(handle: H) -> Self {
        Self {
            handle,
            held_x: Grab::default(),
            held_y: Grab::default(),
        }
    }

    /// The bar along the bottom edge of the parent. The parent has to be positioned.
    /// The bar shows only while the content is wider than the div. Dragging its thumb
    /// scrolls the div.
    pub fn x_bar(&self, theme: &Theme) -> impl IntoElement + use<H> {
        bar(Axis::Horizontal, &self.handle, &self.held_x, theme)
            .left_0()
            .right_0()
            .bottom_0()
            .h(px(BAR))
    }

    /// The bar along the right edge of the parent: for content taller than the div.
    pub fn y_bar(&self, theme: &Theme) -> impl IntoElement + use<H> {
        bar(Axis::Vertical, &self.handle, &self.held_y, theme)
            .top_0()
            .bottom_0()
            .right_0()
            .w(px(BAR))
    }
}

/// The start and the length of the thumb in a track `track` long. The view is `view`
/// long and scrolls `max` further and is scrolled by `scrolled`. None when all fits.
fn thumb(track: f32, view: f32, max: f32, scrolled: f32) -> Option<(f32, f32)> {
    if max < 0.5 || track <= 0.0 || view <= 0.0 {
        return None;
    }
    let length = (track * view / (view + max)).clamp(MIN_THUMB.min(track), track);
    Some(((track - length) * (scrolled / max).clamp(0.0, 1.0), length))
}

/// How far the view is scrolled with the start of a thumb `length` long at `start`.
fn scrolled_at(start: f32, track: f32, length: f32, max: f32) -> f32 {
    let room = track - length;
    if room <= 0.0 {
        return 0.0;
    }
    max * (start / room).clamp(0.0, 1.0)
}

fn along(axis: Axis, x: Pixels, y: Pixels) -> Pixels {
    match axis {
        Axis::Horizontal => x,
        Axis::Vertical => y,
    }
}

fn along_point(axis: Axis, point: Point<Pixels>) -> Pixels {
    along(axis, point.x, point.y)
}

fn along_size(axis: Axis, size: Size<Pixels>) -> Pixels {
    along(axis, size.width, size.height)
}

fn bar(
    axis: Axis,
    handle: &impl Scrolled,
    grab: &Grab,
    theme: &Theme,
) -> gpui::Canvas<Option<(Bounds<Pixels>, gpui::Hitbox, f32)>> {
    let (measured, scrolled, grab) = (handle.clone(), handle.clone(), grab.clone());
    let color = Rgba {
        a: 0.45,
        ..theme.text_dim
    };
    canvas(
        move |track, window, _| {
            let view = f32::from(along_size(axis, measured.view()));
            let max = f32::from(along_size(axis, measured.furthest()));
            let at = -f32::from(along_point(axis, measured.scrolled()));
            let (start, length) = thumb(f32::from(along_size(axis, track.size)), view, max, at)?;
            let bounds = match axis {
                Axis::Horizontal => Bounds::new(
                    point(track.left() + px(start), track.top()),
                    size(px(length), track.size.height),
                ),
                Axis::Vertical => Bounds::new(
                    point(track.left(), track.top() + px(start)),
                    size(track.size.width, px(length)),
                ),
            };
            // A press on the thumb is not a press on the row under it.
            let hitbox = window.insert_hitbox(bounds, HitboxBehavior::BlockMouse);
            Some((bounds, hitbox, max))
        },
        move |track, thumb, window, _| {
            let Some((thumb, hitbox, max)) = thumb else {
                grab.set(None);
                return;
            };
            window.paint_quad(fill(thumb, color).corner_radii(px(BAR / 2.0)));
            let (held, taken) = (grab.clone(), scrolled.clone());
            window.on_mouse_event(move |event: &MouseDownEvent, phase, window, cx| {
                if phase == DispatchPhase::Bubble
                    && event.button == MouseButton::Left
                    && hitbox.is_hovered(window)
                {
                    held.set(Some(
                        along_point(axis, event.position) - along_point(axis, thumb.origin),
                    ));
                    taken.held(true);
                    cx.stop_propagation();
                }
            });
            // On the window and not on the thumb: the drag follows the pointer anywhere.
            let (held, let_go) = (grab.clone(), scrolled.clone());
            window.on_mouse_event(move |event: &MouseMoveEvent, phase, window, _| {
                let Some(at) = held.get().filter(|_| phase == DispatchPhase::Capture) else {
                    return;
                };
                if event.pressed_button != Some(MouseButton::Left) {
                    held.set(None);
                    scrolled.held(false);
                    return;
                }
                let start =
                    along_point(axis, event.position) - at - along_point(axis, track.origin);
                let to = px(-scrolled_at(
                    f32::from(start),
                    f32::from(along_size(axis, track.size)),
                    f32::from(along_size(axis, thumb.size)),
                    max,
                ));
                let now = scrolled.scrolled();
                scrolled.scroll_to(match axis {
                    Axis::Horizontal => point(to, now.y),
                    Axis::Vertical => point(now.x, to),
                });
                window.refresh();
            });
            window.on_mouse_event(move |_: &MouseUpEvent, phase, _, _| {
                if phase == DispatchPhase::Capture && grab.take().is_some() {
                    let_go.held(false);
                }
            });
        },
    )
    .absolute()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thumb_shows_only_while_the_content_is_longer_and_follows_the_scroll() {
        // All of it fits: no bar.
        assert_eq!(thumb(300.0, 300.0, 0.0, 0.0), None);
        // Twice as long as the view: half the track. First at the start and then at the end.
        assert_eq!(thumb(300.0, 300.0, 300.0, 0.0), Some((0.0, 150.0)));
        assert_eq!(thumb(300.0, 300.0, 300.0, 300.0), Some((150.0, 150.0)));
        assert_eq!(thumb(300.0, 300.0, 300.0, 150.0), Some((75.0, 150.0)));
        // Far longer: the thumb keeps a length that can be held.
        assert_eq!(thumb(300.0, 300.0, 30_000.0, 0.0), Some((0.0, MIN_THUMB)));
    }

    #[test]
    fn dragged_thumb_scrolls_in_proportion_and_stops_at_both_ends() {
        assert_eq!(scrolled_at(75.0, 300.0, 150.0, 300.0), 150.0);
        assert_eq!(scrolled_at(-20.0, 300.0, 150.0, 300.0), 0.0);
        assert_eq!(scrolled_at(900.0, 300.0, 150.0, 300.0), 300.0);
        // A thumb as long as its track has nowhere to go.
        assert_eq!(scrolled_at(10.0, 300.0, 300.0, 300.0), 0.0);
    }
}
