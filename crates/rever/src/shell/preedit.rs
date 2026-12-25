//! The overlay that shows what the input method is composing in a `contenteditable`.
//!
//! The page engine cannot compose text there, so the preedit is withheld from the page
//! until the input method commits it (`plan_marked` in `page.rs`). Drawn at the caret
//! meanwhile, the syllable being typed can be seen while it is composed.

use futures::channel::oneshot;
use gpui::{AnyElement, Bounds, Context, Div, Pixels, Window, div, prelude::*, px};
use rever_ui_kit::theme::Theme;
use servo::JSValue;

use super::Browser;
use crate::app::page_area;

/// Asks the page where the caret of its focused editable is. It answers with
/// `[left, top, lineHeight, fontSize]` in CSS pixels of the viewport, or with `null`.
const CARET: &str = include_str!("preedit_caret.js");

/// The line the caret is on, in CSS pixels of the page's viewport from its top-left.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Caret {
    pub(crate) left: f32,
    pub(crate) top: f32,
    pub(crate) height: f32,
    /// The font size of the text at the caret.
    pub(crate) size: f32,
}

impl Caret {
    /// The page's answer to `CARET`: `None` when it did not name a line that can be drawn.
    fn parse(answer: &JSValue) -> Option<Self> {
        let JSValue::Array(items) = answer else {
            return None;
        };
        let [
            JSValue::Number(left),
            JSValue::Number(top),
            JSValue::Number(height),
            JSValue::Number(size),
        ] = items.as_slice()
        else {
            return None;
        };
        let line = Self {
            left: *left as f32,
            top: *top as f32,
            height: *height as f32,
            size: *size as f32,
        };
        // A page styles its text as it likes. A size that can be typed in is followed.
        let numbers = [line.left, line.top, line.height, line.size]
            .iter()
            .all(|value| value.is_finite());
        if numbers && (4.0..=400.0).contains(&line.size) && line.height > 0.0 {
            Some(line)
        } else {
            None
        }
    }
}

/// Whether the overlay is on screen and where. It reads the preedit that
/// `Browser::composing` holds: the page is never told about it.
#[derive(Debug, Default)]
pub(crate) struct Preedit {
    /// Where the page last said its caret is; `None` hides the overlay.
    caret: Option<Caret>,
    /// Raised whenever the overlay hides, so that the answer to an earlier question is
    /// dropped: the caret it names may be gone (the text was committed, the page
    /// scrolled or went elsewhere).
    epoch: u64,
}

impl Preedit {
    /// A "set marked text" callback left `composing` in the page, inside a native text
    /// control when `form_control` is set. Such a control draws the preedit itself. A
    /// `contenteditable` withholds it, so the page is asked where its caret is: the id
    /// the answer must name. `None` when there is nothing to draw.
    pub(crate) fn marked(&self, form_control: bool, composing: Option<&str>) -> Option<u64> {
        (!form_control && composing.is_some()).then_some(self.epoch)
    }

    /// The page answered question `asked` with the caret's line, or without one (the
    /// focus is not in an editable it can see). Whether the overlay changed.
    pub(crate) fn answered(&mut self, asked: u64, caret: Option<Caret>) -> bool {
        if asked != self.epoch {
            return false;
        }
        if self.caret == caret {
            return false;
        }
        self.caret = caret;
        true
    }

    /// Hide the overlay: the composition ended, or the caret it was drawn at moved.
    /// Whether it was on screen.
    pub(crate) fn hide(&mut self) -> bool {
        self.epoch += 1;
        self.caret.take().is_some()
    }

    /// The text to draw and the line to draw it on. `None` while a native text control
    /// composes (the page shows that itself), while nothing is composed, and until the
    /// page has said where its caret is.
    pub(crate) fn shown<'a>(
        &self,
        composing: Option<&'a str>,
        form_control: bool,
    ) -> Option<(&'a str, Caret)> {
        if form_control {
            return None;
        }
        Some((composing?, self.caret?))
    }
}

impl Browser {
    /// The preedit a `contenteditable` withholds, drawn at its caret (see
    /// [`preedit_box`]).
    pub(super) fn preedit_overlay(&self, theme: &Theme) -> Option<AnyElement> {
        let form = self.engine.ime_is_form_control(self.active_id());
        let (text, caret) = self.preedit.shown(self.composing.as_deref(), form)?;
        let bounds = self.page_bounds.get();
        let zoom = self.engine.page_zoom(self.active_id());
        Some(preedit_box(text, caret, bounds, self.mobile, zoom, theme)?.into_any_element())
    }

    /// The input method marked text: a `contenteditable` cannot show what is being
    /// composed, so ask the page where its caret is and draw the preedit there.
    pub(super) fn locate_preedit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let form = self.engine.ime_is_form_control(self.active_id());
        let Some(asked) = self.preedit.marked(form, self.composing.as_deref()) else {
            return self.hide_preedit(cx);
        };
        let (answer, answered) = oneshot::channel();
        self.engine
            .evaluate(self.active_id(), CARET.to_owned(), move |result| {
                let _ = answer.send(result.ok().and_then(|value| Caret::parse(&value)));
            });
        cx.spawn_in(window, async move |this, cx| {
            let caret = answered.await.ok().flatten();
            let _ = this.update_in(cx, |this, _, cx| {
                if this.preedit.answered(asked, caret) {
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Take the overlay off screen when it is on: the composition ended, or the caret
    /// it was drawn at moved (the page scrolled, or went elsewhere).
    pub(crate) fn hide_preedit(&mut self, cx: &mut Context<Self>) {
        if self.preedit.hide() {
            cx.notify();
        }
    }
}

/// `text` underlined on a box of the interface's colour, at the line the caret is on
/// and in the page's own line height and text size: as a page that supported
/// composition would show it. `bounds` is the window-relative box the overlay is
/// laid out in and `zoom` the page zoom. `None` when the line is scrolled out of the
/// page: nothing is drawn over the interface around it.
fn preedit_box(
    text: &str,
    caret: Caret,
    bounds: Bounds<Pixels>,
    mobile: bool,
    zoom: f32,
    theme: &Theme,
) -> Option<Div> {
    let page = page_area(bounds, mobile);
    let size = (f32::from(page.size.width), f32::from(page.size.height));
    let (left, top) = place(caret, zoom, size)?;
    let scaled = |css: f32| px(css * zoom);
    // GPUI positions the box relative to the page container. Its window origin and
    // the screen's scale factor are already applied to both the canvas and overlay.
    Some(
        div()
            .absolute()
            .left(page.origin.x - bounds.origin.x + px(left))
            .top(page.origin.y - bounds.origin.y + px(top))
            .line_height(scaled(caret.height))
            .text_size(scaled(caret.size))
            .px(px(1.0))
            .bg(theme.bg)
            .text_color(theme.text)
            .underline()
            .child(text.to_owned()),
    )
}

/// The caret's line scaled by the page zoom, in window pixels from the page's top-left.
/// `None` when the line is outside the page, `width` by `height`.
fn place(caret: Caret, zoom: f32, page: (f32, f32)) -> Option<(f32, f32)> {
    let (left, top) = (caret.left * zoom, caret.top * zoom);
    (left >= 0.0 && top >= 0.0 && left < page.0 && top < page.1).then_some((left, top))
}

#[cfg(test)]
mod tests {
    use gpui::{Render, TestAppContext, point, size};

    use super::*;

    const LINE: Caret = Caret {
        left: 120.0,
        top: 48.0,
        height: 28.0,
        size: 20.0,
    };
    const NEXT: Caret = Caret {
        left: 140.0,
        ..LINE
    };
    const PAGE: (f32, f32) = (800.0, 600.0);

    #[test]
    fn caret_answer_becomes_a_line() {
        let answer = JSValue::Array(vec![
            JSValue::Number(120.0),
            JSValue::Number(48.0),
            JSValue::Number(28.0),
            JSValue::Number(20.0),
        ]);
        assert_eq!(Caret::parse(&answer), Some(LINE));
    }

    #[test]
    fn caret_answer_without_a_line_is_none() {
        assert_eq!(Caret::parse(&JSValue::Null), None);
        assert_eq!(Caret::parse(&JSValue::Undefined), None);
        assert_eq!(
            Caret::parse(&JSValue::Array(vec![JSValue::Number(1.0)])),
            None
        );
    }

    #[test]
    fn caret_answer_with_a_size_that_cannot_be_drawn_is_none() {
        let answer = |size: f64| {
            JSValue::Array(vec![
                JSValue::Number(120.0),
                JSValue::Number(48.0),
                JSValue::Number(28.0),
                JSValue::Number(size),
            ])
        };
        // NaN reaches Rust as null or as a number that is not one: neither can be drawn.
        assert_eq!(Caret::parse(&answer(f64::NAN)), None);
        assert_eq!(Caret::parse(&answer(0.0)), None);
        assert_eq!(Caret::parse(&answer(4000.0)), None);
    }

    #[test]
    fn contenteditable_preedit_is_shown_once_the_page_answered() {
        let mut preedit = Preedit::default();
        let asked = preedit
            .marked(false, Some("ㅇ"))
            .expect("a withheld preedit is placed");
        // Nothing is drawn until the page says where the caret is.
        assert_eq!(preedit.shown(Some("ㅇ"), false), None);
        assert!(preedit.answered(asked, Some(LINE)));
        assert_eq!(preedit.shown(Some("ㅇ"), false), Some(("ㅇ", LINE)));
    }

    #[test]
    fn preedit_grows_with_the_composition_at_the_same_caret() {
        let mut preedit = Preedit::default();
        let asked = preedit.marked(false, Some("ㅇ")).unwrap();
        preedit.answered(asked, Some(LINE));
        assert_eq!(preedit.marked(false, Some("이")), Some(asked));
        assert_eq!(preedit.shown(Some("이"), false), Some(("이", LINE)));
    }

    #[test]
    fn form_control_preedit_is_not_drawn() {
        let mut preedit = Preedit::default();
        let asked = preedit.marked(false, Some("ㅇ")).unwrap();
        preedit.answered(asked, Some(LINE));
        // The page composes in a text control and shows the preedit itself, even where
        // an earlier composition in a contenteditable left its caret.
        assert_eq!(preedit.marked(true, Some("입")), None);
        assert_eq!(preedit.shown(Some("입"), true), None);
    }

    #[test]
    fn deleted_preedit_is_not_asked_for() {
        let preedit = Preedit::default();
        assert_eq!(preedit.marked(false, None), None);
        assert_eq!(preedit.shown(None, false), None);
    }

    #[test]
    fn answer_that_finds_no_editable_leaves_nothing_drawn() {
        let mut preedit = Preedit::default();
        let asked = preedit.marked(false, Some("ㅇ")).unwrap();
        assert!(!preedit.answered(asked, None));
        assert_eq!(preedit.shown(Some("ㅇ"), false), None);
    }

    #[test]
    fn answer_after_the_composition_ended_is_dropped() {
        let mut preedit = Preedit::default();
        let asked = preedit.marked(false, Some("다")).unwrap();
        preedit.hide();
        // The next syllable asks again; only its answer is wanted.
        let next = preedit.marked(false, Some("ㄹ")).unwrap();
        assert!(!preedit.answered(asked, Some(LINE)));
        assert_eq!(preedit.shown(Some("ㄹ"), false), None);
        assert!(preedit.answered(next, Some(NEXT)));
        assert_eq!(preedit.shown(Some("ㄹ"), false), Some(("ㄹ", NEXT)));
    }

    #[test]
    fn scroll_hides_the_preedit_until_the_next_ask() {
        let mut preedit = Preedit::default();
        let asked = preedit.marked(false, Some("ㅇ")).unwrap();
        preedit.answered(asked, Some(LINE));
        assert!(preedit.hide());
        assert_eq!(preedit.shown(Some("ㅇ"), false), None);
        // An answer the scroll overtook names the caret from before it.
        assert!(!preedit.answered(asked, Some(LINE)));
    }

    #[test]
    fn hiding_an_overlay_that_is_not_there_reports_no_change() {
        let mut preedit = Preedit::default();
        assert!(!preedit.hide());
    }

    #[test]
    fn same_answer_does_not_redraw() {
        let mut preedit = Preedit::default();
        let asked = preedit.marked(false, Some("ㅇ")).unwrap();
        assert!(preedit.answered(asked, Some(LINE)));
        assert!(!preedit.answered(asked, Some(LINE)));
    }

    #[test]
    fn overlay_follows_the_page_zoom() {
        assert_eq!(place(LINE, 1.0, PAGE), Some((120.0, 48.0)));
        assert_eq!(place(LINE, 1.5, PAGE), Some((180.0, 72.0)));
    }

    #[test]
    fn overlay_outside_the_page_is_not_drawn() {
        let off_left = Caret { left: -4.0, ..LINE };
        let off_bottom = Caret { top: 600.0, ..LINE };
        assert_eq!(place(off_left, 1.0, PAGE), None);
        assert_eq!(place(off_bottom, 1.0, PAGE), None);
        // Zoomed in, the caret is further down the page than its lines say.
        assert_eq!(place(Caret { top: 450.0, ..LINE }, 1.5, PAGE), None);
    }

    /// A page-sized box with the overlay for a preedit at `caret` laid out over it.
    struct Scene {
        caret: Caret,
        page: Bounds<Pixels>,
        mobile: bool,
        zoom: f32,
    }

    impl Render for Scene {
        fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
            let overlay = preedit_box(
                "입",
                self.caret,
                self.page,
                self.mobile,
                self.zoom,
                &Theme::light(),
            )
            .map(|overlay| {
                overlay
                    .debug_selector(|| "preedit".into())
                    .into_any_element()
            });
            div()
                .flex()
                .flex_col()
                .size_full()
                .pl(self.page.origin.x)
                .pt(self.page.origin.y)
                .child(
                    div()
                        .relative()
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .children(overlay),
                )
        }
    }

    /// The bounds the overlay was laid out at.
    fn overlay_bounds(
        cx: &mut TestAppContext,
        caret: Caret,
        page: Bounds<Pixels>,
        mobile: bool,
        zoom: f32,
    ) -> Option<Bounds<Pixels>> {
        let (_, cx) = cx.add_window_view(move |_, _| Scene {
            caret,
            page,
            mobile,
            zoom,
        });
        cx.run_until_parked();
        cx.debug_bounds("preedit")
    }

    #[gpui::test]
    fn overlay_is_laid_out_on_the_caret_line(cx: &mut TestAppContext) {
        let page = Bounds::new(point(px(0.0), px(64.0)), size(px(800.0), px(600.0)));
        let bounds = overlay_bounds(cx, LINE, page, false, 1.0).expect("the overlay is laid out");
        assert_eq!(bounds.origin, point(px(120.0), px(112.0)));
        // The box is the line the caret is on: the text is not squeezed into its size.
        assert_eq!(bounds.size.height, px(28.0));
    }

    #[gpui::test]
    fn overlay_counts_the_toolbar_and_mobile_column_once_at_page_zoom(cx: &mut TestAppContext) {
        // The phone's column starts 200 px into the box underneath a 64 px toolbar.
        let page = Bounds::new(point(px(30.0), px(64.0)), size(px(790.0), px(600.0)));
        let bounds = overlay_bounds(cx, LINE, page, true, 1.5).expect("the overlay is laid out");
        assert_eq!(bounds.origin, point(px(410.0), px(136.0)));
        assert_eq!(bounds.size.height, px(42.0));
    }

    #[gpui::test]
    fn overlay_on_a_line_outside_the_page_is_not_laid_out(cx: &mut TestAppContext) {
        let page = Bounds::new(point(px(0.0), px(0.0)), size(px(800.0), px(600.0)));
        assert_eq!(
            overlay_bounds(cx, Caret { top: 600.0, ..LINE }, page, false, 1.0),
            None
        );
    }

    #[gpui::test]
    fn overlay_at_the_zoomed_mobile_edge_is_not_laid_out(cx: &mut TestAppContext) {
        let page = Bounds::new(point(px(0.0), px(64.0)), size(px(790.0), px(600.0)));
        let off_right = Caret {
            left: 260.0,
            ..LINE
        };
        assert_eq!(overlay_bounds(cx, off_right, page, true, 1.5), None);
    }
}
