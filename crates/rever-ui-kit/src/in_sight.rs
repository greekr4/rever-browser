//! A row of a long column that is built only while it is in sight. The column stays a plain
//! scrolled `div`: a row out of sight keeps its place in it, as high as it was drawn last.

use gpui::{
    AnyElement, App, AvailableSpace, Bounds, Element, ElementId, GlobalElementId,
    InspectorElementId, LayoutId, Pixels, Style, Window, px, relative, size,
};

type Build = Box<dyn FnOnce(&mut Window, &mut App) -> AnyElement>;

/// The row that `build` makes. It is measured once for each `content`, which is all that its
/// height depends on: how long its text is and how wide the column.
pub fn in_sight<K: PartialEq + 'static>(
    id: impl Into<ElementId>,
    content: K,
    build: impl FnOnce(&mut Window, &mut App) -> AnyElement + 'static,
) -> InSight<K> {
    InSight {
        id: id.into(),
        content: Some(content),
        build: Some(Box::new(build)),
        always: false,
    }
}

pub struct InSight<K> {
    id: ElementId,
    content: Option<K>,
    build: Option<Build>,
    always: bool,
}

impl<K> InSight<K> {
    /// Build it out of sight too: it has the keyboard, and the keys go through it.
    pub fn always(mut self, always: bool) -> Self {
        self.always = always;
        self
    }

    fn row(&mut self, window: &mut Window, cx: &mut App) -> Option<AnyElement> {
        Some(self.build.take()?(window, cx))
    }
}

/// What a row was measured for, and its height.
type Measured<K> = Option<(K, Pixels)>;

impl<K: PartialEq + 'static> InSight<K> {
    fn measured(&mut self, id: &GlobalElementId, height: Pixels, window: &mut Window) {
        let measured = self.content.take().map(|content| (content, height));
        window.with_element_state(id, |old: Option<Measured<K>>, _| {
            ((), measured.or(old.flatten()))
        });
    }
}

impl<K: PartialEq + 'static> Element for InSight<K> {
    /// The row, when it was built to be measured.
    type RequestLayoutState = Option<AnyElement>;
    type PrepaintState = Option<AnyElement>;

    fn id(&self) -> Option<ElementId> {
        Some(self.id.clone())
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        id: Option<&GlobalElementId>,
        _: Option<&InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Option<AnyElement>) {
        let height = id.and_then(|id| {
            window.with_element_state(id, |measured: Option<Measured<K>>, _| {
                let measured = measured.flatten();
                let of_this = measured
                    .as_ref()
                    .filter(|(content, _)| Some(content) == self.content.as_ref());
                (of_this.map(|(_, height)| *height), measured)
            })
        });
        let row = match height {
            Some(_) => None,
            None => self.row(window, cx),
        };
        match row {
            Some(mut row) => (row.request_layout(window, cx), Some(row)),
            None => {
                let mut style = Style {
                    flex_shrink: 0.0,
                    ..Style::default()
                };
                style.size.width = relative(1.0).into();
                style.size.height = height.unwrap_or_default().into();
                (window.request_layout(style, None, cx), None)
            }
        }
    }

    fn prepaint(
        &mut self,
        id: Option<&GlobalElementId>,
        _: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        row: &mut Option<AnyElement>,
        window: &mut Window,
        cx: &mut App,
    ) -> Option<AnyElement> {
        if let Some(mut row) = row.take() {
            row.prepaint(window, cx);
            if let Some(id) = id {
                self.measured(id, bounds.size.height, window);
            }
            return Some(row);
        }
        if !self.always && !bounds.intersects(&window.content_mask().bounds) {
            return None;
        }
        let mut row = self.row(window, cx)?;
        let room = size(
            AvailableSpace::Definite(bounds.size.width),
            AvailableSpace::MinContent,
        );
        let height = row.layout_as_root(room, window, cx).height;
        row.prepaint_at(bounds.origin, window, cx);
        // Something else than `content` made it another height: the next frame has it.
        if (height - bounds.size.height).abs() > px(1.0)
            && let Some(id) = id
        {
            self.measured(id, height, window);
            window.request_animation_frame();
        }
        Some(row)
    }

    fn paint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&InspectorElementId>,
        _: Bounds<Pixels>,
        _: &mut Option<AnyElement>,
        row: &mut Option<AnyElement>,
        window: &mut Window,
        cx: &mut App,
    ) {
        if let Some(row) = row {
            row.paint(window, cx);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use gpui::{
        Context, Render, ScrollHandle, TestAppContext, VisualTestContext, div, point, prelude::*,
    };

    use super::*;

    /// A column 300 high of rows with 10 between them. The height of each is its number of
    /// lines, 20 for each.
    struct Column {
        lines: Vec<usize>,
        /// Lines a row has that nobody told the column of.
        more: Rc<RefCell<usize>>,
        scroll: ScrollHandle,
        built: Rc<RefCell<Vec<usize>>>,
        always: Option<usize>,
    }

    impl Render for Column {
        fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
            let rows = self.lines.iter().enumerate().map(|(index, &lines)| {
                let (built, more) = (self.built.clone(), self.more.clone());
                in_sight(("row", index), lines, move |_, _| {
                    built.borrow_mut().push(index);
                    let lines = lines + *more.borrow();
                    let selector = move || format!("row-{index}");
                    div()
                        .w_full()
                        .flex_none()
                        .debug_selector(selector)
                        .h(px(20.0 * lines as f32))
                        .into_any_element()
                })
                .always(self.always == Some(index))
            });
            let column = div()
                .id("column")
                .track_scroll(&self.scroll)
                .w(px(200.0))
                .h(px(300.0));
            column
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap(px(10.0))
                .children(rows)
        }
    }

    fn column(
        rows: usize,
        cx: &mut TestAppContext,
    ) -> (gpui::Entity<Column>, &mut VisualTestContext) {
        let (column, cx) = cx.add_window_view(|_, _| Column {
            lines: vec![2; rows],
            more: Rc::default(),
            scroll: ScrollHandle::new(),
            built: Rc::default(),
            always: None,
        });
        cx.run_until_parked();
        (column, cx)
    }

    /// The rows built in the next frame, after `change`.
    fn next(
        column: &gpui::Entity<Column>,
        cx: &mut VisualTestContext,
        change: impl FnOnce(&mut Column),
    ) -> Vec<usize> {
        column.update(cx, |column, cx| {
            column.built.borrow_mut().clear();
            change(column);
            cx.notify();
        });
        cx.run_until_parked();
        column.read_with(cx, |column, _| column.built.take())
    }

    #[gpui::test]
    fn only_the_rows_in_sight_are_built_once_all_were_measured(cx: &mut TestAppContext) {
        let (column, cx) = column(100, cx);
        let first = column.read_with(cx, |column, _| column.built.take());
        assert_eq!(first.len(), 100);
        let scroll = column.read_with(cx, |column, _| column.scroll.clone());
        // 100 rows of 40 and 99 gaps of 10, less the 300 of the column.
        assert_eq!(scroll.max_offset().y, px(4_690.0));

        let built: usize = (0..100).map(|_| next(&column, cx, |_| {}).len()).sum();
        assert_eq!(built, 600);
        assert_eq!(scroll.max_offset().y, px(4_690.0));

        // In the very frame that scrolls, also where the end is asked for.
        let seen = next(&column, cx, |column| {
            column.scroll.set_offset(point(px(0.0), px(-1_000.0)));
        });
        assert_eq!(seen, [20, 21, 22, 23, 24, 25]);
        assert_eq!(cx.debug_bounds("row-20").unwrap().top(), px(0.0));
        let seen = next(&column, cx, |column| column.scroll.scroll_to_bottom());
        assert_eq!(seen, [94, 95, 96, 97, 98, 99]);
        assert_eq!(cx.debug_bounds("row-99").unwrap().bottom(), px(300.0));
    }

    #[gpui::test]
    fn a_row_is_measured_again_when_its_content_changes(cx: &mut TestAppContext) {
        let (column, cx) = column(100, cx);
        let scroll = column.read_with(cx, |column, _| column.scroll.clone());
        // Out of sight, and a new one at the end.
        let seen = next(&column, cx, |column| {
            column.lines[50] = 5;
            column.lines.push(1);
        });
        assert_eq!(seen, [50, 100, 0, 1, 2, 3, 4, 5]);
        assert_eq!(scroll.max_offset().y, px(4_690.0 + 60.0 + 30.0));
        assert_eq!(next(&column, cx, |_| {}), [0, 1, 2, 3, 4, 5]);
        // The one that has the keyboard is there wherever it is.
        let seen = next(&column, cx, |column| column.always = Some(70));
        assert_eq!(seen, [0, 1, 2, 3, 4, 5, 70]);
    }

    #[gpui::test]
    fn a_row_that_grew_by_itself_has_its_height_in_the_next_frame(cx: &mut TestAppContext) {
        let (column, cx) = column(10, cx);
        let scroll = column.read_with(cx, |column, _| column.scroll.clone());
        let before = scroll.max_offset().y;
        next(&column, cx, |column| *column.more.borrow_mut() = 1);
        assert!(cx.update(|window, cx| window.simulate_next_frame(cx)) > 0);
        cx.run_until_parked();
        // Those in sight grew, and with that the last of them left.
        let grown = scroll.max_offset().y - before;
        assert!(grown >= px(5.0 * 20.0), "{grown:?}");
    }
}
