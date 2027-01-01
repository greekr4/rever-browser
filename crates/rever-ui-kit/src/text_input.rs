//! A single-line text field with selection, clipboard and IME support.
//!
//! Adapted from GPUI's own `examples/input.rs` (Zed Industries, Apache-2.0): GPUI ships
//! no text field widget. Changes: a constructor, `text`/`set_text`, an Enter action that
//! emits [`Submitted`], key bindings scoped to the field, and no built-in box styling
//! (the parent draws the box).

use std::ops::Range;

use gpui::{
    App, Bounds, ClipboardItem, Context, CursorStyle, ElementId, ElementInputHandler, Entity,
    EntityInputHandler, EventEmitter, FocusHandle, Focusable, GlobalElementId, KeyBinding,
    LayoutId, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, PaintQuad, Pixels, Point,
    ShapedLine, SharedString, Style, TextRun, UTF16Selection, UnderlineStyle, Window, actions, div,
    fill, point, prelude::*, px, relative, rgba, size,
};
use unicode_segmentation::*;

use crate::platform::binding;

actions!(
    text_input,
    [
        Backspace,
        Delete,
        Left,
        Right,
        SelectLeft,
        SelectRight,
        SelectAll,
        Home,
        End,
        ShowCharacterPalette,
        Paste,
        Cut,
        Copy,
        Submit,
    ]
);

/// Sent when Enter is pressed, with the current text.
pub struct Submitted(pub String);

impl EventEmitter<Submitted> for TextInput {}

/// A user edit, including paste or IME composition. `set_text` does not emit this.
pub struct Edited;

impl EventEmitter<Edited> for TextInput {}

/// The user put the caret or a selection somewhere: a click, a drag, an arrow key,
/// Cmd+A. `set_text` and `select_text` do not emit this.
pub struct CaretMoved;

impl EventEmitter<CaretMoved> for TextInput {}

pub struct TextInput {
    focus_handle: FocusHandle,
    content: SharedString,
    placeholder: SharedString,
    selected_range: Range<usize>,
    selection_reversed: bool,
    marked_range: Option<Range<usize>>,
    last_layout: Option<ShapedLine>,
    last_bounds: Option<Bounds<Pixels>>,
    is_selecting: bool,
    ellipsis: bool,
    scroll_x: Pixels,
}

impl TextInput {
    pub fn new(placeholder: impl Into<SharedString>, cx: &mut Context<Self>) -> Self {
        Self {
            focus_handle: cx.focus_handle(),
            content: "".into(),
            placeholder: placeholder.into(),
            selected_range: 0..0,
            selection_reversed: false,
            marked_range: None,
            last_layout: None,
            last_bounds: None,
            is_selecting: false,
            ellipsis: false,
            scroll_x: px(0.),
        }
    }

    /// Shorten only the unfocused preview. While editing, follow the caret.
    pub fn ellipsis(mut self) -> Self {
        self.ellipsis = true;
        self
    }

    pub fn text(&self) -> &str {
        &self.content
    }

    /// What the empty field shows.
    pub fn set_placeholder(&mut self, text: impl Into<SharedString>, cx: &mut Context<Self>) {
        self.placeholder = text.into();
        cx.notify();
    }

    /// Replace the text and put the cursor at the end.
    pub fn set_text(&mut self, text: impl Into<SharedString>, cx: &mut Context<Self>) {
        self.content = text.into();
        self.selected_range = self.content.len()..self.content.len();
        self.marked_range = None;
        cx.notify();
    }

    /// Select the whole text, so that what is typed next replaces it.
    pub fn select_text(&mut self, cx: &mut Context<Self>) {
        self.selected_range = 0..self.content.len();
        self.selection_reversed = false;
        cx.notify();
    }

    fn submit(&mut self, _: &Submit, _: &mut Window, cx: &mut Context<Self>) {
        cx.emit(Submitted(self.content.to_string()));
    }

    fn left(&mut self, _: &Left, _: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.previous_boundary(self.cursor_offset()), cx);
        } else {
            self.move_to(self.selected_range.start, cx)
        }
    }

    fn right(&mut self, _: &Right, _: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.next_boundary(self.selected_range.end), cx);
        } else {
            self.move_to(self.selected_range.end, cx)
        }
    }

    fn select_left(&mut self, _: &SelectLeft, _: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.previous_boundary(self.cursor_offset()), cx);
    }

    fn select_right(&mut self, _: &SelectRight, _: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.next_boundary(self.cursor_offset()), cx);
    }

    fn select_all(&mut self, _: &SelectAll, _: &mut Window, cx: &mut Context<Self>) {
        self.move_to(0, cx);
        self.select_to(self.content.len(), cx)
    }

    fn home(&mut self, _: &Home, _: &mut Window, cx: &mut Context<Self>) {
        self.move_to(0, cx);
    }

    fn end(&mut self, _: &End, _: &mut Window, cx: &mut Context<Self>) {
        self.move_to(self.content.len(), cx);
    }

    fn backspace(&mut self, _: &Backspace, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.select_to(self.previous_boundary(self.cursor_offset()), cx)
        }
        self.replace_text_in_range(None, "", window, cx)
    }

    fn delete(&mut self, _: &Delete, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.select_to(self.next_boundary(self.cursor_offset()), cx)
        }
        self.replace_text_in_range(None, "", window, cx)
    }

    fn on_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.is_selecting = true;

        if event.modifiers.shift {
            self.select_to(self.index_for_mouse_position(event.position), cx);
        } else {
            self.move_to(self.index_for_mouse_position(event.position), cx)
        }
    }

    fn on_mouse_up(&mut self, _: &MouseUpEvent, _window: &mut Window, _: &mut Context<Self>) {
        self.is_selecting = false;
    }

    fn on_mouse_move(&mut self, event: &MouseMoveEvent, _: &mut Window, cx: &mut Context<Self>) {
        if self.is_selecting {
            self.select_to(self.index_for_mouse_position(event.position), cx);
        }
    }

    fn show_character_palette(
        &mut self,
        _: &ShowCharacterPalette,
        window: &mut Window,
        _: &mut Context<Self>,
    ) {
        window.show_character_palette();
    }

    fn paste(&mut self, _: &Paste, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            self.replace_text_in_range(None, &text.replace("\n", " "), window, cx);
        }
    }

    fn copy(&mut self, _: &Copy, _: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selected_range.clone()].to_string(),
            ));
        }
    }
    fn cut(&mut self, _: &Cut, window: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selected_range.clone()].to_string(),
            ));
            self.replace_text_in_range(None, "", window, cx)
        }
    }

    fn move_to(&mut self, offset: usize, cx: &mut Context<Self>) {
        self.selected_range = offset..offset;
        cx.emit(CaretMoved);
        cx.notify()
    }

    fn cursor_offset(&self) -> usize {
        if self.selection_reversed {
            self.selected_range.start
        } else {
            self.selected_range.end
        }
    }

    fn index_for_mouse_position(&self, position: Point<Pixels>) -> usize {
        if self.content.is_empty() {
            return 0;
        }

        let (Some(bounds), Some(line)) = (self.last_bounds.as_ref(), self.last_layout.as_ref())
        else {
            return 0;
        };
        if position.y < bounds.top() {
            return 0;
        }
        if position.y > bounds.bottom() {
            return self.content.len();
        }
        line.closest_index_for_x(position.x - bounds.left() + self.scroll_x)
    }

    fn select_to(&mut self, offset: usize, cx: &mut Context<Self>) {
        if self.selection_reversed {
            self.selected_range.start = offset
        } else {
            self.selected_range.end = offset
        };
        if self.selected_range.end < self.selected_range.start {
            self.selection_reversed = !self.selection_reversed;
            self.selected_range = self.selected_range.end..self.selected_range.start;
        }
        cx.emit(CaretMoved);
        cx.notify()
    }

    fn offset_from_utf16(&self, offset: usize) -> usize {
        let mut utf8_offset = 0;
        let mut utf16_count = 0;

        for ch in self.content.chars() {
            if utf16_count >= offset {
                break;
            }
            utf16_count += ch.len_utf16();
            utf8_offset += ch.len_utf8();
        }

        utf8_offset
    }

    fn offset_to_utf16(&self, offset: usize) -> usize {
        let mut utf16_offset = 0;
        let mut utf8_count = 0;

        for ch in self.content.chars() {
            if utf8_count >= offset {
                break;
            }
            utf8_count += ch.len_utf8();
            utf16_offset += ch.len_utf16();
        }

        utf16_offset
    }

    fn range_to_utf16(&self, range: &Range<usize>) -> Range<usize> {
        self.offset_to_utf16(range.start)..self.offset_to_utf16(range.end)
    }

    fn range_from_utf16(&self, range_utf16: &Range<usize>) -> Range<usize> {
        self.offset_from_utf16(range_utf16.start)..self.offset_from_utf16(range_utf16.end)
    }

    fn previous_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .rev()
            .find_map(|(idx, _)| (idx < offset).then_some(idx))
            .unwrap_or(0)
    }

    fn next_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .find_map(|(idx, _)| (idx > offset).then_some(idx))
            .unwrap_or(self.content.len())
    }
}

impl EntityInputHandler for TextInput {
    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        actual_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        let range = self.range_from_utf16(&range_utf16);
        actual_range.replace(self.range_to_utf16(&range));
        Some(self.content[range].to_string())
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        Some(UTF16Selection {
            range: self.range_to_utf16(&self.selected_range),
            reversed: self.selection_reversed,
        })
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Range<usize>> {
        self.marked_range
            .as_ref()
            .map(|range| self.range_to_utf16(range))
    }

    fn unmark_text(&mut self, _window: &mut Window, _cx: &mut Context<Self>) {
        self.marked_range = None;
    }

    fn replace_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());
        // A stale range must never reach the slicing below: that is a crash.
        let range = clamp_range(&self.content, range);

        self.content =
            (self.content[0..range.start].to_owned() + new_text + &self.content[range.end..])
                .into();
        self.selected_range = range.start + new_text.len()..range.start + new_text.len();
        self.marked_range.take();
        cx.emit(Edited);
        cx.notify();
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        new_selected_range_utf16: Option<Range<usize>>,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());
        // A stale range must never reach the slicing below: that is a crash.
        let range = clamp_range(&self.content, range);

        self.content =
            (self.content[0..range.start].to_owned() + new_text + &self.content[range.end..])
                .into();
        if !new_text.is_empty() {
            self.marked_range = Some(range.start..range.start + new_text.len());
        } else {
            self.marked_range = None;
        }
        self.selected_range = marked_selection(range.start, new_text, new_selected_range_utf16);
        cx.emit(Edited);
        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let last_layout = self.last_layout.as_ref()?;
        let range = self.range_from_utf16(&range_utf16);
        let left = bounds.left() - self.scroll_x;
        Some(Bounds::from_corners(
            point(left + last_layout.x_for_index(range.start), bounds.top()),
            point(left + last_layout.x_for_index(range.end), bounds.bottom()),
        ))
    }

    fn character_index_for_point(
        &mut self,
        point: gpui::Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        let line_point = self.last_bounds?.localize(&point)?;
        let last_layout = self.last_layout.as_ref()?;

        // An empty field is laid out as its placeholder (and a masked one as dots):
        // the input method asks this while composing, and there is nothing of the
        // content to point at, so the answer is its start instead of a panic.
        if last_layout.text != self.content {
            return Some(0);
        }
        let x = if self.ellipsis {
            line_point.x + self.scroll_x
        } else {
            point.x - line_point.x
        };
        let utf8_index = last_layout.index_for_x(x)?;
        Some(self.offset_to_utf16(utf8_index))
    }
}

struct TextElement {
    input: Entity<TextInput>,
}

struct PrepaintState {
    line: Option<ShapedLine>,
    preview: Option<ShapedLine>,
    scroll_x: Pixels,
    cursor: Option<PaintQuad>,
    selection: Option<PaintQuad>,
}

impl Element for TextElement {
    type RequestLayoutState = ();
    type PrepaintState = PrepaintState;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = Style::default();
        style.size.width = relative(1.).into();
        style.size.height = window.line_height().into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        let input = self.input.read(cx);
        let content = input.content.clone();
        let selected_range = input.selected_range.clone();
        let cursor = input.cursor_offset();
        let style = window.text_style();

        let (display_text, text_color) = if content.is_empty() {
            // A dimmed version of the text color, so it reads on light and dark backgrounds.
            (input.placeholder.clone(), style.color.opacity(0.45))
        } else {
            (content, style.color)
        };

        let run = TextRun {
            len: display_text.len(),
            font: style.font(),
            color: text_color,
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        let runs = if let Some(marked_range) = input.marked_range.as_ref() {
            vec![
                TextRun {
                    len: marked_range.start,
                    ..run.clone()
                },
                TextRun {
                    len: marked_range.end - marked_range.start,
                    underline: Some(UnderlineStyle {
                        color: Some(run.color),
                        thickness: px(1.0),
                        wavy: false,
                    }),
                    ..run.clone()
                },
                TextRun {
                    len: display_text.len() - marked_range.end,
                    ..run
                },
            ]
            .into_iter()
            .filter(|run| run.len > 0)
            .collect()
        } else {
            vec![run]
        };

        let font_size = style.font_size.to_pixels(window.rem_size());
        let line = window
            .text_system()
            .shape_line(display_text, font_size, &runs, None);

        let cursor_pos = line.x_for_index(cursor);
        let mut preview = None;
        let mut scroll_x = px(0.);
        if input.ellipsis {
            let width = bounds.size.width;
            if input.focus_handle.is_focused(window) && !input.content.is_empty() {
                scroll_x = input
                    .scroll_x
                    .min(cursor_pos)
                    .max(cursor_pos + px(2.) - width)
                    .min((line.width + px(2.) - width).max(px(0.)));
            } else if line.width > width {
                let system = window.text_system();
                let (text, runs) = system.line_wrapper(style.font(), font_size).truncate_line(
                    line.text.clone(),
                    width,
                    "…",
                    &runs,
                    gpui::TruncateFrom::End,
                );
                preview = Some(system.shape_line(text, font_size, &runs, None));
            }
        }
        let left = bounds.left() - scroll_x;
        let (selection, cursor) = if selected_range.is_empty() {
            (
                None,
                Some(fill(
                    Bounds::new(
                        point(left + cursor_pos, bounds.top()),
                        size(px(2.), bounds.bottom() - bounds.top()),
                    ),
                    gpui::blue(),
                )),
            )
        } else {
            (
                Some(fill(
                    Bounds::from_corners(
                        point(left + line.x_for_index(selected_range.start), bounds.top()),
                        point(left + line.x_for_index(selected_range.end), bounds.bottom()),
                    ),
                    rgba(0x3311ff30),
                )),
                None,
            )
        };
        PrepaintState {
            line: Some(line),
            preview,
            scroll_x,
            cursor,
            selection,
        }
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let focus_handle = self.input.read(cx).focus_handle.clone();
        window.handle_input(
            &focus_handle,
            ElementInputHandler::new(bounds, self.input.clone()),
            cx,
        );
        if prepaint.preview.is_none()
            && let Some(selection) = prepaint.selection.take()
        {
            window.paint_quad(selection)
        }
        let line = prepaint.line.take().unwrap();
        prepaint
            .preview
            .as_ref()
            .unwrap_or(&line)
            .paint(
                point(bounds.left() - prepaint.scroll_x, bounds.top()),
                window.line_height(),
                gpui::TextAlign::Left,
                None,
                window,
                cx,
            )
            .unwrap();

        if focus_handle.is_focused(window)
            && let Some(cursor) = prepaint.cursor.take()
        {
            window.paint_quad(cursor);
        }

        self.input.update(cx, |input, _cx| {
            input.last_layout = Some(line);
            input.last_bounds = Some(bounds);
            input.scroll_x = prepaint.scroll_x;
        });
    }
}

impl Render for TextInput {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .when(self.ellipsis, |field| field.overflow_hidden())
            .key_context("TextInput")
            .track_focus(&self.focus_handle(cx))
            .cursor(CursorStyle::IBeam)
            .on_action(cx.listener(Self::backspace))
            .on_action(cx.listener(Self::delete))
            .on_action(cx.listener(Self::left))
            .on_action(cx.listener(Self::right))
            .on_action(cx.listener(Self::select_left))
            .on_action(cx.listener(Self::select_right))
            .on_action(cx.listener(Self::select_all))
            .on_action(cx.listener(Self::home))
            .on_action(cx.listener(Self::end))
            .on_action(cx.listener(Self::show_character_palette))
            .on_action(cx.listener(Self::paste))
            .on_action(cx.listener(Self::cut))
            .on_action(cx.listener(Self::copy))
            .on_action(cx.listener(Self::submit))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .w_full()
            .line_height(px(20.))
            .child(
                div()
                    .h(px(20.))
                    .w_full()
                    .child(TextElement { input: cx.entity() }),
            )
    }
}

impl Focusable for TextInput {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

/// Clamp a byte range into `text`, on character boundaries.
fn clamp_range(text: &str, range: Range<usize>) -> Range<usize> {
    let floor = |mut index: usize| {
        index = index.min(text.len());
        while !text.is_char_boundary(index) {
            index -= 1;
        }
        index
    };
    let start = floor(range.start);
    start..floor(range.end).max(start)
}

/// Where the selection lands after the IME replaced a range with `new_text`. The IME's
/// offsets are UTF-16 and relative to `new_text`, which starts at byte `start`.
///
/// The GPUI example this file comes from added the replaced range's *end* to the
/// selection's end: deleting a Hangul syllable mid-composition left a selection past
/// the end of the text, and the next keystroke crashed.
fn marked_selection(
    start: usize,
    new_text: &str,
    selected_utf16: Option<Range<usize>>,
) -> Range<usize> {
    let byte_offset = |utf16_offset: usize| {
        let mut utf16_count = 0;
        for (byte, ch) in new_text.char_indices() {
            if utf16_count >= utf16_offset {
                return byte;
            }
            utf16_count += ch.len_utf16();
        }
        new_text.len()
    };
    match selected_utf16 {
        Some(selected) => start + byte_offset(selected.start)..start + byte_offset(selected.end),
        None => start + new_text.len()..start + new_text.len(),
    }
}

/// Editing keys for every [`TextInput`]. Scoped to the field's key context, so they do
/// not take keys away from the page.
pub fn bind_keys(cx: &mut App) {
    let context = Some("TextInput");
    let keys = [
        KeyBinding::new("backspace", Backspace, context),
        KeyBinding::new("delete", Delete, context),
        KeyBinding::new("left", Left, context),
        KeyBinding::new("right", Right, context),
        KeyBinding::new("shift-left", SelectLeft, context),
        KeyBinding::new("shift-right", SelectRight, context),
        binding("secondary-a", SelectAll, context, cx),
        binding("secondary-v", Paste, context, cx),
        binding("secondary-c", Copy, context, cx),
        binding("secondary-x", Cut, context, cx),
        KeyBinding::new("home", Home, context),
        KeyBinding::new("end", End, context),
        KeyBinding::new("enter", Submit, context),
    ];
    cx.bind_keys(keys);
    // Windows opens its own with Win and the full stop.
    if cx.platform_info().is_mac() {
        cx.bind_keys([KeyBinding::new(
            "ctrl-cmd-space",
            ShowCharacterPalette,
            context,
        )]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui::{OperatingSystem, PlatformInfo, PlatformTarget};

    /// The keys of the field on the system `os`, each with what it does.
    fn bound(os: OperatingSystem, cx: &mut gpui::TestAppContext) -> Vec<String> {
        cx.set_platform_info(PlatformInfo {
            os,
            target: PlatformTarget::Native,
        });
        let mut bound: Vec<_> = cx.update(|cx| {
            bind_keys(cx);
            let keymap = cx.key_bindings();
            let keymap = keymap.borrow();
            let said = keymap.bindings().map(|binding| {
                assert_eq!(binding.predicate().unwrap().to_string(), "TextInput");
                let action = binding.action().name().rsplit("::").next().unwrap();
                let key = binding.keystrokes()[0].inner();
                format!("{} {action}", key.unparse(OperatingSystem::Mac))
            });
            said.collect()
        });
        bound.sort();
        bound
    }

    #[gpui::test]
    fn macos_has_the_keys_it_had_before_windows_got_its_own(cx: &mut gpui::TestAppContext) {
        let macos = [
            "backspace Backspace",
            "cmd-a SelectAll",
            "cmd-c Copy",
            "cmd-v Paste",
            "cmd-x Cut",
            "ctrl-cmd-space ShowCharacterPalette",
            "delete Delete",
            "end End",
            "enter Submit",
            "home Home",
            "left Left",
            "right Right",
            "shift-left SelectLeft",
            "shift-right SelectRight",
        ];
        assert_eq!(bound(OperatingSystem::Mac, cx), macos);
    }

    #[gpui::test]
    fn windows_has_ctrl_for_cmd_and_its_own_character_palette(cx: &mut gpui::TestAppContext) {
        let windows = [
            "backspace Backspace",
            "ctrl-a SelectAll",
            "ctrl-c Copy",
            "ctrl-v Paste",
            "ctrl-x Cut",
            "delete Delete",
            "end End",
            "enter Submit",
            "home Home",
            "left Left",
            "right Right",
            "shift-left SelectLeft",
            "shift-right SelectRight",
        ];
        assert_eq!(bound(OperatingSystem::Windows, cx), windows);
    }

    #[gpui::test]
    fn scan_target_keeps_the_full_line_for_editing_and_copying(cx: &mut gpui::TestAppContext) {
        cx.update(bind_keys);
        let (field, cx) = cx.add_window_view(|_, cx| TextInput::new("", cx).ellipsis());
        let url = format!("file:///tmp/{}.html", "report".repeat(100));
        field.update(cx, |input, cx| input.set_text(url.clone(), cx));
        cx.run_until_parked();
        field.read_with(cx, |input, _| {
            assert_eq!(input.last_layout.as_ref().unwrap().text.as_ref(), url);
            assert_eq!(input.scroll_x, px(0.));
        });
        field.update_in(cx, |input, window, cx| {
            window.focus(&input.focus_handle, cx)
        });
        cx.simulate_keystrokes("end");
        assert!(field.read_with(cx, |input, _| input.scroll_x > px(0.)));
        cx.simulate_keystrokes("secondary-a secondary-c");
        assert_eq!(
            cx.read_from_clipboard().and_then(|item| item.text()),
            Some(url)
        );
        cx.simulate_input("new");
        assert!(field.read_with(cx, |input, _| input.text() == "new"));
    }

    /// The address bar takes a page's address only while the user has changed nothing.
    #[gpui::test]
    fn only_a_change_by_the_user_counts_as_an_edit(cx: &mut gpui::TestAppContext) {
        cx.update(bind_keys);
        let (field, cx) = cx.add_window_view(|_, cx| TextInput::new("", cx));
        let edits = std::rc::Rc::new(std::cell::Cell::new(0));
        let moves = std::rc::Rc::new(std::cell::Cell::new(0));
        let (seen, moved) = (edits.clone(), moves.clone());
        cx.update(|_, cx| {
            cx.subscribe(&field, move |_, _: &Edited, _| seen.set(seen.get() + 1))
                .detach();
            cx.subscribe(&field, move |_, _: &CaretMoved, _| {
                moved.set(moved.get() + 1)
            })
            .detach();
        });
        field.update_in(cx, |input, window, cx| {
            window.focus(&input.focus_handle, cx);
            input.set_text("https://a.test/", cx);
            input.select_text(cx);
        });
        cx.simulate_keystrokes("secondary-c enter");
        // What the app does and what moves nothing is no touch by the user.
        assert_eq!(moves.get(), 0);
        cx.simulate_keystrokes("secondary-a secondary-c left enter");
        assert!(moves.get() > 0);
        assert_eq!(edits.get(), 0);
        cx.simulate_input("x");
        assert_eq!(edits.get(), 1);
        cx.simulate_keystrokes("backspace");
        assert_eq!(edits.get(), 2);
        cx.simulate_keystrokes("secondary-v");
        assert_eq!(edits.get(), 3);
    }

    #[test]
    fn deleting_composing_hangul_keeps_selection_within_text() {
        // "ㅎ"(3바이트)을 조합하다 지우면 IME가 빈 문자열과 선택 0..0을 보낸다.
        assert_eq!(marked_selection(0, "", Some(0..0)), 0..0);
        // 조합 글자가 바뀔 때: "하" 뒤에 커서(UTF-16 1) → 바이트 3.
        assert_eq!(marked_selection(0, "하", Some(1..1)), 3..3);
        // 앞에 이미 글자가 있을 때는 그 뒤부터 센다.
        assert_eq!(marked_selection(6, "한", Some(1..1)), 9..9);
        assert_eq!(marked_selection(6, "한", None), 9..9);
    }

    #[test]
    fn stale_range_is_clamped_to_char_boundaries() {
        assert_eq!(clamp_range("", 0..3), 0..0);
        assert_eq!(clamp_range("한", 3..6), 3..3);
        // 글자 중간(바이트 1)은 앞 경계로 내린다.
        assert_eq!(clamp_range("한글", 1..4), 0..3);
        assert_eq!(clamp_range("abc", 1..2), 1..2);
    }
}
