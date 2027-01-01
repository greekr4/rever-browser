//! The page view: paints the active tab's frame and forwards mouse, wheel and keys to
//! the engine.

use std::str::FromStr;

use euclid::Point2D;
use std::ops::Range;

use gpui::{
    AnyElement, Bounds, ClickEvent, Context, Corners, CursorStyle, ElementInputHandler,
    EntityInputHandler, KeyDownEvent, KeyUpEvent, Keystroke, MouseButton, MouseDownEvent,
    MouseMoveEvent, MouseUpEvent, Pixels, Point, ScrollDelta, ScrollEvent, UTF16Selection, Window,
    canvas, div, prelude::*, px,
};
use rever_core::input::w3c_key_name;
use rever_ui_kit::theme::Theme;
use servo::{
    Code, CompositionEvent, CompositionState, ContextMenuItem, Cursor, ImeEvent, InputEvent, Key,
    KeyState, KeyboardEvent, Location, Modifiers, MouseButtonAction, MouseButtonEvent,
    SelectElementOption, SelectElementOptionOrOptgroup, WebViewPoint, WheelDelta, WheelEvent,
    WheelMode,
};

use crate::app::{Browser, PageFrame, page_area};
use crate::engine::{Engine, TabId};

impl Browser {
    pub(super) fn page(&self, theme: &Theme, cx: &mut Context<Self>) -> AnyElement {
        let frame = self.tabs[self.active].frame.clone();
        let bounds_cell = self.page_bounds.clone();
        // The scale the engine laid out at. Compared against the window's live scale so a
        // move to a screen with a different backing factor re-fits the page (the logical
        // bounds do not change across that move, so a bounds check alone misses it).
        let laid_out_scale = self.engine.scale();
        let this = cx.entity();
        let (input, focus) = (cx.entity(), self.page_focus.clone());
        let mobile = self.mobile;
        let painted = canvas(
            move |bounds, window, _| {
                // The engine is resized after this frame: entities cannot be updated mid-paint.
                if bounds_cell.get() != bounds || window.scale_factor() != laid_out_scale {
                    bounds_cell.set(bounds);
                    window.on_next_frame(move |window, cx| {
                        this.update(cx, |this, cx| this.fit_page(window, cx));
                    });
                }
            },
            move |bounds, _, window, cx| {
                // Composed text (Korean, Japanese, Chinese) reaches the page through this.
                window.handle_input(&focus, ElementInputHandler::new(bounds, input), cx);
                let area = page_area(bounds, mobile);
                match frame {
                    Some(PageFrame::Image(image)) => {
                        let _ = window.paint_image(area, area, Corners::default(), image, 0, false);
                    }
                    #[cfg(target_os = "macos")]
                    Some(PageFrame::Surface(surface)) => window.paint_surface(area, surface),
                    None => {}
                }
            },
        )
        .size_full();

        let page = div()
            .id("page")
            .flex_1()
            .min_h_0()
            .w_full()
            .bg(theme.viewport_bg)
            .track_focus(&self.page_focus)
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            // The wheel button and the right button reach the page too: it answers the
            // right one with its context menu.
            .on_mouse_down(MouseButton::Middle, cx.listener(Self::on_mouse_down))
            .on_mouse_up(MouseButton::Middle, cx.listener(Self::on_mouse_up))
            .on_mouse_down(MouseButton::Right, cx.listener(Self::on_mouse_down))
            .on_mouse_up(MouseButton::Right, cx.listener(Self::on_mouse_up))
            .cursor(cursor_style(self.engine.cursor(self.active_id())))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .on_scroll(cx.listener(Self::on_scroll))
            .on_key_down(cx.listener(|this, event: &KeyDownEvent, _, cx| {
                this.find_escaped = false;
                if cfg!(windows) && left_to_windows(event, &mut this.accent_waits) {
                    return;
                }
                // An input method (Korean, Japanese, Chinese) builds its text from the
                // keys: a key that types is left unhandled, so it reaches the input
                // method, and what that composes comes back through the input handler.
                // Taken here, the page got the layout's Latin letter instead.
                if types_text(&event.keystroke) && input_method_active() {
                    return;
                }
                this.user_touched_page(cx);
                this.on_key(KeyState::Down, &event.keystroke);
                // Handled: otherwise the system types the same character again
                // through the input handler.
                cx.stop_propagation();
            }))
            .on_key_up(cx.listener(|this, event: &KeyUpEvent, _, _| {
                if std::mem::take(&mut this.find_escaped) && event.keystroke.key == "escape" {
                    return;
                }
                // The input handler sent the page both halves of what was typed.
                if types_text(&event.keystroke) && input_method_active() {
                    return;
                }
                this.on_key(KeyState::Up, &event.keystroke)
            }))
            .child(painted);
        // The button pins itself to the bottom-left of this box. While a scan
        // runs, its spaces lead: the bar of them sits over the page.
        div()
            .flex_1()
            .min_h_0()
            .w_full()
            .relative()
            .flex()
            .flex_col()
            .child(page)
            .child(self.find.clone())
            .children(self.select_list(theme, cx))
            .children(self.context_menu_list(theme, cx))
            .children(self.prompt_overlay(theme, cx))
            .children(self.color_overlay(theme, cx))
            .children(self.memory_overlay(theme))
            .children(self.preedit_overlay(theme))
            .children(self.handoff_overlay(cx))
            .into_any_element()
    }

    /// The hand-off pill and the agent's edge glow, drawn by the app over the page so
    /// a page can neither fake them nor press them. None on a tab no agent holds.
    fn handoff_overlay(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let state = self.handoff_pill_state();
        let shown = state.is_some();
        self.pill_tab.set(shown.then(|| self.tabs[self.active].id));
        self.handoff_pill
            .update(cx, |pill, cx| pill.set_state(state, cx));
        shown.then(|| self.handoff_pill.clone().into_any_element())
    }

    /// The development build's memory and frame rate readout, in the page's bottom-left corner. It
    /// takes no clicks: they go through to the page.
    fn memory_overlay(&self, theme: &Theme) -> Option<AnyElement> {
        use crate::memory::megabytes;
        if !self.show_memory {
            return None;
        }
        let now = self.memory.latest()?;
        let line = |label: &'static str, value: String| {
            div()
                .flex()
                .justify_between()
                .gap(px(10.0))
                .child(self.lang.t(label))
                .child(value)
        };
        let graph =
            div()
                .h(px(22.0))
                .flex()
                .items_end()
                .children(self.memory.bars().into_iter().map(|share| {
                    div()
                        .w(px(1.0))
                        .h(px((share * 22.0).max(1.0)))
                        .bg(theme.accent)
                }));
        Some(
            div()
                .absolute()
                .left(px(10.0))
                .bottom(px(10.0))
                .w(px(132.0))
                .p(px(6.0))
                .flex()
                .flex_col()
                .gap(px(2.0))
                .rounded(px(6.0))
                .bg(theme.bg)
                .border_1()
                .border_color(theme.border)
                .opacity(0.9)
                .text_size(px(11.0))
                .text_color(theme.text_dim)
                .child(line("dev.memory", megabytes(now)))
                .child(line("dev.memory.peak", megabytes(self.memory.peak())))
                .child(line("dev.fps", self.fps.to_string()))
                .child(graph)
                .into_any_element(),
        )
    }

    /// The `<input type=color>` overlay: a `#rrggbb` field (Servo gives no native
    /// picker here). Backdrop/Cancel submits the color unchanged, OK/Enter the typed one.
    fn color_overlay(&self, theme: &Theme, cx: &mut Context<Self>) -> Option<AnyElement> {
        let overlay = self.color_picker.as_ref()?;
        let input = overlay.input.clone();
        let button = |label: &'static str, accept: bool, primary: bool, cx: &mut Context<Self>| {
            let (bg, fg) = if primary {
                (theme.accent, theme.bg)
            } else {
                (theme.surface_3, theme.text)
            };
            div()
                .id(label)
                .px(px(12.0))
                .py(px(5.0))
                .rounded(px(6.0))
                .bg(bg)
                .text_color(fg)
                .cursor_pointer()
                .child(label)
                .on_click(
                    cx.listener(move |this, _: &ClickEvent, _, cx| this.submit_color(accept, cx)),
                )
        };
        let modal = div()
            .occlude()
            .min_w(px(260.0))
            .flex()
            .flex_col()
            .gap(px(10.0))
            .p(px(16.0))
            .bg(theme.bg)
            .border_1()
            .border_color(theme.border)
            .rounded(px(8.0))
            .shadow_md()
            .text_size(px(13.0))
            .child(
                div()
                    .text_color(theme.text)
                    .child(self.lang.t("page.pickColor")),
            )
            .child(input)
            .child(
                div()
                    .flex()
                    .justify_end()
                    .gap(px(8.0))
                    .child(button(self.lang.t("common.cancel"), false, false, cx))
                    .child(button(self.lang.t("common.ok"), true, true, cx)),
            );
        let backdrop = div()
            .id("color-backdrop")
            .absolute()
            .size_full()
            .occlude()
            .flex()
            .items_center()
            .justify_center()
            .bg(gpui::hsla(0.0, 0.0, 0.0, 0.3))
            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.submit_color(false, cx)))
            .child(modal);
        Some(backdrop.into_any_element())
    }

    /// The right-click context menu, drawn at the position Servo gave it.
    fn context_menu_list(&self, theme: &Theme, cx: &mut Context<Self>) -> Option<AnyElement> {
        let menu = self.context_menu.as_ref()?;
        let (hover, dim, text) = (theme.chrome_hover, theme.text_dim, theme.text);
        let mut rows = Vec::new();
        for (index, item) in menu.items().iter().enumerate() {
            match item {
                ContextMenuItem::Separator => rows.push(
                    div()
                        .my(px(4.0))
                        .h(px(1.0))
                        .bg(theme.border_2)
                        .into_any_element(),
                ),
                ContextMenuItem::Item {
                    label,
                    action,
                    enabled,
                } => {
                    let action = *action;
                    let enabled = *enabled;
                    rows.push(
                        div()
                            .id(("context-item", index))
                            .px(px(12.0))
                            .py(px(4.0))
                            .text_color(if enabled { text } else { dim })
                            .child(label.clone())
                            .when(enabled, |row| {
                                row.hover(move |style| style.bg(hover))
                                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                        this.choose_context(Some(action), cx)
                                    }))
                            })
                            .into_any_element(),
                    );
                }
            }
        }
        let bounds = self.page_bounds.get();
        let column = page_area(bounds, self.mobile).origin.x - bounds.origin.x;
        let (area, scale) = (menu.position(), self.engine.scale());
        let list = div()
            .id("context-menu")
            .absolute()
            .left(px(area.min.x as f32 / scale) + column)
            .top(px(area.min.y as f32 / scale))
            .min_w(px(160.0))
            .occlude()
            .bg(theme.bg)
            .border_1()
            .border_color(theme.border)
            .rounded(px(6.0))
            .shadow_md()
            .py(px(4.0))
            .text_size(px(13.0))
            .children(rows);
        Some(list.into_any_element())
    }

    /// The text-input overlay of an open `prompt()` (the system dialog can't take
    /// typed input). A click on the backdrop, or Cancel, dismisses it; Enter in
    /// the field (or OK) confirms with the typed text.
    fn prompt_overlay(&self, theme: &Theme, cx: &mut Context<Self>) -> Option<AnyElement> {
        let overlay = self.prompt.as_ref()?;
        let button = |label: &'static str, accept: bool, primary: bool, cx: &mut Context<Self>| {
            let (bg, fg) = if primary {
                (theme.accent, theme.bg)
            } else {
                (theme.surface_3, theme.text)
            };
            div()
                .id(label)
                .px(px(12.0))
                .py(px(5.0))
                .rounded(px(6.0))
                .bg(bg)
                .text_color(fg)
                .cursor_pointer()
                .child(label)
                .on_click(
                    cx.listener(move |this, _: &ClickEvent, _, cx| this.confirm_prompt(accept, cx)),
                )
        };
        let modal = div()
            .occlude()
            .min_w(px(320.0))
            .max_w(px(520.0))
            .flex()
            .flex_col()
            .gap(px(10.0))
            .p(px(16.0))
            .bg(theme.bg)
            .border_1()
            .border_color(theme.border)
            .rounded(px(8.0))
            .shadow_md()
            .text_size(px(13.0))
            .child(div().text_color(theme.text).child(overlay.message.clone()))
            .child(overlay.input.clone())
            .child(
                div()
                    .flex()
                    .justify_end()
                    .gap(px(8.0))
                    .child(button(self.lang.t("common.cancel"), false, false, cx))
                    .child(button(self.lang.t("common.ok"), true, true, cx)),
            );
        let backdrop = div()
            .id("prompt-backdrop")
            .absolute()
            .size_full()
            .occlude()
            .flex()
            .items_center()
            .justify_center()
            .bg(gpui::hsla(0.0, 0.0, 0.0, 0.3))
            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.confirm_prompt(false, cx)))
            .child(modal);
        Some(backdrop.into_any_element())
    }

    /// The option list of the `<select>` the user opened, under the element. For
    /// `<select multiple>` a click toggles and the list stays open (an outside
    /// press submits the set); a single select closes on the first choice.
    fn select_list(&self, theme: &Theme, cx: &mut Context<Self>) -> Option<AnyElement> {
        let select = self.select.as_ref()?;
        let chosen = select.selected_options();
        let (hover, accent, dim, text) =
            (theme.chrome_hover, theme.accent, theme.text_dim, theme.text);
        let row = |option: &SelectElementOption, indent: f32, cx: &mut Context<Self>| {
            let id = option.id;
            let color = match (option.is_disabled, chosen.contains(&id)) {
                (true, _) => dim,
                (false, true) => accent,
                (false, false) => text,
            };
            div()
                .id(("select-option", id))
                .pl(px(10.0 + indent))
                .pr(px(10.0))
                .py(px(4.0))
                .text_color(color)
                .child(option.label.clone())
                .when(!option.is_disabled, |row| {
                    row.hover(move |style| style.bg(hover))
                        .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                            this.choose_option(Some(id), cx)
                        }))
                })
                .into_any_element()
        };
        let mut rows = Vec::new();
        for entry in select.options() {
            match entry {
                SelectElementOptionOrOptgroup::Option(option) => rows.push(row(option, 0.0, cx)),
                SelectElementOptionOrOptgroup::Optgroup { label, options } => {
                    let heading = div().px(px(10.0)).py(px(4.0)).text_color(dim);
                    rows.push(heading.child(label.clone()).into_any_element());
                    rows.extend(options.iter().map(|option| row(option, 12.0, cx)));
                }
            }
        }
        // In mobile mode the page is a column that starts right of the area's edge.
        let bounds = self.page_bounds.get();
        let column = page_area(bounds, self.mobile).origin.x - bounds.origin.x;
        // Servo places the element in device pixels of the page.
        let (area, scale) = (select.position(), self.engine.scale());
        let list = div()
            .id("select-list")
            .absolute()
            .left(px(area.min.x as f32 / scale) + column)
            .top(px(area.max.y as f32 / scale))
            .min_w(px(area.width() as f32 / scale))
            .max_h(px(320.0))
            .overflow_y_scroll()
            .occlude()
            .bg(theme.bg)
            .border_1()
            .border_color(theme.border)
            .rounded(px(6.0))
            .shadow_md()
            .py(px(4.0))
            .text_size(px(13.0))
            .children(rows);
        Some(list.into_any_element())
    }

    /// Where the pointer is on the page, in device pixels. A `Page` point is in CSS
    /// pixels, which Servo scales by the page zoom: with the page zoomed out every
    /// click landed off by the zoom factor. The scale follows the window to whichever
    /// screen it is on ([`Engine::set_scale`]), so a 1x and a 2x screen both hit right.
    fn page_point(&self, position: Point<Pixels>) -> WebViewPoint {
        let origin = page_area(self.page_bounds.get(), self.mobile).origin;
        let (x, y) = device_offset(position, origin, self.engine.scale());
        WebViewPoint::Device(Point2D::new(x, y))
    }

    fn on_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // A press outside an open option list closes it, as a native list does.
        if self.select.is_some() {
            return self.choose_option(None, cx);
        }
        // Same for a context menu (its own items occlude, so this is an outside press).
        if self.context_menu.is_some() {
            return self.choose_context(None, cx);
        }
        window.focus(&self.page_focus, cx);
        self.user_touched_page(cx);
        let point = self.page_point(event.position);
        let tab = self.active_id();
        // Cmd (Ctrl on Windows) and a click on a link opens it in a new tab behind this one,
        // as in Chrome; the page does not get the click.
        if event.button == MouseButton::Left
            && event.modifiers.secondary(cx)
            && let Some(link) = link_to_open(self.engine.hovered_link(tab))
        {
            return self.open_background_tab(link, cx);
        }
        // The wheel button on a link opens it behind this tab on release. The page does
        // not get that click: it would open the link itself, in front.
        if event.button == MouseButton::Middle {
            self.wheel_link = link_to_open(self.engine.hovered_link(tab));
            if self.wheel_link.is_some() {
                return;
            }
        }
        self.engine.input(
            tab,
            InputEvent::MouseMove(servo::MouseMoveEvent::new(point)),
        );
        self.engine.input(
            tab,
            InputEvent::MouseButton(MouseButtonEvent::new(
                MouseButtonAction::Down,
                page_button(event.button),
                point,
            )),
        );
    }

    fn on_mouse_up(&mut self, event: &MouseUpEvent, _: &mut Window, cx: &mut Context<Self>) {
        let tab = self.active_id();
        if event.button == MouseButton::Middle
            && let Some(link) = self.wheel_link.take()
        {
            return self.open_background_tab(link, cx);
        }
        self.engine.input(
            tab,
            InputEvent::MouseButton(MouseButtonEvent::new(
                MouseButtonAction::Up,
                page_button(event.button),
                self.page_point(event.position),
            )),
        );
    }

    fn on_mouse_move(&mut self, event: &MouseMoveEvent, _: &mut Window, _: &mut Context<Self>) {
        let point = self.page_point(event.position);
        self.engine.input(
            self.active_id(),
            InputEvent::MouseMove(servo::MouseMoveEvent::new(point)),
        );
    }

    fn on_scroll(&mut self, event: &ScrollEvent, window: &mut Window, cx: &mut Context<Self>) {
        // Both sides use "positive scrolls up/left"; Servo's pixel deltas are device pixels.
        let scale = f64::from(window.scale_factor());
        let (x, y, mode) = match event.delta {
            ScrollDelta::Pixels(delta) => (
                f64::from(f32::from(delta.x)) * scale,
                f64::from(f32::from(delta.y)) * scale,
                WheelMode::DeltaPixel,
            ),
            ScrollDelta::Lines(delta) => {
                (f64::from(delta.x), f64::from(delta.y), WheelMode::DeltaLine)
            }
        };
        self.engine.input(
            self.active_id(),
            InputEvent::Wheel(WheelEvent::new(
                WheelDelta { x, y, z: 0.0, mode },
                self.page_point(event.position),
                // No held key: macOS has already turned a Shift scroll sideways.
                Modifiers::empty(),
            )),
        );
        // The caret the preedit is drawn at is about to move with the page.
        self.hide_preedit(cx);
        self.wake_after_wheel(cx);
    }

    fn on_key(&mut self, state: KeyState, keystroke: &Keystroke) {
        let Some(key) = page_key(keystroke) else {
            return;
        };
        let mut modifiers = Modifiers::empty();
        modifiers.set(Modifiers::SHIFT, keystroke.modifiers.shift);
        modifiers.set(Modifiers::CONTROL, keystroke.modifiers.control);
        modifiers.set(Modifiers::ALT, keystroke.modifiers.alt);
        modifiers.set(Modifiers::META, keystroke.modifiers.platform);
        self.engine.input(
            self.active_id(),
            InputEvent::Keyboard(KeyboardEvent::new_without_event(
                state,
                key,
                Code::Unidentified,
                Location::Standard,
                modifiers,
                false,
                false,
            )),
        );
    }
}

/// The input method's side of the page. The page owns its text, so nothing can be
/// read back: the handler only reports whether a composition is open and forwards
/// what the input method composes and commits.
impl EntityInputHandler for Browser {
    fn text_for_range(
        &mut self,
        _: Range<usize>,
        _: &mut Option<Range<usize>>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<String> {
        None
    }

    fn selected_text_range(
        &mut self,
        _: bool,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        let end = self.composing.as_deref().map_or(0, utf16_len);
        Some(UTF16Selection {
            range: end..end,
            reversed: false,
        })
    }

    fn marked_text_range(&self, _: &mut Window, _: &mut Context<Self>) -> Option<Range<usize>> {
        self.composing.as_deref().map(|text| 0..utf16_len(text))
    }

    fn unmark_text(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        // The input method gave up the composition: what was composed stays.
        let form = self.engine.ime_is_form_control(self.active_id());
        let steps = plan_unmark(form, &mut self.composing);
        self.hide_preedit(cx);
        run_ime(&self.engine, self.active_id(), steps);
    }

    fn replace_text_in_range(
        &mut self,
        _: Option<Range<usize>>,
        text: &str,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.user_touched_page(cx);
        let form = self.engine.ime_is_form_control(self.active_id());
        let steps = plan_commit(form, &mut self.composing, text);
        self.hide_preedit(cx);
        run_ime(&self.engine, self.active_id(), steps);
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        _: Option<Range<usize>>,
        text: &str,
        _: Option<Range<usize>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.composing_in = self.active_id();
        let form = self.engine.ime_is_form_control(self.composing_in);
        let steps = plan_marked(form, &mut self.composing, text);
        run_ime(&self.engine, self.composing_in, steps);
        // A contenteditable cannot show what is being composed: draw it at its caret.
        self.locate_preedit(window, cx);
    }

    fn bounds_for_range(
        &mut self,
        _: Range<usize>,
        bounds: Bounds<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        // shortcut: the candidate window sits at the page's corner, since the caret's
        // place is the page's to know; ask the engine for it when that bothers.
        Some(bounds)
    }

    fn character_index_for_point(
        &mut self,
        _: Point<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<usize> {
        None
    }
}

impl Browser {
    /// Another tab is shown now: what the input method was still composing stays in the
    /// tab it was typed in, and the next key starts anew.
    pub(crate) fn finish_composing(&mut self, cx: &mut Context<Self>) {
        let form = self.engine.ime_is_form_control(self.composing_in);
        let steps = plan_unmark(form, &mut self.composing);
        if steps.is_empty() {
            return;
        }
        run_ime(&self.engine, self.composing_in, steps);
        // Not from here: an input method that answers needs the app, which is in use now.
        cx.spawn(async |_, _| discard_marked_text()).detach();
    }
}

/// Carry out in `tab` the steps an input-method callback planned (see [`plan_marked`]).
pub(crate) fn run_ime(engine: &Engine, tab: TabId, steps: Vec<ImeStep>) {
    for step in steps {
        match step {
            ImeStep::Compose(state, data) => {
                let event = CompositionEvent { state, data };
                engine.input(tab, InputEvent::Ime(ImeEvent::Composition(event)));
            }
            // The committed text goes in as characters: a plain `Key::Character`
            // becomes an `InsertText` editing action, which inserts into both a
            // `contenteditable` host and a native text control.
            ImeStep::Insert(text) => {
                for ch in text.chars() {
                    for state in [KeyState::Down, KeyState::Up] {
                        let key = Key::Character(ch.to_string());
                        let event = KeyboardEvent::from_state_and_key(state, key);
                        engine.input_composed(tab, InputEvent::Keyboard(event));
                    }
                }
            }
        }
    }
}

/// One thing an input-method callback asks rever to do.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ImeStep {
    /// Forward a composition event (start / update / end) to the engine, for a native
    /// text control where the engine composes text.
    Compose(CompositionState, String),
    /// Insert already-committed text as plain character key presses.
    Insert(String),
}

/// Plan a "set marked text" (preedit) callback. `form_control` is whether the focus is
/// in a native text control (`<input>`/`<textarea>`), where the engine supports
/// composition; otherwise it is a `contenteditable` editing host, where the engine does
/// not, so the preedit is only buffered (for [`marked_text_range`](EntityInputHandler::marked_text_range))
/// and nothing is inserted until the input method commits.
pub(crate) fn plan_marked(
    form_control: bool,
    composing: &mut Option<String>,
    text: &str,
) -> Vec<ImeStep> {
    if !form_control {
        *composing = (!text.is_empty()).then(|| text.to_owned());
        return Vec::new();
    }
    if text.is_empty() {
        // An empty mark cancels the current composition and deletes its preedit.
        return if composing.is_some() {
            plan_commit(true, composing, text)
        } else {
            Vec::new()
        };
    }
    let mut steps = Vec::new();
    if composing.is_none() {
        steps.push(ImeStep::Compose(CompositionState::Start, String::new()));
    }
    steps.push(ImeStep::Compose(CompositionState::Update, text.to_owned()));
    *composing = Some(text.to_owned());
    steps
}

/// Plan an "insert text" (commit) callback: the input method committed `text`.
pub(crate) fn plan_commit(
    form_control: bool,
    composing: &mut Option<String>,
    text: &str,
) -> Vec<ImeStep> {
    let preedit = composing.take();
    if form_control && let Some(preedit) = preedit {
        let mut steps = Vec::new();
        // Servo selects the whole preedit on Update and only clears that selection on End.
        // Replace the marked range before End if the IME committed a different string.
        if preedit != text {
            steps.push(ImeStep::Compose(CompositionState::Update, text.to_owned()));
        }
        steps.push(ImeStep::Compose(CompositionState::End, text.to_owned()));
        return steps;
    }
    // A contenteditable (its preedit was withheld), or a direct insert with no open
    // composition (an emoji, a dictated word): the committed text goes in as characters.
    vec![ImeStep::Insert(text.to_owned())]
}

/// Plan an "unmark text" callback: the input method keeps what it had without an explicit
/// commit (e.g. focus moved away mid-composition).
pub(crate) fn plan_unmark(form_control: bool, composing: &mut Option<String>) -> Vec<ImeStep> {
    match composing.take() {
        None => Vec::new(),
        Some(text) if form_control => vec![ImeStep::Compose(CompositionState::End, text)],
        Some(text) => vec![ImeStep::Insert(text)],
    }
}

/// Whether `source`, the id of the keyboard's input source, is an input method that
/// composes text (Korean, Japanese, Chinese) and not a layout typing one character a key.
fn composes_text(source: &str) -> bool {
    // macOS names a plain layout `com.apple.keylayout.…`; anything else composes.
    !source.starts_with("com.apple.keylayout.")
}

/// Whether the keyboard is on an input method right now.
#[cfg(target_os = "macos")]
#[allow(unexpected_cfgs)] // objc 0.2's macros test a cfg newer compilers do not know.
fn input_method_active() -> bool {
    use objc::runtime::Object;
    use objc::{class, msg_send, sel, sel_impl};
    // SAFETY: plain AppKit calls on the main thread; every returned pointer is checked
    // before use, and the string is read before the next message is sent.
    unsafe {
        let context: *mut Object = msg_send![class!(NSTextInputContext), currentInputContext];
        if context.is_null() {
            return false;
        }
        let source: *mut Object = msg_send![context, selectedKeyboardInputSource];
        if source.is_null() {
            return false;
        }
        let name: *const std::os::raw::c_char = msg_send![source, UTF8String];
        !name.is_null() && composes_text(&std::ffi::CStr::from_ptr(name).to_string_lossy())
    }
}

#[cfg(not(target_os = "macos"))]
fn input_method_active() -> bool {
    false
}

/// Have the input method forget what it is composing: it would go on with it at the next
/// key, in whatever has the focus then.
#[cfg(target_os = "macos")]
#[allow(unexpected_cfgs)] // objc 0.2's macros test a cfg newer compilers do not know.
fn discard_marked_text() {
    use objc::runtime::Object;
    use objc::{class, msg_send, sel, sel_impl};
    // SAFETY: plain AppKit calls on the main thread; the returned pointer is checked before
    // use. It is null while the app is not in front, and `msg_send!` makes a reference of it.
    unsafe {
        let context: *mut Object = msg_send![class!(NSTextInputContext), currentInputContext];
        if !context.is_null() {
            let _: () = msg_send![context, discardMarkedText];
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn discard_marked_text() {}

/// The `KeyboardEvent.key` a page gets. `None` for a key that types nothing and has no W3C
/// name here: as a character the page would type the name that GPUI has for it.
fn page_key(keystroke: &Keystroke) -> Option<Key> {
    let shortcut = keystroke.modifiers.platform || keystroke.modifiers.control;
    let key = &keystroke.key;
    match (w3c_key_name(key), keystroke.key_char.as_deref()) {
        (Some(name), _) => Key::from_str(name).ok(),
        (None, Some(text)) if !shortcut => Some(Key::Character(text.to_owned())),
        (None, _) if key == "space" => Some(Key::Character(" ".into())),
        // GPUI's names are ASCII. A key of an Arabic layout can have two letters.
        (None, _) if key.len() > 1 && key.is_ascii() => None,
        (None, _) => Some(Key::Character(key.clone())),
    }
}

/// Whether `keystroke` types a character, as opposed to a shortcut or a key such as
/// Enter that the page handles itself.
fn types_text(keystroke: &Keystroke) -> bool {
    let shortcut = keystroke.modifiers.platform || keystroke.modifiers.control;
    let prints = keystroke
        .key_char
        .as_deref()
        .is_some_and(|text| !text.is_empty() && !text.chars().any(char::is_control));
    prints && !shortcut
}

/// Whether Windows must have this key instead of the page. It turns AltGr (which arrives as
/// Ctrl+Alt) and a dead key into text, and that comes back through the input handler. The
/// accent of a dead key waits for the key after it: taken by the page, that one would leave
/// the accent for every further key. Alt+F4 closes the window and Alt+Space opens its menu.
fn left_to_windows(pressed: &KeyDownEvent, accent_waits: &mut bool) -> bool {
    let keystroke = &pressed.keystroke;
    let types = types_text(keystroke);
    let accented = *accent_waits && types;
    *accent_waits = pressed.prefer_character_input || (*accent_waits && !types);
    let of_the_window = keystroke.modifiers.alt
        && !keystroke.modifiers.control
        && matches!(keystroke.key.as_str(), "f4" | "space");
    pressed.prefer_character_input || accented || of_the_window
}

/// The system cursor for the one a page asks for. The ones macOS has no shape for
/// (help, wait, zoom, ...) stay the arrow.
fn cursor_style(cursor: Cursor) -> CursorStyle {
    match cursor {
        // Our GPUI patch: GPUI 0.3 has no style that hides the cursor.
        Cursor::None => CursorStyle::None,
        Cursor::Pointer => CursorStyle::PointingHand,
        Cursor::ContextMenu => CursorStyle::ContextualMenu,
        Cursor::Text => CursorStyle::IBeam,
        Cursor::VerticalText => CursorStyle::IBeamCursorForVerticalLayout,
        Cursor::Crosshair => CursorStyle::Crosshair,
        Cursor::Alias => CursorStyle::DragLink,
        Cursor::Copy => CursorStyle::DragCopy,
        Cursor::NoDrop | Cursor::NotAllowed => CursorStyle::OperationNotAllowed,
        Cursor::Grab => CursorStyle::OpenHand,
        Cursor::Grabbing => CursorStyle::ClosedHand,
        Cursor::EResize => CursorStyle::ResizeRight,
        Cursor::WResize => CursorStyle::ResizeLeft,
        Cursor::NResize => CursorStyle::ResizeUp,
        Cursor::SResize => CursorStyle::ResizeDown,
        Cursor::EwResize => CursorStyle::ResizeLeftRight,
        Cursor::NsResize => CursorStyle::ResizeUpDown,
        Cursor::ColResize => CursorStyle::ResizeColumn,
        Cursor::RowResize => CursorStyle::ResizeRow,
        Cursor::NeResize | Cursor::SwResize | Cursor::NeswResize => {
            CursorStyle::ResizeUpRightDownLeft
        }
        Cursor::NwResize | Cursor::SeResize | Cursor::NwseResize => {
            CursorStyle::ResizeUpLeftDownRight
        }
        _ => CursorStyle::Arrow,
    }
}

fn utf16_len(text: &str) -> usize {
    text.encode_utf16().count()
}

/// The link a wheel-button click, or a click with Cmd held, opens in a new tab: the one
/// under the pointer, when it is a web address.
fn link_to_open(hovered: Option<String>) -> Option<url::Url> {
    hovered
        .and_then(|link| url::Url::parse(&link).ok())
        .filter(|link| matches!(link.scheme(), "http" | "https"))
}

/// The page's name for a mouse button of the interface.
fn page_button(button: MouseButton) -> servo::MouseButton {
    match button {
        MouseButton::Middle => servo::MouseButton::Auxiliary,
        MouseButton::Right => servo::MouseButton::Secondary,
        _ => servo::MouseButton::Primary,
    }
}

/// Pointer offset from the page origin, in Servo device pixels. `position` and `origin`
/// are window (CSS) pixels; `scale` is the current screen's device pixels per CSS pixel.
fn device_offset(position: Point<Pixels>, origin: Point<Pixels>, scale: f32) -> (f32, f32) {
    (
        f32::from(position.x - origin.x) * scale,
        f32::from(position.y - origin.y) * scale,
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use servo::NamedKey;

    use super::*;
    use crate::engine::tests::{Headless, answers, first_read};
    use crate::shell::preedit::{Caret, Preedit};

    /// No window has the keys here, as in the app while another one is in front.
    #[test]
    fn without_an_input_method_nothing_is_discarded() {
        discard_marked_text();
    }

    /// Called by the one test that starts Servo. A tab in the back keeps the focus in its
    /// field, which says nothing of what is typed in the tab in front.
    pub(crate) fn hangul_goes_to_the_tab_it_was_typed_in(page: &mut Headless) {
        const PAGE: &str = "<!doctype html><input id=field><div id=editor contenteditable></div>\
            <script>window.first = 'loaded'</script>";
        const TEXT: &str = "document.getElementById('field').value + '|' \
            + document.getElementById('editor').textContent";
        let open = |page: &mut Headless| {
            page.open(PAGE);
            assert_eq!(first_read(page), r#"Ok(String("loaded"))"#);
            page.tab
        };
        let mark = |page: &Headless, composing: &mut Option<String>, text: &str| {
            let form = page.engine.ime_is_form_control(page.tab);
            run_ime(&page.engine, page.tab, plan_marked(form, composing, text));
        };
        let mut composing = None;

        let back = open(page);
        page.evaluate("document.getElementById('field').focus()");
        assert!(
            page.spin(|page| page.engine.ime_is_form_control(back)),
            "no field took the focus"
        );
        let front = open(page);
        page.evaluate(
            "const editor = document.getElementById('editor'); editor.focus();\
            getSelection().collapse(editor, 0)",
        );
        mark(page, &mut composing, "하");
        mark(page, &mut composing, "한");
        let form = page.engine.ime_is_form_control(front);
        let steps = plan_commit(form, &mut composing, "한");
        run_ime(&page.engine, front, steps);
        answers(page, TEXT, "|한").unwrap();

        // Left while composing: it is finished where it was typed.
        page.tab = back;
        mark(page, &mut composing, "글");
        answers(page, TEXT, "글|").unwrap();
        page.tab = front;
        let form = page.engine.ime_is_form_control(back);
        run_ime(&page.engine, back, plan_unmark(form, &mut composing));
        mark(page, &mut composing, "자");
        let form = page.engine.ime_is_form_control(front);
        let steps = plan_commit(form, &mut composing, "자");
        run_ime(&page.engine, front, steps);
        answers(page, TEXT, "|한자").unwrap();
        // It was finished there: what is typed next follows it and does not replace it.
        page.tab = back;
        mark(page, &mut composing, "자");
        answers(page, TEXT, "글자|").unwrap();
        page.engine.close(front);
        page.engine.close(back);
    }

    /// Called by the one test that starts Servo.
    pub(crate) fn a_function_key_has_its_name_and_types_nothing(page: &mut Headless) {
        page.open(
            "<!doctype html><input id=field autofocus><script>const keys = [];\
            addEventListener('keydown', (event) => keys.push(event.key));\
            window.first = 'loaded'</script>",
        );
        assert_eq!(first_read(page), r#"Ok(String("loaded"))"#);
        page.evaluate("document.getElementById('field').focus()");
        let tab = page.tab;
        assert!(page.spin(|page| page.engine.ime_is_form_control(tab)));
        for keystroke in [keystroke("f2"), keystroke("f12"), typed("a", "a")] {
            for state in [KeyState::Down, KeyState::Up] {
                let key = page_key(&keystroke).unwrap();
                let event = KeyboardEvent::from_state_and_key(state, key);
                page.engine.input(tab, InputEvent::Keyboard(event));
            }
        }
        const SAID: &str = "keys + '|' + document.getElementById('field').value";
        answers(page, SAID, "F2,F12,a|a").unwrap();
    }

    #[test]
    fn a_key_that_types_nothing_has_a_name_or_is_not_sent() {
        let character = |text: &str| Some(Key::Character(text.to_owned()));
        assert_eq!(page_key(&keystroke("f2")), Some(Key::Named(NamedKey::F2)));
        assert_eq!(
            page_key(&keystroke("shift-f10")),
            Some(Key::Named(NamedKey::F10))
        );
        assert_eq!(
            page_key(&keystroke("insert")),
            Some(Key::Named(NamedKey::Insert))
        );
        // A name of another platform that nobody mapped.
        assert_eq!(page_key(&keystroke("printscreen")), None);
        // Shortcuts, letters and what a layout has more than one letter for stay as they were.
        assert_eq!(page_key(&keystroke("cmd-c")), character("c"));
        assert_eq!(page_key(&typed("ㄱ", "ㄱ")), character("ㄱ"));
        assert_eq!(page_key(&typed("cmd-r", "r")), character("r"));
        assert_eq!(page_key(&keystroke("ctrl-لا")), character("لا"));
        assert_eq!(page_key(&keystroke("ctrl-space")), character(" "));
    }

    #[test]
    fn opens_only_web_link_under_pointer_in_new_tab() {
        let open = |link: &str| link_to_open(Some(link.to_owned())).map(String::from);
        assert_eq!(
            open("https://a.test/x?y=1"),
            Some("https://a.test/x?y=1".to_owned())
        );
        assert_eq!(open("http://a.test/"), Some("http://a.test/".to_owned()));
        // 스크립트 링크와 메일 링크는 새 탭이 되지 않는다.
        assert_eq!(open("javascript:void(0)"), None);
        assert_eq!(open("mailto:a@a.test"), None);
        assert_eq!(open("not a link"), None);
        assert_eq!(link_to_open(None), None);
    }

    #[test]
    fn pointer_offset_converts_to_device_pixels_per_scale() {
        let pos = Point::new(px(130.0), px(90.0));
        let origin = Point::new(px(30.0), px(40.0));
        // 1x screen: device pixels equal the CSS-pixel offset from the page origin.
        assert_eq!(device_offset(pos, origin, 1.0), (100.0, 50.0));
        // 2x screen: the same offset is twice as many device pixels.
        assert_eq!(device_offset(pos, origin, 2.0), (200.0, 100.0));
        // A fractional backing scale is carried through unrounded.
        assert_eq!(device_offset(pos, origin, 1.5), (150.0, 75.0));
    }

    #[test]
    fn wheel_and_right_buttons_become_non_primary_page_buttons() {
        assert_eq!(page_button(MouseButton::Left), servo::MouseButton::Primary);
        assert_eq!(
            page_button(MouseButton::Middle),
            servo::MouseButton::Auxiliary
        );
        assert_eq!(
            page_button(MouseButton::Right),
            servo::MouseButton::Secondary
        );
    }

    fn keystroke(source: &'static str) -> Keystroke {
        Keystroke::parse(source).unwrap()
    }

    /// A key press as the platform reports it: the key and the character it types.
    fn typed(key: &'static str, character: &str) -> Keystroke {
        Keystroke {
            key_char: Some(character.to_owned()),
            ..keystroke(key)
        }
    }

    #[test]
    fn korean_input_method_is_composing_input_source() {
        assert!(composes_text("com.apple.inputmethod.Korean.2SetKorean"));
    }

    #[test]
    fn english_layout_does_not_compose_text() {
        assert!(!composes_text("com.apple.keylayout.ABC"));
    }

    #[test]
    fn text_typing_keys_are_left_to_input_method() {
        assert!(types_text(&typed("r", "r")));
    }

    #[test]
    fn space_is_also_left_to_input_method() {
        assert!(types_text(&typed("space", " ")));
    }

    #[test]
    fn shortcuts_are_not_left_to_input_method() {
        assert!(!types_text(&typed("cmd-r", "r")));
    }

    /// Whether Windows gets each key of `keys`, one after the other. `^` and `@` stand for a
    /// key that types with a dead key or with AltGr.
    fn windows_gets(keys: &[(&'static str, Option<&str>, bool)]) -> Vec<bool> {
        let mut accent_waits = false;
        keys.iter()
            .map(|(key, character, prefer_character_input)| {
                let pressed = KeyDownEvent {
                    keystroke: Keystroke {
                        key_char: character.map(str::to_owned),
                        ..keystroke(key)
                    },
                    is_held: false,
                    prefer_character_input: *prefer_character_input,
                };
                left_to_windows(&pressed, &mut accent_waits)
            })
            .collect()
    }

    #[test]
    fn windows_types_what_altgr_and_a_dead_key_make() {
        assert_eq!(windows_gets(&[("ctrl-alt-q", Some("@"), true)]), [true]);
        let after_an_accent = [
            ("^", Some("^"), true),
            ("left", None, false),
            ("e", Some("\u{ea}"), false),
            ("e", Some("e"), false),
        ];
        assert_eq!(windows_gets(&after_an_accent), [true, false, true, false]);
    }

    #[test]
    fn windows_keeps_the_keys_of_its_window_and_the_page_gets_every_other() {
        for key in ["alt-f4", "alt-space"] {
            assert_eq!(windows_gets(&[(key, None, false)]), [true], "{key}");
        }
        for key in [
            "a",
            "ctrl-c",
            "ctrl-v",
            "ctrl-alt-f4",
            "f4",
            "space",
            "alt-d",
        ] {
            assert_eq!(windows_gets(&[(key, None, false)]), [false], "{key}");
        }
    }

    #[test]
    fn enter_goes_to_page_not_input_method() {
        assert!(!types_text(&typed("enter", "\n")));
    }

    #[test]
    fn arrow_key_without_text_is_not_left_to_input_method() {
        assert!(!types_text(&keystroke("left")));
    }

    /// Run a sequence of input-method callbacks and return every planned step plus the
    /// text that ends up inserted as characters. `("mark", t)` is a preedit,
    /// `("commit", t)` an insertText, `("unmark", "")` an unmarkText.
    fn drive_ime(form_control: bool, calls: &[(&str, &str)]) -> (Vec<ImeStep>, String) {
        let mut composing = None;
        let mut steps = Vec::new();
        for (kind, text) in calls {
            let planned = match *kind {
                "mark" => plan_marked(form_control, &mut composing, text),
                "commit" => plan_commit(form_control, &mut composing, text),
                "unmark" => plan_unmark(form_control, &mut composing),
                other => panic!("unknown ime call {other}"),
            };
            steps.extend(planned);
        }
        let inserted = steps
            .iter()
            .filter_map(|s| match s {
                ImeStep::Insert(t) => Some(t.as_str()),
                ImeStep::Compose(..) => None,
            })
            .collect();
        (steps, inserted)
    }

    // A vowel moves the previous syllable's trailing consonant to the next syllable.
    // For example, insertText("가", 0..1) replaces the whole marked "간" before "나"
    // becomes the next mark. Each split below repeats that whole-mark replacement.
    const GANADARA: &[(&str, &str)] = &[
        ("mark", "ㄱ"),
        ("mark", "가"),
        ("mark", "간"),
        ("commit", "가"),
        ("mark", "나"),
        ("mark", "낟"),
        ("commit", "나"),
        ("mark", "다"),
        ("mark", "달"),
        ("commit", "다"),
        ("mark", "라"),
        ("mark", "람"),
        ("commit", "라"),
        ("mark", "마"),
        ("mark", "맙"),
        ("commit", "마"),
        ("mark", "바"),
        ("mark", "밧"),
        ("commit", "바"),
        ("mark", "사"),
        ("commit", "사"),
        ("commit", " "),
        ("mark", "ㅇ"),
        ("mark", "아"),
        ("mark", "앚"),
        ("commit", "아"),
        ("mark", "자"),
        ("mark", "잧"),
        ("commit", "자"),
        ("mark", "차"),
        ("mark", "챀"),
        ("commit", "차"),
        ("mark", "카"),
        ("mark", "캍"),
        ("commit", "카"),
        ("mark", "타"),
        ("mark", "탚"),
        ("commit", "타"),
        ("mark", "파"),
        ("mark", "팧"),
        ("commit", "파"),
        ("mark", "하"),
        ("unmark", ""),
    ];

    // The macOS Korean IME marks each syllable, then commits it (insertText) once the next
    // keystroke starts a new one. "입력된다": 입 | 력 | 된 | 다.
    const IPRYEOKDOENDA: &[(&str, &str)] = &[
        ("mark", "ㅇ"),
        ("mark", "이"),
        ("mark", "입"),
        ("commit", "입"),
        ("mark", "ㄹ"),
        ("mark", "려"),
        ("mark", "력"),
        ("commit", "력"),
        ("mark", "ㄷ"),
        ("mark", "도"),
        ("mark", "되"),
        ("mark", "된"),
        ("commit", "된"),
        ("mark", "ㄷ"),
        ("mark", "다"),
        ("unmark", ""),
    ];

    /// Replay the form-control effects of Servo's TextInput editing actions.
    fn text_control_value(steps: Vec<ImeStep>) -> String {
        let mut value = String::new();
        let mut marked = None;
        for step in steps {
            match step {
                ImeStep::Compose(CompositionState::Start, _) => {}
                ImeStep::Compose(CompositionState::Update, text) => {
                    let start = *marked.get_or_insert(value.len());
                    value.replace_range(start.., &text);
                }
                // Servo clears its selection and ignores the End event's data.
                ImeStep::Compose(CompositionState::End, _) => marked = None,
                ImeStep::Insert(text) => {
                    let start = marked.take().unwrap_or(value.len());
                    value.replace_range(start.., &text);
                }
            }
        }
        value
    }

    #[test]
    fn korean_ime_commits_both_phrases_in_each_editable_kind() {
        for (calls, expected) in [
            (GANADARA, "가나다라마바사 아자차카타파하"),
            (IPRYEOKDOENDA, "입력된다"),
        ] {
            let (steps, _) = drive_ime(true, calls);
            assert_eq!(text_control_value(steps), expected, "form control");
            let (steps, inserted) = drive_ime(false, calls);
            assert_eq!(inserted, expected, "contenteditable");
            assert!(steps.iter().all(|step| matches!(step, ImeStep::Insert(_))));
        }
    }

    #[test]
    fn text_control_ime_removes_cancelled_preedit() {
        let (steps, _) = drive_ime(
            true,
            &[
                ("commit", "가"),
                ("mark", "ㄴ"),
                ("mark", ""),
                ("unmark", ""),
            ],
        );
        assert_eq!(text_control_value(steps), "가");
    }

    #[test]
    fn contenteditable_ime_inserts_only_committed_syllables() {
        let (steps, inserted) = drive_ime(false, IPRYEOKDOENDA);
        assert_eq!(inserted, "입력된다");
        // No preedit leaks into the page: a contenteditable only ever gets character inserts.
        assert!(steps.iter().all(|s| matches!(s, ImeStep::Insert(_))));
    }

    #[test]
    fn contenteditable_ime_keeps_spaces_between_words() {
        // "한글 테스트": the space arrives as its own commit between the two words.
        let (_, inserted) = drive_ime(
            false,
            &[
                ("mark", "ㅎ"),
                ("mark", "하"),
                ("mark", "한"),
                ("commit", "한"),
                ("mark", "ㄱ"),
                ("mark", "그"),
                ("mark", "글"),
                ("commit", "글"),
                ("commit", " "),
                ("mark", "ㅌ"),
                ("mark", "테"),
                ("commit", "테"),
                ("mark", "ㅅ"),
                ("mark", "스"),
                ("commit", "스"),
                ("mark", "ㅌ"),
                ("mark", "트"),
                ("unmark", ""),
            ],
        );
        assert_eq!(inserted, "한글 테스트");
    }

    #[test]
    fn text_control_ime_keeps_live_composition() {
        // An <input>/<textarea> composes in the engine: the preedit is forwarded live and
        // the commit ends the composition, inserting no characters.
        let (steps, inserted) = drive_ime(
            true,
            &[
                ("mark", "ㅇ"),
                ("mark", "이"),
                ("mark", "입"),
                ("commit", "입"),
            ],
        );
        assert_eq!(inserted, "");
        assert_eq!(
            steps,
            vec![
                ImeStep::Compose(CompositionState::Start, String::new()),
                ImeStep::Compose(CompositionState::Update, "ㅇ".to_owned()),
                ImeStep::Compose(CompositionState::Update, "이".to_owned()),
                ImeStep::Compose(CompositionState::Update, "입".to_owned()),
                ImeStep::Compose(CompositionState::End, "입".to_owned()),
            ]
        );
    }

    #[test]
    fn contenteditable_ime_shows_each_preedit_until_it_commits() {
        // The overlay only reads what the plans withhold: a preedit is asked for while
        // it is composed and leaves with the commit that inserts it.
        let mut composing = None;
        let mut preedit = Preedit::default();
        let line = Caret {
            left: 120.0,
            top: 48.0,
            height: 28.0,
            size: 20.0,
        };
        let mut shown = Vec::new();
        for (kind, text) in IPRYEOKDOENDA {
            let _ = match *kind {
                "mark" => plan_marked(false, &mut composing, text),
                "commit" => plan_commit(false, &mut composing, text),
                "unmark" => plan_unmark(false, &mut composing),
                other => panic!("unknown ime call {other}"),
            };
            let decided = preedit.marked(false, composing.as_deref());
            match decided {
                Some(asked) => preedit.answered(asked, Some(line)),
                None => preedit.hide(),
            };
            shown.push(
                preedit
                    .shown(composing.as_deref(), false)
                    .map(|(text, _)| text.to_owned()),
            );
        }
        let shown: Vec<_> = shown.iter().map(Option::as_deref).collect();
        assert_eq!(
            shown,
            [
                Some("ㅇ"),
                Some("이"),
                Some("입"),
                None,
                Some("ㄹ"),
                Some("려"),
                Some("력"),
                None,
                Some("ㄷ"),
                Some("도"),
                Some("되"),
                Some("된"),
                None,
                Some("ㄷ"),
                Some("다"),
                None,
            ]
        );
    }

    #[test]
    fn contenteditable_ime_drops_cancelled_preedit() {
        let mut composing = None;
        assert_eq!(plan_marked(false, &mut composing, "ㅇ"), vec![]);
        assert_eq!(composing.as_deref(), Some("ㅇ"));
        // Deleting the whole preedit clears it and inserts nothing.
        assert_eq!(plan_marked(false, &mut composing, ""), vec![]);
        assert_eq!(composing, None);
        // An unmark with nothing buffered does nothing.
        assert_eq!(plan_unmark(false, &mut composing), vec![]);
    }

    #[test]
    fn direct_insert_without_composition_inserts_characters() {
        // An emoji or dictated word arrives via a commit with no open composition, in
        // either kind of editable.
        let mut composing = None;
        assert_eq!(
            plan_commit(true, &mut composing, "😀"),
            vec![ImeStep::Insert("😀".to_owned())]
        );
        assert_eq!(
            plan_commit(false, &mut composing, "x"),
            vec![ImeStep::Insert("x".to_owned())]
        );
    }

    #[test]
    fn contenteditable_unmark_commits_the_buffered_preedit() {
        // Focus moves away mid-composition: what was composed is inserted as characters.
        let mut composing = None;
        plan_marked(false, &mut composing, "다");
        assert_eq!(
            plan_unmark(false, &mut composing),
            vec![ImeStep::Insert("다".to_owned())]
        );
        assert_eq!(composing, None);
    }

    #[test]
    fn page_requested_cursor_maps_to_system_cursor() {
        assert_eq!(cursor_style(Cursor::Pointer), CursorStyle::PointingHand);
        assert_eq!(cursor_style(Cursor::Text), CursorStyle::IBeam);
        assert_eq!(cursor_style(Cursor::Default), CursorStyle::Arrow);
        // `cursor: none` hides the cursor. GPUI 0.3 dropped the style and it became the arrow.
        assert_eq!(cursor_style(Cursor::None), CursorStyle::None);
        assert_eq!(
            cursor_style(Cursor::NotAllowed),
            CursorStyle::OperationNotAllowed
        );
        // macOS에 모양이 없는 커서는 화살표로 둔다.
        assert_eq!(cursor_style(Cursor::Wait), CursorStyle::Arrow);
    }
}
