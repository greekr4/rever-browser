//! The chat panel on the right: the conversation and the composer.

use std::time::{Duration, Instant};

use gpui::{
    Animation, AnimationExt, AnyElement, App, ClickEvent, ClipboardItem, Context, Div,
    DragMoveEvent, ElementId, Empty, Entity, KeyDownEvent, MouseButton, MouseDownEvent,
    SharedString, Transformation, Window, div, percentage, prelude::*, px, svg,
};
use rever_ui_kit::in_sight::in_sight;
use rever_ui_kit::text_area::TextArea;
use rever_ui_kit::theme::Theme;
use rever_ui_markdown::{has_keyboard, markdown, plain};

use super::{icon, icon_button};
use crate::app::{Browser, ChatLine, hold_end, link_target, reveal_frame, shows_end};

/// The chat panel's width until the user drags its edge.
pub(crate) const CHAT_WIDTH: f32 = 420.0;
/// Narrower than this the composer's controls no longer fit in a row.
pub(crate) const CHAT_MIN_WIDTH: f32 = 320.0;
/// What the page keeps beside the chat panel, when the window has it to give.
const PAGE_MIN_WIDTH: f32 = 360.0;

/// How long the panel takes to slide shut or open.
pub(super) const CHAT_SLIDE: Duration = Duration::from_millis(220);

/// Dragged from the panel's left edge to resize it.
struct ChatDrag;

/// Carried while a queued row is dragged by its grip: the id of the row being moved.
struct QueueDrag(u64);

/// The panel's width `progress` (0..1) of the way from `from` to `to`: fast at first,
/// settling at the end.
pub(super) fn slide_width(from: f32, to: f32, progress: f32) -> f32 {
    let t = progress.clamp(0.0, 1.0);
    let eased = 1.0 - (1.0 - t).powi(3);
    from + (to - from) * eased
}

/// How wide the chat panel is drawn in a window `window` wide: nothing when folded,
/// the whole window when expanded, else the user's width, cut back so the page keeps
/// some room and never past the window itself.
pub(super) fn chat_panel_width(window: f32, wanted: f32, collapsed: bool, expanded: bool) -> f32 {
    if collapsed {
        return 0.0;
    }
    if expanded {
        return window;
    }
    let most = (window - PAGE_MIN_WIDTH).max(CHAT_MIN_WIDTH);
    wanted.clamp(CHAT_MIN_WIDTH, most).min(window)
}

/// Opacity of a pulsing dot at `progress` (0..1) of its cycle.
fn pulse(progress: f32) -> f32 {
    let wave = (progress * std::f32::consts::TAU).sin() * 0.5 + 0.5;
    0.25 + 0.75 * wave
}

/// How long the turn has run: `42s`, then `2m 5s`.
fn elapsed_label(seconds: u64) -> String {
    match seconds / 60 {
        0 => format!("{seconds}s"),
        minutes => format!("{minutes}m {}s", seconds % 60),
    }
}

/// The box around a message field, which fills it: as high as what was typed, from one line
/// up to eight. Beyond that the text scrolls inside the box.
fn message_box(field: &Entity<TextArea>, cx: &App) -> Div {
    let height = f32::from(field.read(cx).content_height()).clamp(22.0, 176.0);
    div().h(px(height)).flex().flex_col()
}

/// The id of the text of the message at `index` of the conversation.
fn message_id(index: usize, from_user: bool) -> ElementId {
    let name = if from_user {
        "chat-user-plaintext"
    } else {
        "chat-message"
    };
    (name, index).into()
}

impl Browser {
    /// How much of reply `index` to draw. The newest reply of a running turn grows at a
    /// steady pace (and keeps going after the turn ends until it is whole); every other
    /// line is drawn whole.
    fn revealed<'a>(
        &self,
        index: usize,
        text: &'a str,
        follow: bool,
        window: &mut Window,
    ) -> &'a str {
        let newest = index + 1 == self.chat.len();
        if !newest || (!self.agent_busy && self.chat_reveal.get().line != index) {
            return text;
        }
        let total = text.chars().count();
        let log = follow.then_some(&self.chat_scroll);
        let chars = reveal_frame(&self.chat_reveal, index, total, Instant::now(), log);
        if chars < total {
            window.request_animation_frame();
        }
        text.char_indices()
            .nth(chars)
            .map_or(text, |(at, _)| &text[..at])
    }

    /// The message at `index`: the user's bubble, or the first `shown` bytes of the agent's
    /// reply as Markdown.
    fn message(
        &self,
        index: usize,
        shown: usize,
        width: f32,
        theme: &Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let Some(line) = self.chat.get(index) else {
            return Empty.into_any_element();
        };
        // Shown while the pointer is over its message: puts the message's text on the
        // clipboard, as it was written (the Markdown source of a reply).
        let hover = theme.chrome_hover;
        let copy_button = div()
            .id(("chat-copy", index))
            .flex_none()
            .p(px(4.0))
            .rounded(px(6.0))
            .cursor_pointer()
            .invisible()
            .group_hover("chat-line", |button| button.visible())
            .hover(move |button| button.bg(hover))
            .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                if let Some(line) = this.chat.get(index) {
                    cx.write_to_clipboard(ClipboardItem::new_string(line.text.clone()));
                }
            }))
            .child(icon("copy", 13.0, theme.text_dim));
        let row = div().group("chat-line").w_full().flex_none().flex();
        let text = line.text.get(..shown).unwrap_or_default();
        let id = message_id(index, line.from_user);
        if line.from_user {
            // `.chat-user-bubble`
            let bubble = div()
                .max_w(px(width - 80.0))
                .px(px(12.0))
                .py(px(8.0))
                .rounded(px(12.0))
                .border_1()
                .border_color(theme.border_2)
                .bg(theme.surface_2)
                .child(plain(text, theme).id(id).selectable(true));
            return row
                .justify_end()
                .items_end()
                .gap(px(4.0))
                .child(copy_button)
                .child(bubble)
                .into_any_element();
        }
        let this = cx.weak_entity();
        let reply = markdown(text, theme)
            .id(id)
            .lang(self.lang)
            .selectable(true)
            .on_link(move |href, window, cx| {
                let Some(url) = link_target(href) else {
                    return;
                };
                let _ = this.update(cx, |this, cx| this.open_tab(url, window, cx));
            });
        row.flex_col()
            .items_start()
            .gap(px(2.0))
            .child(reply)
            .child(copy_button)
            .into_any_element()
    }

    pub(super) fn chat_panel(
        &self,
        theme: &Theme,
        width: f32,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let lang = self.lang;
        // The open request is a second tab next to the conversation.
        let has_request = self.views.drawer.read(cx).content().is_some();
        let show_request = has_request && self.request_in_front;
        let tab = move |id: &'static str, active: bool| {
            div()
                .id(id)
                .h(px(32.0))
                .px(px(12.0))
                .flex()
                .items_center()
                .gap(px(8.0))
                .rounded_t(px(8.0))
                .text_size(px(12.0))
                .cursor_pointer()
                .map(|tab| {
                    if active {
                        tab.bg(theme.surface_3)
                    } else {
                        tab.text_color(theme.text_dim)
                            .hover(|style| style.bg(theme.chrome_hover))
                    }
                })
        };
        // The chip names what happens now: tools run on their own, or each one asks.
        let approve_key = if self.permissions.borrow().acp_auto_approve() {
            "chat.perm.auto"
        } else {
            "chat.perm.manual"
        };
        let has_text = !self.views.composer.read(cx).text().is_empty();
        let busy = self.agent_busy;
        let at_end = shows_end(
            self.chat_scroll.offset().y.into(),
            self.chat_scroll.max_offset().y.into(),
        );
        if busy {
            hold_end(&self.chat_scroll);
        }
        let this = cx.weak_entity();
        let hover = theme.chrome_hover;
        let footer_chip = |name: &'static str, label: &'static str| {
            div()
                .flex()
                .flex_none()
                .items_center()
                .gap(px(5.0))
                .text_size(px(12.0))
                .text_color(theme.text_dim)
                .child(icon(name, 13.0, theme.text_dim))
                .child(label)
        };
        // The conversation: the user's bubbles, the agent's replies as Markdown, and each
        // run of tool calls folded into one line, as Orca's chat shows them. A message out of
        // sight is not built: the panel is drawn with every frame of the page.
        let conversation = SharedString::from(self.conversation_id.clone());
        let mut rows: Vec<AnyElement> = Vec::new();
        let mut index = 0;
        while index < self.chat.len() {
            let line = &self.chat[index];
            if line.tool.is_some() {
                let calls: Vec<&ChatLine> = self.chat[index..]
                    .iter()
                    .take_while(|line| line.tool.is_some())
                    .collect();
                let running = calls.iter().rev().find(|call| call.tool == Some(false));
                let key = if running.is_some() {
                    "chat.tools.running"
                } else {
                    "chat.tools.ran"
                };
                rows.push(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(7.0))
                        .text_size(px(13.0))
                        .text_color(theme.text_dim)
                        .child(icon("wrench", 13.0, theme.text_dim))
                        .child(lang.t(key).replace("{n}", &calls.len().to_string()))
                        .map(|row| match running {
                            // The call in flight, and a dot that pulses until it returns.
                            Some(call) => row
                                .child(
                                    div()
                                        .min_w_0()
                                        .truncate()
                                        .font_family("Menlo")
                                        .text_size(px(12.0))
                                        .child(call.text.clone()),
                                )
                                .child(
                                    div()
                                        .size(px(6.0))
                                        .flex_none()
                                        .rounded_full()
                                        .bg(theme.accent)
                                        .with_animation(
                                            ("chat-tool-running", index),
                                            Animation::new(Duration::from_secs(1)).repeat(),
                                            |dot, progress| dot.opacity(pulse(progress)),
                                        ),
                                ),
                            None => row.child("✓"),
                        })
                        .into_any_element(),
                );
                index += calls.len();
                continue;
            }
            if line.failed && !line.from_user {
                rows.push(
                    div()
                        .text_size(px(12.0))
                        .text_color(theme.status_error)
                        .child(line.text.clone())
                        .into_any_element(),
                );
            } else if line.from_user || !line.text.is_empty() {
                let shown = if line.from_user {
                    line.text.len()
                } else {
                    self.revealed(index, &line.text, at_end, window).len()
                };
                let (this, theme) = (this.clone(), *theme);
                let id = (conversation.clone(), index);
                let row = in_sight(id, (shown, width.to_bits()), move |_, cx| {
                    let row =
                        this.update(cx, |this, cx| this.message(index, shown, width, &theme, cx));
                    row.unwrap_or_else(|_| Empty.into_any_element())
                });
                let used = has_keyboard(message_id(index, line.from_user), window);
                rows.push(row.always(used).into_any_element());
            }
            index += 1;
        }
        // Messages waiting their turn, stacked just above the composer. Each row can be
        // edited in place, dropped, dragged by its grip to reorder, or sent at once.
        let editing = self.queue_edit.map(|edit| edit.id);
        let queue_editor = self.views.queue_editor.clone();
        let mut queue_rows: Vec<AnyElement> = Vec::new();
        for (idx, message) in self.chat_queue.iter().enumerate() {
            let id = message.id;
            let on_target = this.clone();
            let image_count = message.images.len();
            let control = |key: &'static str, name: &'static str, color| {
                div()
                    .id((key, idx))
                    .flex_none()
                    .p(px(4.0))
                    .rounded(px(6.0))
                    .cursor_pointer()
                    .hover(move |button| button.bg(hover))
                    .child(icon(name, 14.0, color))
            };
            let body = if editing == Some(id) {
                message_box(&queue_editor, cx)
                    .flex_1()
                    .min_w_0()
                    .text_size(px(13.0))
                    .on_key_down(cx.listener(|this, event: &KeyDownEvent, _, cx| {
                        if event.keystroke.key == "escape" {
                            this.cancel_queue_edit(cx);
                            cx.stop_propagation();
                        }
                    }))
                    .child(queue_editor.clone())
                    .into_any_element()
            } else {
                div()
                    .flex_1()
                    .min_w_0()
                    .text_size(px(13.0))
                    .text_color(theme.text_2)
                    .child(plain(&message.text, theme).id(("queue-text", idx)))
                    .into_any_element()
            };
            queue_rows.push(
                div()
                    .id(("queue-row", idx))
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .px(px(10.0))
                    .py(px(6.0))
                    .rounded(px(10.0))
                    .border_1()
                    .border_color(theme.border_2)
                    .bg(theme.surface_2)
                    .on_drop(move |drag: &QueueDrag, _, cx| {
                        let _ = on_target.update(cx, |this, cx| this.reorder_queue(drag.0, id, cx));
                    })
                    .child(
                        div()
                            .id(("queue-grip", idx))
                            .flex_none()
                            .cursor_grab()
                            .child(icon("grip", 16.0, theme.text_dim))
                            .on_drag(QueueDrag(id), |_, _, _, cx| cx.new(|_| gpui::Empty)),
                    )
                    .child(body)
                    // The image count shows only once a message carries attachments.
                    .when(image_count > 0, |row| {
                        row.child(
                            div()
                                .flex_none()
                                .flex()
                                .items_center()
                                .gap(px(3.0))
                                .text_size(px(12.0))
                                .text_color(theme.text_dim)
                                .child(icon("image", 14.0, theme.text_dim))
                                .child(image_count.to_string()),
                        )
                    })
                    .child(
                        control("queue-edit", "pencil", theme.text_dim).on_click(cx.listener(
                            move |this, _: &ClickEvent, _, cx| this.start_queue_edit(id, cx),
                        )),
                    )
                    .child(control("queue-delete", "trash", theme.text_dim).on_click(
                        cx.listener(move |this, _: &ClickEvent, _, cx| this.remove_queued(id, cx)),
                    ))
                    .child(
                        control("queue-send-now", "send-now", theme.accent).on_click(cx.listener(
                            move |this, _: &ClickEvent, _, cx| this.send_queued_now(id, cx),
                        )),
                    )
                    .into_any_element(),
            );
        }
        let panel = div()
            .relative()
            .w(px(width))
            .h_full()
            .flex()
            .flex_col()
            .flex_none()
            .bg(theme.bg)
            .border_l_1()
            .border_color(theme.border_2)
            .on_drag_move(cx.listener(|this, event: &DragMoveEvent<ChatDrag>, _, cx| {
                this.on_chat_drag(f32::from(event.event.position.x), cx)
            }))
            // A handle over the left edge resizes the panel; an expanded panel has no
            // edge to drag.
            .when(!self.chat_expanded, |panel| {
                panel.child(
                    div()
                        .id("chat-resize")
                        .absolute()
                        .left(px(-3.0))
                        .top_0()
                        .bottom_0()
                        .w(px(6.0))
                        .cursor_col_resize()
                        .hover(|style| style.bg(gpui::rgba(0x4a8fff66)))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, event: &MouseDownEvent, _, _| {
                                this.chat_drag = Some((f32::from(event.position.x), width));
                            }),
                        )
                        .on_drag(ChatDrag, |_, _, _, cx| cx.new(|_| gpui::Empty)),
                )
            })
            .child(
                // `.chat-tabs`
                div()
                    .h(px(40.0))
                    .px(px(8.0))
                    .flex()
                    .flex_none()
                    .items_end()
                    .gap(px(2.0))
                    .border_b_1()
                    .border_color(theme.border)
                    .child(
                        tab("chat-tab", !show_request)
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                this.request_in_front = false;
                                cx.notify();
                            }))
                            .child(self.chat_agent_name())
                            .child(icon("close", 10.0, theme.text_dim)),
                    )
                    .when(has_request, |tabs| {
                        tabs.child(
                            tab("chat-request-tab", show_request)
                                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                    this.request_in_front = true;
                                    cx.notify();
                                }))
                                .child(lang.t("drawer.request")),
                        )
                    })
                    .child(div().pb(px(2.0)).child(icon_button(
                        "chat-new-tab",
                        "plus",
                        28.0,
                        theme,
                    )))
                    .child(div().flex_1())
                    // Let the panel cover the page, or fold it away.
                    .child(
                        div().pb(px(2.0)).child(
                            icon_button(
                                "chat-expand",
                                if self.chat_expanded {
                                    "shrink"
                                } else {
                                    "expand"
                                },
                                28.0,
                                theme,
                            )
                            .on_click(cx.listener(
                                |this, _: &ClickEvent, _, cx| this.toggle_chat_expanded(cx),
                            )),
                        ),
                    ),
            );
        if show_request {
            return panel.child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .child(self.views.drawer.clone()),
            );
        }
        panel
            .child(
                div()
                    .h(px(36.0))
                    .px(px(12.0))
                    .flex()
                    .flex_none()
                    .items_center()
                    .justify_end()
                    .gap(px(14.0))
                    .text_size(px(12.0))
                    .text_color(theme.text_dim)
                    .border_b_1()
                    .border_color(theme.border)
                    .child(self.lang.t(if self.agent_busy {
                        "chat.streaming"
                    } else {
                        "chat.ready"
                    }))
                    .child(self.history_menu.clone())
                    .child(
                        div()
                            .id("chat-new")
                            .px(px(8.0))
                            .py(px(3.0))
                            .rounded(px(6.0))
                            .bg(theme.surface_2)
                            // A conversation is not dropped under a running turn.
                            .when(self.agent_busy, |button| button.opacity(0.42))
                            .when(!self.agent_busy, |button| {
                                button.cursor_pointer().on_click(cx.listener(
                                    |this, _: &ClickEvent, _, cx| this.new_conversation(cx),
                                ))
                            })
                            .child(lang.t("chat.newShort")),
                    ),
            )
            .child(
                // The log, and over it the way back down for a reader who scrolled up.
                div()
                    .flex_1()
                    .min_h_0()
                    .relative()
                    .flex()
                    .flex_col()
                    .when(!at_end, |area| {
                        area.child(
                            div()
                                .id("chat-to-end")
                                .absolute()
                                .bottom(px(10.0))
                                .right(px(16.0))
                                .size(px(30.0))
                                .flex()
                                .items_center()
                                .justify_center()
                                .rounded_full()
                                .border_1()
                                .border_color(theme.border_2)
                                .bg(theme.chrome_toolbar)
                                .shadow_md()
                                .cursor_pointer()
                                .occlude()
                                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                    this.chat_scroll.scroll_to_bottom();
                                    cx.notify();
                                }))
                                .child(icon("arrow-down", 15.0, theme.text_2)),
                        )
                    })
                    .child(
                        div()
                            .id("chat-log")
                            .track_scroll(&self.chat_scroll)
                            .flex_1()
                            .min_h_0()
                            .overflow_y_scroll()
                            .p(px(16.0))
                            .flex()
                            .flex_col()
                            .gap(px(12.0))
                            .text_size(px(14.0))
                            .when(self.chat.is_empty(), |log| {
                                log.child(
                                    div()
                                        .text_color(theme.text_dim)
                                        .child(self.lang.t("chat.empty")),
                                )
                            })
                            .children(rows)
                            // A spinner while the agent works, so a silent stretch reads as work.
                            .when(self.agent_busy, |log| {
                                let seconds =
                                    self.turn_started.map_or(0, |at| at.elapsed().as_secs());
                                log.child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(8.0))
                                        .text_size(px(13.0))
                                        .text_color(theme.text_dim)
                                        .child(
                                            svg()
                                                .path("icons/loader.svg")
                                                .size(px(14.0))
                                                .flex_none()
                                                .text_color(theme.text_dim)
                                                .with_animation(
                                                    "chat-working",
                                                    Animation::new(Duration::from_secs(1)).repeat(),
                                                    |spinner, progress| {
                                                        spinner.with_transformation(
                                                            Transformation::rotate(percentage(
                                                                progress,
                                                            )),
                                                        )
                                                    },
                                                ),
                                        )
                                        .child(format!(
                                            "{} {}",
                                            lang.t("chat.working"),
                                            elapsed_label(seconds)
                                        )),
                                )
                            }),
                    ),
            )
            .when(!queue_rows.is_empty(), |panel| {
                panel.child(
                    div()
                        .px(px(12.0))
                        .pt(px(12.0))
                        .flex_none()
                        .flex()
                        .flex_col()
                        .gap(px(6.0))
                        .child(
                            div()
                                .flex()
                                .justify_between()
                                .text_size(px(11.0))
                                .text_color(theme.text_dim)
                                .child(lang.t("chat.queue.waiting"))
                                // No turn runs that would send them: the last one failed or
                                // was stopped.
                                .when(self.takes_messages(), |label| {
                                    label.child(
                                        div()
                                            .id("queue-send-on")
                                            .cursor_pointer()
                                            .text_color(theme.accent)
                                            .child(lang.t("chat.queue.sendOn"))
                                            .on_click(cx.listener(
                                                |this, _: &ClickEvent, _, cx| {
                                                    this.send_next_queued(cx)
                                                },
                                            )),
                                    )
                                }),
                        )
                        .children(queue_rows),
                )
            })
            .child(
                div().p(px(12.0)).flex_none().child(
                    div()
                        .p(px(12.0))
                        .flex()
                        .flex_col()
                        .gap(px(12.0))
                        .rounded(px(16.0))
                        .border_1()
                        .border_color(theme.border_2)
                        .bg(theme.chrome_toolbar)
                        .child(
                            message_box(&self.views.composer, cx)
                                .text_size(px(14.0))
                                .child(self.views.composer.clone()),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(14.0))
                                // In a narrow panel these give way, not the send button.
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .overflow_hidden()
                                        .flex()
                                        .items_center()
                                        .gap(px(14.0))
                                        .child(
                                            div()
                                                .id("auto-approve")
                                                .cursor_pointer()
                                                .child(footer_chip("shield", lang.t(approve_key)))
                                                .on_click(cx.listener(
                                                    |this, _: &ClickEvent, _, cx| {
                                                        this.toggle_auto_approve(cx)
                                                    },
                                                )),
                                        )
                                        .child(footer_chip("wrench", "Recon")),
                                )
                                .child(self.model_picker.clone())
                                .child(
                                    // `.composer-send`: sends what was typed, and
                                    // while the agent works it stops the turn instead.
                                    div()
                                        .id("composer-send")
                                        .size(px(32.0))
                                        .flex()
                                        .flex_none()
                                        .items_center()
                                        .justify_center()
                                        .rounded_full()
                                        .bg(if has_text || busy {
                                            theme.accent
                                        } else {
                                            theme.border_2
                                        })
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                                            if this.agent_busy {
                                                return this.stop_chat(cx);
                                            }
                                            let text =
                                                this.views.composer.read(cx).text().to_owned();
                                            this.send_chat(&text, cx);
                                        }))
                                        .child(if busy {
                                            // A square: stop.
                                            div()
                                                .size(px(11.0))
                                                .rounded(px(2.0))
                                                .bg(theme.chrome_toolbar)
                                                .into_any_element()
                                        } else {
                                            icon("send", 16.0, theme.chrome_toolbar)
                                                .into_any_element()
                                        }),
                                ),
                        ),
                ),
            )
    }
}

#[cfg(test)]
mod tests {
    use gpui::TestAppContext;

    use super::*;

    /// A field in a row like that of a queued message.
    struct Row(Entity<TextArea>);

    impl Render for Row {
        fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
            div().w(px(300.0)).flex().items_center().child(
                message_box(&self.0, cx)
                    .flex_1()
                    .min_w_0()
                    .text_size(px(13.0))
                    .child(self.0.clone()),
            )
        }
    }

    #[gpui::test]
    fn the_field_of_a_queued_message_is_as_high_as_its_words(cx: &mut TestAppContext) {
        let (row, cx) = cx.add_window_view(|_, cx| Row(cx.new(|cx| TextArea::message("", cx))));
        let field = row.read_with(cx, |row, _| row.0.clone());
        let mut size_of = |lines: usize| {
            field.update(cx, |field, cx| {
                field.set_text(vec!["words"; lines].join("\n"), cx)
            });
            cx.run_until_parked();
            let size = field.read_with(cx, |field, _| field.bounds()).unwrap().size;
            (f32::from(size.width), f32::from(size.height))
        };
        assert_eq!(size_of(1), (300.0, 22.0));
        let (_, three) = size_of(3);
        assert!((60.0..70.0).contains(&three), "{three}");
        assert_eq!(size_of(30), (300.0, 176.0));
        assert_eq!(size_of(1), (300.0, 22.0));
    }

    #[test]
    fn chat_panel_widens_only_as_far_as_window_allows() {
        // 넓은 창: 사용자가 정한 너비 그대로.
        assert_eq!(chat_panel_width(1440.0, 420.0, false, false), 420.0);
        assert_eq!(chat_panel_width(1440.0, 700.0, false, false), 700.0);
        // 페이지에 360은 남긴다.
        assert_eq!(chat_panel_width(900.0, 700.0, false, false), 540.0);
        // 좁은 창: 최소 너비를 지키되 창을 넘지는 않는다.
        assert_eq!(chat_panel_width(500.0, 420.0, false, false), 320.0);
        assert_eq!(chat_panel_width(280.0, 420.0, false, false), 280.0);
    }

    #[test]
    fn sliding_width_starts_fast_and_stops_at_end() {
        assert_eq!(slide_width(420.0, 0.0, 0.0), 420.0);
        assert_eq!(slide_width(420.0, 0.0, 1.0), 0.0);
        // 절반 시간에 이미 절반을 넘게 갔다.
        assert!(slide_width(420.0, 0.0, 0.5) < 210.0);
        assert!(slide_width(0.0, 420.0, 0.5) > 210.0);
        // 범위를 벗어난 진행도는 양 끝으로 본다.
        assert_eq!(slide_width(0.0, 420.0, 7.0), 420.0);
    }

    #[test]
    fn collapsed_has_no_width_and_expanded_fills_window() {
        assert_eq!(chat_panel_width(1440.0, 420.0, true, false), 0.0);
        assert_eq!(chat_panel_width(1440.0, 420.0, false, true), 1440.0);
    }

    #[test]
    fn elapsed_time_shows_seconds_then_minutes_and_seconds_from_1_minute() {
        assert_eq!(elapsed_label(0), "0s");
        assert_eq!(elapsed_label(59), "59s");
        assert_eq!(elapsed_label(60), "1m 0s");
        assert_eq!(elapsed_label(778), "12m 58s");
    }
}
