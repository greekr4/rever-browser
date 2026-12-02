//! The Decoder: a small on-demand popover (no permanent tab) that converts the
//! text in its field — Base64, Base64URL, URL percent, Hex, or JWT — in either
//! direction. Reached from the command palette ("Decode selection", which
//! prefills from the clipboard) and, for the agent, through the `decode_value`
//! tool, which shares the one converter in `rever_tools_inspect::crypto`.

use gpui::{Context, Entity, MouseButton, MouseDownEvent, div, prelude::*, px};
use rever_tools_inspect::crypto::{Decoded, decode_for_display};
use rever_ui_kit::text_input::TextInput;
use rever_ui_kit::theme::Theme;

use crate::app::{Browser, now_ms};

/// The formats the Decoder offers, with the label shown on each button. The
/// name is what `decode_one` takes.
pub(crate) const DECODER_FORMATS: &[(&str, &str)] = &[
    ("base64", "Base64"),
    ("base64url", "Base64URL"),
    ("url", "URL"),
    ("hex", "Hex"),
    ("jwt", "JWT"),
];

/// The open Decoder: the text field, the chosen format, and the direction.
pub(crate) struct Decoder {
    pub input: Entity<TextInput>,
    pub format: &'static str,
    pub encode: bool,
}

impl Decoder {
    /// What to show for the current input: validated text, a non-text notice, or
    /// an invalid-input rejection. JWT ignores the direction.
    pub(crate) fn display(&self, cx: &Context<Browser>) -> Decoded {
        let text = self.input.read(cx).text().to_owned();
        decode_for_display(&text, self.format, self.encode, now_ms())
    }

    /// The label shown on the chosen format's button, for the error message.
    fn format_label(&self) -> &'static str {
        DECODER_FORMATS
            .iter()
            .find(|(name, _)| *name == self.format)
            .map_or(self.format, |(_, label)| label)
    }
}

impl Browser {
    pub(crate) fn decoder_overlay(
        &self,
        theme: &Theme,
        cx: &mut Context<Self>,
    ) -> Option<gpui::AnyElement> {
        let decoder = self.decoder.as_ref()?;
        let lang = self.lang;
        let hover = theme.chrome_hover;
        // The lines to show and their color: a rejection and a non-text notice
        // read differently from plain output.
        let (out_lines, out_color): (Vec<String>, _) = match decoder.display(cx) {
            Decoded::Text(text) if text.is_empty() => {
                (vec![lang.t("decoder.output").to_owned()], theme.text_dim)
            }
            Decoded::Text(text) => (text.split('\n').map(str::to_owned).collect(), theme.text),
            Decoded::Invalid => (
                vec![
                    lang.t("decoder.invalid")
                        .replace("{fmt}", decoder.format_label()),
                ],
                theme.status_error,
            ),
            Decoded::Binary { len, hex } => (
                vec![
                    lang.t("decoder.notText").to_owned(),
                    lang.t("decoder.bytes").replace("{n}", &len.to_string()),
                    hex,
                ],
                theme.text_dim,
            ),
        };

        // One format button; the chosen one is highlighted.
        let format_btn = |name: &'static str, label: &'static str, cx: &mut Context<Self>| {
            let on = decoder.format == name;
            div()
                .id(name)
                .px(px(9.0))
                .py(px(3.0))
                .rounded(px(5.0))
                .border_1()
                .border_color(if on { theme.accent } else { theme.border_2 })
                .text_color(if on { theme.text } else { theme.text_dim })
                .when(on, |b| b.bg(theme.surface_3))
                .text_size(px(12.0))
                .cursor_pointer()
                .hover(move |s| s.bg(hover))
                .on_click(cx.listener(move |this, _, _, cx| {
                    if let Some(decoder) = this.decoder.as_mut() {
                        decoder.format = name;
                        cx.notify();
                    }
                }))
                .child(label)
        };

        // Decode / Encode toggle (hidden for JWT, which only decodes).
        let direction = (decoder.format != "jwt").then(|| {
            let dir_btn = |encode: bool, key: &'static str, cx: &mut Context<Self>| {
                let on = decoder.encode == encode;
                div()
                    .id(key)
                    .px(px(9.0))
                    .py(px(3.0))
                    .rounded(px(5.0))
                    .border_1()
                    .border_color(if on { theme.accent } else { theme.border_2 })
                    .text_color(if on { theme.text } else { theme.text_dim })
                    .when(on, |b| b.bg(theme.surface_3))
                    .text_size(px(12.0))
                    .cursor_pointer()
                    .hover(move |s| s.bg(hover))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Some(decoder) = this.decoder.as_mut() {
                            decoder.encode = encode;
                            cx.notify();
                        }
                    }))
                    .child(lang.t(key))
            };
            div()
                .flex()
                .gap(px(4.0))
                .child(dir_btn(false, "decoder.decode", cx))
                .child(dir_btn(true, "decoder.encode", cx))
        });

        let card = div()
            .w(px(520.0))
            .flex()
            .flex_col()
            .gap(px(10.0))
            .p(px(14.0))
            .rounded(px(10.0))
            .bg(theme.bg)
            .border_1()
            .border_color(theme.border)
            .shadow_lg()
            .occlude()
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            // Header: title and close.
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .child(lang.t("decoder.title")),
                    )
                    .child(
                        div()
                            .id("decoder-close")
                            .px(px(6.0))
                            .py(px(2.0))
                            .rounded(px(4.0))
                            .text_color(theme.text_dim)
                            .cursor_pointer()
                            .hover(move |s| s.bg(hover))
                            .on_click(cx.listener(|this, _, _, cx| this.close_decoder(cx)))
                            .child("✕"),
                    ),
            )
            // Format buttons + direction.
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(6.0))
                    .children(
                        DECODER_FORMATS
                            .iter()
                            .map(|&(name, label)| format_btn(name, label, cx)),
                    )
                    .child(div().flex_1())
                    .children(direction),
            )
            // Input field.
            .child(
                div()
                    .px(px(8.0))
                    .py(px(6.0))
                    .min_h(px(54.0))
                    .bg(theme.surface_2)
                    .border_1()
                    .border_color(theme.border_2)
                    .rounded(px(6.0))
                    .text_size(px(12.0))
                    .font_family("Menlo")
                    .child(decoder.input.clone()),
            )
            // Output.
            .child(
                div()
                    .px(px(8.0))
                    .py(px(6.0))
                    .min_h(px(54.0))
                    .bg(theme.surface_2)
                    .border_1()
                    .border_color(theme.border_2)
                    .rounded(px(6.0))
                    .text_size(px(12.0))
                    .font_family("Menlo")
                    .text_color(out_color)
                    .child(
                        div().flex().flex_col().gap(px(2.0)).children(
                            out_lines
                                .into_iter()
                                .map(|line| div().whitespace_normal().child(line)),
                        ),
                    ),
            );

        Some(
            div()
                .absolute()
                .inset_0()
                .flex()
                .items_start()
                .justify_center()
                .pt(px(96.0))
                .bg(gpui::rgba(0x00000066))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _: &MouseDownEvent, _, cx| this.close_decoder(cx)),
                )
                .child(card)
                .into_any_element(),
        )
    }
}
