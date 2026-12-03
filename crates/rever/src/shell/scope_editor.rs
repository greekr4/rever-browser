//! The Scope editor: a small popover (reached from the palette) over the one
//! shared target scope. It edits an include list and an exclude list of
//! host/path globs; Save writes them to settings and into
//! `rever_scope::scope_rules` (which the Traffic "in-scope only" filter reads)
//! and `rever_scope::scope` (which the Red Team fence honors), so one scope
//! drives every consumer.

use gpui::{Context, Entity, MouseButton, MouseDownEvent, div, prelude::*, px};
use rever_ui_kit::text_input::TextInput;
use rever_ui_kit::theme::Theme;

use crate::app::Browser;

/// The open Scope editor: the two glob lists as space/comma-separated fields.
pub(crate) struct ScopeEditor {
    pub include: Entity<TextInput>,
    pub exclude: Entity<TextInput>,
}

impl Browser {
    pub(crate) fn scope_editor_overlay(
        &self,
        theme: &Theme,
        cx: &mut Context<Self>,
    ) -> Option<gpui::AnyElement> {
        let editor = self.scope_editor.as_ref()?;
        let lang = self.lang;
        let hover = theme.chrome_hover;

        let field = |label_key: &'static str, hint_key: &'static str, input: Entity<TextInput>| {
            div()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(
                    div()
                        .text_size(px(12.0))
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .child(lang.t(label_key)),
                )
                .child(
                    div()
                        .px(px(8.0))
                        .py(px(5.0))
                        .bg(theme.surface_2)
                        .border_1()
                        .border_color(theme.border_2)
                        .rounded(px(6.0))
                        .text_size(px(12.0))
                        .font_family("Menlo")
                        .child(input),
                )
                .child(
                    div()
                        .text_size(px(10.0))
                        .text_color(theme.text_dim)
                        .child(lang.t(hint_key)),
                )
        };

        let save = div()
            .id("scope-save")
            .px(px(12.0))
            .py(px(5.0))
            .rounded(px(6.0))
            .bg(theme.accent)
            .text_color(gpui::rgb(0xffffff))
            .text_size(px(12.0))
            .cursor_pointer()
            .on_click(cx.listener(|this, _, _, cx| this.save_scope_editor(cx)))
            .child(lang.t("scope.save"));

        let card = div()
            .w(px(520.0))
            .flex()
            .flex_col()
            .gap(px(12.0))
            .p(px(14.0))
            .rounded(px(10.0))
            .bg(theme.bg)
            .border_1()
            .border_color(theme.border)
            .shadow_lg()
            .occlude()
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .child(lang.t("scope.title")),
                    )
                    .child(
                        div()
                            .id("scope-close")
                            .px(px(6.0))
                            .py(px(2.0))
                            .rounded(px(4.0))
                            .text_color(theme.text_dim)
                            .cursor_pointer()
                            .hover(move |s| s.bg(hover))
                            .on_click(cx.listener(|this, _, _, cx| this.close_scope_editor(cx)))
                            .child("✕"),
                    ),
            )
            .child(field(
                "scope.include",
                "scope.includeHint",
                editor.include.clone(),
            ))
            .child(field(
                "scope.exclude",
                "scope.excludeHint",
                editor.exclude.clone(),
            ))
            .child(div().flex().justify_end().child(save));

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
                    cx.listener(|this, _: &MouseDownEvent, _, cx| this.close_scope_editor(cx)),
                )
                .child(card)
                .into_any_element(),
        )
    }
}
