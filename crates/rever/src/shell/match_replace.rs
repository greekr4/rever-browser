//! The Match & Replace editor: a small popover (reached from "+ 더보기" → 도구,
//! or Cmd+K) over the one shared rule list in `rever_scope::match_replace`.
//!
//! Each row is one rule: an on/off toggle, a Header/Url kind switch, the pattern
//! and replacement fields, and (for a Header rule) a URL filter. Save writes the
//! rows to settings and into the shared store, which the network request editor
//! (`crate::intercept`) and the Repeater read — so a header rule rewrites every
//! outgoing request and a Url rule rewrites a replayed request's target.

use gpui::{Context, Entity, MouseButton, MouseDownEvent, div, prelude::*, px};
use rever_scope::match_replace::{MatchKind, MatchReplaceRule};
use rever_ui_kit::text_input::TextInput;
use rever_ui_kit::theme::Theme;

use crate::app::Browser;

/// One editable rule row: its three text fields plus the toggles the shell draws.
pub(crate) struct RuleRow {
    pub enabled: bool,
    pub kind: MatchKind,
    pub pattern: Entity<TextInput>,
    pub replacement: Entity<TextInput>,
    pub url_filter: Entity<TextInput>,
}

impl RuleRow {
    /// A fresh, enabled Header row with empty fields.
    pub(crate) fn empty(cx: &mut Context<Browser>) -> Self {
        Self {
            enabled: true,
            kind: MatchKind::Header,
            pattern: cx.new(|cx| TextInput::new("", cx)),
            replacement: cx.new(|cx| TextInput::new("", cx)),
            url_filter: cx.new(|cx| TextInput::new("", cx)),
        }
    }

    /// A row filled from a stored rule.
    pub(crate) fn from_rule(rule: &MatchReplaceRule, cx: &mut Context<Browser>) -> Self {
        let field = |text: &str, cx: &mut Context<Browser>| {
            let input = cx.new(|cx| TextInput::new("", cx));
            if !text.is_empty() {
                input.update(cx, |input, cx| input.set_text(text.to_owned(), cx));
            }
            input
        };
        Self {
            enabled: rule.enabled,
            kind: rule.kind,
            pattern: field(&rule.pattern, cx),
            replacement: field(&rule.replacement, cx),
            url_filter: field(&rule.url_filter, cx),
        }
    }

    fn to_rule(&self, cx: &Context<Browser>) -> MatchReplaceRule {
        MatchReplaceRule {
            enabled: self.enabled,
            kind: self.kind,
            pattern: self.pattern.read(cx).text().to_owned(),
            replacement: self.replacement.read(cx).text().to_owned(),
            url_filter: self.url_filter.read(cx).text().to_owned(),
        }
    }
}

/// The open editor: the working rows.
pub(crate) struct MatchReplaceEditor {
    pub rows: Vec<RuleRow>,
}

impl MatchReplaceEditor {
    /// The rows as rules to persist. Rows with a blank pattern are dropped so a
    /// half-typed row left behind does not become a live (empty-match) rule.
    pub(crate) fn to_rules(&self, cx: &Context<Browser>) -> Vec<MatchReplaceRule> {
        self.rows
            .iter()
            .map(|row| row.to_rule(cx))
            .filter(|rule| !rule.pattern.trim().is_empty())
            .collect()
    }
}

impl Browser {
    pub(crate) fn match_replace_overlay(
        &self,
        theme: &Theme,
        cx: &mut Context<Self>,
    ) -> Option<gpui::AnyElement> {
        let editor = self.match_replace.as_ref()?;
        let lang = self.lang;
        let hover = theme.chrome_hover;

        // One field box around a text input.
        let field = |input: Entity<TextInput>| {
            div()
                .flex_1()
                .min_w_0()
                .px(px(8.0))
                .py(px(5.0))
                .bg(theme.surface_2)
                .border_1()
                .border_color(theme.border_2)
                .rounded(px(6.0))
                .text_size(px(12.0))
                .font_family("Menlo")
                .child(input)
        };

        let rows: Vec<gpui::AnyElement> = editor
            .rows
            .iter()
            .enumerate()
            .map(|(index, row)| {
                let is_header = row.kind == MatchKind::Header;
                // On/off toggle.
                let toggle = div()
                    .id(("mr-enabled", index))
                    .w(px(34.0))
                    .py(px(3.0))
                    .flex_none()
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded(px(5.0))
                    .border_1()
                    .border_color(if row.enabled {
                        theme.accent
                    } else {
                        theme.border_2
                    })
                    .text_color(if row.enabled {
                        theme.text
                    } else {
                        theme.text_dim
                    })
                    .when(row.enabled, |b| b.bg(theme.surface_3))
                    .text_size(px(11.0))
                    .cursor_pointer()
                    .hover(move |s| s.bg(hover))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.toggle_match_replace_enabled(index, cx)
                    }))
                    .child(lang.t(if row.enabled { "mr.on" } else { "mr.off" }));

                // Header / Url kind switch.
                let kind_btn = |kind: MatchKind, key: &'static str, cx: &mut Context<Self>| {
                    let on = row.kind == kind;
                    div()
                        .id((key, index))
                        .px(px(8.0))
                        .py(px(3.0))
                        .flex_none()
                        .rounded(px(5.0))
                        .border_1()
                        .border_color(if on { theme.accent } else { theme.border_2 })
                        .text_color(if on { theme.text } else { theme.text_dim })
                        .when(on, |b| b.bg(theme.surface_3))
                        .text_size(px(11.0))
                        .cursor_pointer()
                        .hover(move |s| s.bg(hover))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.set_match_replace_kind(index, kind, cx)
                        }))
                        .child(lang.t(key))
                };

                let delete =
                    div()
                        .id(("mr-delete", index))
                        .px(px(6.0))
                        .py(px(3.0))
                        .flex_none()
                        .rounded(px(5.0))
                        .text_color(theme.text_dim)
                        .cursor_pointer()
                        .hover(move |s| s.bg(hover))
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.delete_match_replace_rule(index, cx)
                        }))
                        .child("✕");

                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(toggle)
                            .child(kind_btn(MatchKind::Header, "mr.header", cx))
                            .child(kind_btn(MatchKind::Url, "mr.url", cx))
                            .child(div().flex_1())
                            .child(delete),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(field(row.pattern.clone()))
                            .child(div().flex_none().text_color(theme.text_dim).child("→"))
                            .child(field(row.replacement.clone())),
                    )
                    // The URL filter only means something for a header rule.
                    .when(is_header, |block| {
                        block.child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .flex_none()
                                        .text_size(px(11.0))
                                        .text_color(theme.text_dim)
                                        .child(lang.t("mr.urlFilter")),
                                )
                                .child(field(row.url_filter.clone())),
                        )
                    })
                    .into_any_element()
            })
            .collect();

        let add = div()
            .id("mr-add")
            .px(px(10.0))
            .py(px(4.0))
            .flex_none()
            .rounded(px(6.0))
            .border_1()
            .border_color(theme.border_2)
            .text_color(theme.text_dim)
            .text_size(px(12.0))
            .cursor_pointer()
            .hover(move |s| s.bg(hover))
            .on_click(cx.listener(|this, _, _, cx| this.add_match_replace_rule(cx)))
            .child(lang.t("mr.add"));

        let save = div()
            .id("mr-save")
            .px(px(12.0))
            .py(px(5.0))
            .rounded(px(6.0))
            .bg(theme.accent)
            .text_color(gpui::rgb(0xffffff))
            .text_size(px(12.0))
            .cursor_pointer()
            .on_click(cx.listener(|this, _, _, cx| this.save_match_replace(cx)))
            .child(lang.t("mr.save"));

        let card = div()
            .w(px(560.0))
            .max_h(px(520.0))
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
                            .child(lang.t("mr.title")),
                    )
                    .child(
                        div()
                            .id("mr-close")
                            .px(px(6.0))
                            .py(px(2.0))
                            .rounded(px(4.0))
                            .text_color(theme.text_dim)
                            .cursor_pointer()
                            .hover(move |s| s.bg(hover))
                            .on_click(cx.listener(|this, _, _, cx| this.close_match_replace(cx)))
                            .child("✕"),
                    ),
            )
            .child(
                div()
                    .text_size(px(11.0))
                    .text_color(theme.text_dim)
                    .child(lang.t("mr.hint")),
            )
            .child(
                div()
                    .id("mr-list")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .gap(px(12.0))
                    .children(rows),
            )
            .children(self.match_replace_kept.unread().into_iter().map(|name| {
                div()
                    .text_size(px(11.0))
                    .text_color(theme.text_dim)
                    .child(lang.t("kept.unread").replace("{name}", &name))
            }))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(add)
                    .child(save),
            );

        Some(
            div()
                .absolute()
                .inset_0()
                .flex()
                .items_start()
                .justify_center()
                .pt(px(72.0))
                .bg(gpui::rgba(0x00000066))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _: &MouseDownEvent, _, cx| this.close_match_replace(cx)),
                )
                .child(card)
                .into_any_element(),
        )
    }
}
