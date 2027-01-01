//! The Scope editor: a small popover (reached from the palette) over the one
//! shared target scope. It edits an include list and an exclude list of
//! host/path globs; Save writes them to settings and into
//! `rever_scope::scope_rules` (which the Traffic "in-scope only" filter reads and
//! whatever an agent or a scan sends has to pass) and `rever_scope::scope` (the hosts
//! an agent sees and may change), so one scope drives every consumer.

use gpui::{App, Context, Entity, MouseButton, MouseDownEvent, div, prelude::*, px};
use rever_scope::scope_rules::{ScopeRules, get_rules, parse_list};
use rever_ui_kit::i18n::Lang;
use rever_ui_kit::platform::SECONDARY;
use rever_ui_kit::text_input::TextInput;
use rever_ui_kit::theme::Theme;

use crate::app::Browser;

/// The open Scope editor: the two glob lists as space/comma-separated fields.
pub(crate) struct ScopeEditor {
    pub include: Entity<TextInput>,
    pub exclude: Entity<TextInput>,
}

impl ScopeEditor {
    /// The rules as they are typed.
    pub(crate) fn rules(&self, cx: &App) -> ScopeRules {
        ScopeRules {
            include: parse_list(self.include.read(cx).text()),
            exclude: parse_list(self.exclude.read(cx).text()),
        }
    }
}

/// What is said below each field about a rule in it that cannot be read. With such a rule the
/// scope is not saved: it would let nothing out, or hold nothing.
pub(crate) fn refusals(rules: &ScopeRules, lang: Lang) -> [Option<String>; 2] {
    [rules.unread_include(), rules.unread_exclude()]
        .map(|rule| Some(lang.t("scope.refused").replace("{rule}", rule?)))
}

/// What the user reads about a saved rule that cannot be read. An empty one stands for a part
/// of the saved scope.
pub(crate) fn unread_text(rule: &str, lang: Lang) -> String {
    if rule.is_empty() {
        lang.t("scope.lost").replace("{key}", SECONDARY)
    } else {
        lang.t("scope.unread").replace("{rule}", rule)
    }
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

        let field = |label_key: &'static str,
                     hint_key: &'static str,
                     input: Entity<TextInput>,
                     refusal: Option<String>| {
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
                .children(refusal.map(|refusal| {
                    div()
                        .text_size(px(11.0))
                        .text_color(theme.status_error)
                        .child(refusal)
                }))
        };

        let [include_refusal, exclude_refusal] = refusals(&editor.rules(cx), lang);
        let refused = include_refusal.is_some() || exclude_refusal.is_some();
        // What of the saved scope could not be read stands in no field.
        let held = get_rules();
        let lost = held.unread().filter(|rule| rule.is_empty()).map(|rule| {
            div()
                .text_size(px(11.0))
                .text_color(theme.status_error)
                .child(unread_text(rule, lang))
        });

        let save = div()
            .id("scope-save")
            .px(px(12.0))
            .py(px(5.0))
            .rounded(px(6.0))
            .bg(theme.accent)
            .text_color(gpui::rgb(0xffffff))
            .text_size(px(12.0))
            .cursor_pointer()
            .when(refused, |save| save.opacity(0.5).cursor_default())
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
                include_refusal,
            ))
            .child(field(
                "scope.exclude",
                "scope.excludeHint",
                editor.exclude.clone(),
                exclude_refusal,
            ))
            .children(lost)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rule_that_cannot_be_read_is_refused_at_its_field() {
        let refusals = |include: &str, exclude: &str, lang| {
            let (include, exclude) = (parse_list(include), parse_list(exclude));
            refusals(&ScopeRules { include, exclude }, lang)
        };
        let typed = "https://example.com/shop, example.com:8443 api.*.example.com 한글.kr";
        assert_eq!(refusals(typed, "/logout*", Lang::En), [None, None]);
        assert_eq!(refusals("", "", Lang::En), [None, None]);
        for (lang, words) in [
            (Lang::En, "cannot be read as a scope rule"),
            (Lang::Ko, "스코프 규칙으로 읽을 수 없어 저장하지 않습니다"),
        ] {
            let [include, exclude] = refusals("a.test shop..test", "", lang);
            let include = include.unwrap();
            assert!(include.contains(words) && include.contains("shop..test"));
            assert_eq!(exclude, None);
            // A path alone is for the exclude field.
            let [include, exclude] = refusals("/logout", "example.com:x", lang);
            assert!(include.unwrap().contains("/logout"));
            assert!(exclude.unwrap().contains("example.com:x"));
        }
    }
}
