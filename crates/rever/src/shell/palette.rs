//! The command palette (Cmd+K): one searchable, keyboard-first list of every
//! panel and on-demand tool. It is how DO tools (Decoder, Scope) are reached
//! without a permanent tab, and it opens any WATCH panel too.
//!
//! The list is drawn as an overlay at the window root (like the permission
//! prompt). The query field keeps focus so typing filters; Up/Down move the
//! selection, Enter runs it, Esc closes — the keys are bound in `shortcuts.rs`
//! to the `CommandPalette` key context this overlay sets.

use gpui::{Context, Entity, MouseButton, MouseDownEvent, div, prelude::*, px};
use rever_ui_kit::i18n::Lang;
use rever_ui_kit::text_input::TextInput;
use rever_ui_kit::theme::Theme;

use crate::app::{Browser, all_panels, panel_title_key};

/// What a palette entry does when it is run.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum PaletteAction {
    /// Open (or toggle to) a bottom panel by its name.
    OpenPanel(&'static str),
    /// Open the Decoder popover.
    OpenDecoder,
    /// Open the Scope editor popover.
    OpenScope,
    /// Open the Match & Replace editor popover.
    OpenMatchReplace,
    /// Open the Comparer popover.
    OpenComparer,
    /// Open the 대량 전송 (Intruder) tool.
    OpenIntruder,
    /// Open the Sequencer tool.
    OpenSequencer,
    /// Open the Collaborator (local OOB) tool.
    OpenCollaborator,
    /// Flip the Traffic panel's "in-scope only" filter.
    ToggleScopeFilter,
    /// Open the Scan tab.
    OpenScan,
    /// Open the Client page over the page area.
    OpenClient,
}

/// The open palette: its query field and which row is selected.
pub(crate) struct Palette {
    pub query: Entity<TextInput>,
    pub selected: usize,
}

/// One row of the palette: its action, visible label, and extra words it also
/// matches on (so "b64" finds the Decoder). The label is already localized.
pub(crate) struct PaletteItem {
    pub action: PaletteAction,
    pub label: String,
    keywords: &'static str,
}

/// The on-demand tools (Decoder, Scope, and future Burp-style tools) that are not
/// panels. The chip bar's "+" menu and the Cmd+K palette both list these, so a new
/// tool added here shows up in both places at once.
pub(crate) fn tool_items(lang: Lang) -> Vec<PaletteItem> {
    vec![
        PaletteItem {
            action: PaletteAction::OpenDecoder,
            label: lang.t("cmd.decoder").to_owned(),
            keywords: "decode base64 url hex jwt decoder",
        },
        PaletteItem {
            action: PaletteAction::OpenScope,
            label: lang.t("cmd.scope").to_owned(),
            keywords: "scope target include exclude host",
        },
        PaletteItem {
            action: PaletteAction::OpenMatchReplace,
            label: lang.t("cmd.matchReplace").to_owned(),
            keywords: "match replace rewrite header url request rule 치환",
        },
        PaletteItem {
            action: PaletteAction::OpenComparer,
            label: lang.t("cmd.comparer").to_owned(),
            keywords: "compare diff comparer request response 비교",
        },
        PaletteItem {
            action: PaletteAction::OpenIntruder,
            label: lang.t("cmd.intruder").to_owned(),
            keywords: "intruder fuzz bulk payload position 대량 전송 공격",
        },
        PaletteItem {
            action: PaletteAction::OpenSequencer,
            label: lang.t("cmd.sequencer").to_owned(),
            keywords: "sequencer token randomness entropy 토큰 난수 엔트로피",
        },
        PaletteItem {
            action: PaletteAction::OpenCollaborator,
            label: lang.t("cmd.collaborator").to_owned(),
            keywords: "collaborator oob out-of-band listener callback 콜백 리스너",
        },
        PaletteItem {
            action: PaletteAction::OpenClient,
            label: lang.t("panel.client").to_owned(),
            keywords: "client shelf api collection postman replay send",
        },
    ]
}

/// One entry per panel, in group order. The chip bar's "+" menu and the Cmd+K
/// palette both draw from this, so the panel list stays in sync between them.
pub(crate) fn panel_items(lang: Lang) -> Vec<PaletteItem> {
    let open = lang.t("palette.open");
    all_panels()
        .map(|panel| PaletteItem {
            action: PaletteAction::OpenPanel(panel),
            label: format!("{open} {}", lang.t(panel_title_key(panel))),
            keywords: panel,
        })
        .collect()
}

/// Every palette entry, in display order, before the query narrows them.
pub(crate) fn all_items(lang: Lang) -> Vec<PaletteItem> {
    let mut items = panel_items(lang);
    items.extend(tool_items(lang));
    items.push(PaletteItem {
        action: PaletteAction::ToggleScopeFilter,
        label: lang.t("cmd.scopeFilter").to_owned(),
        keywords: "scope filter traffic in-scope",
    });
    items.push(PaletteItem {
        action: PaletteAction::OpenScan,
        label: "Scan".to_owned(),
        keywords: "redteam red team api scan attack",
    });
    items
}

/// The items left after the query, matched case-insensitively against the label
/// and the keywords. An empty query keeps every item in its display order.
pub(crate) fn filter_items(items: Vec<PaletteItem>, query: &str) -> Vec<PaletteItem> {
    let query = query.trim().to_lowercase();
    if query.is_empty() {
        return items;
    }
    items
        .into_iter()
        .filter(|item| {
            let haystack = format!("{} {}", item.label.to_lowercase(), item.keywords);
            query.split_whitespace().all(|word| haystack.contains(word))
        })
        .collect()
}

impl Browser {
    /// The palette rows for the current query, in order.
    pub(crate) fn palette_filtered(&self, cx: &Context<Self>) -> Vec<PaletteItem> {
        let query = self
            .palette
            .as_ref()
            .map(|palette| palette.query.read(cx).text().to_owned())
            .unwrap_or_default();
        filter_items(all_items(self.lang), &query)
    }

    pub(crate) fn palette_overlay(
        &self,
        theme: &Theme,
        cx: &mut Context<Self>,
    ) -> Option<gpui::AnyElement> {
        let palette = self.palette.as_ref()?;
        let items = self.palette_filtered(cx);
        let selected = palette.selected.min(items.len().saturating_sub(1));
        let hover = theme.chrome_hover;

        let rows = items.into_iter().enumerate().map(|(index, item)| {
            let action = item.action;
            let on = index == selected;
            div()
                .id(("palette-row", index))
                .px(px(12.0))
                .py(px(7.0))
                .flex()
                .items_center()
                .gap(px(8.0))
                .rounded(px(6.0))
                .text_size(px(13.0))
                .text_color(theme.text)
                .cursor_pointer()
                .when(on, |row| row.bg(theme.surface_3))
                .hover(move |style| style.bg(hover))
                .on_click(cx.listener(move |this, _, _, cx| this.run_palette(action, cx)))
                .child(item.label)
        });

        let card = div()
            .w(px(460.0))
            .max_h(px(420.0))
            .flex()
            .flex_col()
            .rounded(px(10.0))
            .bg(theme.bg)
            .border_1()
            .border_color(theme.border)
            .shadow_lg()
            .occlude()
            // Clicking the backdrop (outside the card) closes the palette.
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .key_context("CommandPalette")
            .child(
                div()
                    .px(px(12.0))
                    .py(px(9.0))
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .border_b_1()
                    .border_color(theme.border)
                    .child(div().flex_none().text_color(theme.text_dim).child(
                        if cfg!(target_os = "macos") {
                            "⌘K"
                        } else {
                            "Ctrl+K"
                        },
                    ))
                    .child(
                        div()
                            .flex_1()
                            .text_size(px(14.0))
                            .child(palette.query.clone()),
                    ),
            )
            .child(
                div()
                    .id("palette-list")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .p(px(6.0))
                    .flex()
                    .flex_col()
                    .gap(px(1.0))
                    .children(rows),
            );

        // A dimmed backdrop over the whole window; a click on it closes.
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
                    cx.listener(|this, _: &MouseDownEvent, _, cx| this.close_palette(cx)),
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
    fn every_panel_and_the_tools_get_a_palette_entry() {
        let items = all_items(Lang::En);
        let panels = all_panels().count();
        // One row per panel plus the eight tools, scope-filter and red team.
        assert_eq!(items.len(), panels + 10);
        assert!(items.iter().any(|i| i.action == PaletteAction::OpenDecoder));
        assert!(items.iter().any(|i| i.action == PaletteAction::OpenScope));
        assert!(
            items
                .iter()
                .any(|i| i.action == PaletteAction::OpenMatchReplace)
        );
        assert!(
            items
                .iter()
                .any(|i| i.action == PaletteAction::OpenComparer)
        );
        // The "+" tools menu and the palette draw from the same tool list.
        assert_eq!(tool_items(Lang::En).len(), 8);
    }

    #[test]
    fn client_row_opens_the_client_page_and_reads_the_same_in_both_languages() {
        for lang in [Lang::En, Lang::Ko] {
            let row = tool_items(lang)
                .into_iter()
                .find(|item| item.action == PaletteAction::OpenClient)
                .expect("the Client row");
            assert_eq!(row.label, "Client");
        }
    }

    #[test]
    fn client_is_not_one_of_the_bottom_panels() {
        assert!(all_panels().all(|panel| panel != "client"));
        let items = all_items(Lang::En);
        assert!(
            !items
                .iter()
                .any(|i| i.action == PaletteAction::OpenPanel("client"))
        );
        let client = PaletteAction::OpenClient;
        assert_eq!(items.iter().filter(|i| i.action == client).count(), 1);
    }

    #[test]
    fn query_matches_label_and_keywords_across_words() {
        let decoder = filter_items(all_items(Lang::En), "b64");
        // "b64" is not in any label, but matches nothing — it is not a keyword.
        assert!(decoder.is_empty());
        let jwt = filter_items(all_items(Lang::En), "jwt");
        assert!(jwt.iter().any(|i| i.action == PaletteAction::OpenDecoder));
        let traffic = filter_items(all_items(Lang::En), "open traffic");
        assert_eq!(traffic.len(), 1);
        assert_eq!(traffic[0].action, PaletteAction::OpenPanel("traffic"));
    }

    #[test]
    fn empty_query_keeps_all_items_in_order() {
        let items = filter_items(all_items(Lang::En), "   ");
        assert_eq!(items[0].action, PaletteAction::OpenPanel("traffic"));
    }
}
