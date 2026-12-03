//! The Comparer: a small popover (reached from "+ 더보기" → 도구, or Cmd+K) that
//! diffs two captured requests. Pick two rows from the recent-traffic list and
//! it shows a line-by-line diff of their query, headers and body, reusing the
//! shared `rever_analysis::request_diff::diff_requests` the agent's request-diff
//! tool already uses, so the two never drift.

use std::sync::PoisonError;

use gpui::{Context, MouseButton, MouseDownEvent, div, prelude::*, px};
use rever_analysis::request_diff::{Change, ChangeType, diff_requests};
use rever_core::traffic::{ListFilter, Source, StoredRequest};
use rever_ui_kit::theme::Theme;
use serde_json::Value;

use crate::app::Browser;

/// The open Comparer: the request ids picked for the two sides (at most two).
#[derive(Default)]
pub(crate) struct Comparer {
    pub selected: Vec<String>,
}

impl Comparer {
    /// Pick or unpick a request. Picking an already-picked one removes it;
    /// a third pick drops the older of the two held.
    pub(crate) fn pick(&mut self, request_id: String) {
        if let Some(at) = self.selected.iter().position(|id| *id == request_id) {
            self.selected.remove(at);
            return;
        }
        if self.selected.len() == 2 {
            self.selected.remove(0);
        }
        self.selected.push(request_id);
    }
}

/// A short, human value for a diff side: a JSON string without its quotes, else
/// the compact JSON.
fn value_text(value: &Option<Value>) -> String {
    match value {
        None => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

/// `method url` cut to a readable length for a picker row.
fn row_label(request: &StoredRequest) -> String {
    format!("{} {}", request.method, request.url)
}

impl Browser {
    pub(crate) fn comparer_overlay(
        &self,
        theme: &Theme,
        cx: &mut Context<Self>,
    ) -> Option<gpui::AnyElement> {
        let comparer = self.comparer.as_ref()?;
        let lang = self.lang;
        let hover = theme.chrome_hover;

        // Read the store once: owned rows for the picker and clones of the two
        // picked requests, so nothing borrows the lock into the render.
        let (rows, picked): (Vec<(String, String)>, Vec<StoredRequest>) = {
            let store = self
                .stores
                .traffic
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            // Every captured item, live and imported, newest first.
            let filter = ListFilter {
                source: Source::All,
                ..ListFilter::default()
            };
            let rows = store
                .list(&filter)
                .into_iter()
                .map(|request| (request.request_id.clone(), row_label(request)))
                .collect();
            let picked = comparer
                .selected
                .iter()
                .filter_map(|id| store.get(id).cloned())
                .collect();
            (rows, picked)
        };

        // The picker: each captured request, marked A or B when picked.
        let list_rows: Vec<gpui::AnyElement> = rows
            .into_iter()
            .enumerate()
            .map(|(row_index, (id, label))| {
                let slot = comparer.selected.iter().position(|picked| *picked == id);
                let badge = slot.map(|index| if index == 0 { "A" } else { "B" });
                let picked = badge.is_some();
                div()
                    .id(("cmp-row", row_index))
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .px(px(8.0))
                    .py(px(4.0))
                    .rounded(px(5.0))
                    .text_size(px(12.0))
                    .font_family("Menlo")
                    .text_color(if picked { theme.text } else { theme.text_2 })
                    .cursor_pointer()
                    .when(picked, |row| row.bg(theme.surface_3))
                    .hover(move |s| s.bg(hover))
                    .on_click(cx.listener(move |this, _, _, cx| this.comparer_pick(id.clone(), cx)))
                    .when_some(badge, |row, badge| {
                        row.child(
                            div()
                                .flex_none()
                                .w(px(16.0))
                                .text_color(theme.accent)
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .child(badge),
                        )
                    })
                    .when(badge.is_none(), |row| {
                        row.child(div().flex_none().w(px(16.0)))
                    })
                    .child(div().flex_1().min_w_0().truncate().child(label))
                    .into_any_element()
            })
            .collect();

        // The diff, once two are picked.
        let diff_block: gpui::AnyElement = if picked.len() == 2 {
            let changes = diff_requests(&picked[0], &picked[1]);
            if changes.is_empty() {
                div()
                    .p(px(10.0))
                    .text_size(px(12.0))
                    .text_color(theme.text_dim)
                    .child(lang.t("cmp.identical"))
                    .into_any_element()
            } else {
                div()
                    .flex()
                    .flex_col()
                    .gap(px(2.0))
                    .children(
                        changes
                            .into_iter()
                            .map(|change| change_line(&change, theme)),
                    )
                    .into_any_element()
            }
        } else {
            div()
                .p(px(10.0))
                .text_size(px(12.0))
                .text_color(theme.text_dim)
                .child(lang.t("cmp.pickTwo"))
                .into_any_element()
        };

        let card = div()
            .w(px(640.0))
            .max_h(px(540.0))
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
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .child(lang.t("cmp.title")),
                    )
                    .child(
                        div()
                            .id("cmp-close")
                            .px(px(6.0))
                            .py(px(2.0))
                            .rounded(px(4.0))
                            .text_color(theme.text_dim)
                            .cursor_pointer()
                            .hover(move |s| s.bg(hover))
                            .on_click(cx.listener(|this, _, _, cx| this.close_comparer(cx)))
                            .child("✕"),
                    ),
            )
            .child(
                div()
                    .flex()
                    .gap(px(10.0))
                    .min_h_0()
                    .flex_1()
                    // The picker column.
                    .child(
                        div()
                            .w(px(260.0))
                            .flex_none()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(theme.text_dim)
                                    .pb(px(4.0))
                                    .child(lang.t("cmp.traffic")),
                            )
                            .child(
                                div()
                                    .id("cmp-picker")
                                    .flex_1()
                                    .min_h_0()
                                    .overflow_y_scroll()
                                    .flex()
                                    .flex_col()
                                    .gap(px(1.0))
                                    .children(list_rows),
                            ),
                    )
                    // The diff column.
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(theme.text_dim)
                                    .pb(px(4.0))
                                    .child(lang.t("cmp.diff")),
                            )
                            .child(
                                div()
                                    .id("cmp-diff")
                                    .flex_1()
                                    .min_h_0()
                                    .overflow_y_scroll()
                                    .bg(theme.surface_2)
                                    .border_1()
                                    .border_color(theme.border_2)
                                    .rounded(px(6.0))
                                    .text_size(px(12.0))
                                    .font_family("Menlo")
                                    .child(diff_block),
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
                .pt(px(72.0))
                .bg(gpui::rgba(0x00000066))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _: &MouseDownEvent, _, cx| this.close_comparer(cx)),
                )
                .child(card)
                .into_any_element(),
        )
    }
}

/// One diff line: a sign and color by change kind, then the key and values.
fn change_line(change: &Change, theme: &Theme) -> gpui::AnyElement {
    let (sign, color, text) = match change.kind {
        ChangeType::Added => (
            "+",
            theme.http_2xx,
            format!("{} = {}", change.key, value_text(&change.to)),
        ),
        ChangeType::Removed => (
            "−",
            theme.status_error,
            format!("{} = {}", change.key, value_text(&change.from)),
        ),
        ChangeType::Changed => (
            "~",
            theme.status_warn,
            format!(
                "{}: {} → {}",
                change.key,
                value_text(&change.from),
                value_text(&change.to)
            ),
        ),
    };
    div()
        .flex()
        .gap(px(6.0))
        .px(px(8.0))
        .py(px(2.0))
        .text_color(color)
        .child(div().flex_none().child(sign))
        .child(div().flex_1().min_w_0().whitespace_normal().child(text))
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use rever_core::traffic::StoredRequest;
    use serde_json::json;

    use super::*;

    #[test]
    fn pick_holds_two_and_a_third_drops_the_older() {
        let mut comparer = Comparer::default();
        comparer.pick("a".into());
        comparer.pick("b".into());
        assert_eq!(comparer.selected, ["a", "b"]);
        // A third pick drops the oldest (A), keeping the newest two.
        comparer.pick("c".into());
        assert_eq!(comparer.selected, ["b", "c"]);
    }

    #[test]
    fn picking_a_selected_item_unpicks_it() {
        let mut comparer = Comparer::default();
        comparer.pick("a".into());
        comparer.pick("b".into());
        comparer.pick("a".into());
        assert_eq!(comparer.selected, ["b"]);
    }

    #[test]
    fn value_text_strips_json_string_quotes_but_keeps_other_json() {
        assert_eq!(value_text(&Some(json!("en"))), "en");
        assert_eq!(value_text(&Some(json!(true))), "true");
        assert_eq!(value_text(&None), "");
    }

    #[test]
    fn diff_of_two_captured_requests_reports_query_header_and_body_changes() {
        // The Comparer's diff is `diff_requests`; this guards the wiring with the
        // two requests the UI feeds it.
        let request = |url: &str, token: &str, body: &str| StoredRequest {
            url: url.into(),
            method: "POST".into(),
            request_headers: Some(
                [("X-Token".to_owned(), token.to_owned())]
                    .into_iter()
                    .collect(),
            ),
            request_post_data: Some(body.into()),
            ..StoredRequest::default()
        };
        let a = request("https://a.com/x?lang=en", "aaa", r#"{"remember":false}"#);
        let b = request("https://a.com/x?lang=ko", "bbb", r#"{"remember":true}"#);
        let changes = diff_requests(&a, &b);
        let keys: Vec<&str> = changes.iter().map(|change| change.key.as_str()).collect();
        assert!(keys.contains(&"query.lang"));
        assert!(keys.contains(&"headers.x-token"));
        assert!(keys.contains(&"body.remember"));
    }
}
