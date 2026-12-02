//! 대량 전송 (Intruder): a Burp-Intruder-style tool. Load one captured request,
//! mark ONE position by wrapping a substring in `§…§`, give a payload list (one
//! per line) or a numeric range, and the tool fires one request per payload
//! through the SAME page-`fetch` path the Repeater uses (so it carries the tab's
//! cookies/TLS). Results land in a sortable table; rows whose status or length
//! differ from the majority are highlighted — the signal a tester looks for.
//!
//! FENCE: every target is gated by `rever_scope::fence::active_send_block`, which
//! only lets a send out to loopback, a marked lab target, or a host inside an
//! active scope. A payload aimed at any other host is refused with a message, not
//! sent — so the tool never floods an arbitrary public host.

use gpui::{Context, Entity, MouseButton, MouseDownEvent, div, prelude::*, px};
use rever_core::traffic::StoredRequest;
use rever_tools_http::RequestSpec;
use rever_ui_kit::text_input::TextInput;
use rever_ui_kit::theme::Theme;
use rever_ui_repeater::text_area::TextArea;

use crate::app::Browser;

/// The position marker. A substring wrapped in a pair of these is replaced by
/// each payload (Burp's `§`).
pub(crate) const MARK: char = '§';

/// How payloads are produced.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum PayloadMode {
    List,
    Range,
}

/// Which column the results table is sorted by.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum SortBy {
    Order,
    Status,
    Length,
    Time,
}

/// One finished (or refused) request in the results table.
#[derive(Clone, Debug)]
pub(crate) struct IntruderRow {
    pub payload: String,
    pub status: u16,
    pub length: usize,
    pub ms: u64,
    pub error: Option<String>,
    /// The raw request text actually sent (payload applied), so the row can be
    /// reopened in the Repeater.
    pub applied: String,
}

/// The open 대량 전송 tool. The request/payload text and the numeric range live in
/// their own input entities; `results` fill in as sends complete.
pub(crate) struct Intruder {
    /// The editable raw request, with `§…§` around the varied position.
    pub request: Entity<TextArea>,
    /// Payload list, one per line (List mode).
    pub payloads: Entity<TextArea>,
    pub mode: PayloadMode,
    pub range_from: Entity<TextInput>,
    pub range_to: Entity<TextInput>,
    pub range_step: Entity<TextInput>,
    pub concurrency: Entity<TextInput>,
    pub delay_ms: Entity<TextInput>,
    pub results: Vec<IntruderRow>,
    pub running: bool,
    pub sort: SortBy,
    pub sort_asc: bool,
}

// ── overlay ──────────────────────────────────────────────────────────────────

/// A small boxed input field, like the Decoder's.
fn input_box(theme: &Theme, child: impl IntoElement) -> gpui::Div {
    div()
        .px(px(6.0))
        .py(px(4.0))
        .bg(theme.surface_2)
        .border_1()
        .border_color(theme.border_2)
        .rounded(px(5.0))
        .text_size(px(12.0))
        .font_family("Menlo")
        .child(child)
}

impl Browser {
    pub(crate) fn intruder_overlay(
        &self,
        theme: &Theme,
        cx: &mut Context<Self>,
    ) -> Option<gpui::AnyElement> {
        let it = self.intruder.as_ref()?;
        let lang = self.lang;
        let hover = theme.chrome_hover;
        let running = it.running;

        // Mode / sort pill buttons share one look.
        let pill = |id: &'static str, label: String, on: bool| {
            div()
                .id(gpui::SharedString::from(id.to_owned()))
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
                .child(label)
        };

        // Left: the editable request with the § hint.
        let left = div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(px(4.0))
            .child(
                div()
                    .text_size(px(11.0))
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(theme.text_dim)
                    .child(lang.t("intr.request")),
            )
            .child(
                div()
                    .text_size(px(11.0))
                    .text_color(theme.text_dim)
                    .child(lang.t("intr.markHint")),
            )
            .child(
                input_box(theme, it.request.clone())
                    .flex_1()
                    .min_h(px(150.0)),
            );

        // Right: payload source + options + run.
        let mode_row = div()
            .flex()
            .gap(px(4.0))
            .child(
                pill(
                    "intr-mode-list",
                    lang.t("intr.modeList").to_owned(),
                    it.mode == PayloadMode::List,
                )
                .on_click(
                    cx.listener(|this, _, _, cx| this.set_intruder_mode(PayloadMode::List, cx)),
                ),
            )
            .child(
                pill(
                    "intr-mode-range",
                    lang.t("intr.modeRange").to_owned(),
                    it.mode == PayloadMode::Range,
                )
                .on_click(
                    cx.listener(|this, _, _, cx| this.set_intruder_mode(PayloadMode::Range, cx)),
                ),
            );

        let payload_source = if it.mode == PayloadMode::List {
            input_box(theme, it.payloads.clone())
                .flex_1()
                .min_h(px(90.0))
                .into_any_element()
        } else {
            div()
                .flex()
                .items_center()
                .gap(px(6.0))
                .text_size(px(12.0))
                .text_color(theme.text_dim)
                .child(lang.t("intr.from"))
                .child(input_box(theme, it.range_from.clone()).w(px(64.0)))
                .child(lang.t("intr.to"))
                .child(input_box(theme, it.range_to.clone()).w(px(64.0)))
                .child(lang.t("intr.step"))
                .child(input_box(theme, it.range_step.clone()).w(px(52.0)))
                .into_any_element()
        };

        let options = div()
            .flex()
            .items_center()
            .gap(px(8.0))
            .text_size(px(12.0))
            .text_color(theme.text_dim)
            .child(lang.t("intr.concurrency"))
            .child(input_box(theme, it.concurrency.clone()).w(px(48.0)))
            .child(lang.t("intr.delay"))
            .child(input_box(theme, it.delay_ms.clone()).w(px(64.0)));

        let run_label = if running {
            lang.t("intr.stop")
        } else {
            lang.t("intr.run")
        };
        let run_btn = div()
            .id("intr-run")
            .px(px(14.0))
            .py(px(5.0))
            .rounded(px(6.0))
            .text_size(px(12.0))
            .font_weight(gpui::FontWeight::SEMIBOLD)
            .cursor_pointer()
            .bg(if running {
                theme.status_error
            } else {
                theme.accent
            })
            .text_color(gpui::white())
            .hover(|s| s.opacity(0.9))
            .child(run_label)
            .on_click(cx.listener(|this, _, _, cx| {
                if this.intruder.as_ref().is_some_and(|it| it.running) {
                    this.stop_intruder(cx);
                } else {
                    this.run_intruder(cx);
                }
            }));

        let right = div()
            .w(px(320.0))
            .flex_none()
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(
                div()
                    .text_size(px(11.0))
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(theme.text_dim)
                    .child(lang.t("intr.payloads")),
            )
            .child(mode_row)
            .child(payload_source)
            .child(options)
            .child(div().flex().justify_end().child(run_btn));

        // The results table.
        let flags = outlier_flags(&it.results);
        let order = sorted_indices(&it.results, it.sort, it.sort_asc);
        let header_cell = |id: &'static str, label: &str, by: SortBy, width: Option<f32>| {
            let on = it.sort == by;
            let text = if on {
                format!("{label} {}", if it.sort_asc { "▲" } else { "▼" })
            } else {
                label.to_owned()
            };
            let mut cell = div()
                .id(gpui::SharedString::from(id.to_owned()))
                .px(px(6.0))
                .py(px(3.0))
                .text_size(px(11.0))
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(theme.text_dim)
                .cursor_pointer()
                .hover(move |s| s.bg(hover))
                .child(text)
                .on_click(cx.listener(move |this, _, _, cx| this.sort_intruder(by, cx)));
            cell = match width {
                Some(w) => cell.w(px(w)).flex_none(),
                None => cell.flex_1().min_w_0(),
            };
            cell
        };

        let result_rows: Vec<gpui::AnyElement> = order
            .iter()
            .map(|&i| {
                let r = &it.results[i];
                let flagged = flags[i];
                let status_text = if let Some(err) = &r.error {
                    err.clone()
                } else {
                    r.status.to_string()
                };
                div()
                    .id(("intr-row", i))
                    .flex()
                    .items_center()
                    .px(px(2.0))
                    .py(px(1.0))
                    .text_size(px(12.0))
                    .font_family("Menlo")
                    .when(flagged, |row| row.bg(theme.surface_3))
                    .text_color(if r.error.is_some() {
                        theme.status_error
                    } else if flagged {
                        theme.status_warn
                    } else {
                        theme.text
                    })
                    .hover(move |s| s.bg(hover))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| this.intruder_open_repeater(i, cx)))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .px(px(6.0))
                            .child(r.payload.clone()),
                    )
                    .child(
                        div()
                            .w(px(180.0))
                            .flex_none()
                            .truncate()
                            .px(px(6.0))
                            .child(status_text),
                    )
                    .child(
                        div()
                            .w(px(80.0))
                            .flex_none()
                            .px(px(6.0))
                            .child(r.length.to_string()),
                    )
                    .child(
                        div()
                            .w(px(70.0))
                            .flex_none()
                            .px(px(6.0))
                            .child(format!("{}", r.ms)),
                    )
                    .into_any_element()
            })
            .collect();

        let count = it.results.len();
        let table = div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .child(
                div()
                    .flex()
                    .border_b_1()
                    .border_color(theme.border)
                    .child(header_cell(
                        "intr-h-pay",
                        lang.t("intr.colPayload"),
                        SortBy::Order,
                        None,
                    ))
                    .child(header_cell(
                        "intr-h-status",
                        lang.t("intr.colStatus"),
                        SortBy::Status,
                        Some(180.0),
                    ))
                    .child(header_cell(
                        "intr-h-len",
                        lang.t("intr.colLength"),
                        SortBy::Length,
                        Some(80.0),
                    ))
                    .child(header_cell(
                        "intr-h-time",
                        lang.t("intr.colTime"),
                        SortBy::Time,
                        Some(70.0),
                    )),
            )
            .child(
                div()
                    .id("intr-results")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .children(result_rows),
            );

        let card = div()
            .w(px(820.0))
            .h(px(600.0))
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
                            .flex()
                            .items_baseline()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .child(lang.t("intr.title")),
                            )
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(theme.text_dim)
                                    .child(format!("{count}")),
                            ),
                    )
                    .child(
                        div()
                            .id("intr-close")
                            .px(px(6.0))
                            .py(px(2.0))
                            .rounded(px(4.0))
                            .text_color(theme.text_dim)
                            .cursor_pointer()
                            .hover(move |s| s.bg(hover))
                            .on_click(cx.listener(|this, _, _, cx| this.close_intruder(cx)))
                            .child("✕"),
                    ),
            )
            .child(
                div()
                    .flex()
                    .gap(px(12.0))
                    .flex_none()
                    .h(px(220.0))
                    .child(left)
                    .child(right),
            )
            .child(table);

        Some(
            div()
                .absolute()
                .inset_0()
                .flex()
                .items_start()
                .justify_center()
                .pt(px(52.0))
                .bg(gpui::rgba(0x00000066))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _: &MouseDownEvent, _, cx| this.close_intruder(cx)),
                )
                .child(card)
                .into_any_element(),
        )
    }
}

// ── pure core (unit-tested) ──────────────────────────────────────────────────

/// Build an editable raw-request text from a captured request: `METHOD URL`, then
/// one `Name: Value` header per line, a blank line, then the body.
pub(crate) fn raw_from_stored(req: &StoredRequest) -> String {
    let mut out = format!("{} {}\n", req.method, req.url);
    if let Some(headers) = &req.request_headers {
        for (name, value) in headers {
            out.push_str(&format!("{name}: {value}\n"));
        }
    }
    out.push('\n');
    if let Some(body) = &req.request_post_data {
        out.push_str(body);
    }
    out
}

/// Parse the editable text back into a `RequestSpec`. The first non-empty line is
/// `METHOD URL`; following lines are `Name: Value` headers until a blank line;
/// everything after the blank line is the body.
pub(crate) fn parse_editable(text: &str) -> Result<RequestSpec, String> {
    let mut lines = text.lines();
    let request_line = lines
        .by_ref()
        .find(|line| !line.trim().is_empty())
        .ok_or("empty request")?;
    let (method, url) = request_line
        .trim()
        .split_once(char::is_whitespace)
        .ok_or("request line must be 'METHOD URL'")?;
    let url = url.trim();
    if url.is_empty() {
        return Err("request line is missing a URL".to_owned());
    }
    let mut headers = rever_core::traffic::Headers::new();
    for line in lines.by_ref() {
        if line.trim().is_empty() {
            break;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| format!("header line is not 'Name: Value': {line}"))?;
        headers.insert(name.trim().to_owned(), value.trim().to_owned());
    }
    let body: String = lines.collect::<Vec<_>>().join("\n");
    Ok(RequestSpec {
        url: url.to_owned(),
        method: method.trim().to_uppercase(),
        headers,
        body: (!body.is_empty()).then_some(body),
    })
}

/// Replace the first `§…§` span (markers included) with `payload`. `None` when the
/// text has no complete marker pair.
pub(crate) fn apply_payload(template: &str, payload: &str) -> Option<String> {
    let start = template.find(MARK)?;
    let after = start + MARK.len_utf8();
    let rel_end = template[after..].find(MARK)?;
    let end = after + rel_end + MARK.len_utf8();
    let mut out = String::with_capacity(template.len());
    out.push_str(&template[..start]);
    out.push_str(payload);
    out.push_str(&template[end..]);
    Some(out)
}

/// Whether the text carries a complete `§…§` marker pair.
pub(crate) fn has_marker(text: &str) -> bool {
    apply_payload(text, "").is_some()
}

/// The hard cap on how many payloads one run expands to, so a huge range or list
/// can't become an unstoppable flood.
pub(crate) const MAX_PAYLOADS: usize = 1000;

/// Payloads from a textarea: non-empty lines, trimmed of trailing CR, capped.
pub(crate) fn expand_list(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .take(MAX_PAYLOADS)
        .collect()
}

/// Payloads from an inclusive numeric range `from..=to` stepping by `|step|`
/// (0 → 1), ascending or descending to match `from`/`to`. Capped at `MAX_PAYLOADS`.
pub(crate) fn expand_range(from: i64, to: i64, step: i64) -> Vec<String> {
    let step = step.unsigned_abs().max(1);
    let mut out = Vec::new();
    let mut n = from;
    if from <= to {
        while n <= to && out.len() < MAX_PAYLOADS {
            out.push(n.to_string());
            n = n.saturating_add_unsigned(step);
        }
    } else {
        while n >= to && out.len() < MAX_PAYLOADS {
            out.push(n.to_string());
            n = n.saturating_sub_unsigned(step);
        }
    }
    out
}

/// Flag the rows whose status OR response length differs from the majority
/// (mode) value — the anomaly a tester scans for. All-equal columns flag nothing;
/// with fewer than three rows nothing is flagged (no reliable majority).
pub(crate) fn outlier_flags(rows: &[IntruderRow]) -> Vec<bool> {
    if rows.len() < 3 {
        return vec![false; rows.len()];
    }
    let mode_of = |vals: &[i64]| -> Option<i64> {
        use std::collections::HashMap;
        let mut counts: HashMap<i64, usize> = HashMap::new();
        for &v in vals {
            *counts.entry(v).or_default() += 1;
        }
        counts.into_iter().max_by_key(|&(_, c)| c).map(|(v, _)| v)
    };
    let statuses: Vec<i64> = rows.iter().map(|r| i64::from(r.status)).collect();
    let lengths: Vec<i64> = rows.iter().map(|r| r.length as i64).collect();
    let status_mode = mode_of(&statuses);
    let length_mode = mode_of(&lengths);
    rows.iter()
        .map(|r| {
            status_mode.is_some_and(|m| i64::from(r.status) != m)
                || length_mode.is_some_and(|m| r.length as i64 != m)
        })
        .collect()
}

/// The results in display order for the current sort.
pub(crate) fn sorted_indices(rows: &[IntruderRow], by: SortBy, asc: bool) -> Vec<usize> {
    let mut idx: Vec<usize> = (0..rows.len()).collect();
    idx.sort_by(|&a, &b| {
        let ord = match by {
            SortBy::Order => a.cmp(&b),
            SortBy::Status => rows[a].status.cmp(&rows[b].status),
            SortBy::Length => rows[a].length.cmp(&rows[b].length),
            SortBy::Time => rows[a].ms.cmp(&rows[b].ms),
        };
        if asc { ord } else { ord.reverse() }
    });
    idx
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored() -> StoredRequest {
        StoredRequest {
            url: "http://localhost:3000/login?x=1".into(),
            method: "POST".into(),
            request_headers: Some(
                [("Content-Type".to_owned(), "application/json".to_owned())]
                    .into_iter()
                    .collect(),
            ),
            request_post_data: Some(r#"{"user":"admin"}"#.into()),
            ..StoredRequest::default()
        }
    }

    #[test]
    fn raw_round_trips_through_parse() {
        let raw = raw_from_stored(&stored());
        let spec = parse_editable(&raw).unwrap();
        assert_eq!(spec.method, "POST");
        assert_eq!(spec.url, "http://localhost:3000/login?x=1");
        assert_eq!(
            spec.headers.get("Content-Type").map(String::as_str),
            Some("application/json")
        );
        assert_eq!(spec.body.as_deref(), Some(r#"{"user":"admin"}"#));
    }

    #[test]
    fn parse_rejects_a_bad_request_line() {
        assert!(parse_editable("GET\n\n").is_err());
        assert!(parse_editable("   \n").is_err());
    }

    #[test]
    fn apply_payload_replaces_the_marked_span_only() {
        let t = "POST http://h/\n\n{\"u\":\"§admin§\"}";
        assert_eq!(
            apply_payload(t, "root"),
            Some("POST http://h/\n\n{\"u\":\"root\"}".into())
        );
        // A marked position in the URL works too.
        let u = "GET http://h/user/§1§?x=1\n\n";
        assert_eq!(
            apply_payload(u, "99"),
            Some("GET http://h/user/99?x=1\n\n".into())
        );
    }

    #[test]
    fn apply_payload_is_none_without_a_marker_pair() {
        assert!(apply_payload("GET http://h/\n\nno marker", "x").is_none());
        // A single marker is not a pair.
        assert!(apply_payload("GET http://h/§only\n\n", "x").is_none());
        assert!(has_marker("a §x§ b"));
        assert!(!has_marker("a b"));
    }

    #[test]
    fn expand_list_keeps_nonempty_lines_and_caps() {
        assert_eq!(expand_list("a\n\n b \nc\r\n"), ["a", "b", "c"]);
        let many = "x\n".repeat(MAX_PAYLOADS + 50);
        assert_eq!(expand_list(&many).len(), MAX_PAYLOADS);
    }

    #[test]
    fn expand_range_is_inclusive_and_handles_step_and_direction() {
        assert_eq!(expand_range(1, 5, 1), ["1", "2", "3", "4", "5"]);
        assert_eq!(expand_range(0, 10, 5), ["0", "5", "10"]);
        assert_eq!(expand_range(3, 1, 1), ["3", "2", "1"]);
        // step 0 is treated as 1.
        assert_eq!(expand_range(1, 2, 0), ["1", "2"]);
    }

    fn row(status: u16, length: usize) -> IntruderRow {
        IntruderRow {
            payload: String::new(),
            status,
            length,
            ms: 0,
            error: None,
            applied: String::new(),
        }
    }

    #[test]
    fn outlier_flags_mark_rows_off_the_majority() {
        let rows = [row(200, 100), row(200, 100), row(200, 100), row(403, 20)];
        assert_eq!(outlier_flags(&rows), [false, false, false, true]);
        // A length anomaly alone (same status) is still flagged.
        let rows = [row(200, 100), row(200, 100), row(200, 9999)];
        assert_eq!(outlier_flags(&rows), [false, false, true]);
        // Fewer than three rows: no reliable majority, nothing flagged.
        assert_eq!(outlier_flags(&[row(200, 1), row(500, 2)]), [false, false]);
    }

    #[test]
    fn sorted_indices_orders_by_column_and_direction() {
        let rows = [row(200, 30), row(500, 10), row(404, 20)];
        assert_eq!(sorted_indices(&rows, SortBy::Status, true), [0, 2, 1]);
        assert_eq!(sorted_indices(&rows, SortBy::Length, false), [0, 2, 1]);
    }
}
