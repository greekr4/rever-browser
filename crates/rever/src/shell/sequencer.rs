//! Sequencer: judges how predictable a set of session tokens / CSRF values is.
//! Paste a list of tokens (one per line), or collect them by replaying a chosen
//! request N times and pulling a field from each response (through the Repeater's
//! page-`fetch` path, gated by the mass-send fence). The stats are pure compute:
//! count, length spread, a rough Shannon-entropy estimate, per-position character
//! diversity, and obvious red flags (sequential/incrementing, low entropy,
//! constant prefix, duplicates), ending in a plain-language verdict.

use gpui::{Context, Entity, MouseButton, MouseDownEvent, div, prelude::*, px};
use rever_ui_kit::text_input::TextInput;
use rever_ui_kit::theme::Theme;
use rever_ui_repeater::text_area::TextArea;

use crate::app::Browser;

/// The open Sequencer.
pub(crate) struct Sequencer {
    /// Tokens, one per line (pasted or collected).
    pub tokens: Entity<TextArea>,
    /// The captured request chosen for N-times collection.
    pub selected: Option<String>,
    /// A JSON field name to pull the token from each response (empty = whole body).
    pub field: Entity<TextInput>,
    /// How many times to replay (bounded).
    pub count: Entity<TextInput>,
    pub collecting: bool,
}

// ── pure core (unit-tested) ──────────────────────────────────────────────────

/// A red flag a token set can raise.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum TokenFlag {
    FewSamples,
    Sequential,
    LowEntropy,
    ConstantPrefix,
    Duplicates,
}

impl TokenFlag {
    /// The i18n key for this flag's one-line description.
    pub(crate) fn key(self) -> &'static str {
        match self {
            TokenFlag::FewSamples => "seq.flag.few",
            TokenFlag::Sequential => "seq.flag.sequential",
            TokenFlag::LowEntropy => "seq.flag.lowEntropy",
            TokenFlag::ConstantPrefix => "seq.flag.prefix",
            TokenFlag::Duplicates => "seq.flag.duplicates",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct TokenStats {
    pub count: usize,
    pub min_len: usize,
    pub max_len: usize,
    pub distinct: usize,
    /// Shannon entropy over all characters, in bits per character.
    pub bits_per_char: f64,
    /// Rough total entropy of one token (bits/char × shortest length).
    pub bits_per_token: f64,
    /// Length of the prefix every token shares.
    pub constant_prefix: usize,
    pub flags: Vec<TokenFlag>,
    /// The headline: are these tokens predictable?
    pub predictable: bool,
}

/// Parse tokens from pasted text: non-empty, trimmed lines.
pub(crate) fn parse_tokens(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Shannon entropy (bits per symbol) of a character multiset.
fn shannon_bits_per_char(tokens: &[String]) -> f64 {
    use std::collections::HashMap;
    let mut counts: HashMap<char, u64> = HashMap::new();
    let mut total: u64 = 0;
    for token in tokens {
        for ch in token.chars() {
            *counts.entry(ch).or_default() += 1;
            total += 1;
        }
    }
    if total == 0 {
        return 0.0;
    }
    let total = total as f64;
    -counts
        .values()
        .map(|&c| {
            let p = c as f64 / total;
            p * p.log2()
        })
        .sum::<f64>()
}

/// The length of the common prefix shared by every token.
fn common_prefix_len(tokens: &[String]) -> usize {
    let Some(first) = tokens.first() else {
        return 0;
    };
    let first: Vec<char> = first.chars().collect();
    let mut len = first.len();
    for token in &tokens[1..] {
        let shared = first
            .iter()
            .zip(token.chars())
            .take(len)
            .take_while(|(a, b)| **a == *b)
            .count();
        len = shared;
        if len == 0 {
            break;
        }
    }
    len
}

/// Whether the tokens form an arithmetic progression of integers (in input
/// order): the classic "incrementing session id" tell.
fn looks_sequential(tokens: &[String]) -> bool {
    if tokens.len() < 3 {
        return false;
    }
    let Some(nums): Option<Vec<i128>> = tokens.iter().map(|t| t.parse::<i128>().ok()).collect()
    else {
        return false;
    };
    let step = nums[1] - nums[0];
    step != 0 && nums.windows(2).all(|w| w[1] - w[0] == step)
}

/// Per-position count of distinct characters, up to the shortest token — low
/// values flag structure (a fixed byte at that position).
pub(crate) fn position_diversity(tokens: &[String]) -> Vec<usize> {
    use std::collections::HashSet;
    let min_len = tokens.iter().map(|t| t.chars().count()).min().unwrap_or(0);
    (0..min_len)
        .map(|i| {
            tokens
                .iter()
                .filter_map(|t| t.chars().nth(i))
                .collect::<HashSet<_>>()
                .len()
        })
        .collect()
}

/// Analyse a token set.
pub(crate) fn analyze_tokens(tokens: &[String]) -> TokenStats {
    use std::collections::HashSet;
    if tokens.is_empty() {
        return TokenStats::default();
    }
    let count = tokens.len();
    let lens: Vec<usize> = tokens.iter().map(|t| t.chars().count()).collect();
    let min_len = *lens.iter().min().unwrap();
    let max_len = *lens.iter().max().unwrap();
    let distinct = tokens.iter().collect::<HashSet<_>>().len();
    let bits_per_char = shannon_bits_per_char(tokens);
    let bits_per_token = bits_per_char * min_len as f64;
    let constant_prefix = common_prefix_len(tokens);

    let mut flags = Vec::new();
    if count < 20 {
        flags.push(TokenFlag::FewSamples);
    }
    if looks_sequential(tokens) {
        flags.push(TokenFlag::Sequential);
    }
    // < 2 bits/char is far below what a random token (base64 ≈ 6, hex ≈ 4) shows.
    if bits_per_char < 2.0 {
        flags.push(TokenFlag::LowEntropy);
    }
    // A shared prefix spanning most of the shortest token means little varies.
    if min_len > 0 && constant_prefix * 2 >= min_len {
        flags.push(TokenFlag::ConstantPrefix);
    }
    if distinct < count {
        flags.push(TokenFlag::Duplicates);
    }

    // Predictable if it increments, repeats, carries almost no entropy, or the
    // varying part of each token is too small to resist guessing.
    let predictable = flags.contains(&TokenFlag::Sequential)
        || flags.contains(&TokenFlag::Duplicates)
        || flags.contains(&TokenFlag::LowEntropy)
        || bits_per_token < 32.0;

    TokenStats {
        count,
        min_len,
        max_len,
        distinct,
        bits_per_char,
        bits_per_token,
        constant_prefix,
        flags,
        predictable,
    }
}

/// Pull a token out of one response body: a JSON string field by name, or (empty
/// field) the trimmed body. `None` when the field is absent or not a string.
pub(crate) fn extract_token(body: &str, field: &str) -> Option<String> {
    let field = field.trim();
    if field.is_empty() {
        let token = body.trim();
        return (!token.is_empty()).then(|| token.to_owned());
    }
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    match value.get(field)? {
        serde_json::Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    }
}

// ── overlay ──────────────────────────────────────────────────────────────────

impl Browser {
    pub(crate) fn sequencer_overlay(
        &self,
        theme: &Theme,
        cx: &mut Context<Self>,
    ) -> Option<gpui::AnyElement> {
        let seq = self.sequencer.as_ref()?;
        let lang = self.lang;
        let hover = theme.chrome_hover;
        let tokens = parse_tokens(seq.tokens.read(cx).text());
        let stats = analyze_tokens(&tokens);

        // The captured-request picker (for N-times collection).
        let rows: Vec<(String, String)> = {
            use rever_core::traffic::{ListFilter, Source};
            let store = self
                .stores
                .traffic
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            store
                .list(&ListFilter {
                    source: Source::All,
                    ..ListFilter::default()
                })
                .into_iter()
                .take(80)
                .map(|r| (r.request_id.clone(), format!("{} {}", r.method, r.url)))
                .collect()
        };
        let picker_rows: Vec<gpui::AnyElement> = rows
            .into_iter()
            .enumerate()
            .map(|(i, (id, label))| {
                let on = seq.selected.as_deref() == Some(id.as_str());
                div()
                    .id(("seq-pick", i))
                    .px(px(6.0))
                    .py(px(3.0))
                    .rounded(px(4.0))
                    .text_size(px(11.0))
                    .font_family("Menlo")
                    .text_color(if on { theme.text } else { theme.text_2 })
                    .when(on, |r| r.bg(theme.surface_3))
                    .cursor_pointer()
                    .hover(move |s| s.bg(hover))
                    .on_click(
                        cx.listener(move |this, _, _, cx| this.sequencer_pick(id.clone(), cx)),
                    )
                    .child(div().truncate().child(label))
                    .into_any_element()
            })
            .collect();

        // Verdict badge.
        let verdict = div()
            .px(px(10.0))
            .py(px(4.0))
            .rounded(px(6.0))
            .text_size(px(13.0))
            .font_weight(gpui::FontWeight::SEMIBOLD)
            .when(stats.count == 0, |b| {
                b.bg(theme.surface_3).text_color(theme.text_dim)
            })
            .when(stats.count > 0 && stats.predictable, |b| {
                b.bg(theme.status_error).text_color(gpui::white())
            })
            .when(stats.count > 0 && !stats.predictable, |b| {
                b.bg(theme.http_2xx).text_color(gpui::white())
            })
            .child(if stats.count == 0 {
                lang.t("seq.verdict.none").to_owned()
            } else if stats.predictable {
                lang.t("seq.verdict.weak").to_owned()
            } else {
                lang.t("seq.verdict.strong").to_owned()
            });

        let stat_line = |label: &str, value: String| {
            div()
                .flex()
                .justify_between()
                .text_size(px(12.0))
                .child(div().text_color(theme.text_dim).child(label.to_owned()))
                .child(div().font_family("Menlo").child(value))
        };

        // Per-position character diversity: low numbers mark a fixed byte.
        let diversity = position_diversity(&tokens);
        let diversity_text = if diversity.is_empty() {
            String::new()
        } else {
            diversity
                .iter()
                .take(32)
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join(" ")
        };
        let diversity_block = div()
            .flex()
            .flex_col()
            .gap(px(2.0))
            .child(
                div()
                    .text_size(px(11.0))
                    .text_color(theme.text_dim)
                    .child(lang.t("seq.diversity")),
            )
            .child(
                div()
                    .text_size(px(11.0))
                    .font_family("Menlo")
                    .whitespace_normal()
                    .child(diversity_text),
            );

        let flags_block = div()
            .flex()
            .flex_col()
            .gap(px(2.0))
            .children(stats.flags.iter().map(|flag| {
                div()
                    .text_size(px(12.0))
                    .text_color(theme.status_warn)
                    .child(format!("⚠ {}", lang.t(flag.key())))
            }));

        let stats_col = div()
            .w(px(260.0))
            .flex_none()
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(verdict)
            .child(stat_line(lang.t("seq.count"), stats.count.to_string()))
            .child(stat_line(
                lang.t("seq.length"),
                format!("{}~{}", stats.min_len, stats.max_len),
            ))
            .child(stat_line(
                lang.t("seq.distinct"),
                format!("{}/{}", stats.distinct, stats.count),
            ))
            .child(stat_line(
                lang.t("seq.entropy"),
                format!("{:.1} bits/char", stats.bits_per_char),
            ))
            .child(stat_line(
                lang.t("seq.perToken"),
                format!("~{:.0} bits", stats.bits_per_token),
            ))
            .child(stat_line(
                lang.t("seq.prefix"),
                stats.constant_prefix.to_string(),
            ))
            .child(diversity_block)
            .child(flags_block);

        // Collection controls.
        let collect_btn = div()
            .id("seq-collect")
            .px(px(12.0))
            .py(px(4.0))
            .rounded(px(6.0))
            .text_size(px(12.0))
            .font_weight(gpui::FontWeight::SEMIBOLD)
            .cursor_pointer()
            .bg(if seq.collecting {
                theme.surface_3
            } else {
                theme.accent
            })
            .text_color(if seq.collecting {
                theme.text_dim
            } else {
                gpui::rgb(0xffffff)
            })
            .hover(|s| s.opacity(0.9))
            .child(lang.t(if seq.collecting {
                "seq.collecting"
            } else {
                "seq.collect"
            }))
            .on_click(cx.listener(|this, _, _, cx| this.run_sequencer_collect(cx)));

        let input_box = |child: gpui::AnyElement| {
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
        };

        let collect_col = div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(px(5.0))
            .child(
                div()
                    .text_size(px(11.0))
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(theme.text_dim)
                    .child(lang.t("seq.collectTitle")),
            )
            .child(
                div()
                    .id("seq-picker")
                    .h(px(90.0))
                    .overflow_y_scroll()
                    .bg(theme.surface_2)
                    .border_1()
                    .border_color(theme.border_2)
                    .rounded(px(5.0))
                    .p(px(2.0))
                    .flex()
                    .flex_col()
                    .gap(px(1.0))
                    .children(picker_rows),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .text_size(px(12.0))
                    .text_color(theme.text_dim)
                    .child(lang.t("seq.field"))
                    .child(
                        input_box(seq.field.clone().into_any_element())
                            .flex_1()
                            .min_w_0(),
                    )
                    .child(lang.t("seq.times"))
                    .child(input_box(seq.count.clone().into_any_element()).w(px(52.0)))
                    .child(collect_btn),
            );

        let card = div()
            .w(px(760.0))
            .h(px(520.0))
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
                            .child(lang.t("seq.title")),
                    )
                    .child(
                        div()
                            .id("seq-close")
                            .px(px(6.0))
                            .py(px(2.0))
                            .rounded(px(4.0))
                            .text_color(theme.text_dim)
                            .cursor_pointer()
                            .hover(move |s| s.bg(hover))
                            .on_click(cx.listener(|this, _, _, cx| this.close_sequencer(cx)))
                            .child("✕"),
                    ),
            )
            .child(collect_col)
            .child(
                div()
                    .flex()
                    .gap(px(12.0))
                    .flex_1()
                    .min_h_0()
                    .child(
                        div()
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
                                    .child(lang.t("seq.tokens")),
                            )
                            .child(
                                input_box(seq.tokens.clone().into_any_element())
                                    .flex_1()
                                    .min_h_0(),
                            ),
                    )
                    .child(stats_col),
            );

        Some(
            div()
                .absolute()
                .inset_0()
                .flex()
                .items_start()
                .justify_center()
                .pt(px(60.0))
                .bg(gpui::rgba(0x00000066))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _: &MouseDownEvent, _, cx| this.close_sequencer(cx)),
                )
                .child(card)
                .into_any_element(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tokens(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parse_tokens_trims_and_drops_blanks() {
        assert_eq!(parse_tokens("a\n  b \n\n c\n"), ["a", "b", "c"]);
    }

    #[test]
    fn sequential_integers_are_flagged_and_predictable() {
        let stats = analyze_tokens(&tokens(&["1000", "1001", "1002", "1003"]));
        assert!(stats.flags.contains(&TokenFlag::Sequential));
        assert!(stats.predictable);
    }

    #[test]
    fn a_constant_token_is_low_entropy_and_has_a_prefix() {
        let stats = analyze_tokens(&tokens(&["AAAA", "AAAA", "AAAA"]));
        assert!(stats.flags.contains(&TokenFlag::LowEntropy));
        assert!(stats.flags.contains(&TokenFlag::ConstantPrefix));
        assert!(stats.flags.contains(&TokenFlag::Duplicates));
        assert!(stats.predictable);
        assert_eq!(stats.constant_prefix, 4);
    }

    #[test]
    fn long_varied_tokens_read_as_strong() {
        // 30 distinct 32-char tokens over a 36-symbol alphabet, each position
        // independently varied by an LCG → high entropy (~5 bits/char), > 32 bits
        // per token, no flags that force "predictable".
        const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
        let toks: Vec<String> = (0..30u64)
            .map(|i| {
                let mut state = i.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(1);
                (0..32)
                    .map(|_| {
                        state = state
                            .wrapping_mul(6364136223846793005)
                            .wrapping_add(1442695040888963407);
                        ALPHABET[((state >> 33) as usize) % ALPHABET.len()] as char
                    })
                    .collect()
            })
            .collect();
        let stats = analyze_tokens(&toks);
        assert!(
            stats.bits_per_char > 2.0,
            "bits/char {}",
            stats.bits_per_char
        );
        assert!(!stats.predictable, "flags: {:?}", stats.flags);
    }

    #[test]
    fn common_prefix_is_measured() {
        assert_eq!(
            common_prefix_len(&tokens(&["sess_a", "sess_b", "sess_c"])),
            5
        );
        assert_eq!(common_prefix_len(&tokens(&["abc", "xyz"])), 0);
    }

    #[test]
    fn position_diversity_spots_a_fixed_column() {
        // Every token shares position 0 ('Z'); position 1 varies.
        let div = position_diversity(&tokens(&["Za", "Zb", "Zc"]));
        assert_eq!(div[0], 1);
        assert_eq!(div[1], 3);
    }

    #[test]
    fn extract_token_reads_a_json_field_or_the_whole_body() {
        assert_eq!(
            extract_token(r#"{"token":"abc123"}"#, "token").as_deref(),
            Some("abc123")
        );
        assert_eq!(
            extract_token("  raw-token  ", "").as_deref(),
            Some("raw-token")
        );
        assert_eq!(extract_token(r#"{"x":1}"#, "token"), None);
    }
}
