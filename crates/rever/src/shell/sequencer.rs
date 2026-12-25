//! Sequencer: judges how predictable a set of session tokens / CSRF values is.
//! Paste a list of tokens (one per line), or collect them by replaying a chosen
//! request N times and pulling a field from each response (through the Repeater's
//! page-`fetch` path, gated by the mass-send fence). The stats are pure compute:
//! count, length spread, a rough Shannon-entropy estimate, per-position character
//! diversity, and obvious red flags (a counter or a time, low entropy, constant
//! prefix, duplicates), ending in a plain-language verdict once there are enough
//! tokens for one.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::time::{SystemTime, UNIX_EPOCH};

use gpui::{Context, Entity, MouseButton, MouseDownEvent, div, prelude::*, px};
use rever_ui_kit::i18n::Lang;
use rever_ui_kit::text_input::TextInput;
use rever_ui_kit::theme::Theme;
use rever_ui_repeater::text_area::TextArea;

use super::intruder::input_box;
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

/// How many tokens a verdict takes. Among fewer, chance looks like a rule.
pub(crate) const ENOUGH: usize = 20;

/// The headline: are these tokens predictable?
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Verdict {
    #[default]
    TooFew,
    Predictable,
    Strong,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct TokenStats {
    pub count: usize,
    pub min_len: usize,
    pub max_len: usize,
    pub distinct: usize,
    /// Shannon entropy over all characters, in bits per character.
    pub bits_per_char: f64,
    /// Rough entropy of what varies in one token, without what a counter or a time explains.
    pub bits_per_token: f64,
    /// Length of the prefix every token shares.
    pub constant_prefix: usize,
    pub flags: Vec<TokenFlag>,
    pub verdict: Verdict,
}

/// Parse tokens from pasted text: non-empty, trimmed lines. A line that starts with `# ` is
/// what the tool says there itself, such as why it could not send.
pub(crate) fn parse_tokens(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("# "))
        .map(str::to_owned)
        .collect()
}

/// Shannon entropy (bits per symbol) of a character multiset, with how many different
/// characters it has and how many in all.
fn shannon(chars: impl Iterator<Item = char>) -> (f64, usize, usize) {
    let mut counts: HashMap<char, usize> = HashMap::new();
    for ch in chars {
        *counts.entry(ch).or_default() += 1;
    }
    let total: usize = counts.values().sum();
    let bits = |&count: &usize| {
        let share = count as f64 / total as f64;
        share * -share.log2()
    };
    (counts.values().map(bits).sum(), counts.len(), total)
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

/// The number that differs between `values`, with all its digits: `a7f-0099` and `a7f-0100`
/// give 99 and 100. `None` when something else differs too.
fn numbers_in(values: &[&str], base: u32) -> Option<Vec<u128>> {
    /// So many digits fit in the number, whatever the base.
    const DIGITS: usize = 30;
    let first = values.first()?.as_bytes();
    let shortest = values.iter().map(|value| value.len()).min()?;
    let from_start = |at: usize| values.iter().all(|v| v.as_bytes()[at] == first[at]);
    let mut start = (0..shortest).take_while(|&at| from_start(at)).count();
    let last = |value: &[u8], back: usize| value[value.len() - back];
    let from_end = |back: usize| {
        values
            .iter()
            .all(|v| last(v.as_bytes(), back) == last(first, back))
    };
    let mut end = (1..=shortest - start)
        .take_while(|&back| from_end(back))
        .count();
    // Digits that all of them share belong to the number too.
    let is_digit = |byte: u8| char::from(byte).is_digit(base);
    while end > 0 && is_digit(last(first, end)) {
        end -= 1;
    }
    while start > 0 && is_digit(first[start - 1]) && first.len() - end - start < DIGITS {
        start -= 1;
    }
    let number =
        |value: &&str| u128::from_str_radix(value.get(start..value.len() - end)?, base).ok();
    values.iter().map(number).collect()
}

/// Whether a counter or a clock explains `values`, given in the order they came: a number
/// that only goes one way, or times that are close together.
fn is_counted(values: &[&str]) -> bool {
    // Seconds since 1970, from 2001 to a year from now.
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let years = 1_000_000_000..u128::from(now.map_or(0, |now| now.as_secs())) + 31_536_000;
    let explained = |numbers: Vec<u128>| {
        let (Some(&low), Some(&high)) = (numbers.iter().min(), numbers.iter().max()) else {
            return false;
        };
        let spread = high - low;
        // Random numbers that somebody sorted go up too, and are far apart.
        let close = spread < high / 20;
        let one_way = numbers.is_sorted() || numbers.is_sorted_by(|a, b| a >= b);
        let equal_steps = numbers.len() > 2
            && numbers
                .windows(3)
                .all(|n| n[0].abs_diff(n[1]) == n[1].abs_diff(n[2]));
        // A longer number has room for a random part beside its time.
        let small = spread < 1 << 32 || (close && high < 1 << 64);
        // Among few tokens any numbers happen to go one way.
        let counter = one_way && (equal_steps || (small && numbers.len() >= ENOUGH));
        // In seconds, milliseconds, microseconds or nanoseconds.
        let units = [1, 1_000, 1_000_000, 1_000_000_000_u128];
        let time = units
            .iter()
            .any(|unit| years.contains(&(low / unit)) && years.contains(&(high / unit)));
        spread > 0 && (counter || (time && close))
    };
    [10, 16]
        .into_iter()
        .any(|base| numbers_in(values, base).is_some_and(explained))
}

/// The pieces in which `values` differ, between runs of positions that all of them share: in
/// an ObjectId the time and the counter, on both sides of the machine.
fn differing<'a>(values: &[&'a str]) -> Vec<Vec<&'a str>> {
    /// So many positions are no chance.
    const RUN: usize = 4;
    let first = values.first().copied().unwrap_or_default();
    // Only values of one length have positions to compare.
    if values
        .iter()
        .any(|value| !value.is_ascii() || value.len() != first.len())
    {
        return vec![values.to_vec()];
    }
    let mut pieces: Vec<Range<usize>> = Vec::new();
    for (at, byte) in first.bytes().enumerate() {
        if values.iter().all(|value| value.as_bytes()[at] == byte) {
            continue;
        }
        match pieces.last_mut() {
            Some(piece) if at < piece.end + RUN => piece.end = at + 1,
            _ => pieces.push(at..at + 1),
        }
    }
    let in_piece = |piece: Range<usize>| values.iter().map(|v| &v[piece.clone()]).collect();
    pieces.into_iter().map(in_piece).collect()
}

/// The parts between the separators that all `tokens` have, as in `<user>.<time>.<random>`:
/// the values of each part. Separators that differ are characters like any other.
fn parts<'a>(tokens: Vec<&'a str>) -> Vec<Vec<&'a str>> {
    let separator = |ch: char| !ch.is_alphanumeric();
    // Cut in two at the first or at the last separator, if that is the same one in all.
    let cut = |tokens: &[&'a str], last: bool| -> Option<(Vec<&'a str>, Vec<&'a str>)> {
        let mut same = None;
        let halves = tokens.iter().map(|token| {
            let at = match last {
                true => token.rfind(separator),
                false => token.find(separator),
            };
            let (before, after) = token.split_at(at?);
            let ch = after.chars().next()?;
            (*same.get_or_insert(ch) == ch).then(|| (before, &after[ch.len_utf8()..]))
        });
        halves
            .collect::<Option<Vec<_>>>()
            .map(|halves| halves.into_iter().unzip())
    };
    let (mut rest, mut parts) = (tokens, Vec::new());
    while let Some((part, after)) = cut(&rest, false) {
        parts.push(part);
        rest = after;
    }
    while let Some((before, part)) = cut(&rest, true) {
        parts.push(part);
        rest = before;
    }
    parts.push(rest);
    parts
}

/// A version 1 UUID with its time in one piece, in microseconds since 1970. Its first three
/// parts hold it in pieces, the fastest one first.
fn uuid_with_time(token: &str) -> Option<String> {
    let [low, middle, high, clock, node] = token.split('-').collect::<Vec<_>>()[..] else {
        return None;
    };
    let high = high.strip_prefix('1')?;
    if (low.len(), middle.len(), high.len()) != (8, 4, 3) {
        return None;
    }
    // In steps of 100 ns since October 1582.
    let steps = u64::from_str_radix(&format!("{high}{middle}{low}"), 16).ok()?;
    let micros = steps.checked_sub(0x01b2_1dd2_1381_4000)? / 10;
    Some(format!("{micros}-{clock}-{node}"))
}

/// The entropy of one value by its positions: a character all of them share adds nothing.
fn varying_bits(values: &[&str]) -> f64 {
    let values: Vec<Vec<char>> = values.iter().map(|value| value.chars().collect()).collect();
    let shortest = values.iter().map(Vec::len).min().unwrap_or(0);
    let at_position = |at: usize| {
        let (bits, different, total) = shannon(values.iter().map(|value| value[at]));
        // A few samples show less than there is (the Miller-Madow correction).
        bits + (different - 1) as f64 / (2.0 * total as f64 * std::f64::consts::LN_2)
    };
    (0..shortest).map(at_position).sum()
}

/// The entropy of one token without what a counter or a clock explains, and whether one of
/// them explains a part of it.
fn unexplained_bits(tokens: &[String]) -> (f64, bool) {
    let times: Option<Vec<String>> = tokens.iter().map(|token| uuid_with_time(token)).collect();
    let tokens = times.as_deref().unwrap_or(tokens);
    let (mut bits, mut counted) = (0.0, false);
    for part in parts(tokens.iter().map(String::as_str).collect()) {
        if is_counted(&part) {
            counted = true;
            continue;
        }
        for piece in differing(&part) {
            if is_counted(&piece) {
                counted = true;
            } else {
                bits += varying_bits(&piece);
            }
        }
    }
    (bits, counted)
}

/// Per-position count of distinct characters, up to the shortest token — low
/// values flag structure (a fixed byte at that position).
pub(crate) fn position_diversity(tokens: &[String]) -> Vec<usize> {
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
    if tokens.is_empty() {
        return TokenStats::default();
    }
    let count = tokens.len();
    let lens: Vec<usize> = tokens.iter().map(|t| t.chars().count()).collect();
    let min_len = *lens.iter().min().unwrap();
    let max_len = *lens.iter().max().unwrap();
    let distinct = tokens.iter().collect::<HashSet<_>>().len();
    let (bits_per_char, ..) = shannon(tokens.iter().flat_map(|token| token.chars()));
    let (bits_per_token, counted) = unexplained_bits(tokens);
    // So much can be tried through. Eight hex digits hold 32, give or take the estimate.
    let guessable = bits_per_token < 33.0;
    let constant_prefix = common_prefix_len(tokens);

    let mut flags = Vec::new();
    if count < ENOUGH {
        flags.push(TokenFlag::FewSamples);
    }
    // A time beside a long random part makes no token predictable.
    if counted && guessable {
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

    let weak = [TokenFlag::Duplicates, TokenFlag::LowEntropy];
    let verdict = if count < ENOUGH {
        Verdict::TooFew
    } else if guessable || flags.iter().any(|flag| weak.contains(flag)) {
        Verdict::Predictable
    } else {
        Verdict::Strong
    };

    TokenStats {
        count,
        min_len,
        max_len,
        distinct,
        bits_per_char,
        bits_per_token,
        constant_prefix,
        flags,
        verdict,
    }
}

/// The headline. Without a verdict it says how many tokens there are, and how many it takes.
fn verdict_text(stats: &TokenStats, lang: Lang) -> String {
    let key = match stats.verdict {
        Verdict::TooFew if stats.count == 0 => "seq.verdict.none",
        Verdict::TooFew => "seq.verdict.few",
        Verdict::Predictable => "seq.verdict.weak",
        Verdict::Strong => "seq.verdict.strong",
    };
    lang.t(key)
        .replace("{n}", &stats.count.to_string())
        .replace("{enough}", &ENOUGH.to_string())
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
        serde_json::Value::Null => None,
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
            .map(|(id, label)| {
                let on = seq.selected.as_deref() == Some(id.as_str());
                // By the request: new traffic moves the rows between a press and its release.
                div()
                    .id(format!("seq-pick-{id}"))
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

        let badge = div()
            .px(px(10.0))
            .py(px(4.0))
            .rounded(px(6.0))
            .text_size(px(13.0))
            .font_weight(gpui::FontWeight::SEMIBOLD)
            .child(verdict_text(&stats, lang));
        let verdict = match stats.verdict {
            Verdict::TooFew => badge.bg(theme.surface_3).text_color(theme.text_dim),
            Verdict::Predictable => badge.bg(theme.status_error).text_color(gpui::white()),
            Verdict::Strong => badge.bg(theme.http_2xx).text_color(gpui::white()),
        };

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

        let collect_col = div()
            .flex_none()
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
                    .child(input_box(theme, seq.field.clone()).flex_1().min_w_0())
                    .child(lang.t("seq.times"))
                    .child(input_box(theme, seq.count.clone()).w(px(52.0)))
                    .child(collect_btn),
            );

        let card = div()
            .w(px(760.0))
            .min_h(px(520.0))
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
                            .child(input_box(theme, seq.tokens.clone()).flex_1().min_h_0()),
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
        assert_eq!(parse_tokens("a\n# tab t3 is closed\n#b"), ["a", "#b"]);
    }

    /// `count` tokens, each made of its number.
    fn made(count: u64, token: impl Fn(u64) -> String) -> Vec<String> {
        (0..count).map(token).collect()
    }

    /// `len` characters of `alphabet` that nobody can tell from the others of `seed`.
    fn random(alphabet: &str, len: usize, seed: u64) -> String {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(1);
        let mut next = || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            alphabet.as_bytes()[(state >> 33) as usize % alphabet.len()] as char
        };
        (0..len).map(|_| next()).collect()
    }

    const HEX: &str = "0123456789abcdef";
    const ALPHABET: &str = "abcdefghijklmnopqrstuvwxyz0123456789";

    #[test]
    fn a_counter_or_a_time_makes_a_token_predictable_whatever_stands_beside_it() {
        const FIXED: &str = "9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c";
        const NOW: u64 = 1_735_123_456_789;
        type Token = fn(u64) -> String;
        let cases: [(&str, Token); 15] = [
            ("a counter after fixed hex", |n| {
                format!("{FIXED}-{:02}", n + 1)
            }),
            ("without a separator", |n| format!("{FIXED}{:06}", n + 95)),
            ("a number alone", |n| (1000 + n).to_string()),
            ("large steps", |n| ((n + 1) * 1_099_511_627_776).to_string()),
            ("downwards, in hex", |n| {
                format!("s{:x}z", 0xa0_0000_u64 - 7 * n)
            }),
            ("milliseconds", |n| format!("{FIXED}{}", NOW + n * n * 40)),
            ("nanoseconds, a day apart", |n| {
                (NOW * 1_000_000 + n * 86_400_123_456_789).to_string()
            }),
            ("nanoseconds in hex, not in order", |n| {
                format!("{:x}", NOW * 1_000_000 + (n * 7 % 25) * 1_234_567_890_123)
            }),
            ("a counter and a time", |n| {
                format!("user_{n}_{}", NOW * 1_000_000 + n * 987_654_321_987)
            }),
            ("a time and four random characters", |n| {
                format!("{}.{}", NOW + n * 50, random("ab-_cdefghijklm", 4, n))
            }),
            ("the same the other way round", |n| {
                format!("{}.{}", random("ab-_cdefghijklm", 4, n), NOW + n * 50)
            }),
            ("a snowflake", |n| {
                (((NOW + n * 1500 - 1_577_836_800_000) << 22) | (77 << 12) | (n % 3)).to_string()
            }),
            ("an ObjectId, one an hour", |n| {
                format!(
                    "{:08x}5f3c9a71be{:06x}",
                    NOW / 1000 + n * 3600,
                    0x5a_1b00 + n * 9
                )
            }),
            ("a uuid of version 1, not in order", |n| {
                let steps = (NOW + (n * 7 % 25) * 300_000) * 10_000 + 0x01b2_1dd2_1381_4000;
                let (low, middle) = (steps & 0xffff_ffff, steps >> 32 & 0xffff);
                format!(
                    "{low:08x}-{middle:04x}-1{:03x}-9a3f-0242ac120002",
                    steps >> 48
                )
            }),
            ("a uniqid with more entropy", |n| {
                let micros = random("0123456789", 5, n);
                format!(
                    "{:x}{micros}7.{}",
                    NOW / 1000 + 2 * n,
                    random("0123456789", 8, n)
                )
            }),
        ];
        for (what, token) in cases {
            let stats = analyze_tokens(&made(25, token));
            assert_eq!(stats.verdict, Verdict::Predictable, "{what}: {stats:?}");
            assert!(
                stats.flags.contains(&TokenFlag::Sequential),
                "{what}: {stats:?}"
            );
        }
    }

    #[test]
    fn a_long_random_part_is_strong_also_beside_a_counter_or_a_time() {
        type Token = fn(u64) -> String;
        let cases: [(&str, Token); 9] = [
            ("hex", |n| random(HEX, 32, n)),
            ("eight characters", |n| random(ALPHABET, 8, n)),
            ("a fixed prefix", |n| {
                format!(
                    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.{}",
                    random(ALPHABET, 43, n)
                )
            }),
            ("a counter and hex", |n| {
                format!("{n}-{}", random(HEX, 32, n))
            }),
            ("a time that goes over into hex", |n| {
                format!("{:012x}{}", 1_735_123_456_789 + n * 50, random(HEX, 20, n))
            }),
            ("digits after a date", |n| {
                format!("20260726{}", random("0123456789", 11, n))
            }),
            ("digits after others", |n| {
                format!("3528{}", random("0123456789", 12, n))
            }),
            ("a separator among the characters", |n| {
                random("ab-_cdefghijklmnop", 22, n)
            }),
            ("parts of a uuid", |n| {
                let part = |len, at| random(HEX, len, 5 * n + at);
                let (a, b, c) = (part(8, 0), part(4, 1), part(3, 2));
                format!("{a}-{b}-4{c}-a{}-{}", part(3, 3), part(12, 4))
            }),
        ];
        for (what, token) in cases {
            let stats = analyze_tokens(&made(25, token));
            assert_eq!(stats.verdict, Verdict::Strong, "{what}: {stats:?}");
            assert!(
                !stats.flags.contains(&TokenFlag::Sequential),
                "{what}: {stats:?}"
            );
        }
    }

    #[test]
    fn under_twenty_tokens_there_is_no_verdict_but_how_many_there_are() {
        let random = |n| random(HEX, 32, n);
        let counter = |n: u64| (1000 + n).to_string();
        for tokens in [made(1, random), made(19, random), made(19, counter)] {
            let stats = analyze_tokens(&tokens);
            assert_eq!(stats.verdict, Verdict::TooFew);
            assert!(stats.flags.contains(&TokenFlag::FewSamples));
            let text = verdict_text(&stats, Lang::En);
            assert!(text.contains(&format!("{} of 20", tokens.len())), "{text}");
        }
        assert_eq!(
            verdict_text(&analyze_tokens(&[]), Lang::En),
            "No tokens yet"
        );
        assert_eq!(analyze_tokens(&made(20, random)).verdict, Verdict::Strong);
        // What shows already is said all the same.
        let few = analyze_tokens(&made(4, counter));
        assert!(few.flags.contains(&TokenFlag::Sequential));
        // Three random numbers that happen to go up are no counter.
        let up = analyze_tokens(&tokens(&["104", "377", "911"]));
        assert!(!up.flags.contains(&TokenFlag::Sequential));
    }

    #[test]
    fn a_constant_token_is_low_entropy_and_has_a_prefix() {
        let stats = analyze_tokens(&vec!["AAAA".to_owned(); 20]);
        assert!(stats.flags.contains(&TokenFlag::LowEntropy));
        assert!(stats.flags.contains(&TokenFlag::ConstantPrefix));
        assert!(stats.flags.contains(&TokenFlag::Duplicates));
        assert!(!stats.flags.contains(&TokenFlag::Sequential));
        assert_eq!(stats.verdict, Verdict::Predictable);
        assert_eq!(stats.constant_prefix, 4);
        assert_eq!(stats.bits_per_token, 0.0);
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
        assert_eq!(extract_token(r#"{"token":null}"#, "token"), None);
    }
}
