//! Port of `src/renderer/src/components/panels/ConsolePanel.tsx` — the console panel:
//! the page's console output, a Clear button and a JavaScript command line.
//!
//! The React component polled the main process over IPC; this view reads the
//! [`TrafficStore`] it is given, and the host calls [`ConsolePanel::refresh`] when
//! something new arrived. Running a command needs the page, which the host owns: the
//! view records the command, emits [`Evaluate`], and the host answers with
//! [`ConsolePanel::finish_eval`].

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use gpui::{
    ClickEvent, Context, Div, Entity, EventEmitter, Focusable, FollowMode, KeyDownEvent,
    ListAlignment, ListState, Rgba, Window, div, list, prelude::*, px,
};
use rever_core::traffic::{ConsoleEntry, MAX_CONSOLE, TrafficStore};
use rever_formats::console_format::{EvalOutput, EvalReply, format_eval_result};
use rever_ui_kit::i18n::Lang;
use rever_ui_kit::tail_list;
use rever_ui_kit::text_input::Submitted;
use rever_ui_kit::theme::{Theme, ThemeMode};

use crate::command_input::CommandInput;
use crate::{MONO, StatusTokens, format_time, panel_empty};

/// `console:list` in `src/main/index.ts` returns at most this many entries per call.
pub const POLL_LIMIT: usize = 200;

/// `TYPE_COLOR[e.type] ?? 'var(--text)'`.
pub fn type_color(kind: &str, theme: &Theme, tokens: &StatusTokens) -> Rgba {
    match kind {
        "error" => theme.status_error,
        "warning" | "warn" => theme.status_warn,
        "info" => tokens.info,
        "debug" => theme.text_dim,
        "command" => theme.text_2,
        // "log", "result" and every type without an entry.
        _ => theme.text,
    }
}

/// Chrome-style markers for lines typed into the command line and their output.
pub fn type_label(kind: &str) -> &str {
    match kind {
        "command" => "›",
        "result" => "‹",
        other => other,
    }
}

/// JavaScript's `String.prototype.trim`: Rust's `trim` also strips U+0085 and leaves
/// the byte order mark.
fn js_trim(text: &str) -> &str {
    text.trim_matches(|c: char| (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}')
}

/// The expression `run` evaluates for what was typed, or `None` when there is nothing.
pub fn prepare_command(input: &str) -> Option<String> {
    Some(js_trim(input))
        .filter(|expr| !expr.is_empty())
        .map(str::to_owned)
}

/// What `console:evaluate` appends before evaluating.
pub fn command_entry(expression: &str, ts: u64) -> ConsoleEntry {
    ConsoleEntry {
        ts,
        kind: "command".into(),
        text: expression.into(),
        ..ConsoleEntry::default()
    }
}

/// What `console:evaluate` appends once the page answered.
pub fn output_entry(output: &EvalOutput, ts: u64) -> ConsoleEntry {
    ConsoleEntry {
        ts,
        kind: if output.is_error { "error" } else { "result" }.into(),
        text: output.text.clone(),
        ..ConsoleEntry::default()
    }
}

/// The entries the panel shows, and where the next poll starts (`entries` and
/// `lastTsRef` in the component).
///
/// The component kept `lastTs = last.ts + 1`, which drops an entry stamped in the same
/// millisecond as the last one read. Polling once a second, that almost never happened.
/// Here the host refreshes as entries arrive, where it would drop the second of any two
/// lines logged back to back, and the output of a command that ran within a millisecond.
/// So the position is the last time read plus how many entries of that time were read.
///
/// shortcut: if the store evicts already-read entries of that last millisecond (over
/// `MAX_CONSOLE` lines in it), new ones of the same millisecond are skipped as in the
/// component; a sequence number in `TrafficStore` would remove the guess.
#[derive(Default)]
pub struct ConsoleLog {
    entries: Vec<ConsoleEntry>,
    last_ts: u64,
    read_at_last_ts: usize,
}

impl ConsoleLog {
    pub fn entries(&self) -> &[ConsoleEntry] {
        &self.entries
    }

    /// Append what the store logged since the last poll; returns how many entries came.
    /// The panel holds as many lines as the store does: past that its first ones go.
    pub fn poll(&mut self, store: &TrafficStore) -> usize {
        let mut already_read = self.read_at_last_ts;
        let next: Vec<&ConsoleEntry> = store
            .console_since(Some(self.last_ts))
            .into_iter()
            .filter(|entry| {
                let skip = entry.ts == self.last_ts && already_read > 0;
                already_read -= usize::from(skip);
                !skip
            })
            .collect();
        let Some(last) = next.last() else {
            return 0;
        };
        let at_last_ts = next.iter().filter(|entry| entry.ts == last.ts).count();
        self.read_at_last_ts = if last.ts == self.last_ts {
            self.read_at_last_ts + at_last_ts
        } else {
            at_last_ts
        };
        self.last_ts = last.ts;
        // What the limit cuts off is not read again, as in `console:list`.
        let shown = &next[next.len().saturating_sub(POLL_LIMIT)..];
        self.entries
            .extend(shown.iter().map(|entry| (*entry).clone()));
        let over = self.entries.len().saturating_sub(MAX_CONSOLE);
        self.entries.drain(..over);
        shown.len()
    }

    /// Empty the panel and the store's log.
    pub fn clear(&mut self, store: &mut TrafficStore) {
        store.clear_console();
        self.entries.clear();
        self.last_ts = 0;
        self.read_at_last_ts = 0;
    }
}

/// The expressions that were run, and where Up/Down currently points
/// (`historyRef` and `histIdxRef`; `None` is the component's -1).
#[derive(Clone, Default)]
pub struct CommandHistory {
    items: Vec<String>,
    index: Option<usize>,
}

impl CommandHistory {
    pub fn push(&mut self, expression: String) {
        self.items.push(expression);
        self.index = None;
    }

    /// Walk one step back (`up`) or forward. Returns the text the input takes, or `None`
    /// when there is no history and the key keeps its usual meaning.
    pub fn step(&mut self, up: bool) -> Option<&str> {
        let last = self.items.len().checked_sub(1)?;
        self.index = match (up, self.index) {
            (true, None) => Some(last),
            (true, Some(index)) => Some(index.saturating_sub(1)),
            (false, None) => None,
            (false, Some(index)) if index >= last => None,
            (false, Some(index)) => Some(index + 1),
        };
        Some(
            self.index
                .and_then(|index| self.items.get(index))
                .map_or("", String::as_str),
        )
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as u64)
}

/// Emitted with the expression the user ran. The host evaluates it in the active tab and
/// reports back through [`ConsolePanel::finish_eval`].
pub struct Evaluate(pub String);

impl EventEmitter<Evaluate> for ConsolePanel {}

pub struct ConsolePanel {
    store: Arc<Mutex<TrafficStore>>,
    lang: Lang,
    /// `toLocaleTimeString()` follows the system locale, not the language chosen in the app.
    time_locale: Lang,
    theme_mode: ThemeMode,
    log: ConsoleLog,
    history: CommandHistory,
    input: Entity<CommandInput>,
    list: ListState,
    /// How many of the first lines went since the list was told.
    gone: usize,
}

impl ConsolePanel {
    pub fn new(
        store: Arc<Mutex<TrafficStore>>,
        lang: Lang,
        theme_mode: ThemeMode,
        cx: &mut Context<Self>,
    ) -> Self {
        let input = cx.new(|cx| CommandInput::new(lang.t("panel.consoleInput"), cx));
        cx.subscribe(&input, |this, _, _: &Submitted, cx| this.run(cx))
            .detach();
        // Rows wrap, so their heights differ; only the visible ones are laid out.
        let list = ListState::new(0, ListAlignment::Top, px(200.0));
        // New lines scroll the view only while it is at the end.
        list.set_follow_mode(FollowMode::Tail);
        let mut this = Self {
            store,
            lang,
            time_locale: Lang::detect(),
            theme_mode,
            log: ConsoleLog::default(),
            history: CommandHistory::default(),
            input,
            list,
            gone: 0,
        };
        this.refresh(cx);
        this
    }

    pub fn entries(&self) -> &[ConsoleEntry] {
        self.log.entries()
    }

    /// Put `text` in the command line, as if it had been typed.
    pub fn set_input(&mut self, text: impl Into<String>, cx: &mut Context<Self>) {
        self.input.update(cx, |input, cx| input.set_text(text, cx));
    }

    /// Take over the command line and the commands run in `before`, whose place this panel
    /// takes in another language or theme.
    pub fn take_over(&mut self, before: &Entity<Self>, cx: &mut Context<Self>) {
        let before = before.read(cx);
        let text = before.input.read(cx).text().to_owned();
        self.history = before.history.clone();
        self.set_input(text, cx);
    }

    // A panic elsewhere while the store was locked must not take the panel down too.
    fn store(&self) -> MutexGuard<'_, TrafficStore> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Show what was logged since the last call. A view at the end stays at the newest
    /// line, one scrolled up stays at the line it shows.
    pub fn refresh(&mut self, cx: &mut Context<Self>) {
        let before = self.log.entries.len();
        let store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        let added = self.log.poll(&store);
        drop(store);
        if added > 0 {
            self.gone += before + added - self.log.entries.len();
            cx.notify();
        }
    }

    fn clear(&mut self, cx: &mut Context<Self>) {
        let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        self.log.clear(&mut store);
        drop(store);
        tail_list::restart(&self.list);
        self.gone = 0;
        cx.notify();
    }

    fn run(&mut self, cx: &mut Context<Self>) {
        let Some(expression) = prepare_command(self.input.read(cx).text()) else {
            return;
        };
        self.history.push(expression.clone());
        self.input.update(cx, |input, cx| input.set_text("", cx));
        self.store()
            .append_console(command_entry(&expression, now_ms()));
        cx.emit(Evaluate(expression));
        // Whoever runs a command wants to see it and its answer.
        self.list.set_follow_mode(FollowMode::Tail);
        self.refresh(cx);
    }

    /// Log the outcome of an [`Evaluate`]: the page's `Runtime.evaluate` reply, or the
    /// reason there is none ("No active tab", a protocol error).
    pub fn finish_eval(&mut self, reply: Result<EvalReply, String>, cx: &mut Context<Self>) {
        let output = match reply {
            Ok(reply) => format_eval_result(&reply),
            Err(text) => EvalOutput {
                text,
                is_error: true,
            },
        };
        self.store().append_console(output_entry(&output, now_ms()));
        self.refresh(cx);
    }

    /// Up/Down walk the command history, but only from a single-line input.
    fn on_input_key(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        let keystroke = &event.keystroke;
        let up = match keystroke.key.as_str() {
            "up" => true,
            "down" => false,
            _ => return,
        };
        // No look at the modifiers: the component's onKeyDown has none either.
        if !self.input.focus_handle(cx).is_focused(window)
            || self.input.read(cx).text().contains('\n')
        {
            return;
        }
        let Some(text) = self.history.step(up).map(str::to_owned) else {
            return;
        };
        cx.stop_propagation();
        self.input.update(cx, |input, cx| input.set_text(text, cx));
    }
}

/// One console line: time, type, text.
fn console_row(
    entry: &ConsoleEntry,
    time_locale: Lang,
    theme: &Theme,
    tokens: &StatusTokens,
) -> Div {
    div()
        .w_full()
        .px(px(10.0))
        .py(px(2.0))
        .flex()
        .items_start()
        .gap(px(8.0))
        .border_b_1()
        .border_color(theme.border)
        .font_family(MONO)
        .text_size(px(11.0))
        .line_height(px(13.0))
        .text_color(type_color(&entry.kind, theme, tokens))
        .child(
            div()
                .flex_none()
                .opacity(0.4)
                .text_size(px(10.0))
                .child(format_time(entry.ts, time_locale)),
        )
        .child(
            div()
                .flex_none()
                .min_w(px(36.0))
                .opacity(0.6)
                .text_size(px(10.0))
                .child(type_label(&entry.kind).to_owned()),
        )
        // min_w_0 lets the text wrap inside the row instead of widening it.
        .child(div().min_w_0().child(entry.text.clone()))
}

impl Render for ConsolePanel {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let gone = std::mem::take(&mut self.gone);
        tail_list::sync(&self.list, gone, self.log.entries.len());
        let theme = Theme::resolve(self.theme_mode, window.appearance());
        let lang = self.lang;
        let hover = theme.border_2;
        let rows = list(
            self.list.clone(),
            cx.processor(|this, index: usize, window, _| {
                let theme = Theme::resolve(this.theme_mode, window.appearance());
                let tokens = StatusTokens::resolve(this.theme_mode, window.appearance());
                match this.log.entries.get(index) {
                    Some(entry) => console_row(entry, this.time_locale, &theme, &tokens),
                    None => div(),
                }
                .into_any_element()
            }),
        )
        .size_full();

        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(theme.bg)
            .text_color(theme.text)
            .child(
                // `.panel-toolbar`
                div()
                    .px(px(10.0))
                    .py(px(6.0))
                    .flex()
                    .flex_none()
                    .items_center()
                    .justify_end()
                    .gap(px(8.0))
                    .border_b_1()
                    .border_color(theme.border)
                    .child(
                        // A plain `button` of styles.css.
                        div()
                            .id("console-clear")
                            .px(px(8.0))
                            .py(px(3.0))
                            .rounded(px(4.0))
                            .bg(theme.surface_3)
                            .text_size(px(12.0))
                            .line_height(px(16.0))
                            .cursor_pointer()
                            .hover(move |style| style.bg(hover))
                            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.clear(cx)))
                            .child(lang.t("common.clear")),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .font_family(MONO)
                    .when(self.log.entries.is_empty(), |body| {
                        body.child(panel_empty(lang.t("panel.noConsole"), &theme))
                    })
                    .when(!self.log.entries.is_empty(), |body| body.child(rows)),
            )
            .child(
                // The `textarea`.
                div()
                    .px(px(10.0))
                    .py(px(4.0))
                    .flex_none()
                    .border_t_1()
                    .border_color(theme.border)
                    .bg(theme.bg)
                    .font_family(MONO)
                    .text_size(px(11.0))
                    .capture_key_down(cx.listener(Self::on_input_key))
                    .child(self.input.clone()),
            )
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use gpui::{
        InputEvent, Pixels, ScrollDelta, ScrollEvent, TestAppContext, VisualTestContext, point,
    };
    use rever_formats::console_format::EvalReply;
    use serde_json::json;

    use super::*;

    fn entry(ts: u64, kind: &str, text: &str) -> ConsoleEntry {
        ConsoleEntry {
            ts,
            kind: kind.into(),
            text: text.into(),
            ..ConsoleEntry::default()
        }
    }

    fn texts(log: &ConsoleLog) -> Vec<&str> {
        log.entries().iter().map(|e| e.text.as_str()).collect()
    }

    #[test]
    fn each_kind_uses_its_color_and_unknown_kind_uses_text_color() {
        let (theme, tokens) = (Theme::dark(), StatusTokens::dark());
        let color = |kind| type_color(kind, &theme, &tokens);
        assert!(color("error") == theme.status_error);
        assert!(color("warning") == theme.status_warn);
        assert!(color("warn") == theme.status_warn);
        assert!(color("info") == tokens.info);
        assert!(color("log") == theme.text);
        assert!(color("debug") == theme.text_dim);
        assert!(color("command") == theme.text_2);
        assert!(color("result") == theme.text);
        assert!(color("table") == theme.text);
        assert!(color("") == theme.text);
    }

    #[test]
    fn shows_command_and_result_as_arrows_and_others_by_kind_name() {
        assert_eq!(type_label("command"), "›");
        assert_eq!(type_label("result"), "‹");
        assert_eq!(type_label("error"), "error");
        assert_eq!(type_label("warning"), "warning");
        assert_eq!(type_label(""), "");
    }

    #[test]
    fn appends_only_new_entries() {
        let mut store = TrafficStore::default();
        let mut log = ConsoleLog::default();
        assert_eq!(log.poll(&store), 0);
        store.append_console(entry(10, "log", "one"));
        store.append_console(entry(20, "warn", "two"));
        assert_eq!(log.poll(&store), 2);
        assert_eq!(log.poll(&store), 0);
        store.append_console(entry(30, "log", "three"));
        assert_eq!(log.poll(&store), 1);
        assert_eq!(texts(&log), ["one", "two", "three"]);
    }

    #[test]
    fn late_entries_in_already_read_millisecond_show_once_each() {
        // 원본의 lastTs = 마지막 ts + 1 은 이런 항목을 버린다. 원본은 1초마다 읽어서 드물지만,
        // 항목이 올 때마다 읽으면 연달아 찍힌 두 줄 중 뒤의 것이 늘 빠진다.
        let mut store = TrafficStore::default();
        let mut log = ConsoleLog::default();
        store.append_console(entry(10, "log", "a"));
        assert_eq!(log.poll(&store), 1);
        store.append_console(entry(10, "log", "b"));
        assert_eq!(log.poll(&store), 1);
        store.append_console(entry(10, "log", "c"));
        store.append_console(entry(11, "log", "d"));
        assert_eq!(log.poll(&store), 2);
        store.append_console(entry(11, "log", "e"));
        assert_eq!(log.poll(&store), 1);
        assert_eq!(log.poll(&store), 0);
        assert_eq!(texts(&log), ["a", "b", "c", "d", "e"]);
    }

    #[test]
    fn identical_lines_in_same_millisecond_show_as_many_times_as_logged() {
        let mut store = TrafficStore::default();
        let mut log = ConsoleLog::default();
        for _ in 0..3 {
            store.append_console(entry(0, "log", "tick"));
            assert_eq!(log.poll(&store), 1);
        }
        assert_eq!(log.poll(&store), 0);
        assert_eq!(texts(&log), ["tick", "tick", "tick"]);
    }

    #[test]
    fn shows_result_from_same_millisecond_as_command() {
        let mut store = TrafficStore::default();
        let mut log = ConsoleLog::default();
        store.append_console(entry(20, "command", "run()"));
        log.poll(&store);
        store.append_console(entry(20, "log", "during"));
        log.poll(&store);
        store.append_console(entry(20, "result", "done"));
        log.poll(&store);
        assert_eq!(texts(&log), ["run()", "during", "done"]);
    }

    #[test]
    fn fetches_at_most_latest_200_at_once() {
        let mut store = TrafficStore::default();
        let mut log = ConsoleLog::default();
        for i in 0..250 {
            store.append_console(entry(i, "log", &format!("m{i}")));
        }
        assert_eq!(log.poll(&store), POLL_LIMIT);
        assert_eq!(log.entries().first().map(|e| e.text.as_str()), Some("m50"));
        assert_eq!(log.entries().last().map(|e| e.text.as_str()), Some("m249"));
        // 잘려 나간 앞쪽 50개는 다음 폴링에서도 돌아오지 않는다.
        assert_eq!(log.poll(&store), 0);
        assert_eq!(log.entries().len(), POLL_LIMIT);
    }

    #[test]
    fn exactly_200_entries_are_not_cut() {
        let mut store = TrafficStore::default();
        let mut log = ConsoleLog::default();
        for i in 0..POLL_LIMIT as u64 {
            store.append_console(entry(i / 10, "log", &format!("m{i}")));
        }
        assert_eq!(log.poll(&store), POLL_LIMIT);
        assert_eq!(log.entries().first().map(|e| e.text.as_str()), Some("m0"));
        store.append_console(entry(19, "log", "one more"));
        assert_eq!(log.poll(&store), 1);
        assert_eq!(log.entries().len(), POLL_LIMIT + 1);
    }

    #[test]
    fn panel_holds_at_most_as_many_lines_as_the_store() {
        let mut store = TrafficStore::default();
        let mut log = ConsoleLog::default();
        store.append_console(entry(1, "log", "first"));
        log.poll(&store);
        for i in 0..MAX_CONSOLE as u64 {
            store.append_console(entry(100 + i, "log", &format!("m{i}")));
            // A line that pushes an old one out still counts as new.
            assert_eq!(log.poll(&store), 1);
        }
        assert_eq!(log.entries().len(), MAX_CONSOLE);
        assert_eq!(log.entries().first().map(|e| e.text.as_str()), Some("m0"));
        assert_eq!(log.entries().last().map(|e| e.text.as_str()), Some("m999"));
    }

    #[test]
    fn clear_empties_panel_and_store_and_reads_from_start() {
        let mut store = TrafficStore::default();
        let mut log = ConsoleLog::default();
        store.append_console(entry(50, "log", "old"));
        log.poll(&store);
        log.clear(&mut store);
        assert!(log.entries().is_empty());
        assert_eq!(store.console_count(), 0);
        // 지우기 전 마지막 시각보다 이르거나 같은 항목도 다시 보인다.
        store.append_console(entry(5, "log", "early"));
        store.append_console(entry(50, "log", "same as old"));
        assert_eq!(log.poll(&store), 2);
        assert_eq!(texts(&log), ["early", "same as old"]);
    }

    #[test]
    fn trims_input_and_does_not_run_when_empty() {
        assert_eq!(prepare_command("  1 + 1 \n"), Some("1 + 1".into()));
        assert_eq!(prepare_command("a\n  b"), Some("a\n  b".into()));
        assert_eq!(prepare_command(""), None);
        assert_eq!(prepare_command(" \t\n\r "), None);
    }

    #[test]
    fn whitespace_check_follows_javascript_trim() {
        // U+FEFF 는 JS 에서 공백이고, U+0085 는 아니다. Rust 의 trim 은 반대다.
        assert_eq!(prepare_command("\u{feff}x\u{feff}"), Some("x".into()));
        assert_eq!(prepare_command("\u{85}"), Some("\u{85}".into()));
        assert_eq!(prepare_command("\u{a0}\u{3000}\u{2028}"), None);
    }

    #[test]
    fn does_not_capture_up_down_keys_without_history() {
        let mut history = CommandHistory::default();
        assert_eq!(history.step(true), None);
        assert_eq!(history.step(false), None);
    }

    #[test]
    fn up_key_walks_back_from_latest_command_and_stops_at_first() {
        let mut history = CommandHistory::default();
        for expression in ["a", "b", "c"] {
            history.push(expression.into());
        }
        assert_eq!(history.step(true), Some("c"));
        assert_eq!(history.step(true), Some("b"));
        assert_eq!(history.step(true), Some("a"));
        assert_eq!(history.step(true), Some("a"));
    }

    #[test]
    fn down_key_goes_to_next_command_and_clears_input_past_end() {
        let mut history = CommandHistory::default();
        for expression in ["a", "b", "c"] {
            history.push(expression.into());
        }
        // 기록을 걷는 중이 아니면 아래 키는 입력을 비운다.
        assert_eq!(history.step(false), Some(""));
        history.step(true);
        history.step(true);
        history.step(true);
        assert_eq!(history.step(false), Some("b"));
        assert_eq!(history.step(false), Some("c"));
        assert_eq!(history.step(false), Some(""));
        assert_eq!(history.step(true), Some("c"));
    }

    #[test]
    fn running_command_resets_history_position() {
        let mut history = CommandHistory::default();
        history.push("a".into());
        history.push("b".into());
        history.step(true);
        history.step(true);
        history.push("c".into());
        assert_eq!(history.step(true), Some("c"));
    }

    #[test]
    fn logs_command_as_command_result_as_result_failure_as_error() {
        assert_eq!(command_entry("1+1", 7), entry(7, "command", "1+1"));
        let reply: EvalReply = serde_json::from_value(
            json!({ "result": { "type": "number", "value": 2, "description": "2" } }),
        )
        .unwrap();
        assert_eq!(
            output_entry(&format_eval_result(&reply), 8),
            entry(8, "result", "2")
        );
        let failed = EvalOutput {
            text: "No active tab".into(),
            is_error: true,
        };
        assert_eq!(output_entry(&failed, 9), entry(9, "error", "No active tab"));
    }

    #[test]
    fn entry_serializes_with_original_field_names() {
        assert_eq!(
            serde_json::to_value(command_entry("x", 1)).unwrap(),
            json!({ "ts": 1, "type": "command", "text": "x" })
        );
    }

    // ── The view, in a test window ──────────────────────────────────────────

    struct Opened<'a> {
        panel: Entity<ConsolePanel>,
        store: Arc<Mutex<TrafficStore>>,
        /// The expressions the panel asked the host to evaluate.
        evaluated: Rc<RefCell<Vec<String>>>,
        cx: &'a mut VisualTestContext,
    }

    /// A panel alone in a window, with the command line focused.
    fn open(cx: &mut TestAppContext) -> Opened<'_> {
        cx.update(rever_ui_kit::text_input::bind_keys);
        let store = Arc::new(Mutex::new(TrafficStore::default()));
        let (panel, cx) = cx.add_window_view({
            let store = store.clone();
            move |window, cx| {
                let panel = ConsolePanel::new(store, Lang::En, ThemeMode::Light, cx);
                panel.input.focus_handle(cx).focus(window, cx);
                panel
            }
        });
        let evaluated = Rc::new(RefCell::new(Vec::new()));
        cx.update(|_, cx| {
            let evaluated = evaluated.clone();
            cx.subscribe(&panel, move |_, event: &Evaluate, _| {
                evaluated.borrow_mut().push(event.0.clone())
            })
            .detach();
        });
        Opened {
            panel,
            store,
            evaluated,
            cx,
        }
    }

    impl Opened<'_> {
        fn input(&mut self) -> String {
            self.panel
                .read_with(self.cx, |panel, cx| panel.input.read(cx).text().to_owned())
        }

        fn shown(&mut self) -> Vec<(String, String)> {
            self.panel.read_with(self.cx, |panel, _| {
                let entries = panel.entries().iter();
                entries.map(|e| (e.kind.clone(), e.text.clone())).collect()
            })
        }

        fn list_rows(&mut self) -> usize {
            self.panel
                .read_with(self.cx, |panel, _| panel.list.item_count())
        }

        /// Log one line per number.
        fn append(&mut self, numbers: std::ops::Range<u64>) {
            for n in numbers {
                let line = entry(n, "log", &format!("line {n}"));
                self.store.lock().unwrap().append_console(line);
            }
        }

        /// Log one line per number and tell the panel, as the host does.
        fn log(&mut self, numbers: std::ops::Range<u64>) {
            self.append(numbers);
            self.panel.update(self.cx, |panel, cx| panel.refresh(cx));
            self.cx.run_until_parked();
        }

        /// The line at the top of the view, and how much of it is scrolled out.
        fn top(&mut self) -> (String, Pixels) {
            self.panel.read_with(self.cx, |panel, _| {
                let top = panel.list.logical_scroll_top();
                (
                    panel.entries()[top.item_ix].text.clone(),
                    top.offset_in_item,
                )
            })
        }

        fn at_end(&mut self) -> bool {
            self.panel
                .read_with(self.cx, |panel, _| tail_list::at_end(&panel.list))
        }

        /// Log lines and turn the wheel before the window is drawn again.
        fn log_and_wheel(&mut self, numbers: std::ops::Range<u64>, y: f32) {
            self.append(numbers);
            let panel = self.panel.clone();
            self.cx.update(|window, cx| {
                panel.update(cx, |panel, cx| panel.refresh(cx));
                window.dispatch_event(wheel(y).to_platform_input(), cx);
            });
            self.cx.run_until_parked();
        }

        fn wheel(&mut self, y: f32) {
            self.cx.simulate_event(wheel(y));
            self.cx.run_until_parked();
        }
    }

    /// The wheel turned over the lines: up for more than zero.
    fn wheel(y: f32) -> ScrollEvent {
        ScrollEvent {
            position: point(px(200.0), px(200.0)),
            delta: ScrollDelta::Pixels(point(px(0.0), px(y))),
            ..Default::default()
        }
    }

    fn pair(kind: &str, text: &str) -> (String, String) {
        (kind.into(), text.into())
    }

    #[gpui::test]
    fn enter_logs_command_requests_eval_then_clears_input(cx: &mut TestAppContext) {
        let mut t = open(cx);
        t.cx.simulate_input("ab");
        assert_eq!(t.input(), "ab");
        t.cx.simulate_keystrokes("enter");
        assert_eq!(t.input(), "");
        assert_eq!(*t.evaluated.borrow(), ["ab"]);
        assert_eq!(t.shown(), [pair("command", "ab")]);
        assert_eq!(t.store.lock().unwrap().console_count(), 1);
        assert_eq!(t.list_rows(), 1);
    }

    #[gpui::test]
    fn eval_result_and_failure_follow_command(cx: &mut TestAppContext) {
        let mut t = open(cx);
        t.cx.simulate_input("a");
        t.cx.simulate_keystrokes("enter");
        let reply: EvalReply =
            serde_json::from_value(json!({ "result": { "type": "string", "value": "zz" } }))
                .unwrap();
        t.panel.update(t.cx, |panel, cx| {
            panel.finish_eval(Ok(reply), cx);
            panel.finish_eval(Err("No active tab".into()), cx);
        });
        let expected = [
            pair("command", "a"),
            pair("result", "\"zz\""),
            pair("error", "No active tab"),
        ];
        let logged: Vec<_> = {
            let store = t.store.lock().unwrap();
            let all = store.console_since(None).into_iter();
            all.map(|e| (e.kind.clone(), e.text.clone())).collect()
        };
        assert_eq!(logged, expected);
        // 원본은 평가가 끝난 뒤 한 번 읽어 명령과 결과를 함께 받는다. 같은 밀리초에
        // 끝난 평가의 결과도 패널에 보여야 한다.
        assert_eq!(t.shown(), expected);
        assert_eq!(t.list_rows(), 3);
    }

    #[gpui::test]
    fn shows_all_commands_run_back_to_back_in_same_millisecond(cx: &mut TestAppContext) {
        let mut t = open(cx);
        for text in ["a", "b", "c", "d", "e"] {
            t.cx.simulate_input(text);
            t.cx.simulate_keystrokes("enter");
        }
        let commands = ["a", "b", "c", "d", "e"].map(|text| pair("command", text));
        assert_eq!(t.shown(), commands);
        assert_eq!(t.store.lock().unwrap().console_count(), 5);
    }

    #[gpui::test]
    fn up_down_keys_with_modifiers_also_walk_history(cx: &mut TestAppContext) {
        // 원본의 onKeyDown 은 화살표 키에서 조합키를 보지 않는다.
        let mut t = open(cx);
        t.cx.simulate_input("a");
        t.cx.simulate_keystrokes("enter");
        t.cx.simulate_input("b");
        t.cx.simulate_keystrokes("enter");
        t.cx.simulate_keystrokes("shift-up");
        assert_eq!(t.input(), "b");
        t.cx.simulate_keystrokes("alt-up");
        assert_eq!(t.input(), "a");
        t.cx.simulate_keystrokes("secondary-down");
        assert_eq!(t.input(), "b");
        t.cx.simulate_keystrokes("ctrl-down");
        assert_eq!(t.input(), "");
    }

    #[gpui::test]
    fn a_panel_made_again_keeps_the_command_line_and_its_commands(cx: &mut TestAppContext) {
        let t = open(cx);
        t.cx.simulate_input("ran");
        t.cx.simulate_keystrokes("enter");
        t.cx.simulate_input("typ");
        let (before, store) = (t.panel.clone(), t.store.clone());
        let after = t.cx.new(|cx| {
            let mut panel = ConsolePanel::new(store, Lang::Ko, ThemeMode::Dark, cx);
            panel.take_over(&before, cx);
            panel
        });
        after.read_with(t.cx, |panel, cx| {
            assert_eq!(panel.input.read(cx).text(), "typ");
            assert_eq!(panel.history.items, ["ran"]);
        });
    }

    #[gpui::test]
    fn enter_on_whitespace_only_input_does_nothing(cx: &mut TestAppContext) {
        let mut t = open(cx);
        t.cx.simulate_keystrokes("space enter");
        assert_eq!(t.input(), " ");
        assert!(t.evaluated.borrow().is_empty());
        assert!(t.shown().is_empty());
    }

    // The test platform types "\n" itself when nothing handles Shift+Enter, so this shows
    // that the line break is not doubled and nothing runs, not which side inserted it.
    #[gpui::test]
    fn shift_enter_inserts_one_newline_without_running(cx: &mut TestAppContext) {
        let mut t = open(cx);
        t.cx.simulate_input("a");
        t.cx.simulate_keystrokes("shift-enter");
        t.cx.simulate_input("b");
        assert_eq!(t.input(), "a\nb");
        assert!(t.evaluated.borrow().is_empty());
        t.cx.simulate_keystrokes("enter");
        assert_eq!(*t.evaluated.borrow(), ["a\nb"]);
    }

    #[gpui::test]
    fn enter_with_any_modifier_but_shift_also_runs(cx: &mut TestAppContext) {
        let mut t = open(cx);
        t.cx.simulate_input("a");
        t.cx.simulate_keystrokes("secondary-enter");
        t.cx.simulate_input("b");
        t.cx.simulate_keystrokes("ctrl-enter");
        t.cx.simulate_input("c");
        t.cx.simulate_keystrokes("alt-enter");
        assert_eq!(*t.evaluated.borrow(), ["a", "b", "c"]);
        assert_eq!(t.input(), "");
    }

    #[gpui::test]
    fn up_down_keys_recall_run_commands(cx: &mut TestAppContext) {
        let mut t = open(cx);
        t.cx.simulate_input("a");
        t.cx.simulate_keystrokes("enter");
        t.cx.simulate_input("b");
        t.cx.simulate_keystrokes("enter up");
        assert_eq!(t.input(), "b");
        t.cx.simulate_keystrokes("up");
        assert_eq!(t.input(), "a");
        t.cx.simulate_keystrokes("up");
        assert_eq!(t.input(), "a");
        t.cx.simulate_keystrokes("down");
        assert_eq!(t.input(), "b");
        t.cx.simulate_keystrokes("down");
        assert_eq!(t.input(), "");
    }

    #[gpui::test]
    fn up_key_moves_cursor_instead_of_history_in_multiline_input(cx: &mut TestAppContext) {
        let mut t = open(cx);
        t.cx.simulate_input("x");
        t.cx.simulate_keystrokes("enter");
        t.cx.simulate_input("a");
        t.cx.simulate_keystrokes("shift-enter");
        t.cx.simulate_input("b");
        t.cx.simulate_keystrokes("up");
        assert_eq!(t.input(), "a\nb");
        // 커서는 윗줄의 같은 열에 있다.
        t.cx.simulate_input("c");
        assert_eq!(t.input(), "ac\nb");
    }

    #[gpui::test]
    fn up_down_keys_move_cursor_to_start_and_end_without_history(cx: &mut TestAppContext) {
        let mut t = open(cx);
        t.cx.simulate_input("ab");
        t.cx.simulate_keystrokes("up");
        t.cx.simulate_input("c");
        assert_eq!(t.input(), "cab");
        t.cx.simulate_keystrokes("down");
        t.cx.simulate_input("d");
        assert_eq!(t.input(), "cabd");
    }

    #[gpui::test]
    fn new_entries_join_list_on_refresh_and_clear_removes_all(cx: &mut TestAppContext) {
        let mut t = open(cx);
        for (ts, text) in [(1, "one"), (2, "two\nlines"), (3, "three")] {
            t.store
                .lock()
                .unwrap()
                .append_console(entry(ts, "log", text));
        }
        // 호스트가 알리기 전에는 보이지 않는다.
        assert_eq!(t.list_rows(), 0);
        t.panel.update(t.cx, |panel, cx| panel.refresh(cx));
        t.cx.run_until_parked();
        assert_eq!(t.list_rows(), 3);
        assert_eq!(t.shown().len(), 3);
        t.panel.update(t.cx, |panel, cx| panel.clear(cx));
        t.cx.run_until_parked();
        assert_eq!(t.list_rows(), 0);
        assert!(t.shown().is_empty());
        assert_eq!(t.store.lock().unwrap().console_count(), 0);
    }

    #[gpui::test]
    fn new_lines_do_not_scroll_a_reader_away(cx: &mut TestAppContext) {
        let mut t = open(cx);
        t.log(0..200);
        assert!(t.at_end());
        t.log(200..210);
        assert!(t.at_end());
        t.wheel(105.0);
        let reading = t.top();
        assert!(!t.at_end());
        t.log(210..260);
        assert_eq!(t.top(), reading);
        // Back at the end, the view follows again.
        for _ in 0..20 {
            t.wheel(-150.0);
        }
        assert!(t.at_end());
        t.log(260..300);
        assert!(t.at_end());
        assert_ne!(t.top(), reading);
    }

    #[gpui::test]
    fn a_reader_keeps_the_line_when_older_lines_go(cx: &mut TestAppContext) {
        let mut t = open(cx);
        for start in (0..1000).step_by(200) {
            t.log(start..start + 200);
        }
        t.wheel(105.0);
        let reading = t.top();
        t.log(1000..1050);
        assert_eq!(t.shown().first(), Some(&pair("log", "line 50")));
        assert_eq!((t.shown().len(), t.list_rows()), (MAX_CONSOLE, MAX_CONSOLE));
        assert_eq!(t.top(), reading);
        // When the line itself goes, the oldest one left takes its place.
        for start in (1050..2050).step_by(200) {
            t.log(start..start + 200);
        }
        assert_eq!(t.top(), ("line 1050".to_owned(), px(0.0)));
    }

    #[gpui::test]
    fn the_wheel_between_a_new_line_and_the_drawing_moves_from_the_line_shown(
        cx: &mut TestAppContext,
    ) {
        let mut t = open(cx);
        for start in (0..1000).step_by(200) {
            t.log(start..start + 200);
        }
        t.wheel(105.0);
        // One row up, once with nothing new and once right after 50 lines came and went.
        let (before, _) = t.top();
        t.wheel(18.0);
        let (one_up, _) = t.top();
        t.log_and_wheel(1000..1050, 18.0);
        let (two_up, _) = t.top();
        let number = |line: &str| line["line ".len()..].parse::<u64>().unwrap();
        let step = number(&before) - number(&one_up);
        assert!(step > 0);
        assert_eq!(number(&one_up) - number(&two_up), step);
        assert_eq!(t.list_rows(), MAX_CONSOLE);
    }

    #[gpui::test]
    fn a_reader_can_come_back_while_every_drawing_has_a_new_line(cx: &mut TestAppContext) {
        let mut t = open(cx);
        t.log(0..200);
        t.wheel(105.0);
        assert!(!t.at_end());
        for n in 200..210 {
            t.log_and_wheel(n..n + 1, -150.0);
        }
        assert!(t.at_end());
    }

    #[gpui::test]
    fn a_command_and_a_clear_bring_a_reader_back_to_the_end(cx: &mut TestAppContext) {
        let mut t = open(cx);
        t.log(0..200);
        t.wheel(105.0);
        assert!(!t.at_end());
        t.cx.simulate_input("a");
        t.cx.simulate_keystrokes("enter");
        assert_eq!(t.shown().last(), Some(&pair("command", "a")));
        assert!(t.at_end());
        t.wheel(105.0);
        assert!(!t.at_end());
        t.panel.update(t.cx, |panel, cx| panel.clear(cx));
        t.log(200..400);
        assert!(t.at_end());
    }

    #[gpui::test]
    fn filled_input_shows_up_to_six_lines_but_keeps_full_text(cx: &mut TestAppContext) {
        let mut t = open(cx);
        let text = "1\n2\n3\n4\n5\n6\n7\n8";
        t.panel.update(t.cx, |panel, cx| panel.set_input(text, cx));
        t.cx.run_until_parked();
        assert_eq!(t.input(), text);
        assert_eq!(crate::command_input::rows(&t.input()), 6);
        // 커서는 끝에 있다: 지우면 마지막 글자가 사라진다.
        t.cx.simulate_keystrokes("backspace backspace");
        assert_eq!(t.input(), "1\n2\n3\n4\n5\n6\n7");
    }
}
