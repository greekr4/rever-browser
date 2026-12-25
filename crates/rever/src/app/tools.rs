use gpui::{AppContext, Context, Entity, Focusable};
use rever_ui_kit::i18n::Lang;
use rever_ui_kit::text_input::TextInput;
use rever_ui_menus::page_event_toast::PageEvent;
use rever_ui_state::Storage;

use super::Browser;

/// Why the Intruder and the Sequencer send nothing to `url`: they fire on their own once
/// they are started, so the rules of the Scope editor hold for them too.
fn mass_send_refusal(url: &str, lang: Lang) -> Option<String> {
    use rever_scope::scope_rules::Against;
    match rever_scope::scope::against(url) {
        Some(Against::Unread(rule)) => Some(crate::shell::scope_editor::unread_text(&rule, lang)),
        Some(_) => Some(lang.t("scope.keptOut").to_owned()),
        None => rever_scope::fence::active_send_block(url),
    }
}

impl Browser {
    /// Open the Decoder popover, seeded from the clipboard so a copied value (the
    /// "current selection") decodes at once.
    pub(crate) fn open_decoder(&mut self, cx: &mut Context<Self>) {
        let seed = cx
            .read_from_clipboard()
            .and_then(|item| item.text())
            .unwrap_or_default();
        let input = cx.new(|cx| TextInput::new("", cx));
        if !seed.is_empty() {
            input.update(cx, |input, cx| input.set_text(seed, cx));
        }
        cx.observe(&input, |_, _, cx| cx.notify()).detach();
        self.pending_focus = Some(input.focus_handle(cx));
        self.decoder = Some(crate::shell::decoder::Decoder {
            input,
            format: "base64",
            encode: false,
        });
        cx.notify();
    }

    pub(crate) fn close_decoder(&mut self, cx: &mut Context<Self>) {
        self.decoder = None;
        cx.notify();
    }

    /// Open the Scope editor, filled with the current shared scope.
    pub(crate) fn open_scope_editor(&mut self, cx: &mut Context<Self>) {
        let rules = rever_scope::scope_rules::get_rules();
        let include_text = rules.include.join(" ");
        let exclude_text = rules.exclude.join(" ");
        let include = cx.new(|cx| TextInput::new("example.com *.api.example.com", cx));
        let exclude = cx.new(|cx| TextInput::new("example.com/logout*", cx));
        include.update(cx, |input, cx| input.set_text(include_text, cx));
        exclude.update(cx, |input, cx| input.set_text(exclude_text, cx));
        cx.observe(&include, |_, _, cx| cx.notify()).detach();
        cx.observe(&exclude, |_, _, cx| cx.notify()).detach();
        self.pending_focus = Some(include.focus_handle(cx));
        self.scope_editor = Some(crate::shell::scope_editor::ScopeEditor { include, exclude });
        cx.notify();
    }

    pub(crate) fn close_scope_editor(&mut self, cx: &mut Context<Self>) {
        self.scope_editor = None;
        cx.notify();
    }

    /// Save the Scope editor: persist the rules and feed both consumers. With a rule that
    /// cannot be read it stays open, and the sentence at the field says which one it is.
    pub(crate) fn save_scope_editor(&mut self, cx: &mut Context<Self>) {
        let Some(editor) = self.scope_editor.as_ref() else {
            return;
        };
        let rules = editor.rules(cx);
        if rules.unread().is_some() {
            cx.notify();
            return;
        }
        match serde_json::to_string(&rules) {
            Ok(json) => {
                let key = crate::page_settings::SCOPE_KEY;
                if let Err(error) = self.stores.storage.set(key, &json) {
                    eprintln!("rever: {key} was not saved: {error}");
                }
            }
            Err(error) => eprintln!("rever: scope was not saved: {error}"),
        }
        match self.scan_fence.as_mut() {
            Some(hold) => hold.owner_saved(rules),
            None => Self::apply_scope(rules),
        }
        self.scope_editor = None;
        cx.notify();
    }

    /// Feed the one shared scope to both consumers: the rules that whatever an agent or a
    /// scan sends has to pass, and the hosts of them that an agent sees as its scope.
    pub(super) fn apply_scope(rules: rever_scope::scope_rules::ScopeRules) {
        let hosts = rules.include_hosts();
        // Before the hosts, so that no call finds the scope open in between.
        rever_scope::scope_rules::set_rules(rules);
        rever_scope::scope::set_scope(&hosts);
    }

    /// Feed the saved scope to both consumers. When something of it cannot be read, be it the
    /// file or a rule in it, agents and scans send nothing until the user saves it again. That
    /// is the notice for the user.
    pub(super) fn load_scope(storage: &dyn Storage) -> Option<PageEvent> {
        let (rules, whole) = crate::page_settings::saved_scope(storage)?;
        let unread = !whole || rules.unread().is_some();
        Self::apply_scope(rules);
        unread.then_some(PageEvent::ScopeUnread)
    }

    /// Open the Match & Replace editor, filled with the current rules (one empty
    /// Header row when there are none, so the panel is never blank).
    pub(crate) fn open_match_replace(&mut self, cx: &mut Context<Self>) {
        use crate::shell::match_replace::{MatchReplaceEditor, RuleRow};
        let stored = rever_scope::match_replace::get_rules();
        let rows: Vec<RuleRow> = if stored.is_empty() {
            vec![RuleRow::empty(cx)]
        } else {
            stored
                .iter()
                .map(|rule| RuleRow::from_rule(rule, cx))
                .collect()
        };
        self.match_replace = Some(MatchReplaceEditor { rows });
        cx.notify();
    }

    pub(crate) fn close_match_replace(&mut self, cx: &mut Context<Self>) {
        self.match_replace = None;
        cx.notify();
    }

    pub(crate) fn add_match_replace_rule(&mut self, cx: &mut Context<Self>) {
        if let Some(editor) = self.match_replace.as_mut() {
            editor
                .rows
                .push(crate::shell::match_replace::RuleRow::empty(cx));
            cx.notify();
        }
    }

    pub(crate) fn delete_match_replace_rule(&mut self, index: usize, cx: &mut Context<Self>) {
        if let Some(editor) = self.match_replace.as_mut()
            && index < editor.rows.len()
        {
            editor.rows.remove(index);
            cx.notify();
        }
    }

    pub(crate) fn toggle_match_replace_enabled(&mut self, index: usize, cx: &mut Context<Self>) {
        if let Some(editor) = self.match_replace.as_mut()
            && let Some(row) = editor.rows.get_mut(index)
        {
            row.enabled = !row.enabled;
            cx.notify();
        }
    }

    pub(crate) fn set_match_replace_kind(
        &mut self,
        index: usize,
        kind: rever_scope::match_replace::MatchKind,
        cx: &mut Context<Self>,
    ) {
        if let Some(editor) = self.match_replace.as_mut()
            && let Some(row) = editor.rows.get_mut(index)
        {
            row.kind = kind;
            cx.notify();
        }
    }

    /// Save the Match & Replace rules: persist them and feed the shared store the
    /// network editor and the Repeater read.
    pub(crate) fn save_match_replace(&mut self, cx: &mut Context<Self>) {
        let Some(editor) = self.match_replace.as_ref() else {
            return;
        };
        let rules = editor.to_rules(cx);
        let list = self.match_replace_kept.write(&rules);
        match list.and_then(|list| serde_json::to_string(&list)) {
            Ok(json) => {
                let key = crate::page_settings::MATCH_REPLACE_KEY;
                if let Err(error) = self.stores.storage.set(key, &json) {
                    eprintln!("rever: {key} was not saved: {error}");
                }
            }
            Err(error) => eprintln!("rever: match & replace was not saved: {error}"),
        }
        rever_scope::match_replace::set_rules(rules);
        // Going back must not show a page made under the old rules.
        self.engine.drop_kept_documents();
        self.match_replace = None;
        cx.notify();
    }

    /// Open the Comparer with nothing picked yet.
    pub(crate) fn open_comparer(&mut self, cx: &mut Context<Self>) {
        self.comparer = Some(crate::shell::comparer::Comparer::default());
        cx.notify();
    }

    pub(crate) fn close_comparer(&mut self, cx: &mut Context<Self>) {
        self.comparer = None;
        cx.notify();
    }

    /// Pick (or unpick) a captured request for the Comparer. It holds up to two;
    /// a third pick replaces the older of the two.
    pub(crate) fn comparer_pick(&mut self, request_id: String, cx: &mut Context<Self>) {
        if let Some(comparer) = self.comparer.as_mut() {
            comparer.pick(request_id);
            cx.notify();
        }
    }

    /// Open the 대량 전송 (Intruder) tool, optionally seeded from a captured request.
    pub(crate) fn open_intruder(&mut self, cx: &mut Context<Self>) {
        self.open_intruder_with(None, cx);
    }

    /// Open the Intruder loaded with `request_id`'s captured request (from the
    /// Traffic row action), or empty when `None`.
    pub(crate) fn open_intruder_with(
        &mut self,
        request_id: Option<String>,
        cx: &mut Context<Self>,
    ) {
        use crate::shell::intruder::{Intruder, PayloadMode, SortBy};
        let row = request_id.and_then(|id| {
            let traffic = self.stores.traffic.lock();
            let traffic = traffic.unwrap_or_else(std::sync::PoisonError::into_inner);
            traffic.get(&id).cloned()
        });
        let source = row.as_ref().map(|row| self.source_of(row));
        let lf_form = row
            .as_ref()
            .is_some_and(crate::shell::intruder::has_lf_body);
        let seed = row.map(|row| crate::shell::intruder::opened_with(&row));
        let request = cx.new(|cx| {
            rever_ui_repeater::text_area::TextArea::new("METHOD URL\nHeader: value\n\nbody", cx)
        });
        let mark = crate::shell::intruder::mark_for(seed.as_deref().unwrap_or_default());
        if let Some(text) = seed {
            request.update(cx, |area, cx| area.set_text(text, cx));
        }
        let payloads =
            cx.new(|cx| rever_ui_repeater::text_area::TextArea::new("admin\nroot\ntest", cx));
        let field = |value: &str, cx: &mut Context<Self>| {
            let value = value.to_owned();
            let input = cx.new(|cx| TextInput::new("", cx));
            input.update(cx, move |i, cx| i.set_text(value, cx));
            cx.observe(&input, |_, _, cx| cx.notify()).detach();
            input
        };
        cx.observe(&request, |_, _, cx| cx.notify()).detach();
        cx.observe(&payloads, |_, _, cx| cx.notify()).detach();
        self.intruder = Some(Intruder {
            source,
            request,
            mark,
            lf_form,
            payloads,
            mode: PayloadMode::List,
            range_from: field("1", cx),
            range_to: field("100", cx),
            range_step: field("1", cx),
            concurrency: field("5", cx),
            delay_ms: field("0", cx),
            results: Vec::new(),
            running: false,
            sort: SortBy::Order,
            sort_asc: true,
        });
        cx.notify();
    }

    pub(crate) fn close_intruder(&mut self, cx: &mut Context<Self>) {
        self.intruder_run += 1; // stop any in-flight run
        self.intruder = None;
        cx.notify();
    }

    pub(crate) fn set_intruder_mode(
        &mut self,
        mode: crate::shell::intruder::PayloadMode,
        cx: &mut Context<Self>,
    ) {
        if let Some(it) = self.intruder.as_mut() {
            it.mode = mode;
            cx.notify();
        }
    }

    pub(crate) fn sort_intruder(
        &mut self,
        by: crate::shell::intruder::SortBy,
        cx: &mut Context<Self>,
    ) {
        if let Some(it) = self.intruder.as_mut() {
            if it.sort == by {
                it.sort_asc = !it.sort_asc;
            } else {
                it.sort = by;
                it.sort_asc = true;
            }
            cx.notify();
        }
    }

    pub(crate) fn stop_intruder(&mut self, cx: &mut Context<Self>) {
        self.intruder_run += 1;
        if let Some(it) = self.intruder.as_mut() {
            it.running = false;
        }
        cx.notify();
    }

    /// Load a result row's applied request into the Repeater for manual replay.
    pub(crate) fn intruder_open_repeater(&mut self, index: usize, cx: &mut Context<Self>) {
        let Some(it) = self.intruder.as_ref() else {
            return;
        };
        let Some(row) = it.results.get(index) else {
            return;
        };
        let Ok(spec) = crate::shell::intruder::parse_editable(&row.applied, it.lf_form) else {
            return;
        };
        let source = it.source.clone();
        let repeater_spec = rever_ui_repeater::RepeaterRequestSpec {
            url: spec.url,
            method: spec.method,
            headers: spec.headers.into_iter().collect(),
            body: spec.body,
            body_base64: false,
        };
        // Another request than the one the repeater held: nothing of that one stays.
        let label = format!("{} {}", repeater_spec.method, repeater_spec.url);
        self.stores.repeater.update(cx, |store, cx| {
            store.load_request(repeater_spec, &label);
            store.set_source(source);
            cx.notify();
        });
        self.set_open_panel(Some("repeater"), cx);
    }

    /// Fire one request per payload through the Repeater's page-`fetch` path, with
    /// a concurrency cap and optional delay, gating every target with the mass-send
    /// fence. Results stream into the table as sends complete.
    pub(crate) fn run_intruder(&mut self, cx: &mut Context<Self>) {
        use crate::shell::intruder::{
            IntruderRow, PayloadMode, apply_payload, expand_list, expand_range, has_marker,
            parse_editable,
        };
        let Some(it) = self.intruder.as_ref() else {
            return;
        };
        let source = it.source.clone();
        let (mark, lf_form) = (it.mark, it.lf_form);
        let template = it.request.read(cx).text().to_owned();
        if !has_marker(&template, mark) {
            return; // the hint tells the user to mark a position first
        }
        let payloads = match it.mode {
            PayloadMode::List => expand_list(it.payloads.read(cx).text()),
            PayloadMode::Range => {
                let parse = |e: &Entity<TextInput>| e.read(cx).text().trim().parse::<i64>().ok();
                expand_range(
                    parse(&it.range_from).unwrap_or(0),
                    parse(&it.range_to).unwrap_or(0),
                    parse(&it.range_step).unwrap_or(1),
                )
            }
        };
        if payloads.is_empty() {
            return;
        }
        let concurrency = it
            .concurrency
            .read(cx)
            .text()
            .trim()
            .parse::<usize>()
            .unwrap_or(5)
            .clamp(1, 20);
        let delay_ms = it
            .delay_ms
            .read(cx)
            .text()
            .trim()
            .parse::<u64>()
            .unwrap_or(0)
            .min(60_000);

        self.intruder_run += 1;
        let run_id = self.intruder_run;
        if let Some(it) = self.intruder.as_mut() {
            it.running = true;
            it.results = Vec::new();
        }
        cx.notify();

        let replay = std::sync::Arc::new(crate::panels::PageReplay {
            browser: self.storage_browser.clone(),
            source,
            by_hand: false,
        });

        let lang = self.lang;
        cx.spawn(async move |this, cx| {
            let delay = std::time::Duration::from_millis(delay_ms);
            let mut first = true;
            for chunk in payloads.chunks(concurrency) {
                // Stopped or closed: give up the run.
                let live = this
                    .update(cx, |this, _| this.intruder_run == run_id)
                    .unwrap_or(false);
                if !live {
                    break;
                }
                if !first && delay_ms > 0 {
                    cx.background_executor().timer(delay).await;
                }
                first = false;

                let mut futures = Vec::new();
                for payload in chunk {
                    let payload = payload.clone();
                    let applied = apply_payload(&template, mark, &payload).unwrap_or_default();
                    let replay = replay.clone();
                    let executor = cx.background_executor().clone();
                    futures.push(async move {
                        match parse_editable(&applied, lf_form) {
                            Err(error) => IntruderRow {
                                payload,
                                status: 0,
                                length: 0,
                                ms: 0,
                                error: Some(error),
                                applied,
                            },
                            Ok(spec) => {
                                if let Some(block) = mass_send_refusal(&spec.url, lang) {
                                    return IntruderRow {
                                        payload,
                                        status: 0,
                                        length: 0,
                                        ms: 0,
                                        error: Some(block),
                                        applied,
                                    };
                                }
                                let result = executor.spawn(async move { replay.send(spec) }).await;
                                match result {
                                    Ok(resp) => IntruderRow {
                                        payload,
                                        status: resp.status as u16,
                                        length: if resp.body_byte_length > 0 {
                                            resp.body_byte_length as usize
                                        } else {
                                            resp.body.len()
                                        },
                                        ms: resp.time_ms,
                                        error: resp.error,
                                        applied,
                                    },
                                    Err(error) => IntruderRow {
                                        payload,
                                        status: 0,
                                        length: 0,
                                        ms: 0,
                                        error: Some(error),
                                        applied,
                                    },
                                }
                            }
                        }
                    });
                }
                let rows = futures::future::join_all(futures).await;
                let _ = this.update(cx, |this, cx| {
                    if this.intruder_run == run_id
                        && let Some(it) = this.intruder.as_mut()
                    {
                        it.results.extend(rows);
                        cx.notify();
                    }
                });
            }
            let _ = this.update(cx, |this, cx| {
                if this.intruder_run == run_id
                    && let Some(it) = this.intruder.as_mut()
                {
                    it.running = false;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Open the Sequencer tool.
    pub(crate) fn open_sequencer(&mut self, cx: &mut Context<Self>) {
        use crate::shell::sequencer::Sequencer;
        let tokens = cx.new(|cx| {
            rever_ui_repeater::text_area::TextArea::new("paste tokens, one per line", cx)
        });
        let field = cx.new(|cx| TextInput::new("token", cx));
        let count = cx.new(|cx| TextInput::new("", cx));
        count.update(cx, |i, cx| i.set_text("50", cx));
        cx.observe(&tokens, |_, _, cx| cx.notify()).detach();
        cx.observe(&field, |_, _, cx| cx.notify()).detach();
        cx.observe(&count, |_, _, cx| cx.notify()).detach();
        self.sequencer = Some(Sequencer {
            tokens,
            selected: None,
            field,
            count,
            collecting: false,
        });
        cx.notify();
    }

    pub(crate) fn close_sequencer(&mut self, cx: &mut Context<Self>) {
        self.sequencer_run += 1;
        self.sequencer = None;
        cx.notify();
    }

    pub(crate) fn sequencer_pick(&mut self, request_id: String, cx: &mut Context<Self>) {
        if let Some(seq) = self.sequencer.as_mut() {
            seq.selected = if seq.selected.as_deref() == Some(request_id.as_str()) {
                None
            } else {
                Some(request_id)
            };
            cx.notify();
        }
    }

    /// Replay the chosen request N times, pull the field from each response, and
    /// append the tokens — gated by the mass-send fence, via the Repeater path.
    pub(crate) fn run_sequencer_collect(&mut self, cx: &mut Context<Self>) {
        use crate::shell::intruder::spec_from_stored;
        use crate::shell::sequencer::extract_token;
        let Some(seq) = self.sequencer.as_ref() else {
            return;
        };
        if seq.collecting {
            return;
        }
        let Some(request_id) = seq.selected.clone() else {
            return;
        };
        let field = seq.field.read(cx).text().to_owned();
        let n = seq
            .count
            .read(cx)
            .text()
            .trim()
            .parse::<usize>()
            .unwrap_or(50)
            .clamp(1, 200);
        let stored = {
            let traffic = self.stores.traffic.lock();
            let traffic = traffic.unwrap_or_else(std::sync::PoisonError::into_inner);
            traffic.get(&request_id).cloned()
        };
        let Some(stored) = stored else {
            return;
        };
        let source = Some(self.source_of(&stored));
        let checked = spec_from_stored(&stored).and_then(|spec| {
            let block = mass_send_refusal(&spec.url, self.lang);
            block.map_or(Ok(spec), Err)
        });
        let spec = match checked {
            Ok(spec) => spec,
            Err(refusal) => {
                // Show the refusal in the tokens area so the fence is visible.
                if let Some(seq) = self.sequencer.as_ref() {
                    seq.tokens.update(cx, |area, cx| {
                        area.set_text(format!("# {refusal}"), cx);
                    });
                }
                cx.notify();
                return;
            }
        };

        self.sequencer_run += 1;
        let run_id = self.sequencer_run;
        let tokens_entity = self.sequencer.as_ref().map(|s| s.tokens.clone());
        if let Some(seq) = self.sequencer.as_mut() {
            seq.collecting = true;
        }
        cx.notify();

        let replay = std::sync::Arc::new(crate::panels::PageReplay {
            browser: self.storage_browser.clone(),
            source,
            by_hand: false,
        });
        let Some(tokens_entity) = tokens_entity else {
            return;
        };

        cx.spawn(async move |this, cx| {
            for _ in 0..n {
                let live = this
                    .update(cx, |this, _| this.sequencer_run == run_id)
                    .unwrap_or(false);
                if !live {
                    break;
                }
                let spec = spec.clone();
                let replay = replay.clone();
                let result = cx
                    .background_executor()
                    .spawn(async move { replay.send(spec) })
                    .await;
                let result = result.and_then(|answer| match answer.error {
                    Some(error) => Err(error),
                    None => Ok(answer),
                });
                // What keeps one from going keeps the next ones too: said once.
                let failed = result.is_err();
                let token = match result {
                    Ok(resp) => extract_token(&resp.body, &field),
                    Err(error) => Some(format!("# {error}")),
                };
                if let Some(token) = token {
                    tokens_entity.update(cx, |area, cx| {
                        let mut text = area.text().to_owned();
                        if !text.is_empty() && !text.ends_with('\n') {
                            text.push('\n');
                        }
                        text.push_str(&token);
                        area.set_text(text, cx);
                    });
                }
                if failed {
                    break;
                }
            }
            let _ = this.update(cx, |this, cx| {
                if this.sequencer_run == run_id
                    && let Some(seq) = this.sequencer.as_mut()
                {
                    seq.collecting = false;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Open the Collaborator (local OOB listener) tool.
    pub(crate) fn open_collaborator(&mut self, cx: &mut Context<Self>) {
        use crate::shell::collaborator::Collaborator;
        let port = cx.new(|cx| TextInput::new("", cx));
        port.update(cx, |i, cx| i.set_text("9191", cx));
        cx.observe(&port, |_, _, cx| cx.notify()).detach();
        self.collaborator = Some(Collaborator::new(port));
        cx.notify();
    }

    pub(crate) fn close_collaborator(&mut self, cx: &mut Context<Self>) {
        if let Some(collab) = self.collaborator.as_mut() {
            collab.stop();
        }
        self.collaborator = None;
        cx.notify();
    }

    /// Start or stop the local Collaborator listener.
    pub(crate) fn toggle_collaborator(&mut self, cx: &mut Context<Self>) {
        let Some(collab) = self.collaborator.as_mut() else {
            return;
        };
        if collab.listening() {
            collab.stop();
        } else {
            let port = collab
                .port
                .read(cx)
                .text()
                .trim()
                .parse::<u16>()
                .unwrap_or(0);
            // Repaint once a second while listening so new hits appear.
            let handle = cx.entity().downgrade();
            cx.spawn(async move |_, cx| {
                loop {
                    cx.background_executor()
                        .timer(std::time::Duration::from_millis(900))
                        .await;
                    let alive = handle
                        .update(cx, |this, cx| {
                            let on = this.collaborator.as_ref().is_some_and(|c| c.listening());
                            if on {
                                cx.notify();
                            }
                            on
                        })
                        .unwrap_or(false);
                    if !alive {
                        break;
                    }
                }
            })
            .detach();
            collab.start(port);
        }
        cx.notify();
    }
}

#[cfg(test)]
mod scope_tests {
    use rever_scope::fence::{acquire_fence, active_send_block, hold_reason, release_fence};
    use rever_scope::scope::{ScopeState, clear_scope, get_scope, scope_block_for_url, site_block};
    use rever_scope::scope_rules::{ScopeRules, clear_rules, get_rules, url_in_scope};
    use rever_ui_state::MemoryStorage;

    use super::*;
    use crate::page_settings::SCOPE_KEY;

    /// What `test` finds after a start of the app with `stored` as its scope.
    fn after_a_start_with<T>(stored: &str, test: impl FnOnce(Option<PageEvent>) -> T) -> T {
        let _serial = crate::intercept::fence_serial();
        let storage = MemoryStorage::new();
        storage.set(SCOPE_KEY, stored).unwrap();
        let found = test(Browser::load_scope(&storage));
        clear_scope();
        clear_rules();
        found
    }

    fn refusal(url: &str) -> Option<String> {
        scope_block_for_url(Some(url))
    }

    #[test]
    fn a_saved_scope_that_cannot_be_read_closes_every_host_and_the_user_hears_why() {
        for stored in [
            r#"{"include":[{"host":"a.test"}],"exclude":[]}"#,
            r#"{"include":[],"exclude":[7]}"#,
            r#"["a.test"]"#,
            r#"{"include":["a.te"#,
            // An older version saved what nobody could make a host of.
            r#"{"include":["shop..test"],"exclude":[]}"#,
            r#"{"include":["a.test"],"exclude":["a.test/#/admin"]}"#,
        ] {
            let (told, refused, sends, held, seen) = after_a_start_with(stored, |told| {
                acquire_fence();
                let held = hold_reason("POST", "https://a.test/cart");
                release_fence();
                let url = "https://a.test/cart";
                let sends = [Lang::En, Lang::Ko].map(|lang| mass_send_refusal(url, lang));
                let seen = (url_in_scope(url), site_block(url));
                (told, refusal(url), sends, held, seen)
            });
            let refused = refused.unwrap();
            assert!(
                refused.contains("of the user") && refused.contains("save the scope again"),
                "{refused}"
            );
            assert!(held.is_some(), "{stored}");
            // It is in no filter, and what the user sends by hand goes.
            assert_eq!(seen, (false, None), "{stored}");
            let [en, ko] = sends.map(Option::unwrap);
            // Both say what ends it.
            assert!(
                en.contains("could not be read. Until you save it again")
                    || en.contains("save the scope again"),
                "{en}"
            );
            assert!(ko.contains("다시 저장할 때까지"), "{ko}");
            assert_eq!(told, Some(PageEvent::ScopeUnread));
        }
    }

    /// What was not read may have been a limit, so nothing goes out by what was.
    #[test]
    fn a_scope_that_reads_in_part_lets_nothing_out_and_the_editor_has_that_part() {
        let stored = r#"{"include":["a.test",{"host":"b.test"}],"exclude":["a.test/logout"]}"#;
        let (told, refused, rules) = after_a_start_with(stored, |told| {
            let before = refusal("https://a.test/");
            // What scope_clear does. It is not the user who cleared it.
            clear_scope();
            let refused = [
                before,
                refusal("https://a.test/"),
                refusal("https://b.test/"),
            ];
            (told, refused, get_rules())
        });
        assert_eq!(told, Some(PageEvent::ScopeUnread));
        assert!(refused.iter().all(Option::is_some), "{refused:?}");
        assert_eq!(
            (&*rules.include[0], &*rules.exclude[0]),
            ("a.test", "a.test/logout")
        );
    }

    #[test]
    fn a_scope_the_user_saves_ends_what_one_that_cannot_be_read_closed() {
        let list =
            |hosts: &[&str]| -> Vec<String> { hosts.iter().map(|h| h.to_string()).collect() };
        for (saved, other_host_goes) in [(&["b.test"][..], false), (&[], true)] {
            let scope = ScopeRules {
                include: list(saved),
                exclude: Vec::new(),
            };
            let (own, other, state) = after_a_start_with("5", |_| {
                assert!(refusal("https://b.test/").is_some());
                Browser::apply_scope(scope);
                let state = get_scope();
                (
                    refusal("https://b.test/"),
                    refusal("https://c.test/"),
                    state,
                )
            });
            assert_eq!((own, other.is_none()), (None, other_host_goes), "{saved:?}");
            let domains = list(saved);
            let enabled = !other_host_goes;
            assert_eq!(state, ScopeState { domains, enabled });
        }
    }

    #[test]
    fn a_scope_saved_empty_opens_every_host_without_a_notice() {
        let stored = r#"{"include":[],"exclude":[]}"#;
        let (told, goes, shown, sends) = after_a_start_with(stored, |told| {
            let url = "https://a.test/";
            let sends = active_send_block(url).unwrap();
            (told, refusal(url), url_in_scope(url), sends)
        });
        assert_eq!((told, goes, shown), (None, None, true));
        assert!(sends.contains("no active scope"), "{sends}");
    }
}
