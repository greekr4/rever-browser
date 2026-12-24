use gpui::{AppContext, Context, Entity, Focusable};
use rever_ui_kit::text_input::TextInput;

use super::Browser;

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

    /// Save the Scope editor: persist the rules and feed both consumers.
    pub(crate) fn save_scope_editor(&mut self, cx: &mut Context<Self>) {
        let Some(editor) = self.scope_editor.as_ref() else {
            return;
        };
        let include = rever_scope::scope_rules::parse_list(editor.include.read(cx).text());
        let exclude = rever_scope::scope_rules::parse_list(editor.exclude.read(cx).text());
        let rules = rever_scope::scope_rules::ScopeRules { include, exclude };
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

    /// Feed the one shared scope to both consumers: the glob rules the Traffic
    /// filter reads, and the registrable-domain fence the Red Team scan honors.
    pub(super) fn apply_scope(rules: rever_scope::scope_rules::ScopeRules) {
        rever_scope::scope::set_scope(&rules.include_hosts());
        rever_scope::scope_rules::set_rules(rules);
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
        match serde_json::to_string(&rules) {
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
        let seed = request_id.as_ref().and_then(|id| {
            self.stores
                .traffic
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(id)
                .map(crate::shell::intruder::raw_from_stored)
        });
        let request = cx.new(|cx| {
            rever_ui_repeater::text_area::TextArea::new("METHOD URL\nHeader: value\n\nbody", cx)
        });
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
            request,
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
        let Some(applied) = self
            .intruder
            .as_ref()
            .and_then(|it| it.results.get(index))
            .map(|row| row.applied.clone())
        else {
            return;
        };
        let Ok(spec) = crate::shell::intruder::parse_editable(&applied) else {
            return;
        };
        let repeater_spec = rever_ui_repeater::RepeaterRequestSpec {
            url: spec.url,
            method: spec.method,
            headers: spec.headers.into_iter().collect(),
            body: spec.body,
        };
        self.views.repeater_store.update(cx, |store, cx| {
            store.set_active(repeater_spec);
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
        let template = it.request.read(cx).text().to_owned();
        if !has_marker(&template) {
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
        });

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
                    let applied = apply_payload(&template, &payload).unwrap_or_default();
                    let replay = replay.clone();
                    let executor = cx.background_executor().clone();
                    futures.push(async move {
                        match parse_editable(&applied) {
                            Err(error) => IntruderRow {
                                payload,
                                status: 0,
                                length: 0,
                                ms: 0,
                                error: Some(error),
                                applied,
                            },
                            Ok(spec) => {
                                if let Some(block) =
                                    rever_scope::fence::active_send_block(&spec.url)
                                {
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
        use crate::shell::intruder::{parse_editable, raw_from_stored};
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
        let stored = self
            .stores
            .traffic
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&request_id)
            .map(raw_from_stored);
        let Some(raw) = stored else {
            return;
        };
        let Ok(spec) = parse_editable(&raw) else {
            return;
        };
        if let Some(block) = rever_scope::fence::active_send_block(&spec.url) {
            // Show the refusal in the tokens area so the fence is visible.
            if let Some(seq) = self.sequencer.as_ref() {
                seq.tokens.update(cx, |area, cx| {
                    area.set_text(format!("# {block}"), cx);
                });
            }
            cx.notify();
            return;
        }

        self.sequencer_run += 1;
        let run_id = self.sequencer_run;
        let tokens_entity = self.sequencer.as_ref().map(|s| s.tokens.clone());
        if let Some(seq) = self.sequencer.as_mut() {
            seq.collecting = true;
        }
        cx.notify();

        let replay = std::sync::Arc::new(crate::panels::PageReplay {
            browser: self.storage_browser.clone(),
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
                let token = match result {
                    Ok(resp) => extract_token(&resp.body, &field),
                    Err(_) => None,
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
