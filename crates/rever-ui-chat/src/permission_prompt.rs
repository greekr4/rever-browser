//! Port of `src/renderer/src/components/PermissionPrompt.tsx` — the dialog that asks the
//! user to allow or reject a tool call the agent wants to make.
//!
//! The queue (`@/ai/acp-permission`, ported as `rever_chat_core::acp_permission`) stays
//! with the host: the prompt reads its head on every render and reports the answer as a
//! [`PermissionPromptEvent`], which the host passes on to the queue's
//! `respond_to_permission`, `approve_current_permission` or `reject_current_permission`.
//! [`ToolRules`] gives that queue the risky-tool rules this prompt shows.

use std::time::{Duration, Instant};

use gpui::{
    App, BoxShadow, ClickEvent, Context, EventEmitter, FocusHandle, FontWeight, Hsla, KeyDownEvent,
    Keystroke, Subscription, Window, anchored, deferred, div, point, prelude::*, px, rgb, rgba,
};
use rever_chat_core::RiskyTools;
use rever_chat_core::acp_permission::PermissionId;
use rever_tool_profile::risky_tools;
use rever_ui_kit::i18n::Lang;
use rever_ui_menus::ui::{LookFn, fill};
use rever_ui_state::format_json::format_output;
use serde_json::{Value, json};

use crate::ui::{MONO, Tokens, Z_PROMPT, shadow, text};

/// `src/shared/risky-tools.ts` for the permission queue: the rules this prompt shows
/// are the ones the queue decides by.
#[derive(Clone, Copy, Debug, Default)]
pub struct ToolRules;

impl RiskyTools for ToolRules {
    fn shell_http_tool(&self) -> &str {
        risky_tools::SHELL_HTTP_TOOL
    }

    fn matched_risky_tool(&self, req: &Value) -> Option<String> {
        risky_tools::matched_risky_tool(req).map(str::to_owned)
    }

    fn gated_tool_name(&self, req: &Value) -> Option<String> {
        risky_tools::session_grant_tool(req).map(str::to_owned)
    }

    fn extract_target_host(&self, raw_input: Option<&Value>) -> Option<String> {
        risky_tools::extract_target_host(raw_input?)
    }

    fn choose_allow_option(&self, req: &Value) -> String {
        risky_tools::choose_allow_option(req)
    }

    fn find_reject_option(&self, req: &Value) -> String {
        risky_tools::find_reject_option(req)
    }

    fn sanitize_selection(&self, req: &Value, option_id: &str) -> String {
        risky_tools::sanitize_selection(req, option_id)
    }
}

/// The preview is cut after this many UTF-16 units.
const PREVIEW_MAX_UNITS: usize = 600;

/// `text.slice(0, units)` when the text is longer than `units` UTF-16 code units, `None`
/// when it already fits. A surrogate pair split by the cut is left out whole, since a
/// Rust string can't hold the lone half.
fn utf16_cut(text: &str, units: usize) -> Option<&str> {
    let mut seen = 0;
    let (at, _) = text.char_indices().find(|(_, c)| {
        seen += c.len_utf16();
        seen > units
    })?;
    text.get(..at)
}

/// `JSON.stringify(value, null, 2)`.
fn stringify_pretty(value: &Value) -> String {
    // The JavaScript-exact printer of rever-ui-state is only reachable through
    // `format_output`, which unwraps strings and text blocks. An object with one plain
    // key gets neither, so the value is printed inside one and taken back out: every
    // line break in the result is the printer's own (strings escape theirs), one level
    // too deep.
    let wrapped = format_output(Some(&json!({ "v": value })));
    wrapped
        .strip_prefix("{\n  \"v\": ")
        .and_then(|rest| rest.strip_suffix("\n}"))
        .map(|inner| inner.replace("\n  ", "\n"))
        .unwrap_or(wrapped)
}

/// The tool's input as indented JSON, cut to 600 characters. `None` when the request
/// carries no input (missing or `null`).
pub fn input_preview(raw_input: Option<&Value>) -> Option<String> {
    let raw_input = raw_input.filter(|value| !value.is_null())?;
    let s = stringify_pretty(raw_input);
    Some(match utf16_cut(&s, PREVIEW_MAX_UNITS) {
        Some(head) => format!("{head}\n…"),
        None => s,
    })
}

/// One answer the request offers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptOption {
    pub option_id: String,
    pub name: String,
    pub kind: String,
}

impl PromptOption {
    pub fn is_allow(&self) -> bool {
        self.kind.starts_with("allow")
    }
}

/// The request's options as buttons. Gated tools can't be "always allowed" (it would
/// disable the prompt for the rest of the session), so that button is not offered for
/// them.
pub fn prompt_options(request: &Value, gated: bool) -> Vec<PromptOption> {
    let field = |option: &Value, key: &str| {
        option
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    request
        .get("options")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .map(|option| PromptOption {
            option_id: field(option, "optionId"),
            name: field(option, "name"),
            kind: field(option, "kind"),
        })
        .filter(|option| !(gated && option.kind == "allow_always"))
        .collect()
}

/// The button that has the focus when the prompt appears: the first that allows, else
/// the first.
pub fn autofocus_index(options: &[PromptOption]) -> usize {
    options.iter().position(PromptOption::is_allow).unwrap_or(0)
}

/// The words of a button in the language of the app. What an agent words by itself stays.
fn option_label(name: &str, lang: Lang) -> String {
    let ours = [
        ("Allow", "perm.allow"),
        ("Always allow", "perm.allowAlways"),
        ("Reject", "perm.reject"),
    ];
    let key = ours.iter().find(|(own, _)| own.eq_ignore_ascii_case(name));
    key.map_or(name, |(_, key)| lang.t(key)).to_owned()
}

/// The tool call's title, or the default line when it has none.
pub fn prompt_title(request: &Value, lang: Lang) -> String {
    request
        .pointer("/toolCall/title")
        .and_then(Value::as_str)
        .filter(|title| !title.is_empty())
        .unwrap_or_else(|| lang.t("perm.default"))
        .to_owned()
}

/// `width: min(460px, 90vw)`
pub fn card_width(viewport_width: f32) -> f32 {
    (viewport_width * 0.9).min(460.0)
}

/// What the component read from the permission stores.
#[derive(Clone, Debug, Default)]
pub struct PermissionPromptProps {
    /// The head of the queue: its id and the ACP `RequestPermissionRequest`.
    pub current: Option<(PermissionId, Value)>,
    /// How many requests are waiting, this one included.
    pub queue_len: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PermissionPromptEvent {
    /// An option's button was pressed (`respondToPermission`).
    Respond {
        option_id: String,
        grant_session: bool,
    },
    /// Enter: the best allow option (`approveCurrentPermission`).
    Approve { grant_session: bool },
    /// Escape (`rejectCurrentPermission`).
    Reject,
}

/// A prompt opens over whatever the user is typing. Enter and Space answer it only when no
/// key was pressed for this long, counted from its first moment on.
const QUIET: Duration = Duration::from_secs(1);

pub struct PermissionPrompt {
    /// Read on every render and key press, as the stores are.
    props: Box<dyn Fn(&App) -> PermissionPromptProps>,
    look: LookFn,
    // "Allow all this session" checkbox — reset for every new prompt.
    grant_all: bool,
    /// The request the checkbox and the button focus belong to.
    shown: Option<PermissionId>,
    buttons: Vec<FocusHandle>,
    /// `autoFocus`: the first allow button still has to take the focus.
    focus_pending: bool,
    /// When the request came up, or the last key since that answered nothing.
    typed_at: Instant,
    _keys: Subscription,
}

impl EventEmitter<PermissionPromptEvent> for PermissionPrompt {}

impl PermissionPrompt {
    pub fn new(
        props: impl Fn(&App) -> PermissionPromptProps + 'static,
        look: LookFn,
        cx: &mut Context<Self>,
    ) -> Self {
        // Enter approves (best allow option) on one of the prompt's allow buttons, Escape
        // rejects wherever the focus is. Intercepted before anything else sees the key, as
        // the component's `preventDefault` kept it from the focused field.
        let this = cx.weak_entity();
        let keys = cx.intercept_keystrokes(move |event, window, cx| {
            let handled = this
                .update(cx, |this, cx| this.on_key(&event.keystroke, window, cx))
                .unwrap_or(false);
            if handled {
                cx.stop_propagation();
            }
        });
        Self {
            props: Box::new(props),
            look,
            grant_all: false,
            shown: None,
            buttons: Vec::new(),
            focus_pending: false,
            typed_at: cx.background_executor().now(),
            _keys: keys,
        }
    }

    pub fn grant_all(&self) -> bool {
        self.grant_all
    }

    /// A different request at the head of the queue starts with the box unchecked.
    fn sync(&mut self, current: Option<PermissionId>, cx: &App) {
        if self.shown != current {
            self.shown = current;
            self.grant_all = false;
            self.focus_pending = current.is_some();
            self.typed_at = cx.background_executor().now();
        }
    }

    /// Whether the key ends here. Every other one goes on to what has the focus.
    fn on_key(&mut self, pressed: &Keystroke, window: &Window, cx: &mut Context<Self>) -> bool {
        let Some((id, request)) = (self.props)(cx).current else {
            return false;
        };
        self.sync(Some(id), cx);
        let now = cx.background_executor().now();
        let focused = self.focus_pending || self.buttons.iter().any(|b| b.is_focused(window));
        match pressed.key.as_str() {
            "escape" => cx.emit(PermissionPromptEvent::Reject),
            // A shortcut can take the focus to a field behind the prompt: its keys are the
            // field's, and Tab comes back.
            "tab" if !focused && !pressed.modifiers.control => {
                self.focus_pending = true;
                cx.notify();
            }
            // Meant for the field the prompt took the focus from, pressed twice or held down.
            "enter" | "space" if focused && now.duration_since(self.typed_at) < QUIET => {
                self.typed_at = now;
            }
            "enter" if self.allow_focused(&request, window) => {
                cx.emit(PermissionPromptEvent::Approve {
                    grant_session: self.grant_all,
                });
            }
            "enter" | "space" | "tab" if focused => return false,
            _ => {
                self.typed_at = now;
                return false;
            }
        }
        true
    }

    /// Whether the focus is on a button that allows the call.
    fn allow_focused(&self, request: &Value, window: &Window) -> bool {
        let options = prompt_options(request, risky_tools::is_gated_tool_request(request));
        let mut buttons = options.iter().zip(&self.buttons);
        buttons.any(|(option, button)| option.is_allow() && button.is_focused(window))
    }

    fn respond(&mut self, option_id: &str, cx: &mut Context<Self>) {
        cx.emit(PermissionPromptEvent::Respond {
            option_id: option_id.to_owned(),
            grant_session: self.grant_all,
        });
    }
}

/// `button:focus-visible { outline: 2px solid var(--accent) }`, as a ring around the box.
fn focus_ring(color: gpui::Rgba) -> BoxShadow {
    BoxShadow {
        color: Hsla::from(color),
        offset: point(px(0.0), px(0.0)),
        blur_radius: px(0.0),
        spread_radius: px(2.0),
        inset: false,
    }
}

impl Render for PermissionPrompt {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let props = (self.props)(cx);
        self.sync(props.current.as_ref().map(|(id, _)| *id), cx);
        let Some((_, request)) = props.current else {
            return div().into_any_element();
        };
        let look = (self.look)(cx);
        let tokens = Tokens::resolve(look.theme_mode, window);
        let theme = tokens.theme;
        let lang = look.lang;
        let viewport = window.viewport_size();

        let title = prompt_title(&request, lang);
        let raw_input = request.pointer("/toolCall/rawInput");
        let preview = input_preview(raw_input);
        let options = prompt_options(&request, risky_tools::is_gated_tool_request(&request));
        let risky_tool = risky_tools::matched_risky_tool(&request);
        let target_host = raw_input.and_then(risky_tools::extract_target_host);

        self.buttons
            .resize_with(options.len(), || cx.focus_handle().tab_stop(true));
        if std::mem::take(&mut self.focus_pending)
            && let Some(first) = self.buttons.get(autofocus_index(&options))
        {
            window.focus(first, cx);
        }

        let header = text(11.0)
            .flex()
            .mb(px(8.0))
            .opacity(0.55)
            // text-transform: uppercase
            .child(lang.t("perm.required").to_uppercase())
            .when(props.queue_len > 1, |header| {
                header.child(
                    div().ml(px(8.0)).opacity(0.7).child(
                        fill(
                            lang.t("perm.moreQueued"),
                            &[("n", &(props.queue_len - 1).to_string())],
                        )
                        .to_uppercase(),
                    ),
                )
            });

        let chips = (risky_tool.is_some() || target_host.is_some()).then(|| {
            text(11.0)
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(8.0))
                .mb(px(if preview.is_some() { 10.0 } else { 14.0 }))
                .children(risky_tool.map(|tool| {
                    div()
                        .px(px(8.0))
                        .py(px(2.0))
                        .rounded(px(5.0))
                        .border_1()
                        .border_color(tokens.chip_danger_border)
                        .bg(tokens.chip_danger_bg)
                        .text_color(tokens.chip_danger_text)
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(format!(
                            "⚠ {}",
                            fill(lang.t("perm.riskyTool"), &[("tool", tool)])
                        ))
                }))
                .children(target_host.map(|host| {
                    div()
                        .flex()
                        .opacity(0.7)
                        .child(format!("{}:\u{a0}", lang.t("perm.target")))
                        .child(div().font_family(MONO).child(host))
                }))
        });

        let preview = preview.map(|preview| {
            // The `pre`: `max-height: 180px` of content, plus its padding and border.
            div()
                .id("permission-preview")
                .debug_selector(|| "permission-preview".into())
                .max_h(px(198.0))
                .overflow_y_scroll()
                .mb(px(14.0))
                .p(px(8.0))
                .rounded(px(6.0))
                .bg(theme.bg)
                .border_1()
                .border_color(theme.border)
                .font_family(MONO)
                .text_size(px(11.0))
                .line_height(px(13.0))
                .child(preview)
        });

        let grant_all = self.grant_all;
        let session_grant = risky_tools::session_grant_tool(&request).map(|tool| {
            // A `label`: a click on the box or its text flips it.
            div()
                .id("perm-session-grant")
                .debug_selector(|| "perm-session-grant".into())
                .flex()
                .items_center()
                .gap(px(6.0))
                .mb(px(12.0))
                .text_size(px(12.0))
                .line_height(px(14.0))
                .cursor_pointer()
                .on_click(cx.listener(|this, _, _, cx| {
                    this.grant_all = !this.grant_all;
                    cx.notify();
                }))
                .child(
                    // The native checkbox.
                    div()
                        .size(px(13.0))
                        .flex()
                        .flex_none()
                        .items_center()
                        .justify_center()
                        .rounded(px(3.0))
                        .text_size(px(10.0))
                        .line_height(px(10.0))
                        .font_weight(FontWeight::BOLD)
                        .text_color(rgb(0xffffff))
                        .map(|check| {
                            if grant_all {
                                check.bg(theme.accent).child("✓")
                            } else {
                                check
                                    .bg(tokens.surface)
                                    .border_1()
                                    .border_color(tokens.border_3)
                            }
                        }),
                )
                .child(fill(lang.t("perm.allowSession"), &[("tool", tool)]))
        });

        let buttons = options.iter().enumerate().map(|(index, option)| {
            let allow = option.is_allow();
            let (border, bg, color) = if allow {
                (
                    tokens.chip_ok_border,
                    tokens.chip_ok_bg,
                    tokens.chip_ok_text,
                )
            } else {
                (
                    tokens.chip_danger_border,
                    tokens.chip_danger_bg,
                    tokens.chip_danger_text,
                )
            };
            let focus = self.buttons.get(index);
            let focused = focus.is_some_and(|handle| handle.is_focused(window));
            let (click_id, key_id) = (option.option_id.clone(), option.option_id.clone());
            let kind = option.kind.clone();
            div()
                .id(("perm-option", index))
                .debug_selector(move || format!("perm-{kind}"))
                .when_some(focus, |button, handle| button.track_focus(handle))
                .px(px(14.0))
                .py(px(6.0))
                .rounded(px(6.0))
                .border_1()
                .border_color(border)
                .bg(bg)
                .text_color(color)
                .text_size(px(12.0))
                .line_height(px(16.0))
                .cursor_pointer()
                .when(focused, |button| {
                    button.shadow(vec![focus_ring(theme.accent)])
                })
                // GPUI also makes a click of the release of Space or Enter. The key press has
                // answered by then, and the next request can have this button.
                .on_click(cx.listener(move |this, event: &ClickEvent, _, cx| {
                    if matches!(event, ClickEvent::Mouse(_)) {
                        this.respond(&click_id, cx);
                    }
                }))
                // Space and Enter press the focused button. On one that allows, Enter is the
                // prompt's own key.
                .on_key_down(cx.listener(move |this, event: &KeyDownEvent, _, cx| {
                    if matches!(event.keystroke.key.as_str(), "space" | "enter") {
                        this.respond(&key_id, cx);
                    }
                }))
                .child(option_label(&option.name, lang))
        });

        // `card`: a content-box, so its padding and border come on top of the width.
        let card = div()
            .id("permission-card")
            .debug_selector(|| "permission-card".into())
            .w(px(card_width(viewport.width.into()) + 38.0))
            .p(px(18.0))
            .rounded(px(10.0))
            .bg(theme.bg_bar)
            .border_1()
            .border_color(theme.border_2)
            .shadow(vec![shadow(10.0, 40.0, rgba(0x00000099))])
            .text_color(theme.text)
            .text_size(px(13.0))
            .line_height(px(15.0))
            // Tab walks the buttons, as it does in a page.
            .on_key_down(|event: &KeyDownEvent, window, cx| {
                if event.keystroke.key == "tab" {
                    if event.keystroke.modifiers.shift {
                        window.focus_prev(cx);
                    } else {
                        window.focus_next(cx);
                    }
                }
            })
            .child(header)
            .child(
                div()
                    .mb(px(8.0))
                    .text_size(px(14.0))
                    .line_height(px(17.0))
                    .font_weight(FontWeight::MEDIUM)
                    .child(title),
            )
            .children(chips)
            .children(preview)
            .children(session_grant)
            .child(div().flex().flex_wrap().gap(px(8.0)).children(buttons))
            .child(
                text(11.0)
                    .mt(px(12.0))
                    .opacity(0.45)
                    .child(lang.t("perm.keys")),
            );

        // `overlay`: covers the window and takes every click.
        let overlay = div()
            .debug_selector(|| "permission-prompt".into())
            .w(viewport.width)
            .h(viewport.height)
            .flex()
            .items_center()
            .justify_center()
            .bg(rgba(0x00000080))
            .occlude()
            .child(card);

        deferred(anchored().position(point(px(0.0), px(0.0))).child(overlay))
            .with_priority(Z_PROMPT)
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(options: Value) -> Value {
        json!({
            "sessionId": "s1",
            "toolCall": { "toolCallId": "t1", "title": "browser_click" },
            "options": options
        })
    }

    fn standard() -> Value {
        json!([
            { "optionId": "always", "name": "Always Allow", "kind": "allow_always" },
            { "optionId": "once", "name": "Allow", "kind": "allow_once" },
            { "optionId": "no", "name": "Reject", "kind": "reject_once" }
        ])
    }

    #[test]
    fn no_input_means_no_preview() {
        assert_eq!(input_preview(None), None);
        assert_eq!(input_preview(Some(&Value::Null)), None);
    }

    #[test]
    fn input_is_shown_as_json_indented_two_spaces() {
        // JSON.stringify({a:1.0,b:[1,2,{c:null}],d:"x\ny",e:[],f:{}}, null, 2) in node.
        let input = json!({ "a": 1.0, "b": [1, 2, { "c": null }], "d": "x\ny", "e": [], "f": {} });
        assert_eq!(
            input_preview(Some(&input)).unwrap(),
            "{\n  \"a\": 1,\n  \"b\": [\n    1,\n    2,\n    {\n      \"c\": null\n    }\n  ],\n  \"d\": \"x\\ny\",\n  \"e\": [],\n  \"f\": {}\n}"
        );
    }

    #[test]
    fn non_object_input_is_also_shown_as_json() {
        assert_eq!(input_preview(Some(&json!("ls -la"))).unwrap(), "\"ls -la\"");
        assert_eq!(input_preview(Some(&json!(42))).unwrap(), "42");
        assert_eq!(input_preview(Some(&json!(false))).unwrap(), "false");
        assert_eq!(input_preview(Some(&json!([]))).unwrap(), "[]");
        assert_eq!(input_preview(Some(&json!({}))).unwrap(), "{}");
        assert_eq!(input_preview(Some(&json!([1]))).unwrap(), "[\n  1\n]");
        // A text block is not unwrapped, and its line break stays escaped.
        assert_eq!(
            input_preview(Some(
                &json!({ "content": [{ "type": "text", "text": "a\n  b" }] })
            ))
            .unwrap(),
            "{\n  \"content\": [\n    {\n      \"type\": \"text\",\n      \"text\": \"a\\n  b\"\n    }\n  ]\n}"
        );
    }

    #[test]
    fn keys_appear_in_input_order() {
        let input: Value =
            serde_json::from_str(r#"{"url":"https://a.test","method":"POST"}"#).unwrap();
        assert_eq!(
            input_preview(Some(&input)).unwrap(),
            "{\n  \"url\": \"https://a.test\",\n  \"method\": \"POST\"\n}"
        );
    }

    #[test]
    fn numbers_key_order_and_escapes_match_json_stringify() {
        // JSON.stringify(JSON.parse(text), null, 2) in bun: index-like keys first, in
        // numeric order; U+2028 and U+007F stay raw.
        let input: Value = serde_json::from_str(
            "{\"a\":1e21,\"b\":1e-7,\"c\":-0.0,\"d\":123456789012345680000,\
             \"e\":0.30000000000000004,\"2\":1,\"1\":2,\"x\":\"\u{2028}\u{7f}\\u001b\"}",
        )
        .unwrap();
        assert_eq!(
            input_preview(Some(&input)).unwrap(),
            "{\n  \"1\": 2,\n  \"2\": 1,\n  \"a\": 1e+21,\n  \"b\": 1e-7,\n  \"c\": 0,\n  \
             \"d\": 123456789012345680000,\n  \"e\": 0.30000000000000004,\n  \
             \"x\": \"\u{2028}\u{7f}\\u001b\"\n}"
        );
    }

    #[test]
    fn preview_cuts_at_600_chars_and_appends_ellipsis() {
        // `"` + 598 letters + `"` is exactly 600 units: not cut.
        let fits = json!("a".repeat(598));
        assert_eq!(input_preview(Some(&fits)).unwrap().len(), 600);
        let long = json!("a".repeat(599));
        let preview = input_preview(Some(&long)).unwrap();
        assert_eq!(preview, format!("\"{}\n…", "a".repeat(599)));
    }

    #[test]
    fn cut_length_counts_utf16_units() {
        // Each of these is one UTF-16 unit but three bytes.
        let korean = json!("가".repeat(700));
        let preview = input_preview(Some(&korean)).unwrap();
        assert_eq!(preview, format!("\"{}\n…", "가".repeat(599)));
        // An emoji is two units; one split by the cut is dropped whole.
        let emoji = json!("😀".repeat(400));
        let preview = input_preview(Some(&emoji)).unwrap();
        assert_eq!(preview, format!("\"{}\n…", "😀".repeat(299)));
    }

    #[test]
    fn options_become_buttons_in_request_order() {
        let options = prompt_options(&request(standard()), false);
        assert_eq!(
            options
                .iter()
                .map(|o| (o.option_id.as_str(), o.name.as_str(), o.kind.as_str()))
                .collect::<Vec<_>>(),
            [
                ("always", "Always Allow", "allow_always"),
                ("once", "Allow", "allow_once"),
                ("no", "Reject", "reject_once"),
            ]
        );
        assert!(options[0].is_allow() && options[1].is_allow());
        assert!(!options[2].is_allow());
    }

    #[test]
    fn buttons_speak_the_language_of_the_app_and_keep_an_agents_own_words() {
        let options = prompt_options(&request(standard()), false);
        let said = |lang| {
            options
                .iter()
                .map(|o| option_label(&o.name, lang))
                .collect::<Vec<_>>()
        };
        assert_eq!(said(Lang::Ko), ["항상 허용", "허용", "거부"]);
        assert_eq!(said(Lang::En), ["Always allow", "Allow", "Reject"]);
        assert_eq!(
            option_label("Yes, for this folder", Lang::Ko),
            "Yes, for this folder"
        );
    }

    #[test]
    fn gated_tool_offers_no_always_allow() {
        let options = prompt_options(&request(standard()), true);
        assert_eq!(
            options.iter().map(|o| o.kind.as_str()).collect::<Vec<_>>(),
            ["allow_once", "reject_once"]
        );
    }

    #[test]
    fn survives_requests_with_missing_or_broken_options() {
        assert!(prompt_options(&json!({}), false).is_empty());
        assert!(prompt_options(&json!({ "options": "allow" }), true).is_empty());
        let odd = prompt_options(&json!({ "options": [{ "optionId": 1 }, "x", null] }), false);
        assert_eq!(odd.len(), 3);
        assert!(odd.iter().all(|o| o.option_id.is_empty() && !o.is_allow()));
        assert_eq!(autofocus_index(&odd), 0);
        assert_eq!(autofocus_index(&[]), 0);
    }

    #[test]
    fn initial_focus_is_first_allow_button_else_first_button() {
        let reject_first = json!([
            { "optionId": "no", "name": "Reject", "kind": "reject_once" },
            { "optionId": "once", "name": "Allow", "kind": "allow_once" }
        ]);
        assert_eq!(
            autofocus_index(&prompt_options(&request(reject_first), false)),
            1
        );
        assert_eq!(
            autofocus_index(&prompt_options(&request(standard()), false)),
            0
        );
        let only_reject = json!([
            { "optionId": "no", "name": "Reject", "kind": "reject_once" },
            { "optionId": "never", "name": "Never", "kind": "reject_always" }
        ]);
        assert_eq!(
            autofocus_index(&prompt_options(&request(only_reject), false)),
            0
        );
    }

    #[test]
    fn uses_default_text_when_title_missing_or_empty() {
        assert_eq!(
            prompt_title(&request(standard()), Lang::En),
            "browser_click"
        );
        assert_eq!(
            prompt_title(&json!({ "toolCall": { "title": "" } }), Lang::En),
            "The agent requested permission"
        );
        assert_eq!(
            prompt_title(&json!({}), Lang::Ko),
            Lang::Ko.t("perm.default")
        );
        assert_eq!(
            prompt_title(&json!({ "toolCall": { "title": 7 } }), Lang::En),
            "The agent requested permission"
        );
    }

    #[test]
    fn card_is_460px_or_90_percent_of_narrow_window() {
        assert_eq!(card_width(1000.0), 460.0);
        assert_eq!(card_width(400.0), 360.0);
    }

    #[test]
    fn tool_rules_pass_through_shared_rules() {
        let rules = ToolRules;
        let fuzz = json!({
            "toolCall": {
                "toolCallId": "t1",
                "title": "intruder_run",
                "rawInput": { "url": "https://shop.test:8443/login" }
            },
            "options": standard()
        });
        assert_eq!(rules.shell_http_tool(), "shell_http");
        assert_eq!(
            rules.matched_risky_tool(&fuzz).as_deref(),
            Some("intruder_run")
        );
        assert_eq!(
            rules.gated_tool_name(&fuzz).as_deref(),
            Some("intruder_run")
        );
        assert!(rules.is_risky_tool_request(&fuzz));
        assert_eq!(
            rules.extract_target_host(fuzz.pointer("/toolCall/rawInput")),
            Some("shop.test:8443".to_owned())
        );
        assert_eq!(rules.extract_target_host(None), None);
        // "Always Allow" on a gated tool is taken down to a single allow.
        assert_eq!(rules.sanitize_selection(&fuzz, "always"), "once");
        assert_eq!(rules.choose_allow_option(&fuzz), "once");
        assert_eq!(rules.find_reject_option(&fuzz), "no");
        let click = request(standard());
        assert_eq!(rules.matched_risky_tool(&click), None);
        assert_eq!(rules.gated_tool_name(&click), None);
    }
}

#[cfg(test)]
mod view_tests {
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::sync::mpsc;

    use gpui::{Entity, KeyUpEvent, Modifiers, TestAppContext, VisualTestContext};
    use rever_chat_core::acp_permission::{
        ApproveOptions, PermissionStore, RequestPermissionOutcome,
    };
    use rever_chat_core::red_team_mode::RedTeamMode;

    use super::*;
    use crate::ui::testing::{click, look, window};

    type Store = Rc<RefCell<PermissionStore<ToolRules>>>;

    struct Fixture {
        prompt: Entity<PermissionPrompt>,
        store: Store,
        events: Rc<RefCell<Vec<PermissionPromptEvent>>>,
        /// The option each answered request was resolved with.
        answers: mpsc::Receiver<String>,
        ask: mpsc::Sender<String>,
    }

    fn options() -> Value {
        json!([
            { "optionId": "always", "name": "Always Allow", "kind": "allow_always" },
            { "optionId": "once", "name": "Allow", "kind": "allow_once" },
            { "optionId": "no", "name": "Reject", "kind": "reject_once" }
        ])
    }

    fn plain(title: &str) -> Value {
        json!({
            "sessionId": "s1",
            "toolCall": { "toolCallId": "t1", "title": title, "rawInput": { "ref": "r3" } },
            "options": options()
        })
    }

    fn fuzz() -> Value {
        json!({
            "sessionId": "s1",
            "toolCall": {
                "toolCallId": "t2",
                "title": "intruder_run",
                "rawInput": { "url": "https://shop.test/login", "payloads": ["a", "b"] }
            },
            "options": options()
        })
    }

    /// A prompt over a real queue; its events are passed on to the queue as the host does.
    fn prompt(cx: &mut TestAppContext) -> (Fixture, &mut VisualTestContext) {
        let mut queue = PermissionStore::new(ToolRules, |_| {});
        // Everything is asked, as with "Ask every time".
        queue.set_acp_auto_approve(false);
        let store: Store = Rc::new(RefCell::new(queue));
        let events: Rc<RefCell<Vec<PermissionPromptEvent>>> = Rc::default();
        let (seen, shown, answered) = (events.clone(), store.clone(), store.clone());
        let (prompt, cx) = window(cx, move |_, cx| {
            cx.subscribe(
                &cx.entity(),
                move |_, _, event: &PermissionPromptEvent, cx| {
                    seen.borrow_mut().push(event.clone());
                    let mut queue = answered.borrow_mut();
                    match event {
                        PermissionPromptEvent::Respond {
                            option_id,
                            grant_session,
                        } => queue.respond_to_permission(
                            option_id,
                            ApproveOptions {
                                grant_session: *grant_session,
                            },
                        ),
                        PermissionPromptEvent::Approve { grant_session } => queue
                            .approve_current_permission(ApproveOptions {
                                grant_session: *grant_session,
                            }),
                        PermissionPromptEvent::Reject => queue.reject_current_permission(),
                    }
                    cx.notify();
                },
            )
            .detach();
            PermissionPrompt::new(
                move |_| {
                    let queue = shown.borrow();
                    PermissionPromptProps {
                        current: queue
                            .current_permission()
                            .map(|pending| (pending.id(), pending.request().clone())),
                        queue_len: queue.permission_queue().len(),
                    }
                },
                look(),
                cx,
            )
        });
        let (ask, answers) = mpsc::channel();
        (
            Fixture {
                prompt,
                store,
                events,
                answers,
                ask,
            },
            cx,
        )
    }

    fn ask(fixture: &Fixture, request: Value, cx: &mut VisualTestContext) {
        let answer = fixture.ask.clone();
        fixture.store.borrow_mut().request_permission_from_user(
            request,
            &RedTeamMode::default(),
            move |response| {
                if let RequestPermissionOutcome::Selected { option_id } = response.outcome {
                    let _ = answer.send(option_id);
                }
            },
        );
        fixture.prompt.update(cx, |_, cx| cx.notify());
        cx.run_until_parked();
    }

    fn answers(fixture: &Fixture) -> Vec<String> {
        fixture.answers.try_iter().collect()
    }

    /// The user has read the prompt and typed nothing meanwhile.
    fn read_it(cx: &mut VisualTestContext) {
        cx.executor().advance_clock(QUIET);
    }

    fn release(key: &'static str, cx: &mut VisualTestContext) {
        let keystroke = Keystroke::parse(key).unwrap();
        cx.simulate_event(KeyUpEvent { keystroke });
    }

    #[gpui::test]
    fn draws_nothing_without_pending_request(cx: &mut TestAppContext) {
        let (_, cx) = prompt(cx);
        cx.run_until_parked();
        assert!(cx.debug_bounds("permission-prompt").is_none());
    }

    #[gpui::test]
    fn request_covers_window_and_centers_card(cx: &mut TestAppContext) {
        let (fixture, cx) = prompt(cx);
        ask(&fixture, plain("browser_click"), cx);
        let viewport = cx.update(|window, _| window.viewport_size());
        let overlay = cx.debug_bounds("permission-prompt").unwrap();
        assert_eq!(overlay.size, viewport);
        let card = cx.debug_bounds("permission-card").unwrap();
        // 460 of content, 18 of padding and a 1px border on each side.
        assert_eq!(card.size.width, px(498.0));
        assert_eq!(card.center().x, overlay.center().x);
        // Not a gated tool: all three answers, and no session checkbox.
        assert!(cx.debug_bounds("perm-allow_always").is_some());
        assert!(cx.debug_bounds("perm-allow_once").is_some());
        assert!(cx.debug_bounds("perm-reject_once").is_some());
        assert!(cx.debug_bounds("perm-session-grant").is_none());
    }

    #[gpui::test]
    fn clicking_button_answers_with_that_option(cx: &mut TestAppContext) {
        let (fixture, cx) = prompt(cx);
        ask(&fixture, plain("browser_click"), cx);
        click("perm-reject_once", cx);
        assert_eq!(
            *fixture.events.borrow(),
            [PermissionPromptEvent::Respond {
                option_id: "no".into(),
                grant_session: false
            }]
        );
        assert_eq!(answers(&fixture), ["no"]);
    }

    #[gpui::test]
    fn enter_allows_and_esc_rejects(cx: &mut TestAppContext) {
        let (fixture, cx) = prompt(cx);
        ask(&fixture, plain("first"), cx);
        ask(&fixture, plain("second"), cx);
        read_it(cx);
        cx.simulate_keystrokes("enter");
        cx.simulate_keystrokes("escape");
        assert_eq!(
            *fixture.events.borrow(),
            [
                PermissionPromptEvent::Approve {
                    grant_session: false
                },
                PermissionPromptEvent::Reject,
            ]
        );
        // Not a gated tool, so the best allow option is "always".
        assert_eq!(answers(&fixture), ["always", "no"]);
    }

    #[gpui::test]
    fn a_message_that_is_being_typed_answers_no_prompt(cx: &mut TestAppContext) {
        let (fixture, cx) = prompt(cx);
        ask(&fixture, fuzz(), cx);
        for _ in 0..2 {
            cx.simulate_keystrokes("g o space o n enter");
            assert!(fixture.events.borrow().is_empty());
            // The user can type on for longer than the prompt waits.
            read_it(cx);
        }
        cx.simulate_keystrokes("enter");
        assert_eq!(answers(&fixture), ["once"]);
    }

    #[gpui::test]
    fn one_press_answers_one_request(cx: &mut TestAppContext) {
        let (fixture, cx) = prompt(cx);
        for title in ["first", "second", "third"] {
            ask(&fixture, plain(title), cx);
        }
        for key in ["enter", "space"] {
            read_it(cx);
            cx.simulate_keystrokes(key);
            release(key, cx);
            // Pressed twice in a hurry: the next request is not read yet.
            cx.simulate_keystrokes(key);
            release(key, cx);
            assert_eq!(answers(&fixture), ["always"], "{key}");
        }
    }

    /// The message did not go out, so it is pressed again, or held down.
    #[gpui::test]
    fn enter_pressed_over_and_over_answers_nothing(cx: &mut TestAppContext) {
        let (fixture, cx) = prompt(cx);
        ask(&fixture, fuzz(), cx);
        for _ in 0..4 {
            cx.simulate_keystrokes("enter");
            cx.executor().advance_clock(QUIET * 3 / 5);
        }
        assert!(fixture.events.borrow().is_empty());
        read_it(cx);
        cx.simulate_keystrokes("enter");
        assert_eq!(answers(&fixture), ["once"]);
    }

    /// Cmd-L opens the address bar behind the prompt.
    #[gpui::test]
    fn keys_for_a_field_behind_the_prompt_are_its_own_until_tab(cx: &mut TestAppContext) {
        let (fixture, cx) = prompt(cx);
        ask(&fixture, fuzz(), cx);
        let field = cx.update(|window, cx| {
            let field = cx.focus_handle();
            window.focus(&field, cx);
            field
        });
        for key in ["n", "space", "enter"] {
            let key = Keystroke::parse(key).unwrap();
            let ended = fixture
                .prompt
                .update_in(cx, |prompt, window, cx| prompt.on_key(&key, window, cx));
            assert!(!ended, "{key:?}");
        }
        read_it(cx);
        cx.simulate_keystrokes("enter");
        assert!(fixture.events.borrow().is_empty());
        cx.simulate_keystrokes("tab");
        assert!(!cx.update(|window, _| field.is_focused(window)));
        read_it(cx);
        cx.simulate_keystrokes("enter");
        assert_eq!(answers(&fixture), ["once"]);
    }

    #[gpui::test]
    fn enter_on_the_reject_button_rejects(cx: &mut TestAppContext) {
        let (fixture, cx) = prompt(cx);
        ask(&fixture, plain("browser_click"), cx);
        read_it(cx);
        let reject = fixture
            .prompt
            .read_with(cx, |prompt, _| prompt.buttons[2].clone());
        cx.update(|window, cx| window.focus(&reject, cx));
        cx.simulate_keystrokes("enter");
        assert_eq!(answers(&fixture), ["no"]);
    }

    #[gpui::test]
    fn does_not_intercept_enter_and_esc_without_request(cx: &mut TestAppContext) {
        let (fixture, cx) = prompt(cx);
        cx.simulate_keystrokes("enter escape");
        assert!(fixture.events.borrow().is_empty());
    }

    #[gpui::test]
    fn gated_tool_lacks_always_allow_and_offers_session_grant(cx: &mut TestAppContext) {
        let (fixture, cx) = prompt(cx);
        ask(&fixture, fuzz(), cx);
        // A second call of the same tool waits behind it.
        ask(&fixture, fuzz(), cx);
        assert!(cx.debug_bounds("perm-allow_once").is_some());
        assert!(cx.debug_bounds("perm-session-grant").is_some());
        click("perm-session-grant", cx);
        assert!(fixture.prompt.read_with(cx, |prompt, _| prompt.grant_all()));
        click("perm-allow_once", cx);
        assert_eq!(
            *fixture.events.borrow(),
            [PermissionPromptEvent::Respond {
                option_id: "once".into(),
                grant_session: true
            }]
        );
        // The grant covers the waiting call too.
        assert_eq!(answers(&fixture), ["once", "once"]);
        assert!(fixture.store.borrow().current_permission().is_none());
    }

    #[gpui::test]
    fn session_grant_is_offered_only_on_a_line_that_is_one_call(cx: &mut TestAppContext) {
        let line = |command: &str| {
            json!({
                "sessionId": "s1",
                "toolCall": {
                    "toolCallId": "t3",
                    "title": command,
                    "rawInput": { "command": command }
                },
                "options": options()
            })
        };
        let (fixture, cx) = prompt(cx);
        ask(&fixture, line("revb call payload_probe '{}' && ls"), cx);
        assert!(cx.debug_bounds("perm-allow_once").is_some());
        assert!(cx.debug_bounds("perm-allow_always").is_none());
        assert!(cx.debug_bounds("perm-session-grant").is_none());
        click("perm-allow_once", cx);
        ask(&fixture, line("revb call payload_probe '{}'"), cx);
        assert!(cx.debug_bounds("perm-session-grant").is_some());
    }

    #[gpui::test]
    fn session_grant_check_is_off_again_on_next_request(cx: &mut TestAppContext) {
        let (fixture, cx) = prompt(cx);
        ask(&fixture, fuzz(), cx);
        ask(&fixture, plain("replay_request"), cx);
        click("perm-session-grant", cx);
        click("perm-session-grant", cx);
        click("perm-session-grant", cx);
        assert!(fixture.prompt.read_with(cx, |prompt, _| prompt.grant_all()));
        click("perm-reject_once", cx);
        cx.run_until_parked();
        assert!(!fixture.prompt.read_with(cx, |prompt, _| prompt.grant_all()));
        // Enter answers the next request without the old check mark.
        read_it(cx);
        cx.simulate_keystrokes("enter");
        assert_eq!(
            fixture.events.borrow().last(),
            Some(&PermissionPromptEvent::Approve {
                grant_session: false
            })
        );
    }

    #[gpui::test]
    fn initial_focus_is_first_allow_button_and_space_presses_it(cx: &mut TestAppContext) {
        let (fixture, cx) = prompt(cx);
        ask(&fixture, fuzz(), cx);
        read_it(cx);
        cx.simulate_keystrokes("space");
        assert_eq!(
            *fixture.events.borrow(),
            [PermissionPromptEvent::Respond {
                option_id: "once".into(),
                grant_session: false
            }]
        );
    }

    #[gpui::test]
    fn clicking_outside_prompt_does_not_close_it(cx: &mut TestAppContext) {
        let (fixture, cx) = prompt(cx);
        ask(&fixture, plain("browser_click"), cx);
        cx.simulate_click(point(px(5.0), px(5.0)), Modifiers::none());
        cx.run_until_parked();
        assert!(fixture.events.borrow().is_empty());
        assert!(fixture.store.borrow().current_permission().is_some());
    }
}
