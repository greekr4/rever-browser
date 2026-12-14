//! The scan view's activity log: one short line for each event the scan writes to
//! its log file, read from the same `record` call. Model and page text in it is
//! untrusted: it is scrubbed, kept to one line and cut short, and shown as plain text.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use super::grouped;

/// Lines the view keeps. The oldest go first.
pub const ACTIVITY_CAP: usize = 2_000;
/// Characters one line keeps at most.
const LINE_CHARS: usize = 220;
/// New endpoints one call of [`ActivityLog::new_endpoints`] names; the rest are counted.
pub(super) const API_PER_PUMP: usize = 5;

/// The kind of a line, shown as its tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tag {
    Phase,
    Agent,
    Tool,
    Llm,
    Claim,
    Api,
    Found,
    Error,
}

impl Tag {
    pub fn label(self) -> &'static str {
        match self {
            Tag::Phase => "[PHASE]",
            Tag::Agent => "[AGENT]",
            Tag::Tool => "[TOOL]",
            Tag::Llm => "[LLM]",
            Tag::Claim => "[CLAIM]",
            Tag::Api => "[API]",
            Tag::Found => "[FOUND]",
            Tag::Error => "[ERROR]",
        }
    }
}

/// One line of the activity log.
#[derive(Clone, Debug, PartialEq)]
pub struct Activity {
    /// Seconds into the scan.
    pub at: u32,
    pub tag: Tag,
    /// The agent whose worker or tab the line is about.
    pub agent: Option<u32>,
    pub text: String,
}

/// What the scan knows beside an event when it writes it.
pub(super) struct Scene<'a> {
    pub at: u32,
    /// Tokens the scan spent so far.
    pub tokens: u64,
    /// The most page actions one worker may take, on an exploring scan.
    pub action_cap: Option<u8>,
    /// The agent of a tab index.
    pub agent_of_tab: &'a dyn Fn(usize) -> Option<u32>,
    /// The agent of the event's `page`, for a `worker_start`.
    pub page_agent: Option<u32>,
}

/// The activity log and what it remembers to write its lines.
#[derive(Debug, Default)]
pub struct ActivityLog {
    lines: VecDeque<Activity>,
    /// A worker's agent and the second it started.
    workers: HashMap<String, (Option<u32>, u32)>,
    /// The label of the last action a tab claimed, for its next click or typing.
    labels: HashMap<usize, String>,
    /// The page a worker was on after its last call.
    urls: HashMap<String, String>,
    /// Endpoints already named.
    seen: HashSet<String>,
}

impl ActivityLog {
    pub fn lines(&self) -> &VecDeque<Activity> {
        &self.lines
    }

    /// Write the line for `event`, when it has one.
    pub(super) fn note(&mut self, event: &str, fields: &Value, scene: &Scene) {
        let worker = str_of(fields, "worker");
        let tab = fields
            .get("tab")
            .and_then(Value::as_u64)
            .map(|tab| tab as usize);
        let mut agent = fields
            .get("agent")
            .and_then(Value::as_u64)
            .map(|agent| agent as u32)
            .or_else(|| tab.and_then(scene.agent_of_tab));
        if event == "worker_start"
            && let Some(worker) = worker
        {
            agent = scene.page_agent;
            self.workers.insert(worker.to_owned(), (agent, scene.at));
        }
        if agent.is_none() {
            agent = worker.and_then(|worker| self.workers.get(worker)?.0);
        }
        let line = match event {
            "claim" => self.claim(fields, tab, scene),
            "tool_call" => self.tool_call(fields, tab),
            "worker_end" => worker.map(|worker| {
                let started = self.workers.get(worker).map(|(_, at)| *at);
                self.urls.remove(worker);
                (Tag::Agent, worker_end(fields, started, scene))
            }),
            _ => plain(event, fields, scene.tokens),
        };
        if let Some((tag, text)) = line {
            self.push(scene.at, tag, agent, &text);
        }
    }

    /// The keys of `keys` not named before, at most [`API_PER_PUMP`], and how many
    /// more there were.
    pub(super) fn new_endpoints<'k>(
        &mut self,
        keys: impl IntoIterator<Item = &'k str>,
    ) -> (Vec<String>, usize) {
        let mut named = Vec::new();
        let mut more = 0;
        for key in keys {
            if self.seen.insert(key.to_owned()) {
                if named.len() < API_PER_PUMP {
                    named.push(key.to_owned());
                } else {
                    more += 1;
                }
            }
        }
        (named, more)
    }

    fn push(&mut self, at: u32, tag: Tag, agent: Option<u32>, text: &str) {
        self.lines.push_back(Activity {
            at,
            tag,
            agent,
            text: clean(text),
        });
        while self.lines.len() > ACTIVITY_CAP {
            self.lines.pop_front();
        }
    }

    /// A claim another agent won: the action or page this one skipped. An action
    /// claim of any result names the element of the tab's next click.
    fn claim(
        &mut self,
        fields: &Value,
        tab: Option<usize>,
        scene: &Scene,
    ) -> Option<(Tag, String)> {
        let key = str_of(fields, "key")?;
        let by = fields
            .get("by")
            .and_then(Value::as_u64)
            .and_then(|by| (scene.agent_of_tab)(by as usize));
        let holder = by.map_or_else(|| "another agent".to_owned(), |by| format!("A{by}"));
        if str_of(fields, "kind") == Some("action") {
            let label = key.split_once(' ').map_or(key, |(_, label)| label);
            if let Some(tab) = tab {
                self.labels.insert(tab, label.to_owned());
            }
            let why = match str_of(fields, "result")? {
                "pressing" => format!("{holder} is pressing it"),
                "done" => format!("{holder} pressed it already"),
                _ => return None,
            };
            return Some((Tag::Claim, format!("Skipped {label}: {why}")));
        }
        let why = match str_of(fields, "result")? {
            "exploring" => format!("{holder} is on it"),
            "done" => "explored already".to_owned(),
            "full" => "the page budget is spent".to_owned(),
            _ => return None,
        };
        Some((
            Tag::Claim,
            format!("Skipped page {}: {why}", short_page(key)),
        ))
    }

    fn tool_call(&mut self, fields: &Value, tab: Option<usize>) -> Option<(Tag, String)> {
        let tool = str_of(fields, "tool")?;
        if let Some(command) = str_of(fields, "command") {
            return Some((Tag::Tool, format!("$ {command}")));
        }
        let args = fields.get("args");
        let arg = |key: &str| args.and_then(|args| args.get(key));
        let label = tab.and_then(|tab| self.labels.remove(&tab));
        let target = label.clone().or_else(|| {
            arg("ref")
                .and_then(Value::as_str)
                .map(|reference| format!("ref {reference}"))
        });
        let on = |verb: &str| match &target {
            Some(target) => format!("{verb} {target}"),
            None => verb.to_owned(),
        };
        let mut text = match tool {
            "browser_navigate" => format!(
                "Open {}",
                arg("url").and_then(Value::as_str).unwrap_or("a page")
            ),
            "browser_click" => on("Click"),
            "browser_type" | "browser_fill" => {
                let typed = arg("text").and_then(Value::as_str).unwrap_or_default();
                let shown = shown_typed(label.as_deref(), typed);
                let into = target
                    .map(|target| format!(" into {target}"))
                    .unwrap_or_default();
                format!("Type \"{shown}\"{into}")
            }
            "browser_select_option" => {
                let values = arg("values")
                    .and_then(Value::as_array)
                    .map(|values| {
                        values
                            .iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(" and ")
                    })
                    .unwrap_or_default();
                let target = target
                    .map(|target| format!(" in {target}"))
                    .unwrap_or_default();
                format!("Pick \"{values}\"{target}")
            }
            other => capitalized(&super::log::tool_action(other, args)),
        };
        // The outcome: the page the call left the worker on, when it moved.
        if let (Some(worker), Some(url)) = (str_of(fields, "worker"), str_of(fields, "result_url"))
        {
            let moved = self.urls.get(worker).is_some_and(|last| last != url);
            if moved {
                text.push_str(&format!(". Now on {}", short_page(url)));
            }
            self.urls.insert(worker.to_owned(), url.to_owned());
        }
        Some((Tag::Tool, text))
    }
}

/// The line of an event that needs nothing the log remembers.
fn plain(event: &str, fields: &Value, tokens: u64) -> Option<(Tag, String)> {
    let number = |key: &str| fields.get(key).and_then(Value::as_u64).unwrap_or(0);
    match event {
        "scan_start" => Some((
            Tag::Phase,
            format!(
                "Scan started on {}. {} agents at most",
                str_of(fields, "target").unwrap_or("the target"),
                number("parallel")
            ),
        )),
        "log" => {
            let text = str_of(fields, "text")?;
            match str_of(fields, "kind")? {
                "phase" if tokens > 0 => Some((
                    Tag::Phase,
                    format!("{text} ({} tokens so far)", grouped(tokens)),
                )),
                "phase" => Some((Tag::Phase, text.to_owned())),
                "finding" => Some((Tag::Found, text.to_owned())),
                "error" => Some((Tag::Error, text.to_owned())),
                _ => None,
            }
        }
        "worker_start" => {
            let page = short_page(str_of(fields, "page").unwrap_or_default());
            Some((
                Tag::Agent,
                match str_of(fields, "mission") {
                    Some("explore") | None => format!("Started on {page}"),
                    Some(mission) => format!("Started {} on {page}", mission.replace('_', " ")),
                },
            ))
        }
        "cut" => Some((
            Tag::Agent,
            format!(
                "Stopped by the scan ({})",
                str_of(fields, "reason")
                    .unwrap_or("no reason")
                    .replace('_', " ")
            ),
        )),
        "error" => Some((Tag::Error, str_of(fields, "message")?.to_owned())),
        "text" => Some((Tag::Llm, scrub_free(str_of(fields, "text")?))),
        "api" => match fields.get("more").and_then(Value::as_u64) {
            Some(more) => Some((Tag::Api, format!("{more} more new endpoints"))),
            None => Some((Tag::Api, endpoint(str_of(fields, "key")?))),
        },
        "scan_end" => Some((
            Tag::Phase,
            format!(
                "Scan ended ({}) after {} s. {} pages done. {} endpoints. {} findings. {} tokens",
                str_of(fields, "reason").unwrap_or("finished"),
                number("secs"),
                number("pages_done"),
                number("endpoints"),
                number("findings"),
                grouped(number("tokens"))
            ),
        )),
        _ => None,
    }
}

/// A worker's end: its result, seconds, tokens, actions of the cap and endpoints.
fn worker_end(fields: &Value, started: Option<u32>, scene: &Scene) -> String {
    let number = |key: &str| fields.get(key).and_then(Value::as_u64);
    let mut text = match str_of(fields, "result") {
        Some("done") => "Done".to_owned(),
        Some("stopped") => "Stopped".to_owned(),
        Some("retry") => "Cut off. The page goes to another worker".to_owned(),
        Some("spawn_failed") => "Could not start".to_owned(),
        Some(other) => {
            let mut word = other.replace('_', " ");
            if let Some(first) = word.get(..1) {
                word.replace_range(..1, &first.to_ascii_uppercase());
            }
            word
        }
        None => "Ended".to_owned(),
    };
    if let Some(started) = started {
        text.push_str(&format!(" after {} s", scene.at.saturating_sub(started)));
    }
    if let Some(tokens) = number("tokens").filter(|tokens| *tokens > 0) {
        text.push_str(&format!(". {} tokens", grouped(tokens)));
    }
    if let Some(actions) = number("actions") {
        match scene.action_cap {
            Some(cap) => text.push_str(&format!(". {actions} of {cap} actions")),
            None => text.push_str(&format!(". {actions} actions")),
        }
    }
    if let Some(endpoints) = number("endpoints") {
        text.push_str(&format!(". {endpoints} endpoints"));
    }
    if let Some(findings) = number("findings").filter(|findings| *findings > 0) {
        text.push_str(&format!(". {findings} findings"));
    }
    text
}

/// `GET https://h.test/api/items/{id}` as `GET /api/items/{id}`.
fn endpoint(key: &str) -> String {
    match key.split_once(' ') {
        Some((method, url)) => format!("{method} {}", short_page(url)),
        None => key.to_owned(),
    }
}

/// A page by its path and query, or the text as it is when it is no URL. A path
/// segment long enough to be a token (a reset or a magic link) is masked.
fn short_page(page: &str) -> String {
    static TOKEN_SEGMENT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"/[A-Za-z0-9_-]{24,}").expect("a constant pattern"));
    let path = match page.split_once("://") {
        Some((_, rest)) => match rest.find('/') {
            Some(at) => &rest[at..],
            None => "/",
        },
        None => page,
    };
    // A readable slug (`/how-to-build-a-rust-engine`) stays: a token mixes digits in.
    TOKEN_SEGMENT
        .replace_all(path, |found: &regex::Captures| {
            let segment = &found[0];
            let mixed = segment.chars().any(|c| c.is_ascii_digit())
                && segment.chars().any(|c| c.is_ascii_alphabetic());
            if mixed {
                "/{token}".to_owned()
            } else {
                segment.to_owned()
            }
        })
        .into_owned()
}

/// Words that name a secret field in a Korean label. The ASCII split of
/// [`names_a_secret`] sees no word in Hangul.
const SECRET_WORDS_KO: [&str; 10] = [
    "비밀번호",
    "비번",
    "암호",
    "패스워드",
    "인증번호",
    "인증 번호",
    "보안코드",
    "보안 코드",
    "주민등록번호",
    "카드번호",
];

/// Whether an element label names a field whose value is a secret.
pub(super) fn names_a_secret(label: &str) -> bool {
    label
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(rever_core::secret_scan::is_sensitive_field)
        || label.to_ascii_lowercase().contains("password")
        || SECRET_WORDS_KO.iter().any(|word| label.contains(word))
}

/// The model's own words with what may be a secret masked: the word after one that
/// names a secret (`password: hunter2`, `session cookie is a1b2`, `token abc`), and
/// any long run of letters and digits mixed.
fn scrub_free(text: &str) -> String {
    static AFTER_NAME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?i)((?:(?:cookie|session|token|password|passwd|secret|api[ _-]?key|sid|otp)\b|비밀번호|비번|토큰|암호|패스워드|인증번호)(?:는|은|가|이|를|을|도)?(?:\s+(?:cookie|id|value|is|was|of|for)\b)*\s*[:=]?\s*)([^\s,;'"()]+)"#,
        )
        .expect("a constant pattern")
    });
    static LONG_RUN: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[A-Za-z0-9_+=-]{16,}").expect("a constant pattern"));
    let named = AFTER_NAME.replace_all(text, |found: &regex::Captures| {
        format!("{}{}", &found[1], super::run_log::MASK)
    });
    LONG_RUN
        .replace_all(&named, |found: &regex::Captures| {
            let run = &found[0];
            let mixed = run.chars().any(|c| c.is_ascii_digit())
                && run.chars().any(|c| c.is_ascii_alphabetic());
            if mixed {
                super::run_log::MASK.to_owned()
            } else {
                run.to_owned()
            }
        })
        .into_owned()
}

/// `text` with its first letter upper case.
fn capitalized(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// Typed `text` as the scan view may show it: dots when the field's `label` names a
/// secret, and when it is not known, since the field may be a password.
pub fn shown_typed(label: Option<&str>, typed: &str) -> String {
    if label.is_none_or(names_a_secret) || typed.contains(super::run_log::MASK) {
        "•".repeat(typed.chars().count().clamp(4, 12))
    } else {
        typed.to_owned()
    }
}

/// `text` as a line may show it: secrets masked as in the log file and the report,
/// on one line, and cut to [`LINE_CHARS`].
pub fn clean(text: &str) -> String {
    let scrubbed = crate::scan_report::scrub(&super::run_log::scrub(text));
    let one: String = scrubbed
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    if one.chars().count() > LINE_CHARS {
        let kept: String = one.chars().take(LINE_CHARS - 1).collect();
        format!("{kept}…")
    } else {
        one
    }
}

fn str_of<'v>(fields: &'v Value, key: &str) -> Option<&'v str> {
    fields.get(key).and_then(Value::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn scene(at: u32) -> Scene<'static> {
        Scene {
            at,
            tokens: 0,
            action_cap: Some(12),
            agent_of_tab: &|tab| Some(tab as u32 + 1),
            page_agent: Some(2),
        }
    }

    fn last(log: &ActivityLog) -> (Tag, Option<u32>, String) {
        let line = log.lines().back().expect("a line");
        (line.tag, line.agent, line.text.clone())
    }

    #[test]
    fn a_worker_reads_as_its_agent_from_start_to_end() {
        let mut log = ActivityLog::default();
        log.note(
            "worker_start",
            &json!({ "worker": "w4", "mission": "explore", "page": "https://shop.test/cart?x=1" }),
            &scene(10),
        );
        assert_eq!(
            last(&log),
            (Tag::Agent, Some(2), "Started on /cart?x=1".to_owned())
        );
        log.note(
            "worker_end",
            &json!({ "worker": "w4", "result": "done", "tokens": 182_400, "actions": 5, "endpoints": 3 }),
            &scene(52),
        );
        assert_eq!(
            last(&log),
            (
                Tag::Agent,
                Some(2),
                "Done after 42 s. 182,400 tokens. 5 of 12 actions. 3 endpoints".to_owned()
            )
        );
    }

    #[test]
    fn a_click_names_the_element_its_tab_claimed_and_the_page_it_led_to() {
        let mut log = ActivityLog::default();
        log.note(
            "tool_call",
            &json!({ "worker": "w1", "tool": "browser_navigate", "tab": 0, "args": { "url": "https://b.test/" }, "result_url": "https://b.test/" }),
            &scene(1),
        );
        log.note(
            "claim",
            &json!({ "tab": 0, "kind": "action", "key": "https://b.test:443/ button \"Save draft\"", "result": "won" }),
            &scene(2),
        );
        log.note(
            "tool_call",
            &json!({ "worker": "w1", "tool": "browser_click", "tab": 0, "args": { "ref": "e12", "tab": 0 }, "result_url": "https://b.test/drafts/7" }),
            &scene(3),
        );
        assert_eq!(
            last(&log),
            (
                Tag::Tool,
                Some(1),
                "Click button \"Save draft\". Now on /drafts/7".to_owned()
            )
        );
        // The label is used once: a click with no claim of its own names its ref.
        log.note(
            "tool_call",
            &json!({ "worker": "w1", "tool": "browser_click", "tab": 0, "args": { "ref": "e13" }, "result_url": "https://b.test/drafts/7" }),
            &scene(4),
        );
        assert_eq!(last(&log).2, "Click ref e13");
    }

    #[test]
    fn typing_into_a_password_field_shows_dots() {
        let mut log = ActivityLog::default();
        log.note(
            "claim",
            &json!({ "tab": 1, "kind": "action", "key": "https://b.test:443/ textbox \"Password\"", "result": "won" }),
            &scene(1),
        );
        log.note(
            "tool_call",
            &json!({ "worker": "w2", "tool": "browser_type", "tab": 1, "args": { "ref": "e3", "text": "hunter22" } }),
            &scene(2),
        );
        assert_eq!(last(&log).2, "Type \"••••••••\" into textbox \"Password\"");
    }

    #[test]
    fn typing_shows_the_text_into_a_plain_field() {
        let mut log = ActivityLog::default();
        log.note(
            "claim",
            &json!({ "tab": 1, "kind": "action", "key": "https://b.test:443/ searchbox \"Search\"", "result": "won" }),
            &scene(1),
        );
        log.note(
            "tool_call",
            &json!({ "worker": "w2", "tool": "browser_type", "tab": 1, "args": { "ref": "e3", "text": "red shoes" } }),
            &scene(2),
        );
        assert_eq!(last(&log).2, "Type \"red shoes\" into searchbox \"Search\"");
    }

    #[test]
    fn typing_into_a_field_of_no_known_label_shows_dots() {
        let mut log = ActivityLog::default();
        log.note(
            "tool_call",
            &json!({ "worker": "w2", "tool": "browser_type", "tab": 1, "args": { "ref": "e3", "text": "s3cret!" } }),
            &scene(2),
        );
        assert_eq!(last(&log).2, "Type \"•••••••\" into ref e3");
    }

    #[test]
    fn a_secret_in_any_line_is_masked() {
        let mut log = ActivityLog::default();
        log.note(
            "text",
            &json!({ "worker": "w1", "text": "I will send Authorization: Bearer abcdef0123456789abcdef now" }),
            &scene(1),
        );
        let text = last(&log).2;
        assert!(!text.contains("abcdef0123456789"), "{text}");
        log.note(
            "tool_call",
            &json!({ "worker": "w1", "tool": "browser_navigate", "args": { "url": "https://b.test/cb?access_token=abcdefghijklmnop1234" } }),
            &scene(2),
        );
        let text = last(&log).2;
        assert!(!text.contains("abcdefghijklmnop1234"), "{text}");
    }

    #[test]
    fn typing_into_a_korean_password_field_shows_dots() {
        let mut log = ActivityLog::default();
        log.note(
            "claim",
            &json!({ "tab": 1, "kind": "action", "key": "https://b.test:443/ textbox \"비밀번호\"", "result": "won" }),
            &scene(1),
        );
        log.note(
            "tool_call",
            &json!({ "worker": "w2", "tool": "browser_type", "tab": 1, "args": { "ref": "e3", "text": "hunter22" } }),
            &scene(2),
        );
        assert_eq!(last(&log).2, "Type \"••••••••\" into textbox \"비밀번호\"");
    }

    #[test]
    fn the_models_words_lose_what_may_be_a_secret() {
        for (said, secret) in [
            ("the session cookie is a1b2c3d4e5 for now", "a1b2c3d4e5"),
            ("admin password: hunter2", "hunter2"),
            ("token abc123def works on /api/admin", "abc123def"),
            ("비밀번호는 qwerty1 입니다", "qwerty1"),
            (
                "the id 9f86d081884c7d659a2feaa0 came back",
                "9f86d081884c7d659a2feaa0",
            ),
        ] {
            let mut log = ActivityLog::default();
            log.note("text", &json!({ "worker": "w1", "text": said }), &scene(1));
            let text = last(&log).2;
            assert!(!text.contains(secret), "{text}");
        }
        let mut log = ActivityLog::default();
        log.note(
            "text",
            &json!({ "worker": "w1", "text": "I will open the settings page next" }),
            &scene(1),
        );
        assert_eq!(last(&log).2, "I will open the settings page next");
    }

    #[test]
    fn a_token_in_a_path_is_masked() {
        assert_eq!(
            short_page("https://b.test/reset/Zk3qP9xLm2Vn8RtY5wQa7cBd?x=1"),
            "/reset/{token}?x=1"
        );
        assert_eq!(short_page("https://b.test/product/12"), "/product/12");
        assert_eq!(
            short_page("https://b.test/blog/how-to-build-a-rust-engine"),
            "/blog/how-to-build-a-rust-engine"
        );
    }

    #[test]
    fn a_long_line_is_cut_to_one_line() {
        let mut log = ActivityLog::default();
        let long = format!("first\nsecond {}", "x".repeat(400));
        log.note("text", &json!({ "worker": "w1", "text": long }), &scene(1));
        let text = last(&log).2;
        assert_eq!(
            (
                text.chars().count(),
                text.contains('\n'),
                text.ends_with('…')
            ),
            (LINE_CHARS, false, true)
        );
    }

    #[test]
    fn only_a_lost_claim_is_a_line() {
        let mut log = ActivityLog::default();
        let claim = |result: &str| json!({ "tab": 0, "kind": "action", "key": "https://b.test:443/ button \"Buy\"", "result": result, "by": 2 });
        log.note("claim", &claim("won"), &scene(1));
        assert!(log.lines().is_empty());
        log.note("claim", &claim("pressing"), &scene(2));
        assert_eq!(
            last(&log),
            (
                Tag::Claim,
                Some(1),
                "Skipped button \"Buy\": A3 is pressing it".to_owned()
            )
        );
    }

    #[test]
    fn phase_lines_carry_the_running_token_total() {
        let mut log = ActivityLog::default();
        let mut at = scene(5);
        at.tokens = 1_234_567;
        log.note(
            "log",
            &json!({ "kind": "phase", "text": "Writing report" }),
            &at,
        );
        assert_eq!(
            last(&log),
            (
                Tag::Phase,
                None,
                "Writing report (1,234,567 tokens so far)".to_owned()
            )
        );
        // The tool lines of the old log are written from the tool calls instead.
        log.note("log", &json!({ "kind": "tool", "text": "clicking" }), &at);
        assert_eq!(log.lines().len(), 1);
    }

    #[test]
    fn usage_writes_no_line() {
        let mut log = ActivityLog::default();
        log.note("usage", &json!({ "worker": "w1", "input": 10 }), &scene(1));
        assert!(log.lines().is_empty());
    }

    #[test]
    fn new_endpoints_are_named_once_and_capped() {
        let mut log = ActivityLog::default();
        let keys: Vec<String> = (0..8)
            .map(|n| format!("GET https://b.test/api/{n}"))
            .collect();
        let (named, more) = log.new_endpoints(keys.iter().map(String::as_str));
        assert_eq!((named.len(), more), (API_PER_PUMP, 3));
        let (again, more) = log.new_endpoints(keys.iter().map(String::as_str));
        assert_eq!((again.len(), more), (0, 0));
        assert_eq!(endpoint(&keys[0]), "GET /api/0");
    }

    #[test]
    fn the_log_keeps_its_newest_lines_up_to_the_cap() {
        let mut log = ActivityLog::default();
        for n in 0..ACTIVITY_CAP + 3 {
            log.note("error", &json!({ "message": format!("e{n}") }), &scene(1));
        }
        assert_eq!(
            (
                log.lines().len(),
                log.lines().front().map(|line| line.text.as_str())
            ),
            (ACTIVITY_CAP, Some("e3"))
        );
    }
}
