//! The `finding_*` tools, the
//! findings store behind them and the Markdown report.
//!
//! Evidence → Finding → Path: a finding is a claim; it stays `candidate` until it
//! carries enough independent evidence to be `validated`.
//!
//! A stored finding is kept as the JSON object it is on disk rather than as a
//! typed struct: `findings.json` is written back whole on every change, so an
//! entry with unknown or oddly typed fields must survive the round trip, in the
//! key order the Electron app wrote.

use std::cmp::Ordering;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::{
    Arc, LazyLock, Mutex, PoisonError,
    atomic::{self, AtomicU64},
};
use std::time::{SystemTime, UNIX_EPOCH};

use regex::{Captures, Regex};
use rever_analysis::operation::operation_of;
use rever_analysis::token_decode::{jwts_in, token_kind};
use rever_core::kept_file;
use rever_core::kept_list::KeptList;
use rever_core::secret_scan::{mask_address_values, mask_body_secrets, mask_secret_values};
use rever_core::traffic::StoredRequest;
use rever_scope::findings_dedupe::{
    DedupableFinding, MergeResult, endpoint_key_of, is_scan_noise, is_token_claim, merge_duplicates,
};
use rever_scope::findings_scope::{
    ExportScope, HasOrigin, canonical_origin_key, filter_by_origin, origin_of, resolve_export_scope,
};
use rever_scope::scope::{get_scope, site_block};
use rever_tools_api::caller;
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef, ToolRegistry};
use rever_tools_api::utils::{Content, ToolResult, err, ok};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::args::{strings, text, validate};
use crate::fix_hints::fix_hint;
use crate::kept::{Checked, KeptRequest};
use crate::proof;
use crate::robots::RobotsNotes;
use crate::weakness::{self, Claim, Place, Same};
use crate::{pretty, schema};

pub fn register(registry: &mut ToolRegistry) {
    registry.register(FindingAdd);
    registry.register(FindingList);
    registry.register(FindingExport);
    registry.register(FindingRemove);
    registry.register(FindingUpdate);
}

/// One stored finding: `id`, `title`, `severity`, `category`, `body`,
/// `requestId`, `evidenceIds` (requestIds and/or other finding ids that back the
/// claim), `reproCommand`, `status`, `tags`, `origin` (the site the finding was
/// recorded on; scopes the export report) and `createdAt` (epoch milliseconds).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Finding(pub Map<String, Value>);

impl Finding {
    /// A string field; empty when missing or not a string.
    pub fn text(&self, key: &str) -> &str {
        self.0.get(key).and_then(Value::as_str).unwrap_or_default()
    }

    /// The strings of an array field.
    fn list(&self, key: &str) -> Vec<String> {
        let items = self.0.get(key).and_then(Value::as_array);
        let strings = items.into_iter().flatten().filter_map(Value::as_str);
        strings.map(str::to_owned).collect()
    }

    fn created_at(&self) -> f64 {
        self.0
            .get("createdAt")
            .and_then(Value::as_f64)
            .unwrap_or(0.0)
    }

    /// When a scan last had something to say for it: a finding takes in what a later scan
    /// finds about the same weakness.
    fn seen_at(&self) -> f64 {
        let seen = self.0.get("seenAt").and_then(Value::as_f64);
        seen.unwrap_or(0.0).max(self.created_at())
    }

    fn seen_again(&mut self) {
        self.0.insert("seenAt".into(), json!(now_ms()));
        // What a check said before that is out of date.
        self.0.shift_remove("checkedAgain");
    }

    /// The request a machine check found it with. `None` for a finding of a
    /// model and for one from before the requests were kept.
    pub fn kept_request(&self) -> Option<KeptRequest> {
        KeptRequest::deserialize(self.0.get("keptRequest")?).ok()
    }

    /// What came of checking it again ([`save_check`]).
    pub fn checked_again(&self) -> Option<Checked> {
        checked_in(&self.0)
    }

    /// Writes down what came of checking it again, and changes nothing else: whether it
    /// counts is the user's word.
    pub fn note_check(&mut self, checked: Checked) {
        self.0.insert("checkedAgain".into(), json!(checked));
    }

    /// Whether somebody showed that it is so, or took it as it is.
    fn settled(&self) -> bool {
        ["validated", "confirmed", "accepted_risk"].contains(&self.text("status"))
    }

    /// Whether it still counts. The other ones somebody decided on: what the report lists as
    /// accepted or leaves out stays as it is, and takes no new one with it.
    fn open(&self) -> bool {
        let status = self.text("status");
        status != "accepted_risk" && !is_scan_noise(status, &self.list("tags"))
    }

    /// The severity it was recorded with.
    fn claimed_rank(&self) -> u8 {
        let rank = |key| severity_rank(self.text(key));
        rank("claimedSeverity").max(rank("severity"))
    }

    /// Not proven means medium at most. What it was recorded as stays in `claimedSeverity`.
    fn cap_unproven(&mut self) {
        let claimed = self.text("severity").to_owned();
        if self.settled() {
            self.0.shift_remove("claimedSeverity");
        } else if severity_rank(&claimed) > severity_rank("medium") {
            self.0.insert("severity".into(), json!("medium"));
            self.0.insert("claimedSeverity".into(), json!(claimed));
        }
    }

    /// Rever has seen it: the finding is proven, and says by which answer.
    fn prove(&mut self, proof: &proof::Proof) {
        let line = mask_pii(&mask_body_secrets(&proof.line));
        let body = format!("{}\n\n{line}", self.text("body"));
        let mut evidence = vec![proof.request.clone()];
        evidence.extend(proof.control.clone());
        for id in self.list("evidenceIds") {
            if !evidence.contains(&id) {
                evidence.push(id);
            }
        }
        if let Some(claimed) = self.0.get("claimedSeverity").cloned() {
            self.0.insert("severity".into(), claimed);
        }
        self.0.insert("body".into(), json!(body.trim_start()));
        self.0.insert("evidenceIds".into(), json!(evidence));
        self.0.insert("status".into(), json!("validated"));
        if let Some(shown) = &proof.shown {
            let mask = |text: &str| mask_pii(&mask_body_secrets(text));
            let shown = proof::Shown {
                request: mask(&shown.request),
                object: mask(&shown.object),
                quote: mask(&shown.quote),
                ..shown.clone()
            };
            self.0.insert(SHOWN.into(), json!(shown));
        }
        self.cap_unproven();
    }

    /// A session saw an answer that speaks against it. The answer can be to another request
    /// than the one that shows the weakness, so nothing is taken back: the finding keeps its
    /// status and its severity, and the user reads both.
    fn dispute(&mut self, line: &str) {
        let line = mask_pii(&mask_body_secrets(line));
        if !self.text("body").contains(&line) {
            let body = format!("{}\n\n{line}", self.text("body"));
            self.0.insert("body".into(), json!(body.trim_start()));
        }
        self.0.insert("disputed".into(), json!(true));
    }

    fn capped(mut self) -> Self {
        self.cap_unproven();
        self
    }

    /// The typed view the dedupe logic and the report work on. Fields it does
    /// not name (`reproCommand`, `origin`, …) ride along in `extra`.
    fn view(&self) -> DedupableFinding {
        const TYPED: [&str; 10] = [
            "id",
            "title",
            "body",
            "category",
            "severity",
            "status",
            "tags",
            "evidenceIds",
            "requestId",
            "createdAt",
        ];
        let field = |key: &str| self.text(key).to_owned();
        DedupableFinding {
            id: field("id"),
            title: field("title"),
            body: field("body"),
            category: field("category"),
            severity: field("severity"),
            status: field("status"),
            tags: self.list("tags"),
            evidence_ids: self.list("evidenceIds"),
            request_id: self
                .0
                .get("requestId")
                .and_then(Value::as_str)
                .map(str::to_owned),
            created_at: self.created_at() as i64,
            extra: self
                .0
                .iter()
                .filter(|(key, _)| !TYPED.contains(&key.as_str()))
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
        }
    }
}

fn checked_in(fields: &Map<String, Value>) -> Option<Checked> {
    Checked::deserialize(fields.get("checkedAgain")?).ok()
}

impl HasOrigin for Finding {
    fn origin(&self) -> Option<&str> {
        self.0.get("origin").and_then(Value::as_str)
    }
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        "info" => 1,
        // The TypeScript comparator yields NaN for a severity outside the enum
        // (only a hand-edited store has one); ranking it last keeps the order total.
        _ => 0,
    }
}

/// `None` for a value outside the enum (only a hand-edited store has one): the
/// TypeScript's table lookup is `undefined` there, which prints differently in
/// the two places the label is used.
fn severity_label(severity: &str) -> Option<&'static str> {
    Some(match severity {
        "critical" => "🔴 critical",
        "high" => "🟠 high",
        "medium" => "🟡 medium",
        "low" => "🟢 low",
        "info" => "ℹ️ info",
        _ => return None,
    })
}

fn category_label(category: &str) -> Option<&'static str> {
    Some(match category {
        "endpoint" => "API Endpoints",
        "auth" => "Auth Flow",
        "vuln" => "Vulnerabilities",
        "secret" => "Secrets / Keys",
        "other" => "Other",
        _ => return None,
    })
}

static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"([A-Za-z0-9._%+-]{1,2})[A-Za-z0-9._%+-]*(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})")
        .expect("built-in pattern compiles")
});

// `\b0\d{1,2}[-\s]?\d{3,4}[-\s]?\d{4}\b` with JavaScript's meaning of the
// classes: `\b` and `\d` are ASCII-only there (so a phone number glued to Hangul
// is still found), and `\s` is JavaScript's whitespace set, which has U+FEFF and
// lacks U+0085.
static PHONE: LazyLock<Regex> = LazyLock::new(|| {
    const SEP: &str = r"[-\t\n\x0B\x0C\r \u{A0}\u{1680}\u{2000}-\u{200A}\u{2028}\u{2029}\u{202F}\u{205F}\u{3000}\u{FEFF}]";
    Regex::new(&format!(
        r"(?-u:\b)0[0-9]{{1,2}}{SEP}?[0-9]{{3,4}}{SEP}?[0-9]{{4}}(?-u:\b)"
    ))
    .expect("built-in pattern compiles")
});

/// An address in a text.
static LINK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i-u:https?|wss?)://[^\s`'"<>)\]]+"#).expect("built-in pattern compiles")
});

/// `text` without its secrets. Of a token or a key its name and its first and last characters
/// stay, as proof ([`mask_secret_values`]), and one in an address is `****`.
fn mask_secrets(text: &str) -> String {
    let text = LINK.replace_all(text, |link: &Captures| mask_address_values(&link[0]));
    mask_secret_values(&text)
}

/// Redact PII and secrets before a finding is stored or rendered. The body is free text
/// a worker wrote and workers mask inconsistently (one scan masked an applicant
/// email, the next pasted it raw into the report), so enforce it deterministically.
/// Of the secrets see [`mask_secrets`]. Of PII emails and KR phone numbers only: a Korean
/// name can't be told from ordinary Korean prose without mangling the whole report.
/// Idempotent: already-masked values carry no digits/`@`-run to re-hit.
pub fn mask_pii(text: &str) -> String {
    let text = mask_secrets(text);
    let emails_masked = EMAIL.replace_all(&text, "${1}****${2}");
    PHONE
        .replace_all(&emails_masked, |found: &Captures| {
            let number = found.get(0).map_or("", |m| m.as_str());
            // `/^0\d{1,2}/`: the leading 0 and up to two more digits.
            let digits = number.bytes().take(3).take_while(u8::is_ascii_digit);
            let prefix = number.get(..digits.count()).unwrap_or(number);
            format!("{prefix}-****-****")
        })
        .into_owned()
}

/// [`mask_pii`] for an address, which stays one: a secret in it is `****`.
pub fn mask_address(url: &str) -> String {
    mask_pii(&mask_address_values(url))
}

/// `String.prototype.trim()`: JavaScript's whitespace has U+FEFF and lacks U+0085.
fn js_trim(text: &str) -> &str {
    text.trim_matches(|c: char| c == '\u{feff}' || (c.is_whitespace() && c != '\u{85}'))
}

const STORE_FILE: &str = "findings.json";

/// The findings that somebody removed since the last scan of their site, next to
/// [`STORE_FILE`], so that a report does not take one for repaired or for new.
const REMOVED_FILE: &str = "findings-removed.json";

/// The newest of them that are kept, over all sites.
const REMOVED_KEPT: usize = 200;

/// The findings of this app, loaded from `<data_dir>/findings.json` on first
/// use, in the order they were first stored. Held in `ctx.state::<FindingStore>()`.
#[derive(Default)]
pub struct FindingStore {
    state: Mutex<StoreState>,
    /// [`StoreState::saves`] for a reader that must not wait for a save.
    version: AtomicU64,
}

#[derive(Default)]
struct StoreState {
    loaded: bool,
    findings: Vec<Finding>,
    /// The entries of the file that are no finding.
    kept: KeptList,
    /// What [`REMOVED_FILE`] has, the oldest first.
    removed: Vec<Finding>,
    /// The file is there and could not be read. It gets another name before the first save.
    unreadable: bool,
    /// That name, until a tool has told it.
    untold: Option<String>,
    /// How often the findings changed.
    saves: u64,
}

/// JSON.stringify writes half of a surrogate pair as an escape (`\ud800`) and
/// JSON.parse reads it back, but serde_json rejects the whole file for it — and
/// a store read as empty is saved over every earlier finding by the next
/// change. A Rust string cannot hold the half, so it becomes U+FFFD.
fn without_lone_surrogates(text: &str) -> String {
    // The UTF-16 unit a `\uXXXX` escape at the start of `s` stands for.
    let unit = |s: &str| u32::from_str_radix(s.strip_prefix("\\u")?.get(..4)?, 16).ok();
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, escape)) = rest.find('\\').and_then(|at| rest.split_at_checked(at)) {
        out.push_str(before);
        let first = unit(escape);
        let paired = first.is_some_and(|u| (0xD800..0xDC00).contains(&u))
            && escape
                .get(6..)
                .and_then(unit)
                .is_some_and(|u| (0xDC00..0xE000).contains(&u));
        let len = if paired {
            12
        } else if first.is_some_and(|u| (0xD800..0xE000).contains(&u)) {
            out.push_str("\\ufffd");
            rest = escape.get(6..).unwrap_or_default();
            continue;
        } else {
            // Any other escape goes through with the character it escapes, so
            // the `u` after an escaped backslash (`\\ud800`) is not read as one.
            1 + escape.chars().nth(1).map_or(0, char::len_utf8)
        };
        let (kept, after) = escape.split_at_checked(len).unwrap_or((escape, ""));
        out.push_str(kept);
        rest = after;
    }
    out.push_str(rest);
    out
}

/// A missing file has no findings. One that is there and cannot be read is an error, or the
/// next save would take its place. An entry that is no finding goes back with the next save.
fn load(path: &Path) -> Result<(Vec<Finding>, KeptList), String> {
    // Lossy, like Node's 'utf8' decoding: a stray byte must not empty the store.
    let text = match std::fs::read(path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Default::default()),
        Err(e) => return Err(e.to_string()),
    };
    let entries = serde_json::from_str::<Vec<Value>>(&text)
        .or_else(|_| serde_json::from_str(&without_lone_surrogates(&text)))
        .map_err(|e| e.to_string())?;
    let (entries, kept) = KeptList::read::<Map<String, Value>>(entries);
    let mut findings: Vec<Finding> = Vec::new();
    for mut f in entries {
        // Tolerate findings written before `category` / the evidence chain existed.
        let defaults = [
            ("category", json!("other")),
            ("tags", json!([])),
            ("evidenceIds", json!([])),
            ("status", json!("candidate")),
        ];
        for (key, default) in defaults {
            if f.get(key).is_none_or(Value::is_null) {
                f.insert(key.to_owned(), default);
            }
        }
        // Heal origins stamped before loopback spellings were folded (a
        // "127.0.0.1:1337" stamp made the finding invisible to a
        // "localhost:1337" export).
        match canonical_origin_key(f.get("origin").and_then(Value::as_str)) {
            Some(origin) => f.insert("origin".to_owned(), json!(origin)),
            None => f.shift_remove("origin"),
        };
        // A repeated id replaces the earlier entry in place, as Map.set does.
        match findings.iter_mut().find(|e| e.0.get("id") == f.get("id")) {
            Some(slot) => slot.0 = f,
            None => findings.push(Finding(f)),
        }
    }
    Ok((findings, kept))
}

impl StoreState {
    fn load(&mut self, path: &Path) {
        self.loaded = true;
        match load(path) {
            Ok((findings, kept)) => (self.findings, self.kept) = (findings, kept),
            Err(error) => {
                eprintln!("[findings] load failed: {error}");
                self.unreadable = true;
            }
        }
        // Only a report reads it: one that is broken is not worth a word to a tool.
        (self.removed, _) = load(&path.with_file_name(REMOVED_FILE))
            .inspect_err(|error| eprintln!("[findings] {REMOVED_FILE} was not read: {error}"))
            .unwrap_or_default();
    }

    /// Writes [`Self::removed`] next to `path`, the file of the findings. What the old file
    /// has and [`load`] cannot read stays, in it or beside it.
    fn save_removed(&mut self, path: &Path) {
        let file = path.with_file_name(REMOVED_FILE);
        let old = load(&file).map(|(_, kept)| kept);
        let unreadable = old.is_err();
        let extra = self.removed.len().saturating_sub(REMOVED_KEPT);
        self.removed.drain(..extra);
        let list = old.unwrap_or_default().write(&self.removed);
        let saved = list
            .and_then(|list| serde_json::to_vec_pretty(&list))
            .map_err(std::io::Error::from)
            .and_then(|text| kept_file::save(&file, &text, unreadable));
        if let Err(error) = saved {
            eprintln!("[findings] {REMOVED_FILE} was not written: {error}");
        }
    }

    fn save(&mut self, path: &Path) -> Result<(), String> {
        self.saves += 1;
        if self.unreadable
            && let Ok((findings, kept)) = load(path)
        {
            // Somebody repaired it, or took it away, in the meantime.
            self.findings.splice(0..0, findings);
            self.kept = kept;
            self.unreadable = false;
        }
        self.write(path)
            .inspect_err(|error| eprintln!("[findings] save failed: {error}"))
    }

    fn write(&mut self, path: &Path) -> Result<(), String> {
        let list = self.kept.write(&self.findings);
        let text = list
            .and_then(|list| serde_json::to_string_pretty(&list))
            .map_err(|e| e.to_string())?;
        let saved = kept_file::save(path, text.as_bytes(), self.unreadable);
        if let Some(name) = saved.map_err(|e| e.to_string())? {
            eprintln!("[findings] the unreadable {STORE_FILE} is now {name}");
            self.untold = Some(name);
        }
        self.unreadable = false;
        Ok(())
    }
}

/// Runs `f` on the loaded store and its path, one caller at a time.
fn with_state<R>(ctx: &ToolContext, f: impl FnOnce(&mut StoreState, &Path) -> R) -> R {
    let path = ctx.data_dir.join(STORE_FILE);
    let store = ctx.state::<FindingStore>();
    let mut state = store.state.lock().unwrap_or_else(PoisonError::into_inner);
    if !state.loaded {
        state.load(&path);
    }
    let result = f(&mut state, &path);
    store.version.store(state.saves, atomic::Ordering::Release);
    result
}

/// Another number after each change of the findings.
pub fn store_version(ctx: &ToolContext) -> u64 {
    let store = ctx.state::<FindingStore>();
    store.version.load(atomic::Ordering::Acquire)
}

/// Runs `f` on the findings. It returns its result and whether the store changed; a changed
/// store is written back before the next caller gets in.
fn with_store<R>(ctx: &ToolContext, f: impl FnOnce(&mut Vec<Finding>) -> (R, bool)) -> R {
    with_state(ctx, |state, path| {
        let (result, changed) = f(&mut state.findings);
        if changed {
            // Logged there. The findings stay in memory for the next save.
            let _ = state.save(path);
        }
        result
    })
}

/// [`with_store`] for a tool: its answer also says what went wrong with the file.
fn answer_from_store(
    ctx: &ToolContext,
    f: impl FnOnce(&mut Vec<Finding>) -> (ToolResult, bool),
) -> ToolResult {
    with_state(ctx, |state, path| {
        let (mut answer, changed) = f(&mut state.findings);
        if !changed {
            return answer;
        }
        // Without the words "not saved": a scan takes them for a finding that was refused.
        let note = if let Err(error) = state.save(path) {
            answer.is_error = true;
            format!(
                "not written to disk: {error}. Rever keeps its findings in memory until it quits, and the next change tries again, so do not repeat this call. Tell the user."
            )
        } else if let Some(name) = state.untold.take() {
            format!(
                "{STORE_FILE} could not be read. It is now {name} in the same folder and a new list was started: what was in the old one is only in {name}. Tell the user."
            )
        } else {
            return answer;
        };
        answer.content.push(Content::Text { text: note });
        answer
    })
}

/// Newest first; findings of the same millisecond keep their stored order.
fn newest_first(findings: &[Finding]) -> Vec<Finding> {
    let mut list = findings.to_vec();
    list.sort_by(|a, b| b.created_at().total_cmp(&a.created_at()));
    list
}

/// The findings, the newest first and without a secret in their texts.
pub fn list_findings(ctx: &ToolContext) -> Vec<Finding> {
    let list = with_store(ctx, |findings| (newest_first(findings), false));
    list.into_iter().map(without_secrets).collect()
}

/// A finding that was stored before the mask still has them.
fn without_secrets(mut f: Finding) -> Finding {
    for name in ["title", "body", "url", "reproCommand"] {
        if let Some(Value::String(text)) = f.0.get_mut(name) {
            *text = match name {
                "url" => mask_address_values(text),
                _ => mask_secrets(text),
            };
        }
    }
    f
}

/// A rescan of the same site must not inherit the previous app's findings —
/// the origin scope (eTLD+1) cannot tell two apps apart when e.g. a new
/// challenge is deployed on the same localhost port.
/// The record of the removed ones goes with them.
pub fn clear_findings_for_site(ctx: &ToolContext, url: &str) -> usize {
    let Some(scope) = origin_of(Some(url)) else {
        return 0;
    };
    forget_removed(ctx, url);
    with_store(ctx, |findings| {
        let before = findings.len();
        findings.retain(|f| f.origin() != Some(scope.as_str()));
        let removed = before - findings.len();
        (removed, removed > 0)
    })
}

/// Drops the record of the removed findings of the site of `url`.
pub fn forget_removed(ctx: &ToolContext, url: &str) {
    let Some(scope) = origin_of(Some(url)) else {
        return;
    };
    with_state(ctx, |state, path| {
        let before = state.removed.len();
        state.removed.retain(|f| f.origin() != Some(scope.as_str()));
        if state.removed.len() < before {
            state.save_removed(path);
        }
    });
}

/// The findings of the site of `url` that were removed one by one since the last
/// [`clear_findings_for_site`]: what tells them from others, without their text.
pub fn removed_findings(ctx: &ToolContext, url: &str) -> Vec<Finding> {
    let scope = origin_of(Some(url));
    let removed = with_state(ctx, |state, _| state.removed.clone());
    filter_by_origin(removed, scope.as_deref(), false)
}

/// A deterministic machine-probe hit the scan persists on its own, without a
/// model session. The scan builds one when a machine check fires
/// (`vulnerable=true`); persisting it straight to the store means a model worker
/// cut off at its 240s deadline can no longer lose the firing.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MachineFinding {
    /// The affected endpoint URL (scopes the finding to its origin).
    pub url: String,
    pub title: String,
    pub body: String,
    /// The finding category (`vuln` for the machine vulnerability probes).
    pub category: String,
    pub severity: String,
    /// The machine check id that fired. With the origin, the category, the endpoint and
    /// the parameter it is the idempotency key, so the same firing is never stored twice.
    pub check: String,
    /// The endpoint it fired on, `METHOD /path` with ids folded, so the same check on a
    /// second endpoint is a finding of its own. `None` for a check whose finding is
    /// about the whole site.
    pub endpoint: Option<String>,
    /// The parameter that is weak: its name, or the JSON pointer of a body field. `None`
    /// for a check that looks at the whole request.
    pub param: Option<String>,
    pub tags: Vec<String>,
    /// The probe actively proved impact (not just an offline signal), so the
    /// finding is persisted `confirmed` and shows in the report's Confirmed
    /// section without a model session. Offline / weak candidates stay false.
    pub confirmed: bool,
    /// The kind of token the finding is about ([`rever_analysis::token_decode::token_kind`]).
    /// Such a finding is stored once per kind and site.
    pub token_kind: Option<String>,
    /// The request the check started from, to run it again later.
    pub request: Option<KeptRequest>,
    /// What a session said against it, when nobody has proven it.
    pub disputed: Option<String>,
}

/// The open finding about a token of `kind` on this site. One that does not say its kind,
/// stored or new, goes with the only other one of the site: next to several it is not clear
/// which of them it is about, and it stays alone.
fn token_finding<'a>(
    findings: &'a mut [Finding],
    origin: Option<&str>,
    kind: Option<&str>,
) -> Option<&'a mut Finding> {
    let origin = canonical_origin_key(origin)?;
    let known = |f: &Finding| {
        f.0.get("tokenKind")
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let of_site = |f: &Finding| {
        f.open()
            && canonical_origin_key(f.origin()).as_ref() == Some(&origin)
            && (known(f).is_some() || is_token_claim(&f.view()))
    };
    let mut rows: Vec<&mut Finding> = findings.iter_mut().filter(|f| of_site(f)).collect();
    let same = rows.iter().position(|f| known(f).as_deref() == kind);
    let at = same.or_else(|| {
        let [only] = rows.as_slice() else {
            return None;
        };
        (kind.is_none() || known(only).is_none()).then_some(0)
    })?;
    Some(rows.swap_remove(at))
}

/// What the findings that joined a stored one said ([`remember`]).
const JOINED: &str = "joined";
/// How many of them are kept.
const JOINED_KEPT: usize = 40;

/// `f` and each finding that joined it: a title that leads does not say what the others
/// said. All of them are about its parameter.
fn with_joined(f: &DedupableFinding) -> Vec<DedupableFinding> {
    let joined = f.extra.get(JOINED).and_then(Value::as_array);
    let joined = joined.into_iter().flatten().filter_map(|said| {
        let mut one = Finding(said.as_object()?.clone()).view();
        for key in ["origin", "param"] {
            if let Some(known) = f.extra.get(key).filter(|_| !one.extra.contains_key(key)) {
                one.extra.insert(key.to_owned(), known.clone());
            }
        }
        Some(one)
    });
    [f.clone()].into_iter().chain(joined).collect()
}

/// What `f` claims, and what each finding claims that joined it.
fn claims_of(f: &DedupableFinding) -> Vec<Claim> {
    with_joined(f).iter().filter_map(Claim::of).collect()
}

/// Keeps what `rows` said on the first of them, which took the second one in.
fn remember(into: &mut Finding, said: [Finding; 2]) {
    let mut all: Vec<Value> = Vec::new();
    for f in said {
        let earlier = f.0.get(JOINED).and_then(Value::as_array).cloned();
        let mut own = Map::new();
        for key in [
            "title",
            "tags",
            "category",
            "url",
            "kind",
            "param",
            "operation",
            "header",
            "machineCheck",
            "machineEndpoint",
        ] {
            if let Some(value) = f.0.get(key) {
                own.insert(key.into(), value.clone());
            }
        }
        for one in earlier.into_iter().flatten().chain([Value::Object(own)]) {
            if one["title"] != into.0["title"] && !all.contains(&one) {
                all.push(one);
            }
        }
    }
    all.truncate(JOINED_KEPT);
    if !all.is_empty() {
        into.0.insert(JOINED.into(), json!(all));
    }
}

/// The findings that somebody said are another weakness than this one.
const APART: &str = "notSameAs";

/// What a proven finding is shown by ([`proof::Shown`]).
const SHOWN: &str = "shownBy";

/// Letters of a quote that two findings share when the same piece of an answer shows both.
const SHARED: usize = 6;

/// Whether two findings are one weakness when what Rever saw is looked at too, and `same` when
/// only their words are. Two sessions that begin together write one down as "IDOR" and as
/// "access control", or once at the call that sets a thing (a rule that is saved) and once at
/// the call that uses it (the rule runs). The kinds alone never say so: two calls that ask
/// nobody for the owner of a thing are repaired at two places.
fn by_evidence(a: &DedupableFinding, b: &DedupableFinding, same: Same) -> Same {
    let shown = |f: &DedupableFinding| -> Option<proof::Shown> {
        serde_json::from_value(f.extra.get(SHOWN)?.clone()).ok()
    };
    // An address can do many things, and a call can miss a check for each of its parameters.
    let one_name = Claim::of(a)
        .zip(Claim::of(b))
        .is_some_and(|(a, b)| a.same_names(&b));
    if same == Same::Yes || !one_name || told_apart(a, b) {
        return same;
    }
    let Some((one, other)) = shown(a).zip(shown(b)) else {
        return same;
    };
    let (kinds, theirs) = (weakness::kinds(a), weakness::kinds(b));
    // Without a login anybody gets it, with one another user: two checks are missing.
    if one.signed_in != other.signed_in {
        return same;
    }
    let one_place = Place::of(a)
        .zip(Place::of(b))
        .is_some_and(|(a, b)| a.is(&b));
    let rights = weakness::is_about_rights(&kinds) && weakness::is_about_rights(&theirs);
    if one_place && rights && one.object == other.object {
        return Same::Yes;
    }
    let (long, short) = match one.quote.len() >= other.quote.len() {
        true => (&one.quote, &other.quote),
        false => (&other.quote, &one.quote),
    };
    let quoted = short.chars().count() >= SHARED && long.contains(short.as_str());
    let related = weakness::one_repair(&kinds, &theirs) == Some(Same::Yes);
    match one.request == other.request && quoted && related {
        true => Same::Yes,
        false => same,
    }
}

/// Whether somebody said of one of the two that it is another weakness than the other one.
fn told_apart(a: &DedupableFinding, b: &DedupableFinding) -> bool {
    let says = |f: &DedupableFinding, other: &str| {
        let apart = f.extra.get(APART).and_then(Value::as_array);
        apart.is_some_and(|apart| apart.iter().any(|id| id.as_str() == Some(other)))
    };
    says(a, &b.id) || says(b, &a.id)
}

/// Whether two findings are about one weakness, by all that is known of either.
fn same_weakness(a: &[Claim], b: &[Claim]) -> Same {
    let pairs = a
        .iter()
        .flat_map(|one| b.iter().map(move |other| (one, other)));
    // The first claim is of the finding itself, which knows its parameter.
    let apart = a.first().zip(b.first());
    if apart.is_none_or(|(one, other)| one.at_another_param(other)) {
        return Same::No;
    }
    pairs
        .map(|(one, other)| one.same(other))
        .max()
        .unwrap_or(Same::No)
}

/// The open findings of the site that can be about the weakness that `new` is about, the
/// newest last, and how sure that is.
fn near(findings: &[Finding], new: &Finding) -> Vec<(usize, Vec<Claim>, Same)> {
    let Some(site) = canonical_origin_key(new.origin()).filter(|_| new.open()) else {
        return Vec::new();
    };
    let claims = claims_of(&new.view());
    // What a machine check wrote into. A row of the same check is about another parameter
    // when it names another one or none, see `same_check`.
    let (check, checked) = (new.text("machineCheck"), new.text("param"));
    let another = |f: &Finding| {
        let same_check = !check.is_empty() && f.text("machineCheck") == check;
        same_check && !checked.is_empty() && f.text("param") != checked
    };
    findings
        .iter()
        .enumerate()
        .filter(|(_, f)| f.open() && canonical_origin_key(f.origin()).as_ref() == Some(&site))
        .filter(|(_, f)| !another(f) && f.text("id") != new.text("id"))
        .filter(|(_, f)| !told_apart(&f.view(), &new.view()))
        .map(|(at, f)| {
            let stored = claims_of(&f.view());
            let same = same_weakness(&stored, &claims);
            (at, stored, by_evidence(&f.view(), &new.view(), same))
        })
        .filter(|(_, _, same)| *same != Same::No)
        .collect()
}

/// The open finding about the weakness that `new` is about, when that is clear
/// ([`Claim::same`]). One that names no parameter or no host fits several that are not one
/// weakness: it is not clear which of them it is about, and it stays alone. Of several that
/// can be one it goes to the first.
fn weakness_finding<'a>(findings: &'a mut [Finding], new: &Finding) -> Option<&'a mut Finding> {
    let mut fitting = near(findings, new);
    fitting.retain(|(_, _, same)| *same == Same::Yes);
    let named = param_of(new);
    let of_stored = |at: usize| param_of(&findings[at]);
    let same = |(at, ..): &&(usize, Vec<Claim>, Same)| of_stored(*at) == named;
    let mut among: Vec<_> = fitting.iter().filter(same).collect();
    if among.is_empty() {
        among = fitting.iter().collect();
    }
    let clear = |(_, one, _): &&&(usize, Vec<Claim>, Same)| {
        let mut others = among.iter();
        others.all(|(_, other, _)| same_weakness(one, other) != Same::No)
    };
    let at = among.iter().find(clear)?.0;
    // The parameter a machine check wrote into. A session says it in its own words.
    let checked = Some(new.text("param").to_owned())
        .filter(|name| !name.is_empty() && !new.text("machineCheck").is_empty());
    let param = checked.or_else(|| of_stored(at)).or(named);
    let row = findings.get_mut(at)?;
    if let Some(param) = param {
        // From here on another parameter is another finding, whichever title leads.
        row.0.insert("param".into(), json!(param));
    }
    Some(row)
}

/// The parameter a finding is about, when it names one.
fn param_of(f: &Finding) -> Option<String> {
    Claim::of(&f.view())?.param
}

/// Whether `f` is from the same machine check at the same endpoint of the same site, and about
/// the same parameter when the check has one.
fn same_check(f: &Finding, new: &Finding) -> bool {
    let origin = canonical_origin_key(new.origin());
    f.text("machineCheck") == new.text("machineCheck")
        && f.text("category") == new.text("category")
        // A check without one can have a row that a session gave a parameter.
        && (new.text("param").is_empty() || f.text("param") == new.text("param"))
        && canonical_origin_key(f.origin()) == origin
        // Each screen of `/index.php?page=` is a place of its own.
        && weakness::screen_of(f.text("url")) == weakness::screen_of(new.text("url"))
        // Two rows with no origin are not one site: a legacy origin-less
        // row once swallowed every later site's firing of the same check.
        && (origin.is_some() || f.text("url") == new.text("url"))
        // A row from before the field has its endpoint in the title.
        && (!new.0.contains_key("machineEndpoint")
            || match Place::of(&new.view()) {
                Some(place) => Place::of(&f.view()).is_some_and(|known| known.is(&place)),
                None => f.text("machineEndpoint") == new.text("machineEndpoint"),
            })
}

/// Whether somebody already decided on what `new` says: the same check, and it claims no more
/// and nothing else.
fn decided(f: &Finding, new: &Finding) -> bool {
    let known = f.list("tags");
    !f.open()
        && same_check(f, new)
        && f.0.get("tokenKind") == new.0.get("tokenKind")
        && new.list("tags").iter().all(|tag| known.contains(tag))
        && new.claimed_rank() <= f.claimed_rank()
}

/// How well a finding stands: proven before unproven, then the severity, and between two
/// that nobody proved what they were recorded as.
fn standing(f: &Finding) -> (bool, u8, u8) {
    let severity = f.text("severity");
    let bucket = report_bucket(f.text("category"), severity, f.text("status"));
    let claimed = severity_rank(f.text("claimedSeverity"));
    (
        bucket == ReportBucket::Confirmed,
        severity_rank(severity),
        claimed,
    )
}

/// Adds a second finding about the same token or weakness (`what`) to the stored one, so
/// that both texts stay. The row goes by the one that stands higher.
fn absorb(row: &mut Finding, new: &Finding, what: &str) {
    row.cap_unproven();
    let said = [row.clone(), new.clone()];
    let leads = standing(new) > standing(row);
    let (first, second) = if leads { (new, &*row) } else { (&*row, new) };
    let text = format!("{}\n{}", first.text("title"), first.text("body"));
    let mut body = first.text("body").to_owned();
    let news = !text.contains(second.text("title")) || !text.contains(second.text("body"));
    let claimed = match second.text("claimedSeverity") {
        "" => String::new(),
        claimed => format!(", recorded as {claimed}"),
    };
    let stands = format!(
        "Also on this {what} ({}{claimed}, {})",
        second.text("severity"),
        second.text("status")
    );
    // The same text can claim more than the one that leads. That is said once.
    let more = second.claimed_rank() > first.claimed_rank() && !body.contains(&stands);
    if news {
        let (title, text) = (second.text("title"), second.text("body"));
        body = format!("{body}\n\n{stands}: {title}\n{text}");
    } else if more {
        body = format!("{body}\n\n{stands}: its text is above");
    }
    // A row has one command. The other one goes with its text.
    let (kept, other) = (first.text("reproCommand"), second.text("reproCommand"));
    let line = format!("\nRepro: {other}");
    if !kept.is_empty()
        && !["", kept].contains(&other)
        && !format!("{body}\n").contains(&format!("{line}\n"))
    {
        body = format!("{body}{}{line}", if news || more { "" } else { "\n" });
    }
    let union = |key: &str, more: Option<&str>| {
        let mut all = row.list(key);
        all.extend(new.list(key));
        all.extend(more.map(str::to_owned));
        // A finding is no evidence for itself: one that proves it may cite it.
        let mut seen = std::collections::HashSet::from([row.text("id").to_owned()]);
        all.retain(|item| !item.is_empty() && seen.insert(item.clone()));
        json!(all)
    };
    // The same goes for the request a finding names: the other one is evidence.
    let request = second.text("requestId");
    let other = (!["", request].contains(&first.text("requestId"))).then_some(request);
    let (tags, evidence) = (union("tags", None), union("evidenceIds", other));
    for key in [
        "title",
        "severity",
        "claimedSeverity",
        "category",
        "kind",
        "status",
        "url",
        "requestId",
        "reproCommand",
        "machineCheck",
        "machineEndpoint",
        "tokenKind",
        "keptRequest",
        "operation",
        "header",
        SHOWN,
    ] {
        if let Some(value) = new.0.get(key)
            && (leads || !row.0.contains_key(key))
        {
            row.0.insert(key.into(), value.clone());
        }
    }
    row.0.insert("body".into(), json!(body));
    row.0.insert("tags".into(), tags);
    row.0.insert("evidenceIds".into(), evidence);
    row.cap_unproven();
    remember(row, said);
}

/// The kind of the first token in the captured requests a finding cites.
fn cited_token_kind<'a>(ctx: &ToolContext, cited: impl Iterator<Item = &'a str>) -> Option<String> {
    let traffic = ctx.traffic.lock().unwrap_or_else(PoisonError::into_inner);
    cited.filter_map(|id| traffic.get(id)).find_map(|request| {
        let headers = request.request_headers.iter().flat_map(|all| all.values());
        let body = request.request_text();
        headers
            .map(String::as_str)
            .chain(body.as_deref())
            .chain([request.url.as_str()])
            .flat_map(jwts_in)
            .find_map(token_kind)
    })
}

/// Persist machine-probe findings idempotently (status `confirmed` when the probe
/// actively proved impact, else `candidate`), reusing the
/// same atomic-rename store as `finding_add`. Identity is (canonical origin,
/// category, check, endpoint, parameter): the same check firing again on the same one (whatever
/// the loopback spelling) adds no row, so re-running a scan or persisting twice in
/// one run never duplicates. It says that the finding is still there, and a hit that
/// proves more than the stored one leads it. A hit about a weakness that a session
/// recorded joins that finding. One that somebody decided on (an accepted risk) is never
/// changed, and the same check says it again only when it claims more or something else.
/// Returns how many were newly saved.
pub fn persist_machine_findings(ctx: &ToolContext, items: Vec<MachineFinding>) -> usize {
    if items.is_empty() {
        return 0;
    }
    with_store(ctx, |findings| {
        let mut added = 0usize;
        for item in items {
            let mut f = Map::new();
            f.insert("id".into(), json!(Uuid::new_v4().to_string()));
            f.insert("title".into(), json!(mask_pii(&item.title)));
            f.insert("severity".into(), json!(item.severity));
            f.insert("category".into(), json!(item.category));
            f.insert("body".into(), json!(mask_pii(&item.body)));
            f.insert("url".into(), json!(mask_address(&item.url)));
            f.insert("evidenceIds".into(), json!([]));
            f.insert(
                "status".into(),
                json!(if item.confirmed {
                    "confirmed"
                } else {
                    "candidate"
                }),
            );
            f.insert("machineCheck".into(), json!(item.check));
            if let Some(screen) = weakness::screen_of(&item.url) {
                f.insert("operation".into(), json!(screen));
            }
            if let Some(endpoint) = &item.endpoint {
                f.insert("machineEndpoint".into(), json!(mask_address(endpoint)));
            }
            if let Some(param) = &item.param {
                f.insert("param".into(), json!(mask_pii(param)));
            }
            f.insert("tags".into(), json!(item.tags));
            let origin = canonical_origin_key(origin_of(Some(&item.url)).as_deref());
            if let Some(origin) = &origin {
                f.insert("origin".into(), json!(origin));
            }
            f.insert("createdAt".into(), json!(now_ms()));
            let kind = item.token_kind.as_deref().map(mask_pii);
            if let Some(kind) = &kind {
                f.insert("tokenKind".into(), json!(kind));
            }
            if let Some(request) = &item.request {
                f.insert("keptRequest".into(), json!(request));
            }
            let mut new = Finding(f).capped();
            if let Some(line) = &item.disputed {
                new.dispute(line);
            }
            // A finding about a token goes by its kind, see `token_finding`.
            let (row, what) = if kind.is_some() {
                let row = token_finding(findings, origin.as_deref(), kind.as_deref());
                (row, "token")
            } else {
                let same = |f: &Finding| f.open() && same_check(f, &new);
                let row = match findings.iter().position(same) {
                    Some(at) => findings.get_mut(at),
                    None => weakness_finding(findings, &new),
                };
                (row, "weakness")
            };
            let Some(row) = row else {
                if let Some(row) = findings.iter_mut().find(|f| decided(f, &new)) {
                    row.seen_again();
                    continue;
                }
                findings.push(new);
                added += 1;
                continue;
            };
            // The tags name the issues: the same ones of the same check are no news. The
            // query may be: the endpoint has none, and the check looks at a parameter.
            let tags = row.list("tags");
            let query = new
                .text("url")
                .split_once('?')
                .map_or("", |(_, query)| query);
            let unsaid = |pair: &str| {
                let name = pair.split('=').next().unwrap_or_default();
                let named = [format!("?{name}="), format!("&{name}=")];
                let says = |f: &Finding| named.iter().any(|name| f.text("body").contains(name));
                !name.is_empty() && says(&new) && !says(row)
            };
            if row.text("machineCheck") != item.check
                || !item.tags.iter().all(|tag| tags.contains(tag))
                || query.split('&').any(unsaid)
                || standing(&new) > standing(row)
            {
                absorb(row, &new, what);
            }
            let checkable = |f: &Finding| f.kept_request().is_some_and(|r| r.needs_scan.is_none());
            if let Some(request) = new.0.get("keptRequest")
                && !checkable(row)
                && row.text("machineCheck") == item.check
            {
                row.0.insert("keptRequest".into(), request.clone());
            }
            row.seen_again();
        }
        (added, true)
    })
}

/// Keeps what came of checking the finding `id` again.
pub fn save_check(ctx: &ToolContext, id: &str, checked: Checked) {
    with_store(ctx, |findings| {
        let row = findings.iter_mut().find(|f| f.text("id") == id);
        let found = row.map(|f| f.note_check(checked));
        ((), found.is_some())
    });
}

/// A finding as the Red Team tab lists it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Listed {
    pub id: String,
    pub title: String,
    pub severity: String,
    /// The machine check that found it. Empty when a model did.
    pub check: String,
    pub request: Option<KeptRequest>,
    pub checked: Option<Checked>,
}

/// The findings the Red Team tab lists: those of the site of `target` and the ones of the
/// scan on screen (`shown`), what is proven first. The inventory is left out.
pub fn listed(ctx: &ToolContext, target: &str, shown: &[String]) -> Vec<Listed> {
    let site = origin_of(Some(&rever_core::address::normalize_address(target)));
    let mut rows = with_store(ctx, |findings| {
        let of_tab = |f: &&Finding| {
            let here = site.is_some() && canonical_origin_key(f.origin()) == site;
            (here || shown.iter().any(|id| id == f.text("id")))
                && !is_scan_noise(f.text("status"), &f.list("tags"))
        };
        let rows: Vec<Finding> = findings.iter().filter(of_tab).cloned().collect();
        (rows, false)
    });
    rows = rows.into_iter().map(Finding::capped).collect();
    let checkable = |f: &Finding| f.kept_request().is_some_and(|r| r.needs_scan.is_none());
    rows.retain(|f| {
        let bucket = report_bucket(f.text("category"), f.text("severity"), f.text("status"));
        bucket != ReportBucket::Recon || checkable(f)
    });
    rows.sort_by_key(|f| std::cmp::Reverse(standing(f)));
    rows.iter()
        .map(|f| Listed {
            id: f.text("id").to_owned(),
            title: mask_pii(f.text("title")),
            severity: f.text("severity").to_owned(),
            check: f.text("machineCheck").to_owned(),
            request: f.kept_request(),
            checked: f.checked_again(),
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportBucket {
    Confirmed,
    Candidate,
    Recon,
}

/// Where a finding belongs in the report. A read-only, capture-not-send scan
/// can rarely *prove* a claim, so most findings are suspicions, not facts —
/// presenting them all as "findings" is what makes the report read as noise.
/// - recon: endpoint inventory, info-level notes, and accepted-risk items are
///   attack-surface mapping, never headline vulns.
/// - confirmed: `validated` (a model reproduced it, ≥2 independent evidence) and
///   `confirmed` (a machine probe actively proved impact) issues, stated as fact.
/// - candidate: everything else is unproven and must be verified before acting.
pub fn report_bucket(category: &str, severity: &str, status: &str) -> ReportBucket {
    if category == "endpoint" || severity == "info" || status == "accepted_risk" {
        return ReportBucket::Recon;
    }
    // `validated`: a model reproduced it (≥2 independent evidence). `confirmed`:
    // a deterministic machine probe actively proved impact (persist_machine_findings).
    if status == "validated" || status == "confirmed" {
        ReportBucket::Confirmed
    } else {
        ReportBucket::Candidate
    }
}

/// `SEVERITY_RANK[b] - SEVERITY_RANK[a] || b.createdAt - a.createdAt`
fn by_severity(a: &DedupableFinding, b: &DedupableFinding) -> Ordering {
    severity_rank(&b.severity)
        .cmp(&severity_rank(&a.severity))
        .then(b.created_at.cmp(&a.created_at))
}

/// Whether the finding's own URL sits on a robots.txt-disallowed path.
fn robots_disallows(f: &DedupableFinding, robots: &RobotsNotes) -> bool {
    f.extra
        .get("url")
        .and_then(Value::as_str)
        .is_some_and(|url| robots.disallows(url))
}

/// What an unproven finding lacks to be `validated`.
fn missing_proof(f: &DedupableFinding) -> &'static str {
    let named = f.request_id.iter().filter(|id| !id.is_empty());
    match f.evidence_ids.len() + named.count() {
        0 => "a request that shows the impact and a second one that repeats it",
        1 => "a second piece of evidence that shows the impact",
        _ => "a check that its evidence shows the impact",
    }
}

/// The check that looks for the kind `id`: a session writes `open-redirect`, and `xss_stored`
/// is an `xss`.
pub(crate) fn check_for(id: &str) -> String {
    let id = id.to_ascii_lowercase().replace('-', "_");
    match id.as_str() {
        "smuggling" => "http_smuggling".to_owned(),
        "cswsh" => "websocket".to_owned(),
        _ if fix_hint(&id).is_some() => id,
        _ => id.split('_').next().unwrap_or_default().to_owned(),
    }
}

fn check_of(f: &DedupableFinding) -> Option<&str> {
    f.extra.get("machineCheck").and_then(Value::as_str)
}

/// Whether `check` looks for what a session calls `kind`.
fn looks_for(check: &str, kind: &str) -> bool {
    let wider = match check {
        "idor" | "broken_auth" => kind == "access_control",
        // A login without a state is a CSRF, and a foreign address of return a redirect.
        "oauth" => ["csrf", "open_redirect"].contains(&kind),
        "open_redirect" => kind == "oauth_redirect",
        // Only what is said about a token joins its finding, and no kind has the name.
        "jwt" => true,
        _ => false,
    };
    wider || check_for(kind) == check
}

/// Whether the machine check of `f` looks for the weakness that leads it. "Nobody checks who
/// asks" is one finding, whoever found it: a session can have proven an IDOR where the check
/// asked without a login. True without a check.
pub fn is_of_its_check(f: &DedupableFinding) -> bool {
    let kinds = weakness::leading(f);
    // A title of the scan is the one of its check.
    kinds.is_empty()
        || f.title.starts_with("Machine probe ")
        || check_of(f).is_none_or(|check| kinds.iter().any(|kind| looks_for(check, kind)))
}

/// How to repair the weakness that leads `f`: by its machine check when that one looks for it,
/// or else by the kind its title names, or its tags. Of several kinds it is the one of the
/// first tag. `None` when there is no text for them: the text of another tag is about another
/// weakness.
pub fn fix_of(f: &DedupableFinding) -> Option<&'static str> {
    let check = match check_of(f) {
        None => is_token_claim(f).then_some("jwt"),
        check => check.filter(|_| is_of_its_check(f)),
    };
    if let Some(fix) = check.and_then(|check| fix_hint(&check_for(check))) {
        return Some(fix);
    }
    let text = |kind: &str| match check_for(kind).as_str() {
        "access_control" => fix_hint("missing_right"),
        check => fix_hint(check),
    };
    let kinds = weakness::leading(f);
    let fixes: Vec<_> = kinds.iter().filter_map(|kind| text(kind)).collect();
    if kinds.len() == 1 {
        return fixes.first().copied();
    }
    let mut tags = f.tags.iter().filter_map(|tag| text(tag));
    tags.find(|fix| kinds.is_empty() || fixes.contains(fix))
}

fn render_detail(f: &DedupableFinding, robots: &RobotsNotes, lines: &mut Vec<String>) {
    // Backstop: findings stored before masking (or imported) are masked here too.
    lines.push(format!("### {}", mask_pii(&f.title)));
    // Array.prototype.join prints an undefined label as nothing.
    let mut meta = vec![
        severity_label(&f.severity).unwrap_or_default().to_owned(),
        category_label(&f.category).unwrap_or_default().to_owned(),
        format!("status: {}", f.status),
    ];
    if robots_disallows(f, robots) {
        meta.push("robots: disallowed path".to_owned());
    }
    if !f.tags.is_empty() {
        meta.push(format!("tags: {}", f.tags.join(", ")));
    }
    if let Some(request_id) = f.request_id.as_deref().filter(|id| !id.is_empty()) {
        meta.push(format!("request: `{request_id}`"));
    }
    lines.push(format!("_{}_", meta.join(" · ")));
    lines.push(String::new());
    lines.push(js_trim(&mask_pii(&f.body)).to_owned());
    lines.push(String::new());
    if let Some(fix) = fix_of(f) {
        lines.push(format!("**Fix:** {fix}"));
        lines.push(String::new());
    }
    let claimed = f.extra.get("claimedSeverity").and_then(Value::as_str);
    if let Some(claimed) = claimed.filter(|_| !["validated", "confirmed"].contains(&&*f.status)) {
        lines.push(format!(
            "**Not proven:** recorded as {claimed}, shown as {}. Missing: {}.",
            f.severity,
            missing_proof(f)
        ));
        lines.push(String::new());
    }
    if let Some(checked) = checked_in(&f.extra) {
        lines.push(format!("**Machine check run again:** {}", checked.line()));
        lines.push(String::new());
    }
    if !f.evidence_ids.is_empty() {
        let evidence: Vec<String> = f.evidence_ids.iter().map(|e| format!("`{e}`")).collect();
        lines.push(format!("**Evidence:** {}", evidence.join(", ")));
        lines.push(String::new());
    }
    let repro = f.extra.get("reproCommand").and_then(Value::as_str);
    if let Some(repro) = repro.filter(|r| !r.is_empty()) {
        lines.push("**Repro:**".to_owned());
        lines.push("```".to_owned());
        lines.push(js_trim(&mask_pii(repro)).to_owned());
        lines.push("```".to_owned());
        lines.push(String::new());
    }
}

/// The findings a report is about. Legacy guard: drop any negative/false-positive noise
/// already on disk so an old scan's report is clean without a rescan (finding_add blocks
/// new ones). A store from before the cap has unproven findings that are high.
pub fn reported(all: &[Finding]) -> Vec<DedupableFinding> {
    let kept = all.iter().map(|f| f.clone().capped().view());
    kept.filter(|f| !is_scan_noise(&f.status, &f.tags))
        .collect()
}

/// Each weakness of the [`reported`] findings once: what every report lists and counts.
pub fn merge_reported(reported: Vec<DedupableFinding>) -> MergeResult {
    let claims: Vec<Vec<Claim>> = reported.iter().map(claims_of).collect();
    let apart: Vec<DedupableFinding> = reported.clone();
    let like = |a: usize, b: usize| match told_apart(&apart[a], &apart[b]) {
        true => Same::No,
        false => by_evidence(&apart[a], &apart[b], same_weakness(&claims[a], &claims[b])),
    };
    // One that fits two which are not one weakness is about nobody knows which of them.
    let clear = |a: usize, b: usize| {
        let mut others = 0..claims.len();
        others.all(|other| like(a, other) != Same::Yes || like(b, other) != Same::No)
    };
    let same = |a: usize, b: usize| like(a, b) == Same::Yes && clear(a, b) && clear(b, a);
    let differ = |a: &DedupableFinding, b: &DedupableFinding, by_request: bool| {
        told_apart(a, b) || weakness::differ(a, b, by_request)
    };
    merge_duplicates(reported, differ, same)
}

/// The pairs of the listed findings `all` that can be one weakness, by their places in it:
/// only who reads them can tell.
pub fn doubtful(all: &[DedupableFinding]) -> Vec<(usize, usize)> {
    let claims: Vec<Vec<Claim>> = all.iter().map(claims_of).collect();
    let pairs = (0..all.len()).flat_map(|one| (one + 1..all.len()).map(move |other| (one, other)));
    pairs
        .filter(|&(one, other)| {
            let same = same_weakness(&claims[one], &claims[other]);
            !told_apart(&all[one], &all[other])
                && by_evidence(&all[one], &all[other], same) == Same::Maybe
        })
        .collect()
}

fn render_markdown(all: &[Finding], scope_note: Option<&str>, robots: &RobotsNotes) -> String {
    // Parallel tab workers each record the same public endpoint; the export is
    // the one place that can merge them deterministically, whatever the workers
    // did. (finding_add already nudges duplicates away at the source.)
    let MergeResult {
        merged,
        merged_away,
    } = merge_reported(reported(all));
    let mut lines: Vec<String> = vec!["# Reversing Session Findings".to_owned(), String::new()];
    if let Some(note) = scope_note.filter(|note| !note.is_empty()) {
        lines.push(format!("_site: {note}_"));
        lines.push(String::new());
    }

    let (mut confirmed, mut candidate, mut recon) = (Vec::new(), Vec::new(), Vec::new());
    for f in merged {
        match report_bucket(&f.category, &f.severity, &f.status) {
            ReportBucket::Confirmed => confirmed.push(f),
            ReportBucket::Candidate => candidate.push(f),
            ReportBucket::Recon => recon.push(f),
        }
    }

    // Honest glance: confirmed facts vs suspicions vs inventory — not a flat count.
    let merged_note = match merged_away {
        0 => String::new(),
        1 => " _(1 duplicate report merged)_".to_owned(),
        n => format!(" _({n} duplicate reports merged)_"),
    };
    lines.push(format!(
        "**{} confirmed · {} to verify · {} recon**{merged_note}",
        confirmed.len(),
        candidate.len(),
        recon.len()
    ));
    lines.push(String::new());

    if !confirmed.is_empty() {
        lines.push(format!("## Confirmed ({})", confirmed.len()));
        lines.push(String::new());
        confirmed.sort_by(by_severity);
        for f in &confirmed {
            render_detail(f, robots, &mut lines);
        }
    }
    if !candidate.is_empty() {
        lines.push(format!("## Needs verification ({})", candidate.len()));
        lines.push(String::new());
        lines.push("_Unproven — this read-only scan could not confirm these. Check the code or a live request before acting; absence of a client-side control is not proof of a server-side one._".to_owned());
        lines.push(String::new());
        candidate.sort_by(by_severity);
        for f in &candidate {
            render_detail(f, robots, &mut lines);
        }
    }
    if !recon.is_empty() {
        // Inventory, not vulnerabilities — one compact line each so it doesn't bury the findings above.
        lines.push(format!("## Attack surface & recon ({})", recon.len()));
        lines.push(String::new());
        recon.sort_by(by_severity);
        for f in &recon {
            let evidence = match f.evidence_ids.first().filter(|e| !e.is_empty()) {
                Some(first) => format!(" · `{first}`"),
                None => String::new(),
            };
            // A robots-disallowed endpoint is inventory the site itself
            // declared off-limits: worth naming where the attack surface is
            // listed, without inflating it into a vulnerability.
            let robots_mark = if robots_disallows(f, robots) {
                " · robots-disallowed"
            } else {
                ""
            };
            let checked = checked_in(&f.extra)
                .map(|checked| format!(" · checked again: {}", checked.line()))
                .unwrap_or_default();
            // A template literal prints an undefined label as "undefined".
            lines.push(format!(
                "- **{}** _({}, {})_{evidence}{robots_mark}{checked}",
                mask_pii(&f.title),
                severity_label(&f.severity).unwrap_or("undefined"),
                category_label(&f.category).unwrap_or("undefined")
            ));
        }
        lines.push(String::new());
    }
    lines.join("\n")
}

/// `Date.now()`
fn now_ms() -> u64 {
    let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH);
    since_epoch.map_or(0, |elapsed| elapsed.as_millis() as u64)
}

/// Whether a site ([`origin_of`]) is in the scope. Nothing is while no scope is set. A site
/// without a port is on the default one of either scheme.
fn in_scope(site: &str) -> bool {
    get_scope().enabled
        && ["http", "https"]
            .iter()
            .any(|scheme| site_block(&format!("{scheme}://{site}")).is_none())
}

/// The site a finding is about: the one its own address names, then the one of the first
/// captured request it cites, and only then the page its caller works on. The report
/// keeps the findings of one site, so a wrong or missing site loses the finding there.
/// What a scan's worker finds about a host outside the scan (the site sends its token to
/// an analytics host) is therefore about the page the worker holds.
async fn finding_origin(
    ctx: &ToolContext,
    url: Option<&str>,
    cited: impl Iterator<Item = &str>,
) -> Option<String> {
    let named = origin_of(url).or_else(|| {
        let traffic = ctx.traffic.lock().unwrap_or_else(PoisonError::into_inner);
        cited
            .filter_map(|id| traffic.get(id))
            .find_map(|request| origin_of(Some(&request.url)))
    });
    let Some(named) = named else {
        return origin_of(ctx.page_url().await.as_deref());
    };
    if in_scope(&named) {
        return Some(named);
    }
    let held = origin_of(ctx.held_page().await.as_deref());
    // Without a scope the page the scan opened is all there is to know its site by.
    held.filter(|held| in_scope(held) || !get_scope().enabled)
        .or(Some(named))
}

pub struct FindingAdd;

impl Tool for FindingAdd {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "finding_add",
            "Save a finding/evidence note as a durable session artifact (persisted to disk). Use during reversing to bookmark endpoints, auth flows, secrets, or vulnerabilities. Markdown body supported. A finding is proven when Rever itself has the answer that shows it: put the requestId of that request first into `evidenceIds`, the requestId of an ordinary request to the same endpoint second, and into `shows` a piece of the answer that only the weakness gives, copied as it stands there. Without that it stays a `candidate`.",
            schema(
                json!({
                    "title": {
                        "type": "string",
                        "description": "Short title"
                    },
                    "body": {
                        "type": "string",
                        "description": "Markdown body — observations, payload, repro, etc."
                    },
                    "url": {
                        "type": "string",
                        "description": "URL of the affected endpoint or page. Stored on the finding so the report can annotate robots.txt status"
                    },
                    "category": {
                        "description": "What kind of finding this is (groups the export report)",
                        "type": "string",
                        "enum": ["endpoint", "auth", "vuln", "secret", "other"]
                    },
                    "kind": {
                        "description": "What is wrong, by the closest name of the list. Two findings of one kind at one endpoint are one",
                        "type": "string",
                        "enum": weakness::names()
                    },
                    "param": {
                        "description": "The field of the query or of the body that is weak, as the request names it",
                        "type": "string"
                    },
                    "severity": {
                        "type": "string",
                        "enum": ["info", "low", "medium", "high", "critical"]
                    },
                    "requestId": {
                        "description": "Optional traffic-store requestId reference",
                        "type": "string"
                    },
                    "evidenceIds": {
                        "description": "requestIds and/or other finding ids that back this claim (the evidence chain). First the request whose answer shows it. replay_request and raw_http give the id of what they sent; list_requests has the calls of the pages",
                        "type": "array",
                        "items": { "type": "string" }
                    },
                    "shows": {
                        "description": "A piece of the answer to the first of the evidenceIds that shows the weakness, copied as it stands there: the name of the other user, the value the server worked out, a line of the file. `HTTP 204` when the status shows it. Rever looks it up and marks the finding as proven",
                        "type": "string"
                    },
                    "reproCommand": {
                        "description": "Exact command/script that reproduces the claim (e.g. an export_python_client path)",
                        "type": "string"
                    },
                    "status": {
                        "description": "Defaults to candidate. Rever sets `validated` itself when `shows` is in the answer.",
                        "type": "string",
                        "enum": ["candidate", "validated", "false_positive", "accepted_risk"]
                    },
                    "tags": {
                        "type": "array",
                        "items": { "type": "string" }
                    }
                }),
                &["title", "body"],
            ),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            if let Err(refusal) = validate(&self.def(), &args) {
                return refusal;
            }
            let title = text(&args, "title").unwrap_or_default();
            let body = text(&args, "body").unwrap_or_default();
            let url = text(&args, "url").filter(|url| !url.is_empty());
            let category = text(&args, "category").unwrap_or("other");
            let severity = text(&args, "severity").unwrap_or("info");
            let request_id = text(&args, "requestId");
            let evidence_ids = strings(&args, "evidenceIds").unwrap_or_default();
            let repro_command = text(&args, "reproCommand").filter(|repro| !repro.is_empty());
            let status = text(&args, "status").unwrap_or("candidate");
            let tags = strings(&args, "tags").unwrap_or_default();
            let quote = text(&args, "shows").filter(|quote| !quote.trim().is_empty());
            // `?code=` and `body.code` are the field `code`.
            let param = text(&args, "param").map(|param| {
                let param = param.trim().trim_matches(['?', '&', '=', '`']);
                let within = ["body.", "query.", "json.", "form."];
                let bare = within.iter().find_map(|start| param.strip_prefix(start));
                bare.unwrap_or(param)
            });
            if category == "endpoint" && caller::is_scans() && caller::sender().is_some() {
                // The scan has every call its pages and its sessions made.
                return ok(
                    "not saved: the app lists the calls of the site itself. Record weaknesses only.",
                );
            }
            // The word of an agent proves nothing. The app itself, a macro of the user, has
            // nobody else to ask.
            let agent = caller::sender().is_some() && category != "endpoint" && severity != "info";
            let rows = match agent || quote.is_some() {
                true => proof::seen(ctx),
                false => Vec::new(),
            };

            // Asked before the store is locked: the duplicate check and the insert
            // below must be one step, or two parallel tab workers both pass the check.
            let cited = request_id
                .into_iter()
                .chain(evidence_ids.iter().map(String::as_str));
            let origin = finding_origin(ctx, url, cited.clone()).await;
            let kind = cited_token_kind(ctx, cited.clone()).map(|kind| mask_pii(&kind));
            let cited: Vec<&str> = cited.filter(|id| !id.is_empty()).collect();
            // Of an address that takes many operations one is weak.
            let cites = |row: &&Arc<StoredRequest>| cited.first() == Some(&row.request_id.as_str());
            let operation = rows.iter().find(cites).and_then(|row| {
                let named = Some(operation_of(row)).filter(|name| !name.is_empty());
                named.or_else(|| weakness::screen_of(&row.url))
            });
            let texts = [param.unwrap_or_default(), title, body];
            let header = rows
                .iter()
                .find(cites)
                .and_then(|row| written_header(row, &texts));

            answer_from_store(ctx, |findings| {
                // Duplicate gate: parallel tab workers each see the same public endpoint
                // and would otherwise record it once per tab. Point the caller at the
                // existing finding instead of storing another copy.
                let key = endpoint_key_of(&DedupableFinding {
                    title: title.to_owned(),
                    body: body.to_owned(),
                    category: category.to_owned(),
                    // The same path on another site is another endpoint.
                    extra: origin
                        .iter()
                        .map(|origin| ("origin".to_owned(), json!(origin)))
                        .collect(),
                    ..DedupableFinding::default()
                });
                if let Some(key) = key {
                    let stored = newest_first(findings).into_iter().map(|f| f.view());
                    let dupe = stored
                        .into_iter()
                        .find(|f| endpoint_key_of(f).as_ref() == Some(&key));
                    if let Some(dupe) = dupe {
                        if let Some(row) = findings.iter_mut().find(|f| f.text("id") == dupe.id) {
                            row.seen_again();
                        }
                        let refusal = format!(
                            "not saved: an endpoint finding for the same host+path already exists — #{} \"{}\" ({}, {}).\n\
                             If this adds new evidence, record it on that finding instead (its body/evidence), or finding_remove it first.\n\
                             If this is a genuinely different endpoint, include the full URL in the title.",
                            dupe.id, dupe.title, dupe.severity, dupe.status
                        );
                        return (ok(refusal), true);
                    }
                }
                // Validated gate: never silently promote a thinly-evidenced claim.
                let mut effective_status = status;
                let mut warning = None;
                let evidence =
                    evidence_ids.len() + usize::from(request_id.is_some_and(|id| !id.is_empty()));
                if status == "validated" && (agent || quote.is_some()) {
                    effective_status = "candidate";
                } else if status == "validated" && evidence < 2 {
                    effective_status = "candidate";
                    warning = Some(format!(
                        "status downgraded to 'candidate': 'validated' needs ≥2 independent evidence items, got {evidence}. Add more evidenceIds (best: 1 static + 1 dynamic) or record it as residual risk."
                    ));
                }
                // Noise gate: a pure-negative result is not recorded (scan-noise policy).
                // Workers flag their own negatives; don't let them flood the report.
                if is_scan_noise(effective_status, &tags) {
                    let refusal = "not saved: negative / false-positive results aren't recorded (scan-noise policy) — \
                                   the report carries only confirmed or candidate vulnerabilities. \
                                   If you ruled OUT a vuln that was already saved, finding_remove it instead.";
                    return (ok(refusal), false);
                }
                let id = Uuid::new_v4().to_string();
                let mut f = Map::new();
                f.insert("id".into(), json!(id));
                // Mask PII at the source so it never lands on disk, not just in the report.
                f.insert("title".into(), json!(mask_pii(title)));
                f.insert("severity".into(), json!(severity));
                f.insert("category".into(), json!(category));
                if let Some(kind) = text(&args, "kind") {
                    f.insert("kind".into(), json!(kind));
                }
                if let Some(param) = param.filter(|param| !param.is_empty()) {
                    f.insert("param".into(), json!(mask_pii(param)));
                }
                if let Some(header) = header {
                    f.insert("header".into(), json!(header));
                }
                if let Some(operation) = operation {
                    f.insert("operation".into(), json!(operation));
                }
                f.insert("body".into(), json!(mask_pii(body)));
                if let Some(url) = url {
                    f.insert("url".into(), json!(mask_address(url)));
                }
                if let Some(request_id) = request_id {
                    f.insert("requestId".into(), json!(request_id));
                }
                f.insert("evidenceIds".into(), json!(evidence_ids));
                if let Some(repro_command) = repro_command {
                    f.insert("reproCommand".into(), json!(mask_pii(repro_command)));
                }
                f.insert("status".into(), json!(effective_status));
                f.insert("tags".into(), json!(tags));
                if let Some(origin) = origin {
                    f.insert("origin".into(), json!(origin));
                }
                f.insert("createdAt".into(), json!(now_ms()));
                let mut new = Finding(f);
                let proven = quote.map(|quote| proof::check(&[new.view()], &cited, quote, &rows));
                match &proven {
                    Some(Ok(proof)) => {
                        effective_status = "validated";
                        new.prove(proof);
                    }
                    Some(Err(missing)) => warning = Some(format!("not proven: {missing}.")),
                    None if agent && status == "validated" => {
                        warning = Some("not proven: only what Rever itself has seen proves a finding, so say in `shows` what the answer has.".to_owned());
                    }
                    None => {}
                }
                let mut new = new.capped();
                let shown = new.text("severity").to_owned();
                if shown != severity && agent {
                    let lowered = format!("severity '{severity}' counts when it is proven.");
                    warning = Some(match warning {
                        Some(missing) => format!("{missing} {lowered}"),
                        None => lowered,
                    });
                } else if shown != severity {
                    let lowered = format!(
                        "severity lowered from '{severity}' to '{shown}': it is not proven yet. When you prove it, call finding_add again with the same title and tags, status 'validated' and ≥2 evidenceIds: its severity counts then, and the answer says whether it joined this finding."
                    );
                    warning = Some(match warning {
                        Some(downgraded) => format!("{downgraded} {lowered}"),
                        None => lowered,
                    });
                }
                let (row, what, rule) = if is_token_claim(&new.view()) {
                    if let Some(kind) = &kind {
                        new.0.insert("tokenKind".into(), json!(kind));
                    }
                    let row = new
                        .open()
                        .then(|| token_finding(findings, new.origin(), kind.as_deref()));
                    (
                        row.flatten(),
                        "token",
                        "a site has one finding per kind of token. Nothing else to record.",
                    )
                } else {
                    (
                        weakness_finding(findings, &new),
                        "weakness",
                        "the same weakness at the same endpoint is one finding. Nothing else to record. If yours is another weakness, name it in the title and the tags and add it again.",
                    )
                };
                if let Some(row) = row {
                    // Who names none has nothing to say against the one it has.
                    if text(&args, "severity").is_none() {
                        let known = ["claimedSeverity", "severity"].map(|key| row.text(key));
                        let known = known.into_iter().find(|known| !known.is_empty());
                        if let Some(known) = known.map(str::to_owned) {
                            new.0.insert("severity".into(), json!(known));
                        }
                    }
                    absorb(row, &new, what);
                    row.seen_again();
                    let mut told = format!(
                        "added to finding #{} (now {}, {}): {rule}",
                        row.text("id"),
                        row.text("severity"),
                        row.text("status")
                    );
                    let more = new.claimed_rank() > row.claimed_rank();
                    if let Some(warning) = warning.filter(|_| more || !row.settled()) {
                        told = format!("{told}\n{warning}");
                    }
                    if agent && !row.settled() {
                        let how = how_to_prove(row, &rows);
                        told = format!("{told}\n{how}");
                    }
                    return (ok(told), true);
                }
                // The caller knows whether they are about one weakness. It is told now: it has
                // no other way to see what the sessions beside it recorded.
                let mut close = near(findings, &new);
                close.reverse();
                let close: Vec<Value> = close
                    .iter()
                    .filter_map(|(at, ..)| findings.get(*at))
                    .take(NEAR_SHOWN)
                    .map(|f| json!({ "id": f.text("id"), "title": f.text("title"), "status": f.text("status") }))
                    .collect();
                let how = (agent && !new.settled()).then(|| how_to_prove(&new, &rows));
                findings.push(new);

                let mut saved = Map::new();
                saved.insert("id".into(), json!(id));
                saved.insert("title".into(), json!(title));
                saved.insert("category".into(), json!(category));
                saved.insert("severity".into(), json!(shown));
                saved.insert("status".into(), json!(effective_status));
                saved.insert("evidenceCount".into(), json!(evidence));
                if let Some(warning) = warning {
                    saved.insert("warning".into(), json!(warning));
                }
                if let Some(how) = how {
                    saved.insert("toProve".into(), json!(how));
                }
                if !close.is_empty() {
                    saved.insert("near".into(), json!(close));
                    saved.insert(
                        "question".into(),
                        json!(format!(
                            "Is yours the same weakness as one of `near`, so that the site is repaired at one place for both? Answer before you go on: finding_update with id \"{id}\" and sameAs \"<its id>\" makes them one, and with notSameAs \"<its id>\" they stay two."
                        )),
                    );
                }
                (ok(pretty(&saved)), true)
            })
        })
    }
}

/// The header of `row` that one of `texts` names and that no browser writes by itself: the
/// site believes it.
fn written_header(row: &StoredRequest, texts: &[&str]) -> Option<String> {
    const USUAL: [&str; 19] = [
        "authorization",
        "cache-control",
        "connection",
        "cookie",
        "dnt",
        "host",
        "keep-alive",
        "origin",
        "pragma",
        "priority",
        "referer",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "upgrade-insecure-requests",
        "user-agent",
        "via",
        "x-requested-with",
    ];
    const KINDS: [&str; 7] = [
        "accept",
        "access-control-",
        "content-",
        "if-",
        "sec-",
        "x-csrf",
        "x-xsrf",
    ];
    let usual =
        |name: &str| USUAL.contains(&name) || KINDS.iter().any(|kind| name.starts_with(kind));
    let texts: Vec<String> = texts.iter().map(|text| text.to_ascii_lowercase()).collect();
    let names = row.request_headers.iter().flatten();
    let mut names = names.map(|(name, _)| name.to_ascii_lowercase());
    names.find(|name| {
        let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_');
        let mut said = texts
            .iter()
            .flat_map(|text| text.split(move |c: char| !part(c)));
        !usual(name) && said.any(|word| word == name)
    })
}

/// How many findings an answer names that can be the same weakness.
const NEAR_SHOWN: usize = 3;

/// What an agent does to get the finding `f` proven, with the requests that Rever has of it.
fn how_to_prove(
    f: &Finding,
    rows: &[std::sync::Arc<rever_core::traffic::StoredRequest>],
) -> String {
    let id = f.text("id");
    let known = proof::citable(&with_joined(&f.view()), rows);
    let known = match known.is_empty() {
        true => "Rever has no request to this endpoint yet: send it with replay_request, whose answer has its requestId.".to_owned(),
        false => format!("Rever has these requests to this endpoint: {}.", known.join(", ")),
    };
    let limit = weakness::kinds(&f.view()).contains("rate_limit");
    let limit = if limit {
        format!(" {}.", proof::LIMIT_PROOF)
    } else {
        String::new()
    };
    format!(
        "{known}{limit} When the answer to one shows the weakness, call finding_update with id \"{id}\", evidenceIds [\"<its requestId>\", \"<that of an ordinary request>\"] and shows \"<the piece of the answer that shows it>\"."
    )
}

pub struct FindingUpdate;

impl Tool for FindingUpdate {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "finding_update",
            "Prove a saved finding, or say that it is the same weakness as another one. To prove it, name in `evidenceIds` the request whose answer shows it (and an ordinary request to the same endpoint) and copy the piece of the answer that shows it into `shows`: Rever looks it up. Two findings are the same weakness when the site is repaired at one place for both: `id` goes into `sameAs`, and the text and the evidence of both stay.",
            schema(
                json!({
                    "id": {
                        "description": "The saved finding",
                        "type": "string"
                    },
                    "evidenceIds": {
                        "description": "requestIds, first the one whose answer shows the weakness",
                        "type": "array",
                        "items": { "type": "string" }
                    },
                    "shows": {
                        "description": "A piece of that answer, copied as it stands there. `HTTP 204` when the status shows it",
                        "type": "string"
                    },
                    "sameAs": {
                        "description": "The finding that stays, when `id` is the same weakness",
                        "type": "string"
                    },
                    "notSameAs": {
                        "description": "A finding that is another weakness than `id`, when you were asked",
                        "type": "string"
                    },
                    "status": {
                        "description": "`false_positive` when an answer speaks against it: the first of `evidenceIds` went to its endpoint, and `shows` is the piece of the answer (or `HTTP 403`) that says so. The finding stays in the list with that note",
                        "type": "string",
                        "enum": ["false_positive"]
                    }
                }),
                &["id"],
            ),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            if let Err(refusal) = validate(&self.def(), &args) {
                return refusal;
            }
            let id = text(&args, "id").unwrap_or_default();
            let other = text(&args, "sameAs").filter(|other| !other.is_empty());
            let another = text(&args, "notSameAs").filter(|other| !other.is_empty());
            let quote = text(&args, "shows").filter(|quote| !quote.trim().is_empty());
            let cited = strings(&args, "evidenceIds").unwrap_or_default();
            let cited: Vec<&str> = cited.iter().map(String::as_str).collect();
            if other.is_none() && quote.is_none() && another.is_none() {
                return err(
                    "pass shows and evidenceIds to prove the finding, or sameAs or notSameAs to say whether it is another one",
                );
            }
            let denied = text(&args, "status") == Some("false_positive");
            if denied && quote.is_none() {
                return err(
                    "name in evidenceIds the request that speaks against it, and in shows the piece of its answer that does",
                );
            }
            let rows = quote.map_or_else(Vec::new, |_| proof::seen(ctx));
            answer_from_store(ctx, |findings| {
                let mut told = Vec::new();
                let mut changed = false;
                if let Some(other) = other {
                    match join(findings, id, other) {
                        Ok(joined) => told.push(joined),
                        Err(refusal) => return (refusal, false),
                    }
                    changed = true;
                }
                let id = other.unwrap_or(id);
                if let Some(another) = another {
                    if !findings.iter().any(|f| f.text("id") == another) {
                        return (err(format!("unknown finding: {another}")), changed);
                    }
                    if let Some(row) = findings.iter_mut().find(|f| f.text("id") == id) {
                        let mut apart = row.list(APART);
                        if !apart.iter().any(|known| known == another) {
                            apart.push(another.to_owned());
                        }
                        row.0.insert(APART.into(), json!(apart));
                        told.push(format!("#{id} and #{another} stay two"));
                        changed = true;
                    }
                }
                let Some(row) = findings.iter_mut().find(|f| f.text("id") == id) else {
                    return (err(format!("unknown finding: {id}")), changed);
                };
                if let Some(quote) = quote {
                    let state = |row: &Finding| {
                        format!("({}, {})", row.text("severity"), row.text("status"))
                    };
                    if denied {
                        let said = with_joined(&row.view());
                        match proof::against(&said, &cited, quote, &rows) {
                            Ok(line) => {
                                row.dispute(&line);
                                changed = true;
                                told.push(format!(
                                    "#{id} stays in the list {}, with what you saw: {line}",
                                    state(row)
                                ));
                            }
                            Err(missing) => told.push(format!("not changed: {missing}")),
                        }
                    } else if row.settled() {
                        told.push(format!("#{id} is settled already {}", state(row)));
                    } else {
                        match proof::check(&with_joined(&row.view()), &cited, quote, &rows) {
                            Ok(proof) => {
                                row.prove(&proof);
                                row.seen_again();
                                changed = true;
                                told.push(format!(
                                    "#{id} is proven now {}: {}",
                                    state(row),
                                    proof.line
                                ));
                            }
                            Err(missing) => {
                                let how = how_to_prove(row, &rows);
                                told.push(format!("not proven: {missing}. {how}"));
                            }
                        }
                    }
                }
                (ok(told.join("\n")), changed)
            })
        })
    }
}

/// Puts the finding `id` into `other`, when they can be about one weakness.
fn join(findings: &mut Vec<Finding>, id: &str, other: &str) -> Result<String, ToolResult> {
    let find = |id: &str| findings.iter().position(|f| f.text("id") == id);
    let (Some(from), Some(into)) = (find(id), find(other)) else {
        let unknown = if find(id).is_none() { id } else { other };
        return Err(err(format!("unknown finding: {unknown}")));
    };
    if from == into {
        return Err(err("a finding is always the same as itself"));
    }
    let one = findings[from].clone();
    let row = &mut findings[into];
    // What somebody decided on takes no other one with it. Two endpoints can be about one
    // weakness when the same request shows both: a limit, and the setting that sets it back.
    let near = !near(std::slice::from_ref(row), &one).is_empty();
    if !row.open() || !near && !shown_by_one(row, &one) {
        return Err(ok(
            "not joined: they name another endpoint, another kind of weakness or another parameter, or one of them is decided on. Both stay.",
        ));
    }
    absorb(row, &one, "weakness");
    row.seen_again();
    let told = format!(
        "#{id} is in finding #{other} now ({}, {})",
        row.text("severity"),
        row.text("status")
    );
    findings.remove(from);
    Ok(told)
}

/// Whether two open findings of one site and one kind, about the same parameter, name a request
/// in common that shows them.
fn shown_by_one(a: &Finding, b: &Finding) -> bool {
    let evidence = |f: &Finding| {
        let mut all = f.list("evidenceIds");
        all.push(f.text("requestId").to_owned());
        all.retain(|id| !id.is_empty());
        all
    };
    let (kinds, theirs) = (weakness::kinds(&a.view()), weakness::kinds(&b.view()));
    let known = evidence(b);
    b.open()
        && canonical_origin_key(a.origin()).is_some()
        && canonical_origin_key(a.origin()) == canonical_origin_key(b.origin())
        && !told_apart(&a.view(), &b.view())
        && !kinds.is_empty()
        && kinds == theirs
        && param_of(a) == param_of(b)
        && evidence(a).iter().any(|id| known.contains(id))
}

pub struct FindingList;

impl Tool for FindingList {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "finding_list",
            "List saved findings (newest first).",
            schema(
                json!({
                    "category": {
                        "type": "string",
                        "enum": ["endpoint", "auth", "vuln", "secret", "other"]
                    },
                    "tag": {
                        "description": "Filter by tag",
                        "type": "string"
                    },
                    "severity": {
                        "type": "string",
                        "enum": ["info", "low", "medium", "high", "critical"]
                    }
                }),
                &[],
            ),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            if let Err(refusal) = validate(&self.def(), &args) {
                return refusal;
            }
            // An empty string filters nothing, as it is falsy in the TypeScript.
            let filter = |key: &str| text(&args, key).filter(|value| !value.is_empty());
            let mut list = list_findings(ctx);
            if let Some(category) = filter("category") {
                list.retain(|f| f.0.get("category").and_then(Value::as_str) == Some(category));
            }
            if let Some(tag) = filter("tag") {
                list.retain(|f| {
                    let tags = f.0.get("tags").and_then(Value::as_array);
                    tags.is_some_and(|tags| tags.iter().any(|t| t.as_str() == Some(tag)))
                });
            }
            if let Some(severity) = filter("severity") {
                list.retain(|f| f.0.get("severity").and_then(Value::as_str) == Some(severity));
            }
            // For the app's own check. The finding says what was found.
            for f in &mut list {
                f.0.shift_remove("keptRequest");
                f.0.shift_remove(JOINED);
                f.0.shift_remove(SHOWN);
            }
            ok(pretty(&list))
        })
    }
}

pub struct FindingExport;

impl Tool for FindingExport {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "finding_export",
            "Render findings as a structured Markdown report — the session deliverable. Split into Confirmed (validated facts), Needs verification (unproven suspicions to check before acting), and Attack surface & recon (endpoint inventory, compact). Defaults to the current page's site so one scan's report is not polluted by findings from other targets; pass site=<url> when no tab is active (e.g. from a finished scan), or all=true for every finding in the store.",
            schema(
                json!({
                    "site": {
                        "description": "URL of the scanned site — use when the page/tab is gone so the report stays scoped",
                        "type": "string"
                    },
                    "all": {
                        "description": "Include findings from every site, not just the current page's",
                        "type": "boolean"
                    }
                }),
                &[],
            ),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            if let Err(refusal) = validate(&self.def(), &args) {
                return refusal;
            }
            let all = args.get("all").and_then(Value::as_bool).unwrap_or(false);
            let active = ctx.page_url().await;
            match export_findings(ctx, text(&args, "site"), active.as_deref(), all) {
                Ok(report) => ok(report),
                Err(error) => err(error),
            }
        })
    }
}

/// The report of one site's findings, for whoever knows the site already (a scan
/// knows its target) and so has no tab to ask. `Err` when nothing names the site.
pub fn export_findings(
    ctx: &ToolContext,
    site: Option<&str>,
    active: Option<&str>,
    all: bool,
) -> Result<String, String> {
    let ExportScope { scope, error } = resolve_export_scope(site, active, all);
    if let Some(error) = error.filter(|error| !error.is_empty()) {
        return Err(error);
    }
    let list = filter_by_origin(list_findings(ctx), scope.as_deref(), all);
    Ok(render_findings(ctx, list, scope.filter(|_| !all)))
}

/// The findings of one scan: those of its target's site, and those saved since it
/// started for another host of its scope (the API of a local front end listens on
/// another port) or for no known site.
pub fn scan_findings(ctx: &ToolContext, target: &str, since_ms: u64) -> Vec<Finding> {
    let target = rever_core::address::normalize_address(target);
    let found = of_scan(list_findings(ctx), &target, since_ms, in_scope);
    found.into_iter().map(Finding::capped).collect()
}

fn of_scan(
    mut findings: Vec<Finding>,
    target: &str,
    since_ms: u64,
    in_scope: impl Fn(&str) -> bool,
) -> Vec<Finding> {
    let site = origin_of(Some(target));
    findings.retain(|f| match f.origin() {
        Some(origin) if site.as_deref() == Some(origin) => true,
        origin => f.seen_at() >= since_ms as f64 && origin.is_none_or(&in_scope),
    });
    findings
}

/// The Markdown report of a scan's findings ([`scan_findings`]).
pub fn export_scan_findings(ctx: &ToolContext, target: &str, findings: Vec<Finding>) -> String {
    let target = rever_core::address::normalize_address(target);
    render_findings(ctx, findings, origin_of(Some(&target)))
}

/// The Markdown of `list`, headed by the site it is of when there is one.
fn render_findings(ctx: &ToolContext, mut list: Vec<Finding>, site: Option<String>) -> String {
    if rever_tools_api::caller::is_external() {
        for finding in &mut list {
            let mut value = Value::Object(std::mem::take(&mut finding.0));
            rever_core::secret_scan::mask_urls_in(&mut value);
            if let Value::Object(fields) = value {
                finding.0 = fields;
            }
        }
    }
    let site = site.filter(|site| !site.is_empty());
    if list.is_empty() {
        return match site {
            Some(site) => format!("No findings recorded yet for {site}."),
            None => "No findings recorded yet.".to_owned(),
        };
    }
    render_markdown(&list, site.as_deref(), &RobotsNotes::from_traffic(ctx))
}

pub struct FindingRemove;

impl Tool for FindingRemove {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "finding_remove",
            "Delete a finding by ID.",
            schema(json!({ "id": { "type": "string" } }), &["id"]),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            if let Err(refusal) = validate(&self.def(), &args) {
                return refusal;
            }
            let id = text(&args, "id").unwrap_or_default();
            let mut removed = Vec::new();
            let answer = answer_from_store(ctx, |findings| {
                let gone = |f: &mut Finding| f.0.get("id").and_then(Value::as_str) == Some(id);
                removed = findings.extract_if(.., gone).map(without_secrets).collect();
                if removed.is_empty() {
                    return (err(format!("unknown finding: {id}")), false);
                }
                (ok(format!("removed {id}")), true)
            });
            for f in &mut removed {
                // A finding is also known by the first address in its text.
                let mut words = f.text("body").split_whitespace();
                let link = words.find(|word| word.contains("://")).map(Value::from);
                for name in [
                    "body",
                    "reproCommand",
                    "evidenceIds",
                    "requestId",
                    "keptRequest",
                    "checkedAgain",
                ] {
                    f.0.shift_remove(name);
                }
                f.0.extend(link.map(|link| ("body".to_owned(), link)));
            }
            if !removed.is_empty() {
                with_state(ctx, |state, path| {
                    state.removed.append(&mut removed);
                    state.save_removed(path);
                });
            }
            answer
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::kept::{CheckResult, NeedsScan};
    use crate::testing::{Page, TempDir, TwoTabs, call, isolated};
    use rever_scope::scope::set_scope;

    // --- ported from findings.test.ts ---

    // The report is a deliverable; applicant PII must never reach it. One scan
    // pasted real emails/phones into the body (regression), so masking is enforced
    // deterministically rather than left to the worker.

    #[test]
    fn email_keeps_only_first_2_chars_and_domain() {
        assert_eq!(
            mask_pii("email applicant07@example.com here"),
            "email ap****@example.com here"
        );
        assert_eq!(mask_pii("member3@example.net"), "me****@example.net");
    }

    #[test]
    fn masks_korean_phone_numbers_hyphenated_unhyphenated_area_code() {
        assert_eq!(mask_pii("phone 010-1234-5678"), "phone 010-****-****");
        assert_eq!(mask_pii("01012345678"), "010-****-****");
        assert_eq!(mask_pii("02-123-4567"), "02-****-****");
    }

    /// A finding of an agent that pasted what it found, and one from before the mask.
    #[tokio::test]
    async fn a_key_or_a_token_in_a_finding_is_in_no_file_and_in_no_report() {
        const LETTERS: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC";
        const TOKEN: &str = "0a1b2c3d4e5f60718293";
        let key =
            format!("-----BEGIN PRIVATE KEY-----\n{LETTERS}\n{LETTERS}\n-----END PRIVATE KEY-----");
        let body = format!(
            "GET /config.js answers\n{key}\nand access_token={TOKEN}. \
             (http://127.0.0.1:8099/reset/{TOKEN}) opens."
        );
        let finding = json!({
            "title": format!("Token of the admin in /config.js: access_token={TOKEN}"),
            "body": body, "category": "secret", "severity": "high",
            "url": format!("http://127.0.0.1:8099/config.js?access_token={TOKEN}"),
            "reproCommand": format!("curl -H 'Authorization: Bearer {TOKEN}' http://127.0.0.1:8099/me"),
        });
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        assert!(!call(&FindingAdd, &ctx, finding.clone()).await.0);
        let row = list_findings(&ctx).remove(0);
        assert_eq!(
            row.text("url"),
            "http://127.0.0.1:8099/config.js?access_token=****"
        );
        let mut old = finding;
        old["id"] = json!("old");
        old["origin"] = json!("localhost:8099");
        old["status"] = json!("candidate");
        let before = TempDir::new();
        std::fs::write(before.path().join(STORE_FILE), json!([old]).to_string()).unwrap();
        for (ctx, stored) in [(ctx, disk(&dir)), (before.ctx(None), String::new())] {
            let site = Some("http://127.0.0.1:8099/");
            let report = export_findings(&ctx, site, None, false).unwrap();
            let (_, listed) = answer(&FindingList, &ctx, json!({})).await;
            for text in [&stored, &report, &listed] {
                assert!(!text.contains(LETTERS) && !text.contains(TOKEN), "{text}");
            }
            // What was found and where stays readable.
            for proof in [
                "Token of the admin in /config.js: access_token=0a1b…8293 (20 chars)",
                "GET /config.js answers\n‹PRIVATE KEY hidden›\nand access_token=0a1b…8293 (20 chars).",
                "Bearer 0a1b…8293",
                "(http://127.0.0.1:8099/reset/****) opens",
            ] {
                assert!(report.contains(proof), "{report}");
            }
        }
    }

    #[tokio::test]
    async fn a_finding_keeps_its_code_and_its_page_cursor() {
        const URL: &str = "https://a.test/items?pageToken=CAESEAoMCLmZ0roGEMDs7fYB&limit=5";
        let body = format!(r#"`const token = localStorage.getItem("accessToken");` and {URL}"#);
        let finding = json!({
            "title": "password: req.body.newPassword is written to the log",
            "body": body, "category": "secret", "severity": "low", "url": URL,
        });
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        assert!(!call(&FindingAdd, &ctx, finding.clone()).await.0);
        let row = list_findings(&ctx).remove(0);
        for name in ["title", "body", "url"] {
            assert_eq!(row.text(name), finding[name]);
        }
    }

    #[test]
    fn leaves_already_masked_values_alone_idempotent() {
        let once = mask_pii("uo****@naver.com 010-****-****");
        assert_eq!(mask_pii(&once), once);
    }

    #[test]
    fn leaves_non_email_plain_text_uuid_and_epoch_unchanged() {
        assert_eq!(
            mask_pii("GET /v1/ats/jobs/d5f67a7e-1 at 1794360739"),
            "GET /v1/ats/jobs/d5f67a7e-1 at 1794360739"
        );
    }

    // reportBucket decides whether a finding is a confirmed fact, an unproven
    // suspicion to verify, or attack-surface inventory — the split that keeps a
    // read-only scan's report from reading as 12 equal "findings".
    // The TypeScript helper's defaults are vuln / medium / candidate.

    #[test]
    fn endpoint_inventory_is_recon_regardless_of_severity() {
        assert_eq!(
            report_bucket("endpoint", "medium", "candidate"),
            ReportBucket::Recon
        );
        assert_eq!(
            report_bucket("endpoint", "medium", "validated"),
            ReportBucket::Recon
        );
    }

    #[test]
    fn info_severity_and_accepted_risk_go_to_recon_to_keep_headline_clean() {
        assert_eq!(
            report_bucket("auth", "info", "candidate"),
            ReportBucket::Recon
        );
        assert_eq!(
            report_bucket("vuln", "medium", "accepted_risk"),
            ReportBucket::Recon
        );
    }

    #[test]
    fn only_validated_security_issues_are_confirmed() {
        assert_eq!(
            report_bucket("vuln", "medium", "validated"),
            ReportBucket::Confirmed
        );
        assert_eq!(
            report_bucket("secret", "medium", "validated"),
            ReportBucket::Confirmed
        );
    }

    #[test]
    fn unproven_security_issue_is_candidate_like_two_real_cookie_scope_headers() {
        assert_eq!(
            report_bucket("auth", "medium", "candidate"),
            ReportBucket::Candidate
        );
        assert_eq!(
            report_bucket("other", "medium", "candidate"),
            ReportBucket::Candidate
        );
    }

    // --- not covered by the TypeScript tests ---

    #[test]
    fn masking_boundaries_match_javascript_regex() {
        // Each expectation is what the TypeScript maskPii returned in bun.
        let cases = [
            ("", ""),
            ("a@b.co", "a****@b.co"),
            ("x a@b.c", "x a@b.c"),
            ("ab@c.d1", "ab@c.d1"),
            ("@naver.com", "@naver.com"),
            (
                "a.b+c@sub.example.co.kr, d@e.io",
                "a.****@sub.example.co.kr, d****@e.io",
            ),
            ("１０@x.com", "１０@x.com"),
            // \b is ASCII-only in JavaScript: Hangul next to the number is a boundary.
            ("연락처010-1234-5678입니다", "연락처010-****-****입니다"),
            ("é010-1234-5678é", "é010-****-****é"),
            ("_010-1234-5678", "_010-1234-5678"),
            ("010-1234-5678_", "010-1234-5678_"),
            ("id1010-1234-5678", "id1010-1234-5678"),
            ("٠10-1234-5678", "٠10-1234-5678"),
            ("tel:0212345678", "tel:021-****-****"),
            ("031 123 4567", "031-****-****"),
            ("010\u{a0}1234\u{3000}5678", "010-****-****"),
            ("010\n1234\n5678", "010-****-****"),
            ("00-000-0000", "00-****-****"),
            ("0101234567890", "0101234567890"),
            ("010-1234-56789", "010-1234-56789"),
            ("010-123-4567 010-1234-5678", "010-****-**** 010-****-****"),
        ];
        for (input, expected) in cases {
            assert_eq!(mask_pii(input), expected, "{input:?}");
        }
        // U+FEFF is whitespace in JavaScript, U+0085 is not.
        assert_eq!(mask_pii("010\u{feff}1234-5678"), "010-****-****");
        assert_eq!(mask_pii("010\u{85}1234-5678"), "010\u{85}1234-5678");
    }

    const STORE: &str = include_str!("../fixtures/findings/store.json");

    /// A data folder holding the store the reference run of the TypeScript used.
    fn seeded() -> TempDir {
        let dir = TempDir::new();
        std::fs::write(dir.path().join(STORE_FILE), STORE).unwrap();
        dir
    }

    fn disk(dir: &TempDir) -> String {
        std::fs::read_to_string(dir.path().join(STORE_FILE)).unwrap()
    }

    fn parsed(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    const NOISE: &str = "not saved: negative / false-positive results aren't recorded (scan-noise policy) — the report carries only confirmed or candidate vulnerabilities. If you ruled OUT a vuln that was already saved, finding_remove it instead.";

    /// The same calls, in the same order, as the reference run of the TypeScript
    /// tools over `fixtures/findings/store.json`; every expected text is that
    /// run's output.
    #[tokio::test]
    async fn calls_in_typescript_tool_order_give_same_output() {
        let dir = seeded();
        let page = Arc::new(Page::new(None));
        let ctx = dir.ctx_on(page.clone());

        let ok_text = |text: &str| (false, text.to_owned());
        assert_eq!(
            call(&FindingList, &ctx, json!({})).await,
            ok_text(include_str!("../fixtures/findings/list_all.json"))
        );
        assert_eq!(
            call(&FindingList, &ctx, json!({ "category": "vuln" })).await,
            ok_text(include_str!("../fixtures/findings/list_vuln.json"))
        );
        let (_, text) = call(&FindingList, &ctx, json!({ "tag": "sqli" })).await;
        let ids = |text: &str| -> Vec<String> {
            let list = parsed(text);
            let ids = list.as_array().unwrap().iter();
            ids.map(|f| f["id"].as_str().unwrap().to_owned()).collect()
        };
        assert_eq!(ids(&text), ["v1"]);
        let (_, text) = call(&FindingList, &ctx, json!({ "severity": "medium" })).await;
        assert_eq!(ids(&text), ["o1", "r1", "v2"]);
        // Reading does not rewrite the store.
        assert_eq!(disk(&dir), STORE);

        assert_eq!(
            call(&FindingExport, &ctx, json!({})).await,
            (
                true,
                "no scope: pass site with the scanned URL (e.g. site: \"http://localhost:1337\") or all=true — otherwise I cannot tell which site the report covers.".to_owned()
            )
        );
        assert_eq!(
            call(
                &FindingExport,
                &ctx,
                json!({ "site": "https://www.shop.test/cart" })
            )
            .await,
            ok_text(include_str!("../fixtures/findings/export_site.md"))
        );
        page.go(Some("http://127.0.0.1:1337/x"));
        assert_eq!(
            call(&FindingExport, &ctx, json!({})).await,
            ok_text(include_str!("../fixtures/findings/export_tab.md"))
        );
        page.go(None);
        assert_eq!(
            call(&FindingExport, &ctx, json!({ "all": true })).await,
            ok_text(include_str!("../fixtures/findings/export_all.md"))
        );
        assert_eq!(
            call(
                &FindingExport,
                &ctx,
                json!({ "site": "https://nothing.test/" })
            )
            .await,
            ok_text("No findings recorded yet for nothing.test.")
        );
        assert_eq!(
            call(&FindingRemove, &ctx, json!({ "id": "nope" })).await,
            (true, "unknown finding: nope".to_owned())
        );

        let dupe = json!({
            "title": "items again", "body": "see https://API.shop.test//v1/items?page=2",
            "category": "endpoint"
        });
        assert_eq!(
            call(&FindingAdd, &ctx, dupe).await,
            ok_text(
                "not saved: an endpoint finding for the same host+path already exists — #e2 \"shop.test item list\" (low, candidate).\n\
                 If this adds new evidence, record it on that finding instead (its body/evidence), or finding_remove it first.\n\
                 If this is a genuinely different endpoint, include the full URL in the title."
            )
        );
        let noise = json!({ "title": "t", "body": "b", "tags": ["NEGATIVE"] });
        assert_eq!(call(&FindingAdd, &ctx, noise).await, ok_text(NOISE));
        let false_positive = json!({ "title": "t", "body": "b", "status": "false_positive" });
        assert_eq!(
            call(&FindingAdd, &ctx, false_positive).await,
            ok_text(NOISE)
        );
        // Nothing was saved so far. The endpoint that came again was seen by this scan.
        let mut stored = list_findings(&ctx);
        assert_eq!(stored.len(), 12);
        stored.retain(|f| f.0.contains_key("seenAt"));
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].text("id"), "e2");

        // The reply carries a fresh UUID; everything else is fixed.
        let reply = |text: &str| -> (String, Value) {
            let mut reply = parsed(text);
            let id = reply["id"].as_str().unwrap().to_owned();
            assert!(Uuid::parse_str(&id).is_ok(), "{id}");
            assert_eq!(pretty(&reply), text);
            reply["id"] = json!("<id>");
            (pretty(&reply), reply)
        };

        page.go(Some("http://127.0.0.1:1337/x"));
        let downgrade = json!({
            "title": "Mail leak bob@corp.test", "body": "call 02-123-4567",
            "status": "validated", "requestId": "", "evidenceIds": ["a"],
            "severity": "high", "category": "vuln",
            "reproCommand": "curl -u alice@corp.test x", "tags": ["pii"]
        });
        let (is_error, text) = call(&FindingAdd, &ctx, downgrade).await;
        assert!(!is_error);
        assert_eq!(
            reply(&text).0,
            r#"{
  "id": "<id>",
  "title": "Mail leak bob@corp.test",
  "category": "vuln",
  "severity": "medium",
  "status": "candidate",
  "evidenceCount": 1,
  "warning": "status downgraded to 'candidate': 'validated' needs ≥2 independent evidence items, got 1. Add more evidenceIds (best: 1 static + 1 dynamic) or record it as residual risk. severity lowered from 'high' to 'medium': it is not proven yet. When you prove it, call finding_add again with the same title and tags, status 'validated' and ≥2 evidenceIds: its severity counts then, and the answer says whether it joined this finding."
}"#
        );
        page.go(None);
        let (_, text) = call(
            &FindingAdd,
            &ctx,
            json!({ "title": "plain", "body": "note" }),
        )
        .await;
        assert_eq!(
            reply(&text).0,
            r#"{
  "id": "<id>",
  "title": "plain",
  "category": "other",
  "severity": "info",
  "status": "candidate",
  "evidenceCount": 0
}"#
        );
        let valid = json!({
            "title": "two", "body": "ev", "status": "validated",
            "requestId": "r1", "evidenceIds": ["a"]
        });
        let (_, text) = call(&FindingAdd, &ctx, valid).await;
        assert_eq!(
            reply(&text).0,
            r#"{
  "id": "<id>",
  "title": "two",
  "category": "other",
  "severity": "info",
  "status": "validated",
  "evidenceCount": 2
}"#
        );
        assert_eq!(
            call(&FindingRemove, &ctx, json!({ "id": "e1" })).await,
            ok_text("removed e1")
        );

        // The store on disk: the legacy entries healed in place, the three new
        // ones appended with PII masked. Their ids and timestamps are this run's.
        let mut stored = parsed(&disk(&dir));
        let entries = stored.as_array_mut().unwrap();
        let fresh = entries.len() - 3;
        for entry in &mut entries[fresh..] {
            assert!(Uuid::parse_str(entry["id"].as_str().unwrap()).is_ok());
            assert!(entry["createdAt"].as_u64().unwrap() > 1_700_000_000_000);
            entry["id"] = json!("<id>");
            entry["createdAt"] = json!(0);
        }
        for entry in entries {
            entry.as_object_mut().unwrap().shift_remove("seenAt");
        }
        assert_eq!(
            pretty(&stored),
            include_str!("../fixtures/findings/disk_after.json")
        );

        assert_eq!(
            clear_findings_for_site(&ctx, "http://localhost:1337/abc"),
            3
        );
        assert_eq!(clear_findings_for_site(&ctx, "not a url"), 0);
        assert_eq!(
            clear_findings_for_site(&ctx, "http://localhost:1337/abc"),
            0
        );
        let left = parsed(&disk(&dir));
        let origins = left.as_array().unwrap().iter();
        assert!(origins.clone().all(|f| f["origin"] != "localhost:1337"));
        // 12 seeded + 3 added - e1 removed - 3 cleared.
        assert_eq!(origins.count(), 11);
    }

    #[tokio::test]
    async fn list_filters_combine_and_empty_tag_does_not_filter() {
        // Each expectation is what the TypeScript tool listed for the same store.
        let dir = seeded();
        let ctx = dir.ctx(None);
        let mut listed = Vec::new();
        for args in [
            json!({ "tag": "" }),
            json!({ "category": "vuln", "severity": "high" }),
            json!({ "tag": "inventory", "category": "endpoint" }),
            json!({ "tag": "inventory", "category": "vuln" }),
            // Tags are matched exactly, case included.
            json!({ "tag": "Inventory" }),
        ] {
            let (is_error, text) = call(&FindingList, &ctx, args).await;
            assert!(!is_error);
            let list = parsed(&text);
            let ids = list.as_array().unwrap().iter();
            listed.push(
                ids.map(|f| f["id"].as_str().unwrap().to_owned())
                    .collect::<Vec<_>>(),
            );
        }
        let all = [
            "l2", "o1", "s1", "r1", "n2", "n1", "v3", "v2", "v1", "e2", "e1", "l1",
        ];
        assert_eq!(listed[0], all);
        assert_eq!(listed[1], ["v1"]);
        assert_eq!(listed[2], ["e2"]);
        assert!(listed[3].is_empty());
        assert!(listed[4].is_empty());
    }

    #[tokio::test]
    async fn saved_finding_is_read_back_in_new_context() {
        let dir = TempDir::new();
        let ctx = dir.ctx(Some("https://app.example.com/login"));
        let args = json!({ "title": "Weak cookie", "body": "No HttpOnly", "category": "auth" });
        let (is_error, text) = call(&FindingAdd, &ctx, args).await;
        assert!(!is_error);
        let id = parsed(&text)["id"].as_str().unwrap().to_owned();

        let later = dir.ctx(None);
        let list = list_findings(&later);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].text("id"), id);
        assert_eq!(list[0].origin(), Some("example.com"));
        let keys: Vec<&String> = list[0].0.keys().collect();
        assert_eq!(
            keys,
            [
                "id",
                "title",
                "severity",
                "category",
                "body",
                "evidenceIds",
                "status",
                "tags",
                "origin",
                "createdAt"
            ]
        );
    }

    // During a scan the Scan tab is in front. It has no address, so 25 of 33 findings
    // of one scan were stored with no site and the report dropped them.
    #[tokio::test]
    async fn a_finding_belongs_to_the_site_of_its_own_address() {
        for front in [None, Some(""), Some("https://mail.example.org/inbox")] {
            let dir = TempDir::new();
            let ctx = dir.ctx(front);
            let args = json!({
                "title": "Host header", "body": "b", "category": "vuln",
                "url": "http://127.0.0.1:8099/reset",
            });
            assert!(!call(&FindingAdd, &ctx, args).await.0);
            assert_eq!(
                list_findings(&ctx)[0].origin(),
                Some("localhost:8099"),
                "front tab {front:?}"
            );
            let report = export_findings(&ctx, Some("http://127.0.0.1:8099/"), None, false);
            assert!(report.unwrap().contains("Host header"));
        }
    }

    #[tokio::test]
    async fn a_finding_without_an_address_takes_the_site_of_the_request_it_cites() {
        let dir = TempDir::new();
        let ctx = dir.ctx(Some("https://mail.example.org/inbox"));
        let request = rever_core::traffic::RequestPatch {
            request_id: "r-1".to_owned(),
            url: Some("http://127.0.0.1:8099/ws".to_owned()),
            ..Default::default()
        };
        ctx.traffic.lock().unwrap().upsert(request, 1);
        let cites = [
            json!({ "requestId": "r-1" }),
            json!({ "evidenceIds": ["gone", "r-1"] }),
        ];
        for mut args in cites {
            args["title"] = json!("Cookie in clear text");
            args["body"] = json!("b");
            assert!(!call(&FindingAdd, &ctx, args).await.0);
            assert_eq!(list_findings(&ctx)[0].origin(), Some("localhost:8099"));
        }
    }

    #[tokio::test]
    async fn a_finding_that_names_no_address_takes_the_tab_its_worker_holds() {
        use rever_tools_api::caller::as_external;
        let dir = TempDir::new();
        let ctx = dir.ctx_on(Arc::new(TwoTabs {
            front: "https://mail.example.org/inbox",
            held: "http://127.0.0.1:8099/page",
        }));
        let args = json!({ "title": "t", "body": "b" });
        assert!(!as_external(call(&FindingAdd, &ctx, args.clone())).await.0);
        assert_eq!(list_findings(&ctx)[0].origin(), Some("localhost:8099"));
        // The app's own agents hold no tab: theirs is the one in front.
        assert!(!call(&FindingAdd, &ctx, args).await.0);
        let origins: Vec<_> = list_findings(&ctx)
            .iter()
            .filter_map(|f| f.origin().map(str::to_owned))
            .collect();
        assert!(origins.contains(&"example.org".to_owned()), "{origins:?}");
    }

    // "The session token goes to an analytics host" names that host, and the report of
    // the site then left it out without a word.
    #[tokio::test]
    async fn a_scans_finding_about_an_outside_host_belongs_to_the_page_of_its_worker() {
        use rever_tools_api::caller::as_external;
        const PAGE: &str = "http://127.0.0.1:8099/page";
        const OUTSIDE: &str = "https://collect.tracker.example.net/v1?token=1";
        const API: &str = "http://localhost:3000/v1/users";
        let _serial = isolated();
        let rows = [
            // The scope, the page the worker holds, the address it names, the site.
            (vec!["localhost:8099"], PAGE, OUTSIDE, "localhost:8099"),
            // No worker has set the scope yet.
            (vec![], PAGE, OUTSIDE, "localhost:8099"),
            // The page's own API is in the scope and keeps its site.
            (
                vec!["localhost:8099", "localhost:3000"],
                PAGE,
                API,
                "localhost:3000",
            ),
            // A worker that left the site gives no better answer.
            (
                vec!["localhost:8099"],
                "https://login.example.org/",
                OUTSIDE,
                "example.net",
            ),
        ];
        for (scope, held, url, site) in rows {
            set_scope(&scope);
            let dir = TempDir::new();
            let front = "http://localhost:8099/the-owners-tab";
            let ctx = dir.ctx_on(Arc::new(TwoTabs { front, held }));
            let args = json!({ "title": "Token leaves the site", "body": "b", "url": url });
            assert!(!as_external(call(&FindingAdd, &ctx, args.clone())).await.0);
            let stored = &list_findings(&ctx)[0];
            assert_eq!(stored.origin(), Some(site), "{scope:?} {held}");
            assert_eq!(stored.text("url"), url);
        }
        // Nobody holds a page here, so the address decides as before.
        set_scope(&["localhost:8099"]);
        let dir = TempDir::new();
        let ctx = dir.ctx(Some(PAGE));
        let args = json!({ "title": "t", "body": "b", "url": OUTSIDE });
        assert!(!as_external(call(&FindingAdd, &ctx, args)).await.0);
        assert_eq!(list_findings(&ctx)[0].origin(), Some("example.net"));
    }

    #[tokio::test]
    async fn a_finding_of_another_site_without_a_full_address_is_not_the_scans() {
        let _serial = isolated();
        set_scope(&["localhost:8080", "localhost:3000", "http://[fd00::1]:9000/"]);
        let dir = TempDir::new();
        let rows = [
            ("the site", "localhost:8080", "/login"),
            ("another port", "localhost:3000", "/v1/users"),
            ("another address", "[fd00::1]:9000", ""),
            ("other, relative", "example.com", "/cart"),
            ("other, empty", "example.com", ""),
            ("other address", "[fd00::2]:9000", ""),
        ];
        let stored: Vec<Value> = rows
            .iter()
            .map(|(id, origin, url)| {
                json!({ "id": id, "origin": origin, "url": url, "createdAt": 20 })
            })
            .collect();
        let text = serde_json::to_string(&stored).unwrap();
        std::fs::write(dir.path().join("findings.json"), text).unwrap();
        let kept = scan_findings(&dir.ctx(None), "http://localhost:8080/", 10);
        let ids: Vec<&str> = kept.iter().map(|f| f.text("id")).collect();
        assert_eq!(ids, ["the site", "another port", "another address"]);
    }

    #[test]
    fn a_scans_findings_are_its_sites_and_what_it_saved_in_scope_or_with_no_site() {
        let finding = |id: &str, url: &str, at: u64| {
            let mut f = json!({ "id": id, "url": url, "createdAt": at });
            if let Some(origin) = origin_of(Some(url)) {
                f["origin"] = json!(origin);
            }
            Finding(f.as_object().cloned().unwrap())
        };
        let stored = vec![
            finding("site", "http://127.0.0.1:8080/login", 5),
            // The page's API on another port, from this scan and from an earlier one.
            finding("api", "http://localhost:3000/v1/users", 20),
            finding("old api", "http://localhost:3000/v1/users", 5),
            // Another agent's work on another site while the scan ran.
            finding("other", "https://shop.example.com/", 20),
            // A worker gave a path and no address.
            finding("no site", "/reset", 20),
            finding("old no site", "/reset", 5),
        ];
        let in_scope = |site: &str| site == "localhost:3000";
        let kept = of_scan(stored, "http://localhost:8080/", 10, in_scope);
        let ids: Vec<&str> = kept.iter().map(|f| f.text("id")).collect();
        assert_eq!(ids, ["site", "api", "no site"]);
    }

    #[tokio::test]
    async fn creates_missing_data_folder_on_save() {
        let dir = TempDir::new();
        let nested = dir.path().join("not").join("yet");
        let ctx = ToolContext::new(Arc::default(), Arc::new(Page::new(None)), nested.clone());
        assert!(list_findings(&ctx).is_empty());
        let (is_error, _) = call(&FindingAdd, &ctx, json!({ "title": "t", "body": "b" })).await;
        assert!(!is_error);
        assert!(nested.join("findings.json").exists());
    }

    // The scan counts a finding and then the app reports it by reading the store
    // back through `export_findings` (the app.rs scan report path). A new finding
    // must survive that round trip, on disk and in the scoped report, or the tally
    // and the report disagree ("발견 N" vs "No findings recorded").
    #[tokio::test]
    async fn a_new_finding_persists_and_the_scoped_report_reads_it_back() {
        let site = "http://127.0.0.1:8099/";
        let dir = TempDir::new();
        let ctx = dir.ctx(Some("http://127.0.0.1:8099/"));
        let args = json!({ "title": "XSS in q", "body": "reflected", "category": "vuln" });
        let (is_error, _) = call(&FindingAdd, &ctx, args).await;
        assert!(!is_error);

        // Persisted to disk, not just held in memory.
        assert!(disk(&dir).contains("XSS in q"));

        // The scoped report (all=false) the scan asks for reads it back.
        let report = export_findings(&ctx, Some(site), None, false).unwrap();
        assert!(report.contains("XSS in q"), "{report}");
        assert_ne!(report, "No findings recorded yet for localhost:8099.");
    }

    /// The report prints no `url` field, so the body is a bare URL here.
    #[tokio::test]
    async fn a_token_in_a_finding_url_is_shown_to_no_caller() {
        let dir = TempDir::new();
        let ctx = dir.ctx(Some("http://127.0.0.1:8099/"));
        let url = "http://127.0.0.1:8099/cb?access_token=s3cr3t-t&q=1";
        let args = json!({
            "title": "Open redirect",
            "body": url,
            "category": "vuln",
            "severity": "high",
            "url": url
        });
        assert!(!call(&FindingAdd, &ctx, args).await.0);
        async fn check(tool: &impl Tool, ctx: &ToolContext) {
            let (failed, inside) = call(tool, ctx, json!({})).await;
            assert!(!failed, "{inside}");
            let (_, outside) =
                rever_tools_api::caller::as_external(call(tool, ctx, json!({}))).await;
            for text in [inside, outside] {
                assert!(!text.contains("s3cr3t-t"), "{text}");
                assert!(text.contains("access_token=****&q=1"), "{text}");
            }
        }
        check(&FindingList, &ctx).await;
        check(&FindingExport, &ctx).await;
        let report = export_findings(&ctx, Some("http://127.0.0.1:8099/"), None, false).unwrap();
        assert!(report.contains("access_token=****&q=1"), "{report}");
    }

    // A machine check that fired must persist as a candidate without a model
    // session, and persisting the same firing again must not duplicate it — the
    // deterministic result survives a 240s worker kill without flooding the store.
    // A legacy websocket row stored with no origin (ws:// URLs had none) must not
    // swallow another site's websocket firing, and that firing must land on its
    // own site so the scan's scoped report shows it.
    #[tokio::test]
    async fn origin_less_legacy_row_does_not_swallow_another_sites_machine_finding() {
        let dir = TempDir::new();
        let legacy = json!([{
            "id": "legacy-ws",
            "title": "Machine probe candidate: websocket (GET /ws)",
            "severity": "medium",
            "category": "vuln",
            "body": "legacy",
            "url": "ws://127.0.0.1:8099/ws",
            "evidenceIds": [],
            "status": "candidate",
            "machineCheck": "websocket",
            "tags": ["machine-probe", "websocket"],
            "createdAt": 1
        }]);
        std::fs::write(dir.path().join(STORE_FILE), legacy.to_string()).unwrap();
        let ctx = dir.ctx(Some("http://localhost:8080/"));
        let hmr = MachineFinding {
            url: "ws://localhost:8080/_next/webpack-hmr".to_owned(),
            title: "Machine probe fired: websocket (GET /_next/webpack-hmr)".to_owned(),
            body: "Deterministic machine probe websocket fired with vulnerable=true.".to_owned(),
            category: "vuln".to_owned(),
            severity: "medium".to_owned(),
            check: "websocket".to_owned(),
            endpoint: Some("GET /_next/webpack-hmr".to_owned()),
            param: None,
            tags: vec!["machine-probe".to_owned(), "websocket".to_owned()],
            confirmed: false,
            token_kind: None,
            request: None,
            disputed: None,
        };

        assert_eq!(persist_machine_findings(&ctx, vec![hmr]), 1);
        let report = export_findings(&ctx, Some("http://localhost:8080/"), None, false).unwrap();
        assert!(report.contains("webpack-hmr"), "{report}");
    }

    #[tokio::test]
    async fn machine_findings_persist_once_and_are_idempotent() {
        let dir = TempDir::new();
        let ctx = dir.ctx(Some("http://127.0.0.1:8099/"));
        let sqli = || MachineFinding {
            url: "http://127.0.0.1:8099/api?q=1".to_owned(),
            title: "머신 프로브 격발: sqli".to_owned(),
            body: "결정론적 머신 프로브 sqli 가 vulnerable=true 로 격발했다.".to_owned(),
            category: "vuln".to_owned(),
            severity: "critical".to_owned(),
            check: "sqli".to_owned(),
            endpoint: Some("GET /api".to_owned()),
            param: None,
            tags: vec!["machine-probe".to_owned(), "sqli".to_owned()],
            confirmed: false,
            token_kind: None,
            request: None,
            disputed: None,
        };
        assert_eq!(persist_machine_findings(&ctx, vec![sqli()]), 1);

        // A new context reloads from disk; the same firing (localhost vs 127.0.0.1
        // folded by canonical_origin_key) stores nothing more.
        let later = dir.ctx(None);
        assert_eq!(persist_machine_findings(&later, vec![sqli()]), 0);
        let list = list_findings(&later);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].text("status"), "candidate");
        assert_eq!(list[0].text("machineCheck"), "sqli");
        assert_eq!(list[0].origin(), Some("localhost:8099"));

        // A different check on the same origin is a separate candidate.
        let mut xss = sqli();
        xss.check = "xss".to_owned();
        xss.title = "머신 프로브 격발: xss".to_owned();
        assert_eq!(persist_machine_findings(&later, vec![xss]), 1);
        assert_eq!(list_findings(&later).len(), 2);

        // The same check on a second endpoint is a finding of its own, stored once.
        let mut second = sqli();
        second.url = "http://127.0.0.1:8099/hives/7?sort=1".to_owned();
        second.endpoint = Some("GET /hives/:id/kim@example.com".to_owned());
        assert_eq!(
            persist_machine_findings(&later, vec![second.clone(), second]),
            1
        );
        assert_eq!(list_findings(&later).len(), 3);

        // Persisted to disk and readable in the scan's scoped report.
        assert!(disk(&dir).contains("\"machineCheck\": \"sqli\""));
        assert!(!disk(&dir).contains("kim@example.com"));
        let report = export_findings(&later, Some("http://127.0.0.1:8099/"), None, false).unwrap();
        assert!(
            report.contains("sqli") && report.contains("xss"),
            "{report}"
        );
    }

    /// `{"alg":"HS256"}` with the claims `sub` and `exp`, of two users, and one of another kind.
    const USER_A: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIiwiZXhwIjoxfQ.c2ln";
    const USER_B: &str = "eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjIsInN1YiI6IjIifQ.c2ln";
    const OTHER_KIND: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIiwicGFzc3dvcmQiOiJ4In0.c2ln";

    /// A machine finding about `token` at `path`, for one `issue`.
    fn token_hit(path: &str, token: &str, issue: &str) -> MachineFinding {
        MachineFinding {
            url: format!("http://127.0.0.1:8099{path}"),
            title: format!("Machine probe candidate: jwt (GET {path})"),
            body: format!("jwt reported {issue} at {path}"),
            category: "vuln".to_owned(),
            severity: "medium".to_owned(),
            check: "jwt".to_owned(),
            endpoint: None,
            param: None,
            tags: ["machine-probe", "jwt", issue].map(str::to_owned).to_vec(),
            confirmed: false,
            token_kind: token_kind(token),
            request: None,
            disputed: None,
        }
    }

    #[tokio::test]
    async fn a_token_has_one_machine_finding_per_kind_and_site() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let hits = vec![
            token_hit("/me", USER_A, "jwt_exp_missing"),
            token_hit("/orders", USER_B, "jwt_exp_missing"),
            token_hit("/admin", OTHER_KIND, "jwt_sensitive_claims"),
        ];
        assert_eq!(persist_machine_findings(&ctx, hits.clone()), 2);
        assert_eq!(persist_machine_findings(&dir.ctx(None), hits), 0);
        // The same kind on another site is about another site.
        let mut elsewhere = token_hit("/me", USER_A, "jwt_exp_missing");
        elsewhere.url = "http://127.0.0.1:9000/me".to_owned();
        assert_eq!(persist_machine_findings(&ctx, vec![elsewhere]), 1);

        // An issue that is new for the kind goes onto its finding and is not lost.
        let kid = token_hit("/kid", USER_B, "jwt_kid_injection");
        assert_eq!(persist_machine_findings(&ctx, vec![kid]), 0);
        let all = list_findings(&ctx);
        assert_eq!(all.len(), 3);
        let row = all
            .iter()
            .find(|f| f.origin() == Some("localhost:8099") && f.text("body").contains("at /me"))
            .unwrap();
        assert!(
            row.text("body")
                .contains("jwt reported jwt_kid_injection at /kid")
        );
        assert!(row.list("tags").contains(&"jwt_kid_injection".to_owned()));
        assert!(
            !row.text("body").contains("/orders"),
            "{}",
            row.text("body")
        );
    }

    #[tokio::test]
    async fn a_session_adds_its_token_finding_to_the_one_of_the_site() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        for (id, token) in [("a", USER_A), ("b", USER_B), ("c", OTHER_KIND)] {
            let bearer = [("Authorization".to_owned(), format!("Bearer {token}"))];
            let patch = rever_core::traffic::RequestPatch {
                request_id: id.to_owned(),
                url: Some("http://127.0.0.1:8099/me".to_owned()),
                request_headers: Some(bearer.into_iter().collect()),
                ..Default::default()
            };
            let mut traffic = ctx.traffic.lock().unwrap_or_else(PoisonError::into_inner);
            traffic.upsert(patch, 1);
        }
        let add = async |title: &str, tag: &str, request: &str, status: &str| {
            let args = json!({
                "title": title, "body": format!("{title}: seen"), "category": "vuln",
                "severity": "critical", "requestId": request, "evidenceIds": ["x", "y"],
                "status": status, "tags": [tag], "url": "http://127.0.0.1:8099/me"
            });
            call(&FindingAdd, &ctx, args).await
        };
        // A session can come first: the record of the machine then goes onto its finding.
        assert!(
            !add("Token of a user never ends", "jwt", "a", "candidate")
                .await
                .0
        );
        let hit = token_hit("/me", USER_A, "jwt_exp_missing");
        assert_eq!(persist_machine_findings(&ctx, vec![hit]), 0);

        let (failed, told) = add("alg none is accepted", "jwt", "b", "validated").await;
        assert!(!failed && told.starts_with("added to finding #"), "{told}");
        // The scan counts a finding by the id in the answer: this one is no new finding.
        assert!(!told.contains("\"id\""), "{told}");
        let all = list_findings(&ctx);
        let [row] = all.as_slice() else {
            panic!("{all:?}");
        };
        assert_eq!(row.text("title"), "alg none is accepted");
        assert_eq!(row.text("status"), "validated");
        for part in [
            "alg none is accepted: seen",
            "never ends",
            "jwt_exp_missing at /me",
        ] {
            assert!(
                row.text("body").contains(part),
                "{part}: {}",
                row.text("body")
            );
        }

        // Another kind of token, and a finding that is not about the token, stand alone.
        assert!(
            !add("Password in the claims", "jwt", "c", "candidate")
                .await
                .0
        );
        assert!(!add("BOLA on /orders", "jwt", "a", "candidate").await.0);
        assert_eq!(list_findings(&ctx).len(), 3);
    }

    #[tokio::test]
    async fn a_token_finding_seen_again_belongs_to_the_scan_that_saw_it() {
        let _serial = isolated();
        set_scope(&["localhost:8080", "localhost:8099"]);
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        // An earlier scan stored it for the API on another port than the target.
        let hit = || token_hit("/me", USER_A, "jwt_exp_missing");
        persist_machine_findings(&ctx, vec![hit()]);
        let age = || {
            let mut row = list_findings(&ctx).remove(0);
            row.0.insert("createdAt".into(), json!(5));
            row.0.remove("seenAt");
            let store = serde_json::to_string(&[row]).unwrap();
            std::fs::write(dir.path().join(STORE_FILE), store).unwrap();
        };
        let reported = || scan_findings(&dir.ctx(None), "http://localhost:8080/", 10).len();
        age();
        assert_eq!(reported(), 0);
        // The same issue, a new one, and a finding of a session.
        persist_machine_findings(&dir.ctx(None), vec![hit()]);
        assert_eq!(reported(), 1);
        age();
        let kid = token_hit("/kid", USER_B, "jwt_kid_injection");
        persist_machine_findings(&dir.ctx(None), vec![kid]);
        assert_eq!(reported(), 1);
        age();
        let args = json!({
            "title": "Token never ends", "body": "no exp", "category": "vuln",
            "severity": "medium", "tags": ["jwt"], "url": "http://localhost:8099/me"
        });
        call(&FindingAdd, &dir.ctx(None), args).await;
        assert_eq!(reported(), 1);
        assert_eq!(list_findings(&dir.ctx(None))[0].created_at(), 5.0);
    }

    #[tokio::test]
    async fn a_token_finding_without_a_kind_joins_one_only_when_the_site_has_no_other() {
        let args = json!({
            "title": "Token never ends", "body": "no exp", "category": "vuln",
            "severity": "medium", "tags": ["jwt"], "url": "http://127.0.0.1:8099/me"
        });
        let user = || token_hit("/me", USER_A, "jwt_exp_missing");
        let staff = || token_hit("/admin", OTHER_KIND, "jwt_sensitive_claims");
        for (stored, rows) in [(vec![user()], 1), (vec![user(), staff()], 3)] {
            let dir = TempDir::new();
            let ctx = dir.ctx(None);
            persist_machine_findings(&ctx, stored);
            call(&FindingAdd, &ctx, args.clone()).await;
            assert_eq!(list_findings(&ctx).len(), rows);
        }
    }

    #[tokio::test]
    async fn what_the_machine_has_proven_about_a_token_leads_the_guess_of_a_session() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let guess = json!({
            "title": "alg none may be accepted", "body": "not tried", "category": "vuln",
            "severity": "critical", "tags": ["jwt"], "url": "http://127.0.0.1:8099/me"
        });
        call(&FindingAdd, &ctx, guess).await;
        let mut secret = token_hit("/me", USER_A, "jwt_weak_secret");
        secret.severity = "high".to_owned();
        secret.confirmed = true;
        persist_machine_findings(&ctx, vec![secret]);
        let all = list_findings(&ctx);
        let [row] = all.as_slice() else {
            panic!("{all:?}");
        };
        assert!(row.text("title").contains("jwt"), "{row:?}");
        assert_eq!(
            (row.text("status"), row.text("severity")),
            ("confirmed", "high")
        );
        assert!(row.text("body").contains("alg none may be accepted"));
    }

    #[tokio::test]
    async fn a_confirmed_machine_finding_persists_confirmed_and_reports_under_confirmed() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let proven = MachineFinding {
            url: "http://127.0.0.1:8099/account/update".to_owned(),
            title: "Machine probe confirmed: csrf (POST /account/update)".to_owned(),
            body: "csrf actively proved over a guarded cross-site send.".to_owned(),
            category: "vuln".to_owned(),
            severity: "high".to_owned(),
            check: "csrf".to_owned(),
            endpoint: Some("POST /account/update".to_owned()),
            param: None,
            tags: vec!["machine-probe".to_owned(), "csrf".to_owned()],
            confirmed: true,
            token_kind: None,
            request: None,
            disputed: None,
        };
        assert_eq!(persist_machine_findings(&ctx, vec![proven]), 1);
        let list = list_findings(&ctx);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].text("status"), "confirmed");

        let report = export_findings(&ctx, Some("http://127.0.0.1:8099/"), None, false).unwrap();
        assert!(report.contains("## Confirmed (1)"), "{report}");
        assert!(report.contains("1 confirmed · 0 to verify"), "{report}");
    }

    /// A `finding_add` call about `url` with its evidence, when it says it is proven.
    async fn session_adds(
        ctx: &ToolContext,
        (title, tag, url): (&str, &str, &str),
        severity: &str,
        status: &str,
    ) -> String {
        let args = json!({
            "title": title, "body": format!("{title}: seen"), "category": "vuln",
            "severity": severity, "status": status, "tags": [tag], "url": url,
            "evidenceIds": if status == "validated" { json!(["r-1", "r-2"]) } else { json!([]) }
        });
        let (failed, told) = call(&FindingAdd, ctx, args).await;
        assert!(!failed, "{told}");
        told
    }

    /// A machine finding of `check` at `endpoint` (`GET /reset`), as the scan builds it.
    fn hit(check: &str, endpoint: &str, severity: &str, confirmed: bool) -> MachineFinding {
        let path = endpoint.split(' ').nth(1).unwrap_or_default();
        let state = if confirmed { "confirmed" } else { "fired" };
        MachineFinding {
            url: format!("http://127.0.0.1:8099{path}"),
            title: format!("Machine probe {state}: {check} ({endpoint})"),
            body: format!("Deterministic machine probe {check} at {endpoint}"),
            category: "vuln".to_owned(),
            severity: severity.to_owned(),
            check: check.to_owned(),
            endpoint: Some(endpoint.to_owned()),
            param: None,
            tags: vec!["machine-probe".to_owned(), check.to_owned()],
            confirmed,
            token_kind: None,
            request: None,
            disputed: None,
        }
    }

    const RESET: &str = "http://127.0.0.1:8099/reset";

    // One scan kept five records of this one weakness.
    #[tokio::test]
    async fn one_weakness_that_several_sessions_record_is_one_finding() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let told = session_adds(
            &ctx,
            (
                "GET /reset: Host header injection poisons the reset link",
                "host-header",
                RESET,
            ),
            "high",
            "candidate",
        )
        .await;
        assert!(told.contains("\"id\""), "{told}");
        persist_machine_findings(&ctx, vec![hit("host_header", "GET /reset", "high", false)]);
        let told = session_adds(
            &ctx,
            (
                "GET /reset — X-Forwarded-Host 헤더가 재설정 링크에 반영",
                "password-reset",
                RESET,
            ),
            "medium",
            "validated",
        )
        .await;
        // The scan counts a finding by the id in the answer: this one is no new finding.
        assert!(told.starts_with("added to finding #"), "{told}");
        assert!(!told.contains("\"id\""), "{told}");
        let all = list_findings(&ctx);
        let [row] = all.as_slice() else {
            panic!("{all:?}");
        };
        // The proven one leads, and nothing that the others wrote is lost.
        assert!(row.text("title").contains("X-Forwarded-Host"), "{row:?}");
        assert_eq!(
            (row.text("status"), row.text("severity")),
            ("validated", "medium")
        );
        assert_eq!(row.list("evidenceIds"), ["r-1", "r-2"]);
        for part in [
            "반영: seen",
            "reset link: seen",
            "machine probe host_header at",
        ] {
            assert!(row.text("body").contains(part), "{part}: {row:?}");
        }

        // The same answer of the same endpoint can be cached: that is another weakness.
        let cache = (
            "GET /reset: web cache poisoning by X-Forwarded-Host",
            "cache",
            RESET,
        );
        assert!(
            session_adds(&ctx, cache, "medium", "candidate")
                .await
                .contains("\"id\"")
        );
        assert_eq!(list_findings(&ctx).len(), 2);
    }

    /// Who records a finding cannot see what the sessions beside it recorded, so the answer
    /// says it, and one word makes them one.
    #[tokio::test]
    async fn a_session_is_told_what_can_be_its_finding_and_joins_it() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let add = async |title: &str, body: &str, status: &str| {
            let (failed, answer) = call(
                &FindingAdd,
                &ctx,
                json!({
                    "title": title, "body": body, "category": "vuln", "severity": "high",
                    "status": status, "url": "http://127.0.0.1:8099/basket",
                    "evidenceIds": if status == "validated" { vec!["1", "2"] } else { vec![] },
                }),
            )
            .await;
            assert!(!failed, "{answer}");
            parsed(&answer)
        };
        let first = add("PATCH /basket: 할인이 그대로 유지", "one", "candidate").await;
        assert_eq!(first.get("near"), None);
        add("GET /basket: IDOR", "elsewhere", "candidate").await;
        let second = add("PATCH /basket 환불 뒤에도 쿠폰이 남음", "two", "validated").await;
        assert_eq!(second["near"].as_array().map(Vec::len), Some(1), "{second}");
        assert_eq!(second["near"][0]["id"], first["id"]);
        assert!(
            second["question"]
                .as_str()
                .unwrap()
                .contains(second["id"].as_str().unwrap())
        );

        let join = async |id: &Value, other: &Value| {
            call(&FindingUpdate, &ctx, json!({ "id": id, "sameAs": other })).await
        };
        let (failed, told) = join(&second["id"], &first["id"]).await;
        assert!(!failed && told.contains("(high, validated)"), "{told}");
        let rows = list_findings(&ctx);
        assert_eq!(rows.len(), 2);
        let row = rows.iter().find(|f| f.0["id"] == first["id"]).unwrap();
        assert!(row.text("body").contains("one") && row.text("body").contains("two"));
        // What either of them said finds it from here on.
        for title in [
            "PATCH /basket: 할인이 그대로 유지",
            "PATCH /basket: 환불 뒤에도 쿠폰이 남음",
        ] {
            let (_, told) = call(
                &FindingAdd,
                &ctx,
                json!({
                    "title": title, "body": "again", "category": "vuln", "severity": "high",
                    "url": "http://127.0.0.1:8099/basket",
                }),
            )
            .await;
            assert!(told.starts_with("added to finding"), "{title}: {told}");
        }
        assert_eq!(list_findings(&ctx).len(), 2);
        assert_eq!(
            merge_reported(reported(&list_findings(&ctx))).merged.len(),
            2
        );
    }

    /// A tool call of a scan's session.
    async fn by_session(tool: &impl Tool, ctx: &ToolContext, args: Value) -> String {
        let session = caller::AgentId::own("pid:1:2");
        let (failed, told) = caller::as_own_agent(session, call(tool, ctx, args)).await;
        assert!(!failed, "{told}");
        told
    }

    fn captured(ctx: &ToolContext, id: &str, path: &str, answer: &str) {
        let mut traffic = ctx.traffic.lock().unwrap();
        let at = traffic.len() as u64 + 1;
        let patch = rever_core::traffic::RequestPatch {
            request_id: id.to_owned(),
            method: Some("GET".to_owned()),
            url: Some(format!("http://127.0.0.1:8099{path}")),
            status: Some(200),
            response_body: Some(answer.to_owned()),
            started_at: Some(at),
            ..Default::default()
        };
        traffic.upsert(patch, at);
    }

    /// The piece that proves a leak is the secret itself. The finding says where it stands.
    #[tokio::test]
    async fn the_piece_that_proves_a_finding_is_written_without_its_secret() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        captured(
            &ctx,
            "leak",
            "/debug",
            r#"{"db_password":"S3cr3t-9","up":true}"#,
        );
        let args = json!({
            "title": "GET /debug: DB credentials leak", "body": "The answer has them.",
            "category": "vuln", "severity": "high", "kind": "info_leak",
            "evidenceIds": ["leak"], "shows": r#""db_password":"S3cr3t-9""#
        });
        let told = by_session(&FindingAdd, &ctx, args).await;
        assert!(told.contains("validated"), "{told}");
        let row = list_findings(&ctx).remove(0);
        assert!(row.text("body").contains("Seen by Rever"), "{row:?}");
        assert!(row.text("body").contains("db_password"), "{row:?}");
        assert!(!disk(&dir).contains("S3cr3t-9"), "{row:?}");
    }

    /// A session proves a finding by what Rever has, and its word and any number of ids do
    /// not.
    #[tokio::test]
    async fn a_session_proves_a_finding_only_by_an_answer_that_rever_has() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        captured(&ctx, "own", "/hives/7", "keeper: Me");
        captured(&ctx, "theirs", "/hives/8", "keeper: Ada Bee, ada@bees.test");
        let claim = |extra: Value| {
            let mut args = json!({
                "title": "GET /hives/{id}: IDOR", "body": "seen", "category": "vuln",
                "severity": "high", "status": "validated", "tags": ["idor"],
                "url": "http://127.0.0.1:8099/hives/8", "evidenceIds": ["x-1", "x-2", "x-3"]
            });
            for (key, value) in extra.as_object().cloned().unwrap_or_default() {
                args[key] = value;
            }
            args
        };
        let told = parsed(&by_session(&FindingAdd, &ctx, claim(json!({}))).await);
        assert_eq!(
            (&told["status"], &told["severity"]),
            (&json!("candidate"), &json!("medium"))
        );
        let warning = told["warning"].as_str().unwrap();
        assert!(
            warning.contains("not proven") && warning.contains("`shows`"),
            "{warning}"
        );
        // It is told what to do, with the requests it has.
        let how = told["toProve"].as_str().unwrap();
        assert!(how.contains("`theirs` (GET /hives/8, HTTP 200)"), "{how}");
        let id = told["id"].as_str().unwrap();
        assert!(
            how.contains(&format!("finding_update with id \"{id}\"")),
            "{how}"
        );

        let prove =
            |shows: &str| json!({ "id": id, "evidenceIds": ["theirs", "own"], "shows": shows });
        let told = by_session(&FindingUpdate, &ctx, prove("Bob Bee")).await;
        assert!(
            told.starts_with("not proven: `shows` is in no answer"),
            "{told}"
        );
        assert_eq!(list_findings(&ctx)[0].text("status"), "candidate");
        let told = by_session(&FindingUpdate, &ctx, prove("Ada Bee, ada@bees.test")).await;
        assert!(told.contains("is proven now (high, validated)"), "{told}");
        let row = &list_findings(&ctx)[0];
        assert_eq!(
            (row.text("status"), row.text("severity")),
            ("validated", "high")
        );
        assert_eq!(row.list("evidenceIds")[..2], ["theirs", "own"]);
        let line = "Seen by Rever: the answer to `theirs` (GET /hives/8, HTTP 200) has `Ada Bee, ad****@bees.test`. That of `own` (GET /hives/7, HTTP 200) has not.";
        assert!(row.text("body").contains(line), "{}", row.text("body"));
        assert!(!row.0.contains_key("claimedSeverity"));
        // Nothing is left to prove.
        let told = by_session(&FindingUpdate, &ctx, prove("Ada Bee")).await;
        assert!(told.contains("is settled already"), "{told}");

        // The same in one call, whatever status it asks for.
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        captured(&ctx, "own", "/hives/7", "keeper: Me");
        captured(&ctx, "theirs", "/hives/8", "keeper: Ada Bee");
        let args =
            claim(json!({ "evidenceIds": ["theirs"], "shows": "Ada Bee", "status": "candidate" }));
        let told = parsed(&by_session(&FindingAdd, &ctx, args).await);
        assert_eq!(
            (&told["status"], &told["severity"]),
            (&json!("validated"), &json!("high"))
        );
        assert_eq!((told.get("warning"), told.get("toProve")), (None, None));
    }

    /// Four sessions wrote it in four ways. The kind and the field say that it is one.
    #[tokio::test]
    async fn the_kind_and_the_field_make_one_finding_of_four_titles() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let add = async |title: &str, kind: &str, param: &str| {
            let args = json!({
                "title": title, "body": title, "category": "vuln", "severity": "high",
                "kind": kind, "param": param, "url": "http://127.0.0.1:8099/raffle"
            });
            by_session(&FindingAdd, &ctx, args).await
        };
        add("POST /raffle: 같은 표로 여러 번 참가", "reuse", "slip").await;
        for (title, kind, param) in [
            (
                "POST /raffle: a ticket counts every time",
                "reuse",
                "?slip=",
            ),
            ("POST /raffle — 사용 여부를 보지 않음", "reuse", "body.slip"),
            ("POST /raffle?slip= 무제한", "reuse", ""),
        ] {
            let told = add(title, kind, param).await;
            assert!(told.starts_with("added to finding"), "{title}: {told}");
        }
        // Another name for a rule that is got around: it is asked.
        let told = parsed(&add("POST /raffle: twice at once", "race", "slip").await);
        assert_eq!(told["near"].as_array().map(Vec::len), Some(1));
        let (_, other) = (&told["near"][0]["id"], &told["id"]);
        let args = json!({ "id": other, "notSameAs": told["near"][0]["id"] });
        let answer = by_session(&FindingUpdate, &ctx, args).await;
        assert!(answer.ends_with("stay two"), "{answer}");
        let rows = reported(&list_findings(&ctx));
        assert_eq!(
            (
                merge_reported(rows.clone()).merged.len(),
                doubtful(&rows).len()
            ),
            (2, 0)
        );
        assert_eq!(
            list_findings(&ctx)
                .iter()
                .filter(|f| f.text("param") == "slip")
                .count(),
            2
        );
    }

    /// A list of calls is no weakness, and the app has it.
    #[tokio::test]
    async fn a_session_of_a_scan_records_no_inventory() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let args = || {
            json!({
                "title": "GET /hives: list of hives", "body": "b", "category": "endpoint"
            })
        };
        caller::add_scan_session(1, None);
        let told = by_session(&FindingAdd, &ctx, args()).await;
        assert!(
            told.starts_with("not saved: the app lists the calls"),
            "{told}"
        );
        assert!(list_findings(&ctx).is_empty());
        // The user's own agent keeps notes as before.
        let chat = caller::AgentId::own("pid:77:2");
        caller::as_own_agent(chat, call(&FindingAdd, &ctx, args())).await;
        assert_eq!(list_findings(&ctx).len(), 1);
    }

    /// A session that sees the site refuse it can say so, by the answer that refuses. That is a
    /// note for the user: no finding goes, sinks or hides the next one by it.
    #[tokio::test]
    async fn what_speaks_against_a_finding_is_a_note_and_takes_nothing_back() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        captured(&ctx, "no", "/profile", "this form is not yours");
        let found = |confirmed| hit("cors", "GET /profile", "medium", confirmed);
        persist_machine_findings(&ctx, vec![found(false)]);
        let id = list_findings(&ctx)[0].text("id").to_owned();
        let args = |shows: &str| json!({ "id": id, "status": "false_positive", "evidenceIds": ["no"], "shows": shows });
        let told = by_session(&FindingUpdate, &ctx, args("all is fine")).await;
        assert!(told.starts_with("not changed:"), "{told}");
        let told = by_session(&FindingUpdate, &ctx, args("not yours")).await;
        assert!(
            told.contains("stays in the list (medium, candidate)"),
            "{told}"
        );
        let again = by_session(&FindingUpdate, &ctx, args("not yours")).await;
        assert!(again.contains("stays in the list"), "{again}");
        let left = reported(&list_findings(&ctx));
        assert_eq!((left.len(), left[0].status.as_str()), (1, "candidate"));
        assert_eq!(
            left[0].body.matches("Against it:").count(),
            1,
            "{}",
            left[0].body
        );
        // A hit of the check counts as before.
        persist_machine_findings(&ctx, vec![found(true)]);
        let left = reported(&list_findings(&ctx));
        assert_eq!((left.len(), left[0].status.as_str()), (1, "confirmed"));

        // A sign that a session tried by itself is stored with what the session says.
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let mut sign = found(false);
        sign.disputed = Some("Against it: a session tried this.".to_owned());
        assert_eq!(persist_machine_findings(&ctx, vec![sign]), 1);
        let left = reported(&list_findings(&ctx));
        assert!(
            left[0].body.ends_with("Against it: a session tried this."),
            "{:?}",
            left[0]
        );

        // Nor does a proven one sink.
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        captured(&ctx, "no", "/profile", "this form is not yours");
        persist_machine_findings(&ctx, vec![found(true)]);
        let id = list_findings(&ctx)[0].text("id").to_owned();
        let args = json!({ "id": id, "status": "false_positive", "evidenceIds": ["no"], "shows": "HTTP 200" });
        let told = by_session(&FindingUpdate, &ctx, args).await;
        assert!(
            told.contains("stays in the list (medium, confirmed)"),
            "{told}"
        );
        assert_eq!(list_findings(&ctx)[0].text("status"), "confirmed");
        let (failed, _) = call(
            &FindingUpdate,
            &ctx,
            json!({ "id": id, "status": "false_positive" }),
        )
        .await;
        assert!(failed);
    }

    #[tokio::test]
    async fn an_update_needs_something_to_do() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let told = call(&FindingUpdate, &ctx, json!({ "id": "a", "shows": " " })).await;
        assert!(
            told.0 && told.1.contains("sameAs or notSameAs"),
            "{}",
            told.1
        );
        let told = call(&FindingUpdate, &ctx, json!({ "id": "a", "shows": "text" })).await;
        assert_eq!(told, (true, "unknown finding: a".to_owned()));
    }

    /// Two sessions that work side by side show the same and give it two names, or write it
    /// down at the call that sets a thing and at the one that uses it.
    #[tokio::test]
    async fn one_answer_that_shows_two_findings_makes_them_one() {
        use rever_core::traffic::StoredRequest;
        use rever_tools_api::caller::{AgentId, as_own_agent};
        use rever_tools_api::sent::SentLog;
        let dir = TempDir::new();
        let ctx = &dir.ctx(None);
        let log = ctx.state::<SentLog>();
        let send = async |call: &str, body: &str, answer: &str, cookie: &str| {
            let (method, path) = call.split_once(' ').unwrap();
            let cookie = ("Cookie".to_owned(), cookie.to_owned());
            let row = StoredRequest {
                method: method.to_owned(),
                url: format!("http://127.0.0.1:8099{path}"),
                status: Some(200),
                request_headers: Some([cookie].into_iter().filter(|it| !it.1.is_empty()).collect()),
                request_post_data: (!body.is_empty()).then(|| body.to_owned()),
                response_body: Some(answer.to_owned()),
                ..StoredRequest::default()
            };
            let agent = AgentId::own("pid:1:2");
            as_own_agent(agent, async { log.keep(row) }).await.unwrap()
        };
        let user = "sid=0123456789abcdef";
        let own = send("GET /sheets/2", "", r#"{"owner":"Me","sum":1}"#, user).await;
        let sheet = r#"{"owner":"Ada Bee","sum":7}"#;
        // One request, sent by two sessions.
        let read = [
            send("GET /sheets/7", "", sheet, user).await,
            send("GET /sheets/7", "", sheet, user).await,
        ];
        let nobody = send("GET /sheets/7", "", sheet, "").await;
        send(
            "POST /rules",
            r#"{"from":"/sheets/7"}"#,
            r#"{"id":3}"#,
            user,
        )
        .await;
        let idle = send("POST /rules/2/run", "", r#"{"rows":[]}"#, user).await;
        let ran = r#"{"rows":["Ada Bee, 7"]}"#;
        let runs = [
            send("POST /rules/3/run", "", ran, user).await,
            send("POST /rules/3/run", "", ran, user).await,
        ];
        let write = send("PATCH /sheets/7", r#"{"note":"mark-51"}"#, "{}", user).await;
        let marked = send(
            "GET /sheets/7",
            "",
            r#"{"owner":"Ada Bee","note":"mark-51"}"#,
            user,
        )
        .await;
        let add = async |title: &str, kind: &str, shows: &str, ids: [&String; 2]| {
            let args = json!({
                "title": title, "body": title, "category": "vuln", "severity": "high",
                "status": "candidate", "kind": kind, "url": "http://127.0.0.1:8099/",
                "evidenceIds": ids, "shows": shows
            });
            let (failed, told) = call(&FindingAdd, ctx, args).await;
            assert!(!failed && !told.contains("not proven"), "{told}");
            list_findings(ctx).len()
        };
        let before = add(
            "GET /sheets/{id}: IDOR",
            "idor",
            "Ada Bee",
            [&read[0], &own],
        )
        .await;
        // The same thing at the same call, with another name.
        let title = "GET /sheets/{id}: 역할 확인 누락";
        assert_eq!(
            add(title, "access_control", r#""sum":7"#, [&read[1], &own]).await,
            before
        );
        // Without a login is another check.
        let title = "GET /sheets/{id}: no login is asked for by this address";
        let kind = "data_exposure";
        assert_eq!(
            add(title, kind, r#""sum":7"#, [&nobody, &own]).await,
            before + 1
        );
        // At the call that runs a rule and at the one that saves it, which has a longer name for
        // the field.
        let title = "POST /rules/{id}/run: IDOR (param: id)";
        assert_eq!(
            add(title, "idor", "Ada Bee, 7", [&runs[0], &idle]).await,
            before + 2
        );
        let title = "POST /rules: access control of the source (param: source.id)";
        assert_eq!(
            add(title, "access_control", "Ada Bee, 7", [&runs[1], &idle]).await,
            before + 2
        );
        // Another call that asks for no owner is another weakness, and what it wrote is its own.
        let title = "PATCH /sheets/{id}: IDOR";
        assert_eq!(
            add(title, "idor", "mark-51", [&marked, &write]).await,
            before + 3
        );
        let merged = merge_reported(reported(&list_findings(ctx))).merged;
        assert_eq!(merged.len(), before + 3);
    }

    /// Two operations and two screens of one address are two places, and a call can miss a check
    /// for each of its parameters. The same answer, or the same path, makes them no single one.
    #[tokio::test]
    async fn one_answer_joins_no_two_operations_screens_or_parameters() {
        use rever_core::traffic::StoredRequest;
        use rever_tools_api::caller::{AgentId, as_own_agent};
        use rever_tools_api::sent::SentLog;
        let dir = TempDir::new();
        let ctx = &dir.ctx(None);
        let log = ctx.state::<SentLog>();
        let send = async |call: &str, answer: &str| {
            let (call, body) = call.split_once(" {").unwrap_or((call, ""));
            let (method, path) = call.split_once(' ').unwrap();
            let cookie = ("Cookie".to_owned(), "sid=0123456789abcdef".to_owned());
            let row = StoredRequest {
                method: method.to_owned(),
                url: format!("http://127.0.0.1:8099{path}"),
                status: Some(200),
                request_headers: Some([cookie].into_iter().collect()),
                request_post_data: (!body.is_empty()).then(|| format!("{{{body}")),
                response_body: Some(answer.to_owned()),
                ..StoredRequest::default()
            };
            as_own_agent(AgentId::own("pid:1:2"), async { log.keep(row) })
                .await
                .unwrap()
        };
        let foreign = r#"{"owner":"Ada Bee"}"#;
        let own = r#"{"owner":"Me"}"#;
        let mut rows = 0;
        for (call_of, title, kind) in [
            (
                r#"POST /graphql {"operationName":"order","variables":{"id":§}}"#,
                "POST /graphql order: IDOR",
                "idor",
            ),
            (
                r#"POST /graphql {"operationName":"updateProfile","variables":{"id":§}}"#,
                "POST /graphql updateProfile: IDOR",
                "idor",
            ),
            (
                "GET /index.php?page=orders&id=§",
                "GET /index.php?page=orders: IDOR",
                "idor",
            ),
            (
                "GET /index.php?page=people&id=§",
                "GET /index.php?page=people: IDOR",
                "idor",
            ),
            (
                "GET /api/report?userId=§",
                "GET /api/report: IDOR (param: userId)",
                "idor",
            ),
            (
                "GET /api/report?teamId=§",
                "GET /api/report: IDOR (param: teamId)",
                "idor",
            ),
            (
                "GET /sheets/§",
                "GET /sheets/{id}: IDOR (param: id)",
                "idor",
            ),
            (
                "GET /sheets/§",
                "GET /sheets/{id}: 역할 확인 누락 (param: sum)",
                "access_control",
            ),
        ] {
            let ids = [
                send(&call_of.replace('§', "7"), foreign).await,
                send(&call_of.replace('§', "2"), own).await,
            ];
            let args = json!({
                "title": title, "body": title, "category": "vuln", "severity": "high",
                "status": "candidate", "kind": kind, "url": "http://127.0.0.1:8099/",
                "evidenceIds": ids, "shows": "Ada Bee"
            });
            let (failed, told) = call(&FindingAdd, ctx, args).await;
            assert!(!failed && !told.contains("not proven"), "{told}");
            rows += 1;
            assert_eq!(list_findings(ctx).len(), rows, "{title}: {told}");
        }
        let merged = merge_reported(reported(&list_findings(ctx))).merged;
        assert_eq!(merged.len(), rows);
    }

    /// A session names a field of the body by its name or by its place in there.
    #[tokio::test]
    async fn a_field_that_two_sessions_spell_in_two_ways_is_one_parameter() {
        for (first, second, one) in [
            ("user.id", "/user/id", true),
            ("/user/id", "user.id", true),
            ("/user/id", "id", true),
            ("user.id", "/team/id", false),
            ("/user/id", "/id", false),
            ("userId", "teamId", false),
        ] {
            let dir = TempDir::new();
            let ctx = dir.ctx(None);
            let add = async |title: &str, kind: &str, param: &str| {
                let args = json!({
                    "title": title, "body": title, "category": "vuln", "severity": "high",
                    "kind": kind, "param": param, "url": "http://127.0.0.1:8099/api/orders"
                });
                by_session(&FindingAdd, &ctx, args).await
            };
            add("POST /api/orders: IDOR", "idor", first).await;
            let told = add("POST /api/orders: access control", "access_control", second).await;
            let rows = if one { 1 } else { 2 };
            assert_eq!(list_findings(&ctx).len(), rows, "{first} {second}: {told}");
            // Where it is not clear the session is asked.
            assert_eq!(told.contains("\"near\""), !one, "{first} {second}: {told}");
        }
    }

    /// Who may ask is checked once for a call, whichever of its fields a session names.
    #[tokio::test]
    async fn a_missing_check_of_who_asks_is_one_finding_whatever_field_it_names() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        for (title, kind, param) in [
            ("access control", "access_control", "userId"),
            ("broken auth", "broken_auth", "teamId"),
        ] {
            let title = format!("POST /api/orders: {title}");
            let args = json!({
                "title": title, "body": title, "category": "vuln", "severity": "high",
                "kind": kind, "param": param, "url": "http://127.0.0.1:8099/api/orders"
            });
            by_session(&FindingAdd, &ctx, args).await;
        }
        // The first one leads, and the field is that of its title.
        assert_eq!(params(&ctx), ["userId"]);
    }

    /// The check fires again after a session wrote its field down in another way.
    #[tokio::test]
    async fn the_field_of_a_check_stays_when_a_session_joins_it() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let machine = || vec![hit_in("/user/name", "GET /search")];
        persist_machine_findings(&ctx, machine());
        let args = json!({
            "title": "GET /search: SQL injection", "body": "reads the users table",
            "category": "vuln", "severity": "high", "kind": "sqli", "param": "name",
            "url": "http://127.0.0.1:8099/search"
        });
        by_session(&FindingAdd, &ctx, args).await;
        assert_eq!(persist_machine_findings(&ctx, machine()), 0);
        assert_eq!(params(&ctx), ["/user/name"]);
    }

    /// A limit and the setting that sets it back are written down at two endpoints. The request
    /// that shows both says that they are one.
    #[tokio::test]
    async fn two_endpoints_with_one_request_that_shows_them_can_be_one() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        for (title, evidence) in [
            ("POST /seats: rate limit of a day starts again", "s-4"),
            ("PATCH /me: rate limit of a day starts again", "s-4"),
            ("POST /votes: rate limit is missing", "s-9"),
        ] {
            let args = json!({
                "title": title, "body": title, "category": "vuln", "severity": "medium",
                "status": "candidate", "kind": "rate_limit", "url": "http://127.0.0.1:8099/",
                "evidenceIds": [evidence]
            });
            assert!(!call(&FindingAdd, &ctx, args).await.0);
        }
        let id = |start: &str| {
            let rows = list_findings(&ctx);
            let row = rows.iter().find(|f| f.text("title").starts_with(start));
            row.unwrap().text("id").to_owned()
        };
        let seats = id("POST /seats");
        let apart = json!({ "id": id("POST /votes"), "sameAs": seats });
        let (_, told) = call(&FindingUpdate, &ctx, apart).await;
        assert!(told.starts_with("not joined:"), "{told}");
        let one = json!({ "id": id("PATCH /me"), "sameAs": seats });
        let (_, told) = call(&FindingUpdate, &ctx, one).await;
        assert!(
            told.contains(&format!("is in finding #{seats} now")),
            "{told}"
        );
        assert_eq!(list_findings(&ctx).len(), 2);
    }

    #[tokio::test]
    async fn findings_that_are_clearly_two_do_not_become_one() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        for title in ["GET /a: SQLi", "GET /b: SQLi", "GET /a: XSS"] {
            session_adds(
                &ctx,
                (title, "", "http://127.0.0.1:8099/"),
                "low",
                "candidate",
            )
            .await;
        }
        let id = |title: &str| {
            let rows = list_findings(&ctx);
            let row = rows.iter().find(|f| f.text("title") == title).unwrap();
            row.text("id").to_owned()
        };
        for (one, other) in [
            ("GET /a: SQLi", "GET /b: SQLi"),
            ("GET /a: XSS", "GET /a: SQLi"),
        ] {
            let args = json!({ "id": id(one), "sameAs": id(other) });
            let (_, told) = call(&FindingUpdate, &ctx, args).await;
            assert!(told.starts_with("not joined:"), "{told}");
        }
        let one = id("GET /a: SQLi");
        for (args, expected) in [
            (
                json!({ "id": "none", "sameAs": one }),
                "unknown finding: none",
            ),
            (
                json!({ "id": one, "sameAs": "none" }),
                "unknown finding: none",
            ),
            (
                json!({ "id": one, "sameAs": one }),
                "a finding is always the same as itself",
            ),
        ] {
            let told = call(&FindingUpdate, &ctx, args).await;
            assert_eq!(told, (true, expected.to_owned()));
        }
        assert_eq!(list_findings(&ctx).len(), 3);
    }

    #[tokio::test]
    async fn a_finding_joins_none_that_is_clear_when_several_fit_or_the_site_is_another() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        const SEARCH: &str = "http://127.0.0.1:8099/search";
        for (title, url, rows) in [
            ("GET /search?q=: reflected XSS", SEARCH, 1),
            ("GET /search?lang=: reflected XSS", SEARCH, 2),
            // It names no parameter and could be about either.
            ("GET /search: reflected XSS", SEARCH, 3),
            ("GET /search?q=: XSS runs in the page", SEARCH, 3),
            (
                "GET /search?q=: reflected XSS",
                "http://127.0.0.1:9000/search",
                4,
            ),
        ] {
            session_adds(&ctx, (title, "xss", url), "medium", "candidate").await;
            assert_eq!(list_findings(&ctx).len(), rows, "{title} {url}");
        }
    }

    #[tokio::test]
    async fn a_parameter_that_a_later_text_names_keeps_the_next_one_apart() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        const SEARCH: &str = "http://127.0.0.1:8099/search";
        for (title, status, rows) in [
            ("GET /search: reflected XSS", "candidate", 1),
            ("GET /search?q=: reflected XSS", "candidate", 1),
            // Its title leads and names none, and the row still knows its parameter.
            ("GET /search: XSS runs in the page", "validated", 1),
            ("GET /search?lang=: reflected XSS", "candidate", 2),
        ] {
            session_adds(&ctx, (title, "xss", SEARCH), "medium", status).await;
            assert_eq!(list_findings(&ctx).len(), rows, "{title}");
        }
    }

    #[tokio::test]
    async fn a_finding_never_joins_an_accepted_risk_or_one_the_report_leaves_out() {
        for old in [
            json!({ "status": "accepted_risk", "tags": ["xss"] }),
            json!({ "status": "candidate", "tags": ["xss", "negative"] }),
        ] {
            let dir = TempDir::new();
            let mut row = json!({
                "id": "old", "title": "GET /search: reflected XSS", "severity": "low",
                "category": "vuln", "body": "b", "url": "http://127.0.0.1:8099/search",
                "evidenceIds": [], "origin": "localhost:8099", "createdAt": 5
            });
            row["status"] = old["status"].clone();
            row["tags"] = old["tags"].clone();
            std::fs::write(dir.path().join(STORE_FILE), json!([row]).to_string()).unwrap();
            let ctx = dir.ctx(None);
            let new = ("GET /search: XSS", "xss", "http://127.0.0.1:8099/search");
            session_adds(&ctx, new, "medium", "candidate").await;
            assert_eq!(list_findings(&ctx).len(), 2, "{old}");
        }
    }

    #[tokio::test]
    async fn a_machine_finding_never_changes_what_somebody_decided_on() {
        let token = || token_hit("/me", USER_A, "jwt_exp_missing");
        let search = || hit("xss", "GET /search", "medium", false);
        let store = |dir: &TempDir, row: &Finding| {
            let text = serde_json::to_string(&[row]).unwrap();
            std::fs::write(dir.path().join(STORE_FILE), text).unwrap();
        };
        for (first, status) in [
            (token(), "accepted_risk"),
            (search(), "accepted_risk"),
            (search(), "false_positive"),
        ] {
            let dir = TempDir::new();
            persist_machine_findings(&dir.ctx(None), vec![first.clone()]);
            let mut row = list_findings(&dir.ctx(None)).remove(0);
            row.0.insert("status".into(), json!(status));
            store(&dir, &row);

            // The same check with the same claim is answered already.
            let ctx = dir.ctx(None);
            assert_eq!(persist_machine_findings(&ctx, vec![first.clone()]), 0);
            // One that claims more is a finding of its own, once.
            let mut more = first.clone();
            (more.severity, more.confirmed) = ("critical".to_owned(), true);
            assert_eq!(persist_machine_findings(&ctx, vec![more.clone()]), 1);
            assert_eq!(persist_machine_findings(&ctx, vec![more]), 0);

            let mut all = list_findings(&ctx);
            all.retain(|f| f.text("id") == row.text("id"));
            all[0].0.shift_remove("seenAt");
            assert_eq!(all, [row], "{status}");
        }

        // The decision of a session about the token, without a machine check behind it.
        let dir = TempDir::new();
        let row = Finding(
            json!({
                "id": "old", "title": "The entry token never ends", "severity": "low",
                "category": "vuln", "body": "one day only", "tags": ["jwt"], "evidenceIds": [],
                "status": "accepted_risk", "origin": "localhost:8099", "createdAt": 5
            })
            .as_object()
            .unwrap()
            .clone(),
        );
        store(&dir, &row);
        let ctx = dir.ctx(None);
        assert_eq!(persist_machine_findings(&ctx, vec![token()]), 1);
        assert_eq!(persist_machine_findings(&ctx, vec![token()]), 0);
        assert!(list_findings(&ctx).contains(&row));
    }

    #[tokio::test]
    async fn kinds_that_leave_open_what_they_mean_join_only_the_same_words() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        const GATE: &str = "http://127.0.0.1:8099/gate";
        for (title, status, rows) in [
            ("POST /gate: pass code sent in cleartext", "validated", 1),
            (
                "POST /gate: pass code kept in cleartext and shown in the answer",
                "candidate",
                2,
            ),
            ("POST /gate — pass code sent in cleartext", "candidate", 2),
        ] {
            session_adds(&ctx, (title, "gate", GATE), "medium", status).await;
            assert_eq!(list_findings(&ctx).len(), rows, "{title}");
        }
        // The report lists both too, though one request shows them.
        let mut all = list_findings(&ctx);
        for f in &mut all {
            f.0.insert("requestId".into(), json!("r-1"));
        }
        assert_eq!(merge_reported(reported(&all)).merged.len(), 2);
    }

    #[tokio::test]
    async fn a_finding_without_a_host_joins_the_one_of_its_site_when_there_is_one() {
        let _serial = isolated();
        let add = async |ctx: &ToolContext, host: Option<&str>| {
            let mut args = json!({
                "title": "GET /plants: SQL injection", "category": "vuln",
                "body": if host.is_some() { "an error" } else { "an error of the database" },
                "severity": "medium", "tags": ["sqli"]
            });
            match host {
                Some(host) => args["url"] = json!(format!("https://{host}/plants")),
                None => args["requestId"] = json!("r-1"),
            }
            let (failed, told) = call(&FindingAdd, ctx, args).await;
            assert!(!failed, "{told}");
        };
        let context = |dir: &TempDir| {
            let ctx = dir.ctx(None);
            let patch = rever_core::traffic::RequestPatch {
                request_id: "r-1".to_owned(),
                url: Some("https://www.garden.test/".to_owned()),
                ..Default::default()
            };
            let mut traffic = ctx.traffic.lock().unwrap_or_else(PoisonError::into_inner);
            traffic.upsert(patch, 1);
            drop(traffic);
            ctx
        };
        const WWW: Option<&str> = Some("www.garden.test");
        const API: Option<&str> = Some("api.garden.test");
        for (hosts, stored, in_report) in [
            (&[WWW, None][..], 1, 1),
            (&[None, WWW], 1, 1),
            (&[WWW, API], 2, 2),
            // It takes the host of the one it joined.
            (&[None, WWW, API], 2, 2),
            // It could be about either. The report never loses one of the two for it.
            (&[WWW, API, None], 3, 2),
        ] {
            let dir = TempDir::new();
            let ctx = context(&dir);
            for host in hosts {
                add(&ctx, *host).await;
            }
            let mut all = list_findings(&ctx);
            assert_eq!(all.len(), stored, "{hosts:?}");
            for _ in 0..2 {
                let listed = merge_reported(reported(&all)).merged.len();
                assert_eq!(listed, in_report, "{hosts:?}");
                all.reverse();
            }
        }
    }

    // The session said low and the check, which completed the handshake, said high.
    #[tokio::test]
    async fn the_proven_side_decides_the_severity_when_two_findings_join() {
        const WS: &str = "http://127.0.0.1:8099/ws";
        let guess = (
            "GET /ws: WebSocket handshake accepts any Origin",
            "websocket",
            WS,
        );
        let proven = || {
            let mut proven = hit("websocket", "GET /ws", "high", true);
            proven.body = r#"Evidence: { "probe": { "completed": true } }"#.to_owned();
            proven
        };
        for machine_first in [true, false] {
            let dir = TempDir::new();
            let ctx = dir.ctx(None);
            if machine_first {
                persist_machine_findings(&ctx, vec![proven()]);
            }
            session_adds(&ctx, guess, "low", "candidate").await;
            if !machine_first {
                persist_machine_findings(&ctx, vec![proven()]);
            }
            let all = list_findings(&ctx);
            let [row] = all.as_slice() else {
                panic!("{all:?}");
            };
            assert_eq!(
                (row.text("status"), row.text("severity")),
                ("confirmed", "high")
            );
        }
        // And a high guess does not lift what was proven to be low.
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        session_adds(&ctx, guess, "low", "validated").await;
        session_adds(&ctx, guess, "critical", "candidate").await;
        let all = list_findings(&ctx);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].text("severity"), "low");
    }

    #[tokio::test]
    async fn what_is_not_proven_is_medium_at_most_and_says_what_is_missing() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let claim = (
            "POST /rent: price tampering",
            "price",
            "http://127.0.0.1:8099/rent",
        );
        let told = session_adds(&ctx, claim, "critical", "candidate").await;
        let reply = parsed(&told);
        assert_eq!(reply["severity"], "medium");
        let warning = reply["warning"].as_str().unwrap();
        assert!(
            warning.contains("critical") && warning.contains("validated"),
            "{warning}"
        );
        persist_machine_findings(&ctx, vec![hit("ssti", "POST /render", "critical", false)]);
        persist_machine_findings(&ctx, vec![hit("sqli", "GET /search", "critical", true)]);
        let stored = |title: &str| {
            let all = list_findings(&ctx);
            let row = all
                .iter()
                .find(|f| f.text("title").contains(title))
                .unwrap();
            let claimed = row.text("claimedSeverity").to_owned();
            (row.text("severity").to_owned(), claimed)
        };
        let capped = ("medium".to_owned(), "critical".to_owned());
        assert_eq!(stored("price"), capped);
        assert_eq!(stored("ssti"), capped);
        // What the machine has proven keeps its own.
        assert_eq!(stored("sqli"), ("critical".to_owned(), String::new()));
        let report = export_findings(&ctx, Some("http://127.0.0.1:8099/"), None, false).unwrap();
        assert_eq!(
            report
                .matches("**Not proven:** recorded as critical")
                .count(),
            2
        );
        assert_eq!(report.matches("🔴 critical").count(), 1, "{report}");

        // The proof joins the claim, and its severity counts.
        session_adds(&ctx, claim, "critical", "validated").await;
        assert_eq!(stored("price"), ("critical".to_owned(), String::new()));
        let report = export_findings(&ctx, Some("http://127.0.0.1:8099/"), None, false).unwrap();
        assert_eq!(
            report
                .matches("**Not proven:** recorded as critical")
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn an_unproven_critical_of_an_old_store_is_medium_in_the_report() {
        let dir = TempDir::new();
        let old = json!([{
            "id": "old", "title": "Forged token", "severity": "critical", "category": "vuln",
            "body": "b", "url": RESET, "evidenceIds": ["r-1"], "status": "candidate",
            "tags": [], "origin": "localhost:8099", "createdAt": 5
        }]);
        std::fs::write(dir.path().join(STORE_FILE), old.to_string()).unwrap();
        let ctx = dir.ctx(None);
        let found = scan_findings(&ctx, "http://127.0.0.1:8099/", 0);
        assert_eq!(found[0].text("severity"), "medium");
        for report in [
            export_scan_findings(&ctx, "http://127.0.0.1:8099/", found),
            export_findings(&ctx, Some("http://127.0.0.1:8099/"), None, false).unwrap(),
        ] {
            assert!(
                report.contains("**Not proven:** recorded as critical"),
                "{report}"
            );
            assert!(!report.contains("🔴 critical"), "{report}");
        }
        // The store itself is as it was.
        assert_eq!(disk(&dir), old.to_string());
    }

    #[tokio::test]
    async fn a_check_that_fires_at_a_second_endpoint_is_a_second_finding() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let first = || hit("xss", "GET /search", "medium", false);
        let second = || hit("xss", "GET /comments", "medium", false);
        assert_eq!(persist_machine_findings(&ctx, vec![first(), second()]), 2);
        assert_eq!(
            persist_machine_findings(&dir.ctx(None), vec![second(), first()]),
            0
        );
        assert_eq!(list_findings(&dir.ctx(None)).len(), 2);
        // What was only a candidate is proven later: the row says so.
        let proven = hit("xss", "GET /search", "high", true);
        assert_eq!(persist_machine_findings(&ctx, vec![proven]), 0);
        let all = list_findings(&ctx);
        let row = all
            .iter()
            .find(|f| f.text("title").contains("/search"))
            .unwrap();
        assert_eq!(
            (row.text("status"), row.text("severity")),
            ("confirmed", "high")
        );
    }

    #[tokio::test]
    async fn a_machine_row_from_before_the_endpoint_field_is_found_by_its_title() {
        let dir = TempDir::new();
        let row = |id: &str, title: &str| {
            json!({
                "id": id, "title": title, "severity": "high", "category": "vuln", "body": "b",
                "url": "http://127.0.0.1:8099/hives/7", "evidenceIds": [],
                "status": "confirmed", "machineCheck": "xss", "tags": ["machine-probe", "xss"],
                "origin": "localhost:8099", "createdAt": 5
            })
        };
        let old = json!([row("old", "Machine probe confirmed: xss (GET /hives/7)")]);
        std::fs::write(dir.path().join(STORE_FILE), old.to_string()).unwrap();
        let ctx = dir.ctx(None);
        let mut again = hit("xss", "GET /hives/8", "high", true);
        again.endpoint = Some("GET /hives/:id".to_owned());
        assert_eq!(persist_machine_findings(&ctx, vec![again]), 0);
        let elsewhere = hit("xss", "GET /search", "high", true);
        assert_eq!(persist_machine_findings(&ctx, vec![elsewhere]), 1);
    }

    /// [`hit`] of the sqli check for one parameter of `endpoint`.
    fn hit_in(param: &str, endpoint: &str) -> MachineFinding {
        MachineFinding {
            title: format!("Machine probe fired: sqli in {param} ({endpoint})"),
            param: Some(param.to_owned()),
            ..hit("sqli", endpoint, "critical", false)
        }
    }

    /// The parameter of each stored finding.
    fn params(ctx: &ToolContext) -> Vec<String> {
        let mut params: Vec<String> = list_findings(ctx)
            .iter()
            .map(|f| f.text("param").to_owned())
            .collect();
        params.sort();
        params
    }

    #[tokio::test]
    async fn two_parameters_of_one_address_are_two_findings() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        // The query and the JSON body of one request can have a field of the same name.
        let hits = || ["name", "sort", "/name"].map(|param| hit_in(param, "POST /search"));
        assert_eq!(persist_machine_findings(&ctx, hits().to_vec()), 3);
        assert_eq!(persist_machine_findings(&dir.ctx(None), hits().to_vec()), 0);
        assert_eq!(params(&dir.ctx(None)), ["/name", "name", "sort"]);
        let report = export_findings(&ctx, Some("http://127.0.0.1:8099/"), None, false).unwrap();
        assert!(report.contains("**0 confirmed · 3 to verify"), "{report}");
        for param in ["name", "sort", "/name"] {
            let title = format!("### Machine probe fired: sqli in {param} (POST /search)");
            assert_eq!(report.matches(&title).count(), 1, "{report}");
        }
    }

    #[tokio::test]
    async fn the_same_parameter_updates_its_finding() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let hits = ["q", "sort"].map(|param| hit_in(param, "GET /search"));
        persist_machine_findings(&ctx, hits.to_vec());
        // What was only fired is proven later, in one of the two.
        let proven = MachineFinding {
            confirmed: true,
            ..hit_in("sort", "GET /search")
        };
        assert_eq!(persist_machine_findings(&ctx, vec![proven]), 0);
        let standing = list_findings(&ctx).into_iter().map(|f| {
            let of = |key: &str| f.text(key).to_owned();
            (of("param"), of("status"))
        });
        let mut standing: Vec<(String, String)> = standing.collect();
        standing.sort();
        let expected = [("q", "candidate"), ("sort", "confirmed")];
        assert_eq!(
            standing,
            expected.map(|(param, status)| (param.to_owned(), status.to_owned()))
        );
    }

    #[tokio::test]
    async fn an_old_row_without_a_parameter_takes_only_a_hit_without_one() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        persist_machine_findings(&ctx, vec![hit("sqli", "GET /search", "critical", false)]);
        let again = hit("sqli", "GET /search", "critical", false);
        assert_eq!(persist_machine_findings(&ctx, vec![again]), 0);
        let named = || vec![hit_in("q", "GET /search")];
        assert_eq!(persist_machine_findings(&ctx, named()), 1);
        assert_eq!(persist_machine_findings(&ctx, named()), 0);
        assert_eq!(params(&ctx), ["", "q"]);
    }

    #[tokio::test]
    async fn an_accepted_risk_in_one_parameter_hides_no_hit_in_another() {
        let dir = TempDir::new();
        persist_machine_findings(&dir.ctx(None), vec![hit_in("q", "GET /search")]);
        let mut row = list_findings(&dir.ctx(None)).remove(0);
        row.0.insert("status".into(), json!("accepted_risk"));
        let text = serde_json::to_string(&[row]).unwrap();
        std::fs::write(dir.path().join(STORE_FILE), text).unwrap();
        let ctx = dir.ctx(None);
        for (param, added) in [("q", 0), ("sort", 1), ("sort", 0)] {
            let hits = vec![hit_in(param, "GET /search")];
            assert_eq!(persist_machine_findings(&ctx, hits), added, "{param}");
        }
    }

    fn kept(url: &str) -> KeptRequest {
        KeptRequest {
            tool: "sqli_probe".to_owned(),
            param: Some("q".to_owned()),
            method: "GET".to_owned(),
            url: url.to_owned(),
            status: Some(200),
            ..KeptRequest::default()
        }
    }

    /// [`hit_in`] with the request that found it.
    fn hit_with(request: KeptRequest) -> MachineFinding {
        MachineFinding {
            request: Some(request),
            ..hit_in("q", "GET /search")
        }
    }

    const KEPT_URL: &str = "http://127.0.0.1:8099/search?q=tea&lot=KEPT-LOT";

    #[tokio::test]
    async fn the_kept_request_is_in_no_report_and_in_no_answer_of_a_tool() {
        let dir = TempDir::new();
        let ctx = dir.ctx(Some("http://127.0.0.1:8099/"));
        persist_machine_findings(&ctx, vec![hit_with(kept(KEPT_URL))]);
        assert!(disk(&dir).contains("KEPT-LOT"));
        let row = list_findings(&dir.ctx(None)).remove(0);
        assert_eq!(row.kept_request(), Some(kept(KEPT_URL)));

        let site = "http://127.0.0.1:8099/";
        let texts = [
            export_findings(&ctx, Some(site), None, false).unwrap(),
            export_scan_findings(&ctx, site, scan_findings(&ctx, site, 0)),
            call(&FindingList, &ctx, json!({})).await.1,
            call(&FindingExport, &ctx, json!({})).await.1,
        ];
        for text in texts {
            assert!(text.contains("sqli in q"), "{text}");
            assert!(
                !text.contains("KEPT-LOT") && !text.contains("sqli_probe"),
                "{text}"
            );
        }
    }

    #[tokio::test]
    async fn a_findings_file_of_0_3_8_loads_and_saves_without_loss() {
        let dir = TempDir::new();
        let old = json!([{
            "id": "f1",
            "title": "Machine probe confirmed: sqli in q (GET /search)",
            "severity": "critical",
            "category": "vuln",
            "body": "Target: GET http://127.0.0.1:8099/search?q=1",
            "url": "http://127.0.0.1:8099/search?q=1",
            "origin": "localhost:8099",
            "evidenceIds": ["r-1"],
            "status": "confirmed",
            "machineCheck": "sqli",
            "machineEndpoint": "GET /search",
            "param": "q",
            "tags": ["machine-probe", "sqli"],
            "createdAt": 1,
            "seenAt": 2,
            "somethingNewer": { "kept": true }
        }]);
        std::fs::write(dir.path().join(STORE_FILE), old.to_string()).unwrap();
        let ctx = dir.ctx(None);
        let listed = listed(&ctx, "127.0.0.1:8099", &[]);
        assert_eq!(
            (listed.len(), listed[0].check.as_str(), &listed[0].request),
            (1, "sqli", &None)
        );
        // Another finding makes it write the file.
        persist_machine_findings(&ctx, vec![hit("xss", "GET /b", "high", true)]);
        let saved: Vec<Value> = serde_json::from_str(&disk(&dir)).unwrap();
        assert_eq!(saved[0], old[0]);
        assert_eq!(saved.len(), 2);
    }

    #[tokio::test]
    async fn checking_again_changes_nothing_but_its_result() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        persist_machine_findings(&ctx, vec![hit_with(kept(KEPT_URL))]);
        let before = list_findings(&ctx).remove(0);
        let id = before.text("id").to_owned();
        let site = Some("http://127.0.0.1:8099/");
        let report_before = export_findings(&ctx, site, None, false).unwrap();
        let checked = |result| Checked {
            result,
            at: 1_798_000_000_000,
        };
        for result in [CheckResult::NotFound, CheckResult::Down] {
            save_check(&ctx, &id, checked(result));
            let mut row = list_findings(&dir.ctx(None)).remove(0);
            assert_eq!(row.checked_again(), Some(checked(result)));
            row.0.shift_remove("checkedAgain");
            assert_eq!(row, before);
        }
        save_check(&ctx, "another", checked(CheckResult::StillThere));

        save_check(&ctx, &id, checked(CheckResult::NotFound));
        let report = export_findings(&ctx, site, None, false).unwrap();
        let line = "\n\n**Machine check run again:** not found this time (2026-12-23 04:26 UTC)";
        assert_eq!(report.matches(line).count(), 1, "{report}");
        // It counts as before, and nothing says that it is fixed.
        assert_eq!(report.replace(line, ""), report_before);

        // A scan that finds it after that is the newer word.
        persist_machine_findings(&ctx, vec![hit_with(kept(KEPT_URL))]);
        assert_eq!(list_findings(&ctx)[0].checked_again(), None);
    }

    /// CORS is one weakness of the whole host in the report, and two rows in the list.
    #[tokio::test]
    async fn the_report_says_not_found_only_when_no_address_of_the_host_has_it() {
        use CheckResult::{NotFound, SameSign};
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let sign = |endpoint| {
            let mut found = hit("cors", endpoint, "medium", false);
            // The text of a machine check names the address.
            found.body = format!("{}.\nTarget: GET {}", found.body, found.url);
            found
        };
        persist_machine_findings(&ctx, vec![sign("GET /api/a"), sign("GET /api/b")]);
        let rows = listed(&ctx, "127.0.0.1:8099", &[]);
        let [one, other] = [rows[0].id.as_str(), rows[1].id.as_str()];
        let says = |results: &[(&str, CheckResult)]| {
            for &(id, result) in results {
                save_check(&ctx, id, Checked { result, at: 1 });
            }
            let site = Some("http://127.0.0.1:8099/");
            let report = export_findings(&ctx, site, None, false).unwrap();
            assert!(report.contains("## Needs verification (1)"), "{report}");
            let line = report.lines().find(|line| line.contains("run again:"));
            line.unwrap_or_default().to_owned()
        };
        // Nobody has looked at the other one yet.
        assert_eq!(says(&[(one, NotFound)]), "");
        // Whichever of the two leads.
        for results in [
            [(one, NotFound), (other, SameSign)],
            [(one, SameSign), (other, NotFound)],
        ] {
            let line = says(&results);
            assert!(line.contains("the same sign is still there"), "{line}");
        }
        let line = says(&[(one, NotFound), (other, NotFound)]);
        assert!(line.contains("not found this time"), "{line}");
    }

    #[tokio::test]
    async fn an_endpoint_of_another_site_with_the_same_path_is_saved() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let add = async |url: &str| {
            let entry = json!({
                "title": "GET /api/users", "body": "Lists the users", "category": "endpoint", "url": url
            });
            call(&FindingAdd, &ctx, entry).await.1
        };
        for url in ["https://a.test/api/users", "https://b.test/api/users"] {
            let told = add(url).await;
            assert!(!told.starts_with("not saved"), "{told}");
            // The same one again.
            let told = add(url).await;
            assert!(told.starts_with("not saved: an endpoint finding"), "{told}");
        }
        assert_eq!(list_findings(&ctx).len(), 2);
        let all = export_findings(&ctx, None, None, true).unwrap();
        assert!(all.contains("## Attack surface & recon (2)"), "{all}");
    }

    #[tokio::test]
    async fn the_version_of_the_store_moves_with_a_change_and_not_with_a_look() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let mut last = store_version(&ctx);
        let mut moved = || {
            let before = std::mem::replace(&mut last, store_version(&ctx));
            last != before
        };
        persist_machine_findings(&ctx, vec![hit_with(kept(KEPT_URL))]);
        assert!(moved());
        let id = listed(&ctx, "127.0.0.1:8099", &[]).remove(0).id;
        list_findings(&ctx);
        assert!(!moved());
        let checked = Checked {
            result: CheckResult::NotFound,
            at: 1,
        };
        save_check(&ctx, "another", checked);
        assert!(!moved());
        save_check(&ctx, &id, checked);
        assert!(moved());
        // A tool of a session.
        let model = ("GET /a: reflected XSS", "xss", "http://127.0.0.1:8099/a");
        session_adds(&ctx, model, "medium", "candidate").await;
        assert!(moved());
        clear_findings_for_site(&ctx, KEPT_URL);
        assert!(moved());
    }

    #[tokio::test]
    async fn a_finding_takes_the_first_request_that_can_be_checked() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let not_kept = KeptRequest::not_kept("sqli_probe", NeedsScan::Private);
        let request = || list_findings(&ctx).remove(0).kept_request();
        persist_machine_findings(&ctx, vec![hit_in("q", "GET /search")]);
        assert_eq!(request(), None);
        persist_machine_findings(&ctx, vec![hit_with(not_kept.clone())]);
        assert_eq!(request(), Some(not_kept.clone()));
        persist_machine_findings(&ctx, vec![hit_with(kept(KEPT_URL))]);
        assert_eq!(request(), Some(kept(KEPT_URL)));
        // One that can be checked stays.
        for next in [not_kept, kept("http://127.0.0.1:8099/search?q=2")] {
            persist_machine_findings(&ctx, vec![hit_with(next)]);
            assert_eq!(request(), Some(kept(KEPT_URL)));
        }
        assert_eq!(list_findings(&ctx).len(), 1);
    }

    #[tokio::test]
    async fn the_tab_lists_the_findings_of_its_target_and_of_its_scan() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let search = "http://127.0.0.1:8099/search";
        let model = ("GET /search?lang=: reflected XSS", "xss", search);
        session_adds(&ctx, model, "medium", "candidate").await;
        persist_machine_findings(&ctx, vec![hit_with(kept(KEPT_URL))]);
        persist_machine_findings(&ctx, vec![hit("cors", "GET /me", "medium", true)]);
        let mut api = hit("ssrf", "GET /fetch", "high", true);
        api.url = "http://127.0.0.1:9000/fetch".to_owned();
        persist_machine_findings(&ctx, vec![api]);
        let titles = |target: &str, shown: &[String]| -> Vec<String> {
            let rows = listed(&ctx, target, shown);
            rows.into_iter().map(|row| row.title).collect()
        };
        // The proven one first, whatever the severity of the others is.
        let own = titles("localhost:8099", &[]);
        assert_eq!(own.len(), 3, "{own:?}");
        assert!(
            own[0].contains("cors") && own[1].contains("sqli"),
            "{own:?}"
        );
        assert!(own[2].contains("reflected XSS"), "{own:?}");
        let rows = listed(&ctx, "localhost:8099", &[]);
        let checks: Vec<&str> = rows.iter().map(|row| row.check.as_str()).collect();
        assert_eq!(checks, ["cors", "sqli", ""]);

        let of_api = listed(&ctx, "localhost:9000", &[]);
        assert_eq!(of_api.len(), 1);
        assert_eq!(titles("localhost:8099", &[of_api[0].id.clone()]).len(), 4);
        assert_eq!(titles("", &[]).len(), 0);
        assert_eq!(titles("https://shop.example.com/", &[]).len(), 0);
    }

    // A session that repeats what a check found names the parameter in its own way.
    #[tokio::test]
    async fn a_session_and_a_check_about_one_parameter_are_one_finding() {
        for (title, param, one) in [
            ("GET /search: SQL injection", "q", true),
            ("GET /search?q=1&page=2: SQL injection", "q", true),
            ("GET /search: SQL injection in name", "/user/name", true),
            ("GET /search `user.name` field: SQLi", "/user/name", true),
            ("GET /search: SQL injection in name", "/names/0/name", true),
            // The name of a field is no second weakness.
            ("GET /search: SQL injection", "csrf_token", true),
            ("GET /search?sort=: SQL injection", "q", false),
            ("GET /search: SQL injection in name", "/user/city", false),
            ("GET /search: SQL injection in name", "filter[name]", false),
        ] {
            for machine_first in [true, false] {
                let dir = TempDir::new();
                let ctx = dir.ctx(None);
                let machine = || vec![hit_in(param, "GET /search")];
                if machine_first {
                    persist_machine_findings(&ctx, machine());
                }
                let session = (title, "sqli", "http://127.0.0.1:8099/search");
                session_adds(&ctx, session, "high", "validated").await;
                persist_machine_findings(&ctx, machine());
                let rows = if one { 1 } else { 2 };
                assert_eq!(list_findings(&ctx).len(), rows, "{title} / {param}");
                assert!(params(&ctx).contains(&param.to_owned()), "{title}");
                // Another parameter is another finding, whoever wrote the first one.
                let other = hit_in("other", "GET /search");
                assert_eq!(persist_machine_findings(&ctx, vec![other]), 1, "{title}");
                assert_eq!(persist_machine_findings(&ctx, machine()), 0, "{title}");
            }
        }
    }

    // Both rows fit it, so it stays alone. The report made it one with either of them, kept
    // one text and called the parameter of that one proven.
    #[tokio::test]
    async fn the_report_keeps_a_proof_that_does_not_say_which_of_two_parameters_it_is_about() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let body = |param: &str| "machine text ".repeat(if param == "q" { 60 } else { 1 });
        let hits = ["q", "sort"].map(|param| MachineFinding {
            body: format!(
                "Target: GET http://127.0.0.1:8099/search?q=1&sort=2\n{}",
                body(param)
            ),
            ..hit_in(param, "GET /search")
        });
        persist_machine_findings(&ctx, hits.to_vec());
        let proof = json!({
            "title": "GET /search: SQL injection", "category": "vuln", "severity": "critical",
            "body": "http://127.0.0.1:8099/search?sort=2 reads the users table", "tags": ["sqli"],
            "status": "validated", "evidenceIds": ["r-1", "r-2"],
            "url": "http://127.0.0.1:8099/search"
        });
        assert!(!call(&FindingAdd, &ctx, proof).await.0);
        let report = export_findings(&ctx, Some("http://127.0.0.1:8099/"), None, false).unwrap();
        assert!(report.contains("**1 confirmed · 2 to verify"), "{report}");
        for part in ["reads the users table", "sqli in q (", "sqli in sort ("] {
            assert!(report.contains(part), "{part}: {report}");
        }
        let (confirmed, _) = report.split_once("## Needs verification").unwrap();
        assert!(!confirmed.contains("Machine probe"), "{report}");
    }

    // `cors` and `csp` also name what is wrong with a whole host, and the report keeps one
    // finding of that per host.
    #[tokio::test]
    async fn a_parameter_that_is_named_like_a_weakness_loses_no_finding() {
        for param in ["cors", "csp", "max_frames", "csrf_token"] {
            let dir = TempDir::new();
            let ctx = dir.ctx(None);
            let mut hits = vec![hit("cors", "GET /profile", "high", true)];
            hits[0].body = "Target: GET http://127.0.0.1:8099/profile".to_owned();
            for endpoint in ["GET /render", "GET /preview"] {
                let path = endpoint.trim_start_matches("GET ");
                hits.push(MachineFinding {
                    title: format!("Machine probe fired: xss in {param} ({endpoint})"),
                    body: format!("Target: GET http://127.0.0.1:8099{path}?{param}=1"),
                    param: Some(param.to_owned()),
                    ..hit("xss", endpoint, "medium", false)
                });
            }
            assert_eq!(persist_machine_findings(&ctx, hits), 3);
            let site = Some("http://127.0.0.1:8099/");
            let report = export_findings(&ctx, site, None, false).unwrap();
            assert!(report.contains("**1 confirmed · 2 to verify"), "{report}");
        }
    }

    // A session can file what a check found under another category.
    #[tokio::test]
    async fn a_check_finds_its_row_after_a_session_led_it() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let machine = || vec![hit_in("q", "GET /login")];
        persist_machine_findings(&ctx, machine());
        let args = json!({
            "title": "GET /login?q=: SQL injection", "body": "seen", "category": "auth",
            "severity": "critical", "status": "validated", "tags": ["sqli"],
            "evidenceIds": ["r-1", "r-2"], "url": "http://127.0.0.1:8099/login"
        });
        assert!(!call(&FindingAdd, &ctx, args).await.0);
        assert_eq!(persist_machine_findings(&ctx, machine()), 0);
        assert_eq!(list_findings(&ctx).len(), 1);
    }

    #[tokio::test]
    async fn the_report_says_once_how_to_repair_a_known_kind() {
        let row = |title: &str, check: Option<&str>, tags: &[&str]| {
            let mut row = json!({
                "id": title, "title": title, "severity": "medium", "category": "vuln",
                "body": "b", "evidenceIds": [], "status": "candidate", "tags": tags,
                "origin": "localhost:8099", "createdAt": 5
            });
            if let Some(check) = check {
                row["machineCheck"] = json!(check);
            }
            row
        };
        let of_kind = |kind: &str, mut row: Value| {
            row["kind"] = json!(kind);
            row
        };
        let fix = |id: &str| format!("\nb\n\n**Fix:** {}\n", fix_hint(id).unwrap());
        for (row, expected) in [
            // The check knows better than the tags.
            (row("a", Some("sqli"), &["xss", "sqli"]), fix("sqli")),
            (row("a", None, &["rce", "ssti", "xss"]), fix("ssti")),
            (row("a", None, &["Open-Redirect"]), fix("open_redirect")),
            (row("a", Some("ui-shot"), &["cors"]), fix("cors")),
            // The title says it, whatever comes first in the tags or is missing there.
            (
                row(
                    "GET /a: SQL injection without a session",
                    None,
                    &["broken-auth", "sqli"],
                ),
                fix("sqli"),
            ),
            (row("GET /a: SSRF", None, &["impact"]), fix("ssrf")),
            (row("POST /a: stored XSS", None, &[]), fix("xss")),
            (row("a", None, &["impact"]), "\nb\n".to_owned()),
            // A kind without a text gets none, and not the one of another weakness.
            (
                row(
                    "POST /login: no rate limit on password attempts",
                    None,
                    &["broken-auth", "rate-limit"],
                ),
                "\nb\n".to_owned(),
            ),
            (
                row(
                    "POST /login: no rate limit and user enumeration",
                    None,
                    &["broken-auth"],
                ),
                "\nb\n".to_owned(),
            ),
            (
                row("GET /orders/7: IDOR", None, &["jwt", "idor"]),
                fix("idor"),
            ),
            // The check found another weakness than the one that leads.
            (
                row(
                    "PATCH /orders/{id}: IDOR",
                    Some("broken_auth"),
                    &["machine-probe", "broken_auth", "idor"],
                ),
                fix("idor"),
            ),
            (
                row(
                    "GET /orders/{id}: broken auth",
                    Some("idor"),
                    &["machine-probe", "idor", "broken-auth"],
                ),
                fix("broken_auth"),
            ),
            (
                row(
                    "Machine probe confirmed: broken_auth (PATCH /orders/7)",
                    Some("broken_auth"),
                    &["idor", "machine-probe", "broken_auth"],
                ),
                fix("broken_auth"),
            ),
            // Only the check has seen another spelling of a refused address.
            (
                row("GET /a", Some("access_control"), &["access_control"]),
                fix("access_control"),
            ),
            (
                row(
                    "DELETE /users/{id}: a user can delete others",
                    None,
                    &["access-control"],
                ),
                fix("missing_right"),
            ),
            // A session has a wider word for what these checks look for.
            (
                row(
                    "GET /orders/{id}: broken access control",
                    Some("idor"),
                    &["machine-probe", "idor", "access-control"],
                ),
                fix("idor"),
            ),
            (
                row(
                    "GET /me: missing access control",
                    Some("broken_auth"),
                    &["machine-probe", "broken_auth"],
                ),
                fix("broken_auth"),
            ),
            (
                row(
                    "GET /authorize: CSRF without a state",
                    Some("oauth"),
                    &["machine-probe", "oauth", "csrf"],
                ),
                fix("oauth"),
            ),
            (
                row(
                    "GET /authorize: open redirect",
                    Some("oauth"),
                    &["machine-probe", "oauth"],
                ),
                fix("oauth"),
            ),
            (
                row(
                    "GET /authorize: any redirect_uri is taken",
                    Some("open_redirect"),
                    &["machine-probe", "open_redirect"],
                ),
                fix("open_redirect"),
            ),
            // No kind is named after a token, so a session picks the nearest one.
            (
                of_kind(
                    "broken_auth",
                    row(
                        "GET /me: JWT without expiry",
                        Some("jwt"),
                        &["machine-probe", "jwt"],
                    ),
                ),
                fix("jwt"),
            ),
            (
                of_kind(
                    "broken_auth",
                    row("GET /me: JWT without expiry", None, &["jwt"]),
                ),
                fix("jwt"),
            ),
            // An effect in the title says less than a cause in the tags, when that one has a text.
            (
                row("POST /login?email=: auth bypass", None, &["sqli"]),
                fix("sqli"),
            ),
            (
                row(
                    "PATCH /orders/{id}: IDOR",
                    None,
                    &["mass-assignment", "idor"],
                ),
                fix("idor"),
            ),
            // These two have a text under another name.
            (row("a", None, &["smuggling"]), fix("http_smuggling")),
            (row("a", None, &["cswsh"]), fix("websocket")),
        ] {
            let dir = TempDir::new();
            std::fs::write(dir.path().join(STORE_FILE), json!([row]).to_string()).unwrap();
            let site = Some("http://127.0.0.1:8099/");
            let report = export_findings(&dir.ctx(None), site, None, false).unwrap();
            assert!(report.contains(&expected), "{report}");
            let fixes = usize::from(expected.contains("Fix"));
            assert_eq!(report.matches("**Fix:**").count(), fixes, "{report}");
        }
    }

    /// Nobody checks who asks is one finding, and what has to be repaired is what leads it.
    #[tokio::test]
    async fn a_joined_finding_is_repaired_by_what_leads_it() {
        const ORDER: &str = "http://127.0.0.1:8099/api/orders/1043";
        for (check, title, tag, lead) in [
            (
                "broken_auth",
                "PATCH /api/orders/{id}: IDOR",
                "idor",
                "idor",
            ),
            (
                "idor",
                "PATCH /api/orders/{id}: broken auth",
                "broken-auth",
                "broken_auth",
            ),
        ] {
            for (check_first, proven) in
                [(true, false), (false, false), (true, true), (false, true)]
            {
                let dir = TempDir::new();
                let ctx = dir.ctx(None);
                let severity = if proven { "critical" } else { "medium" };
                let hit = || MachineFinding {
                    url: ORDER.to_owned(),
                    ..hit(check, "PATCH /api/orders/:id", severity, proven)
                };
                if check_first {
                    persist_machine_findings(&ctx, vec![hit()]);
                }
                session_adds(&ctx, (title, tag, ORDER), "high", "validated").await;
                if !check_first {
                    persist_machine_findings(&ctx, vec![hit()]);
                }
                let all = reported(&list_findings(&ctx));
                let [row] = all.as_slice() else {
                    panic!("{all:?}");
                };
                let expected = if proven { check } else { lead };
                assert_eq!(fix_of(row), fix_hint(expected), "{row:?}");
                assert_eq!(is_of_its_check(row), proven, "{row:?}");
            }
        }
    }

    #[tokio::test]
    async fn a_check_about_the_whole_site_is_stored_once_wherever_it_fires() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let at = |endpoint: &str| MachineFinding {
            endpoint: None,
            ..hit("http_smuggling", endpoint, "critical", true)
        };
        let hits = vec![at("GET /"), at("POST /login")];
        assert_eq!(persist_machine_findings(&ctx, hits), 1);
    }

    // The endpoint has no query, so the row would not say that a second parameter is open.
    #[tokio::test]
    async fn a_check_that_fires_on_another_parameter_adds_a_line_once() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let at = |query: &str| {
            let mut found = hit("xss", "GET /search", "medium", false);
            found.url = format!("{}?{query}", found.url);
            found.body = format!("Target: GET {}", found.url);
            found
        };
        for query in ["q=1", "q=2", "lang=en&q=1", "q=3", "lang=ko", ""] {
            persist_machine_findings(&ctx, vec![at(query)]);
        }
        let all = list_findings(&ctx);
        let [row] = all.as_slice() else {
            panic!("{all:?}");
        };
        assert_eq!(row.text("body").matches("Target: ").count(), 2, "{row:?}");
        assert!(row.text("body").contains("lang=en"), "{row:?}");
    }

    #[tokio::test]
    async fn a_proof_without_a_severity_keeps_the_one_that_was_claimed() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        const RENT: &str = "http://127.0.0.1:8099/rent";
        let claim = ("POST /rent: price tampering", "price", RENT);
        session_adds(&ctx, claim, "high", "candidate").await;
        let id = list_findings(&ctx)[0].text("id").to_owned();
        let proof = json!({
            "title": "POST /rent: 대여 금액 변조", "body": "paid 1", "category": "vuln", "url": RENT,
            "status": "validated", "evidenceIds": [id, "r-7"]
        });
        let (failed, told) = call(&FindingAdd, &ctx, proof).await;
        assert!(!failed && told.contains("now high, validated"), "{told}");
        let all = list_findings(&ctx);
        assert_eq!(all.len(), 1);
        // A finding is no evidence for itself.
        assert_eq!(all[0].list("evidenceIds"), ["r-7"]);
    }

    #[tokio::test]
    async fn a_join_keeps_the_command_and_the_request_of_both() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        for (request, status) in [("r-1", "candidate"), ("r-2", "validated")] {
            let args = json!({
                "title": "GET /search?q=: SQL injection", "body": format!("seen in {request}"),
                "category": "vuln", "severity": "high", "status": status,
                "requestId": request, "evidenceIds": ["static"], "tags": ["sqli"],
                "reproCommand": format!("curl {request}"), "url": "http://127.0.0.1:8099/search"
            });
            assert!(!call(&FindingAdd, &ctx, args).await.0);
        }
        let all = list_findings(&ctx);
        let [row] = all.as_slice() else {
            panic!("{all:?}");
        };
        assert_eq!(row.text("requestId"), "r-2");
        assert_eq!(row.list("evidenceIds"), ["static", "r-1"]);
        assert_eq!(row.text("reproCommand"), "curl r-2");
        assert!(row.text("body").contains("Repro: curl r-1"), "{row:?}");
    }

    // The API of a local front end listens on another port, and a new scan clears only the
    // findings of its target.
    #[tokio::test]
    async fn a_proof_with_the_same_text_keeps_the_first_command() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        for (repro, status) in [
            ("curl /plants?a", "candidate"),
            ("curl /plants?a=1", "validated"),
            ("curl /plants?a=2", "candidate"),
            ("curl /plants?a=2", "candidate"),
        ] {
            let args = json!({
                "title": "GET /plants?a=: SQL injection", "body": "an error of the database",
                "category": "vuln", "severity": "medium", "status": status, "tags": ["sqli"],
                "evidenceIds": ["r-1", "r-2"], "reproCommand": repro,
                "url": "http://127.0.0.1:8099/plants"
            });
            call(&FindingAdd, &ctx, args).await;
        }
        let all = list_findings(&ctx);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].text("reproCommand"), "curl /plants?a=1");
        assert_eq!(
            all[0].text("body"),
            "an error of the database\n\nRepro: curl /plants?a\n\nRepro: curl /plants?a=2"
        );
    }

    #[tokio::test]
    async fn the_note_of_a_guess_says_what_it_was_recorded_as() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        const SEARCH: &str = "http://127.0.0.1:8099/search";
        let guess = ("GET /search: SQL injection reads all", "sqli", SEARCH);
        session_adds(&ctx, guess, "critical", "candidate").await;
        persist_machine_findings(&ctx, vec![hit("sqli", "GET /search", "medium", true)]);
        let all = list_findings(&ctx);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].text("severity"), "medium");
        let note = "Also on this weakness (medium, recorded as critical, candidate): GET /search";
        assert!(all[0].text("body").contains(note), "{:?}", all[0]);
    }

    // The note once hung on new text, so the severity of a shorter report was lost.
    #[tokio::test]
    async fn the_same_text_that_claims_more_than_what_is_proven_leaves_a_note() {
        const PLANTS: &str = "http://127.0.0.1:8099/plants";
        let proof = ("an error of the database", "medium", "validated");
        let claim = ("an error", "critical", "candidate");
        let less = ("an error", "low", "candidate");
        for order in [[proof, claim, claim, less], [claim, proof, claim, less]] {
            let dir = TempDir::new();
            let ctx = dir.ctx(None);
            for (body, severity, status) in order {
                let args = json!({
                    "title": "GET /plants?a=: SQL injection", "body": body, "category": "vuln",
                    "severity": severity, "status": status, "tags": ["sqli"], "url": PLANTS,
                    "evidenceIds": ["r-1", "r-2"]
                });
                let (_, told) = call(&FindingAdd, &ctx, args).await;
                let warned = told.contains("severity lowered from 'critical' to 'medium'");
                assert_eq!(warned, severity == "critical", "{told}");
            }
            let all = list_findings(&ctx);
            let [row] = all.as_slice() else {
                panic!("{all:?}");
            };
            assert_eq!(
                (row.text("severity"), row.text("status")),
                ("medium", "validated")
            );
            assert_eq!(
                row.text("body"),
                "an error of the database\n\nAlso on this weakness (medium, recorded as critical, candidate): its text is above"
            );
        }
    }

    // The warning named the path and the tags, and a vague kind joins only by its title.
    #[tokio::test]
    async fn who_does_what_the_warning_says_gets_one_finding() {
        const GATE: &str = "http://127.0.0.1:8099/gate";
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let claim = ("POST /gate: pass code sent in cleartext", "cleartext", GATE);
        let told = session_adds(&ctx, claim, "high", "candidate").await;
        assert!(told.contains("with the same title and tags"), "{told}");
        let told = session_adds(&ctx, claim, "high", "validated").await;
        assert!(told.contains("now high, validated"), "{told}");
        assert_eq!(list_findings(&ctx).len(), 1);

        // More words can be another weakness.
        let longer = (
            "POST /gate: pass code sent in cleartext to the log",
            "cleartext",
            GATE,
        );
        let unknown = ("POST /gate: the door opens twice", "door", GATE);
        for claim in [longer, unknown] {
            let told = session_adds(&ctx, claim, "high", "candidate").await;
            assert!(!told.starts_with("added to finding"), "{told}");
            // Who removes a finding by this text can hit one that others share.
            assert!(!told.contains("finding_remove"), "{told}");
        }
        // The same words at the same place are the same.
        let told = session_adds(&ctx, unknown, "high", "candidate").await;
        assert!(told.starts_with("added to finding"), "{told}");
        assert_eq!(list_findings(&ctx).len(), 3);
    }

    #[tokio::test]
    async fn a_finding_seen_again_belongs_to_the_scan_that_saw_it() {
        let _serial = isolated();
        set_scope(&["localhost:8080", "localhost:8099"]);
        let dir = TempDir::new();
        let found = || hit("cors", "GET /profile", "medium", false);
        let session = (
            "GET /profile: CORS reflects any origin",
            "cors",
            "http://127.0.0.1:8099/profile",
        );
        persist_machine_findings(&dir.ctx(None), vec![found()]);
        let age = || {
            let mut row = list_findings(&dir.ctx(None)).remove(0);
            row.0.insert("createdAt".into(), json!(5));
            row.0.remove("seenAt");
            let store = serde_json::to_string(&[row]).unwrap();
            std::fs::write(dir.path().join(STORE_FILE), store).unwrap();
        };
        let reported = || scan_findings(&dir.ctx(None), "http://localhost:8080/", 10).len();
        age();
        assert_eq!(reported(), 0);
        assert_eq!(persist_machine_findings(&dir.ctx(None), vec![found()]), 0);
        assert_eq!(reported(), 1);
        age();
        session_adds(&dir.ctx(None), session, "low", "candidate").await;
        assert_eq!(reported(), 1);
        assert_eq!(list_findings(&dir.ctx(None))[0].created_at(), 5.0);
    }

    // They share the request that shows them. The report made one finding of them.
    #[tokio::test]
    async fn the_report_keeps_two_weaknesses_that_one_request_shows() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        const UPLOAD: &str = "http://127.0.0.1:8099/upload";
        for claim in [
            ("POST /upload: CSRF token is missing", "csrf", UPLOAD),
            (
                "POST /upload: PHP file upload is accepted",
                "upload",
                UPLOAD,
            ),
            (
                "GET /photos/7: photos of others (IDOR)",
                "idor",
                "http://127.0.0.1:8099/photos/7",
            ),
        ] {
            session_adds(&ctx, claim, "medium", "validated").await;
        }
        let report = export_findings(&ctx, Some("http://127.0.0.1:8099/"), None, false).unwrap();
        assert!(report.contains("**3 confirmed"), "{report}");
    }

    #[tokio::test]
    async fn same_millisecond_findings_keep_store_order_and_newest_comes_first() {
        let dir = TempDir::new();
        let store = json!([
            { "id": "a", "title": "a", "createdAt": 5 },
            { "id": "b", "title": "b", "createdAt": 9 },
            { "id": "c", "title": "c", "createdAt": 5 },
            { "id": "d", "title": "d" }
        ]);
        std::fs::write(dir.path().join(STORE_FILE), store.to_string()).unwrap();
        let ctx = dir.ctx(None);
        let ids: Vec<String> = list_findings(&ctx)
            .iter()
            .map(|f| f.text("id").to_owned())
            .collect();
        assert_eq!(ids, ["b", "a", "c", "d"]);
    }

    #[tokio::test]
    async fn broken_store_file_reads_as_empty_store_without_panic() {
        for broken in ["{ not json", "{\"id\":\"x\"}", "\"text\"", "", "\u{feff}[]"] {
            let dir = TempDir::new();
            std::fs::write(dir.path().join(STORE_FILE), broken).unwrap();
            let ctx = dir.ctx(None);
            assert_eq!(
                call(&FindingList, &ctx, json!({})).await,
                (false, "[]".to_owned()),
                "{broken:?}"
            );
            // Loading alone never rewrites the file.
            assert_eq!(disk(&dir), broken);
        }
        let dir = TempDir::new();
        std::fs::write(dir.path().join(STORE_FILE), [b'[', 0xff, b']']).unwrap();
        assert!(list_findings(&dir.ctx(None)).is_empty());
    }

    /// Calls a tool and returns whether it failed, and all it said.
    async fn answer(tool: &impl Tool, ctx: &ToolContext, args: Value) -> (bool, String) {
        let result = tool.call(ctx, args).await;
        let said = result.content.iter().map(|Content::Text { text }| &**text);
        (result.is_error, said.collect::<Vec<_>>().join("\n"))
    }

    fn files(dir: &TempDir) -> Vec<String> {
        let entries = std::fs::read_dir(dir.path()).unwrap();
        let names = entries.map(|entry| entry.unwrap().file_name().into_string().unwrap());
        let mut names: Vec<String> = names.collect();
        names.sort();
        names
    }

    #[tokio::test]
    async fn a_removed_finding_leaves_a_record_until_its_site_is_cleared() {
        const SITE: &str = "http://127.0.0.1:8099/";
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let found = ["GET /a", "GET /b"].map(|at| hit("xss", at, "medium", false));
        persist_machine_findings(&ctx, found.to_vec());
        let id = list_findings(&ctx)[0].text("id").to_owned();
        assert!(!call(&FindingRemove, &ctx, json!({ "id": id })).await.0);

        // Also after a restart, and without the text.
        let ctx = dir.ctx(None);
        let gone = removed_findings(&ctx, SITE);
        assert_eq!((gone.len(), gone[0].text("id")), (1, id.as_str()));
        assert!(!gone[0].0.contains_key("body"));
        assert!(removed_findings(&ctx, "http://127.0.0.1:9000/").is_empty());

        assert_eq!(clear_findings_for_site(&ctx, SITE), 1);
        assert!(removed_findings(&dir.ctx(None), SITE).is_empty());
    }

    #[tokio::test]
    async fn what_cannot_be_read_of_the_removed_findings_stays() {
        for (old, entries, files) in [(r#"[7,{"id":"x"}]"#, 3, 2), ("[{", 1, 3)] {
            let dir = TempDir::new();
            let file = dir.path().join(REMOVED_FILE);
            std::fs::write(&file, old).unwrap();
            let ctx = dir.ctx(None);
            persist_machine_findings(&ctx, vec![hit("xss", "GET /a", "medium", false)]);
            let id = list_findings(&ctx)[0].text("id").to_owned();
            assert!(!call(&FindingRemove, &ctx, json!({ "id": id })).await.0);

            let saved = std::fs::read_to_string(&file).unwrap();
            let saved: Vec<Value> = serde_json::from_str(&saved).unwrap();
            assert_eq!(saved.len(), entries, "{saved:?}");
            assert_eq!(saved[entries - 1]["id"], json!(id));
            // The findings, the removed ones, and the broken file under another name.
            let names = std::fs::read_dir(dir.path()).unwrap();
            let kept = names.map(|name| name.unwrap().path());
            let kept: Vec<std::path::PathBuf> = kept.collect();
            assert_eq!(kept.len(), files, "{kept:?}");
            let holds = |file: &std::path::PathBuf| std::fs::read_to_string(file).unwrap() == old;
            assert_eq!(kept.iter().any(holds), files == 3);
        }
    }

    #[tokio::test]
    async fn the_record_of_removed_findings_has_an_address_and_no_secret() {
        const TOKEN: &str = "0a1b2c3d4e5f60718293";
        const LINK: &str = "http://127.0.0.1:8099/config.js";
        let old = json!([{
            "id": "old", "origin": "localhost:8099", "category": "vuln",
            "title": format!("GET /config.js: API key: {TOKEN}"),
            "body": format!("The script\n{LINK} has access_token={TOKEN}"),
            "keptRequest": kept(&format!("{LINK}?access_token={TOKEN}")),
        }]);
        let dir = TempDir::new();
        std::fs::write(dir.path().join(STORE_FILE), old.to_string()).unwrap();
        let ctx = dir.ctx(None);
        assert!(!call(&FindingRemove, &ctx, json!({ "id": "old" })).await.0);
        let record = std::fs::read_to_string(dir.path().join(REMOVED_FILE)).unwrap();
        assert!(!record.contains(TOKEN), "{record}");
        let gone = removed_findings(&ctx, "http://127.0.0.1:8099/");
        assert_eq!(gone[0].text("body"), LINK);
    }

    #[tokio::test]
    async fn the_record_of_removed_findings_keeps_the_newest() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let at = |at| hit("xss", &format!("GET /page-{at}"), "medium", false);
        persist_machine_findings(&ctx, (0..=REMOVED_KEPT).map(at).collect());
        let stored = with_store(&ctx, |findings| (findings.clone(), false));
        for f in &stored {
            call(&FindingRemove, &ctx, json!({ "id": f.text("id") })).await;
        }
        let gone = removed_findings(&dir.ctx(None), "http://127.0.0.1:8099/");
        assert_eq!((stored.len(), gone.len()), (REMOVED_KEPT + 1, REMOVED_KEPT));
        assert_eq!(gone[0].text("id"), stored[1].text("id"));
    }

    // The next save once wrote over every finding of a file with one broken line.
    #[tokio::test]
    async fn a_broken_store_gets_another_name_before_the_first_save() {
        const BROKEN: &str = r#"[{"id":"a","title":"kept""#;
        let note = json!({ "title": "t", "body": "b" });
        for scan_first in [false, true] {
            let dir = TempDir::new();
            std::fs::write(dir.path().join(STORE_FILE), BROKEN).unwrap();
            let ctx = dir.ctx(None);
            // What changes nothing leaves the file alone.
            assert!(list_findings(&ctx).is_empty());
            assert_eq!(clear_findings_for_site(&ctx, "http://127.0.0.1:8099/"), 0);
            assert!(call(&FindingRemove, &ctx, json!({ "id": "a" })).await.0);
            assert_eq!((files(&dir).len(), disk(&dir)), (1, BROKEN.to_owned()));

            if scan_first {
                persist_machine_findings(&ctx, vec![hit("xss", "GET /search", "medium", false)]);
            }
            let (failed, told) = answer(&FindingAdd, &ctx, note.clone()).await;
            let names = files(&dir);
            let [store, aside] = names.as_slice() else {
                panic!("{names:?}");
            };
            assert_eq!(store, STORE_FILE);
            assert!(aside.starts_with("findings.json.broken-"), "{aside}");
            let kept = std::fs::read_to_string(dir.path().join(aside)).unwrap();
            assert_eq!(kept, BROKEN);
            assert!(!failed && told.contains(aside), "{told}");
            // The scan counts no finding whose answer has these words.
            assert!(!told.contains("not saved"), "{told}");
            let stored = parsed(&disk(&dir)).as_array().unwrap().len();
            assert_eq!(stored, 1 + usize::from(scan_first));

            // It is said once, and the good file is written as always.
            let (_, told) = answer(&FindingAdd, &ctx, note.clone()).await;
            assert!(!told.contains("broken"), "{told}");
            assert_eq!(files(&dir).len(), 2);
        }
    }

    #[tokio::test]
    async fn a_broken_store_gets_read_again_when_somebody_repaired_it() {
        let dir = TempDir::new();
        let store = dir.path().join(STORE_FILE);
        std::fs::write(&store, "[{").unwrap();
        let ctx = dir.ctx(None);
        assert!(list_findings(&ctx).is_empty());
        std::fs::write(&store, r#"[{"id":"a","title":"kept"}]"#).unwrap();
        let (failed, told) = answer(&FindingAdd, &ctx, json!({ "title": "t", "body": "b" })).await;
        assert!(!failed && !told.contains("broken"), "{told}");
        let stored = parsed(&disk(&dir));
        assert_eq!(
            (&stored[0]["title"], &stored[1]["title"]),
            (&json!("kept"), &json!("t"))
        );
        assert_eq!(files(&dir), [STORE_FILE]);
    }

    #[tokio::test]
    async fn a_change_that_is_not_on_disk_is_an_error_and_goes_with_the_next_save() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        assert!(list_findings(&ctx).is_empty());
        // Nothing can be written where the folder was.
        std::fs::remove_dir(dir.path()).unwrap();
        std::fs::write(dir.path(), "").unwrap();
        let first = json!({ "title": "first", "body": "b" });
        let (failed, told) = answer(&FindingAdd, &ctx, first).await;
        assert!(failed && told.contains("not written to disk"), "{told}");
        assert!(!told.contains("not saved"), "{told}");
        assert_eq!(list_findings(&ctx).len(), 1);

        std::fs::remove_file(dir.path()).unwrap();
        let second = json!({ "title": "second", "body": "b" });
        assert!(!answer(&FindingAdd, &ctx, second).await.0);
        assert_eq!(parsed(&disk(&dir)).as_array().unwrap().len(), 2);
        assert_eq!(files(&dir), [STORE_FILE]);
    }

    #[tokio::test]
    async fn reads_store_with_lone_surrogate_escapes_without_overwriting() {
        // What JSON.stringify writes for a string holding half a surrogate pair;
        // JSON.parse (the TypeScript) reads it back.
        let store = r#"[{"id":"a","title":"lone \ud800 x","severity":"low","body":"pair \ud83d\ude00 low \udc00 kept \\ud800 end \ud83d","createdAt":1}]"#;
        let dir = TempDir::new();
        std::fs::write(dir.path().join(STORE_FILE), store).unwrap();
        let ctx = dir.ctx(None);
        let list = list_findings(&ctx);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].text("title"), "lone \u{fffd} x");
        assert_eq!(
            list[0].text("body"),
            "pair 😀 low \u{fffd} kept \\ud800 end \u{fffd}"
        );
        // The next save keeps the earlier finding instead of replacing the file.
        let (is_error, _) = call(&FindingAdd, &ctx, json!({ "title": "t", "body": "b" })).await;
        assert!(!is_error);
        let stored = parsed(&disk(&dir));
        let titles: Vec<&Value> = stored
            .as_array()
            .unwrap()
            .iter()
            .map(|f| &f["title"])
            .collect();
        assert_eq!(titles, [&json!("lone \u{fffd} x"), &json!("t")]);

        // Only the halves change: pairs, other escapes and broken tails pass through.
        assert_eq!(
            without_lone_surrogates(r#""\uD83D\uDE00\uDBFF\n\u00e9""#),
            r#""\uD83D\uDE00\ufffd\n\u00e9""#
        );
        for untouched in [r#"["\u12"]"#, "[\"\\", r#""\\\uD83D\uDE00é\"#, ""] {
            assert_eq!(without_lone_surrogates(untouched), untouched);
        }
        // A store that is broken in another way is still read as empty.
        let truncated = TempDir::new();
        std::fs::write(
            truncated.path().join(STORE_FILE),
            r#"[{"id":"a","title":"\ud800"#,
        )
        .unwrap();
        assert!(list_findings(&truncated.ctx(None)).is_empty());
    }

    #[tokio::test]
    async fn reads_malformed_entries_and_builds_report() {
        let dir = TempDir::new();
        let store = json!([
            null,
            7,
            "text",
            { "id": "x", "title": 5, "severity": "urgent", "category": "misc", "body": null,
              "tags": "nope", "evidenceIds": [1, "ev"], "status": 3, "origin": 9,
              "createdAt": "soon" },
            { "id": "y", "title": "first", "createdAt": 1 },
            { "id": "y", "title": "second", "severity": "high", "category": "vuln", "createdAt": 2 }
        ]);
        std::fs::write(dir.path().join(STORE_FILE), store.to_string()).unwrap();
        let ctx = dir.ctx(None);
        let list = list_findings(&ctx);
        // The repeated id keeps one entry, the later one.
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].text("title"), "second");
        // A non-string origin is dropped; the other odd values are kept as they are.
        assert_eq!(list[1].0.get("origin"), None);
        assert_eq!(list[1].0["tags"], "nope");

        let (is_error, text) = call(&FindingExport, &ctx, json!({ "all": true })).await;
        assert!(!is_error);
        assert_eq!(
            text,
            "# Reversing Session Findings\n\n\
             **0 confirmed · 2 to verify · 0 recon**\n\n\
             ## Needs verification (2)\n\n\
             _Unproven — this read-only scan could not confirm these. Check the code or a live request before acting; absence of a client-side control is not proof of a server-side one._\n\n\
             ### second\n_🟡 medium · Vulnerabilities · status: candidate_\n\n\n\n\
             **Not proven:** recorded as high, shown as medium. Missing: a request that shows the impact and a second one that repeats it.\n\n\
             ### \n_ ·  · status: _\n\n\n\n\
             **Evidence:** `ev`\n"
        );
        let (is_error, _) = call(&FindingList, &ctx, json!({ "tag": "nope" })).await;
        assert!(!is_error);

        // What is no finding is still there after a change.
        with_store(&ctx, |findings| (findings.truncate(1), true));
        let saved: Vec<Value> = serde_json::from_str(&disk(&dir)).unwrap();
        assert_eq!(saved[..3], [json!(null), json!(7), json!("text")]);
        assert_eq!((saved.len(), &saved[3]["id"]), (4, &json!("x")));
    }

    #[tokio::test]
    async fn validated_is_kept_only_with_two_or_more_evidence() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let add = |extra: Value| {
            let mut args = json!({ "title": "claim", "body": "b", "status": "validated" });
            for (key, value) in extra.as_object().cloned().unwrap_or_default() {
                args[key] = value;
            }
            args
        };
        let status = |text: &str| {
            let reply = parsed(text);
            (
                reply["status"].as_str().unwrap().to_owned(),
                reply["evidenceCount"].as_u64().unwrap(),
                reply.get("warning").is_some(),
            )
        };
        let (_, text) = call(&FindingAdd, &ctx, add(json!({}))).await;
        assert_eq!(status(&text), ("candidate".to_owned(), 0, true));
        let (_, text) = call(&FindingAdd, &ctx, add(json!({ "requestId": "r" }))).await;
        assert_eq!(status(&text), ("candidate".to_owned(), 1, true));
        let (_, text) = call(&FindingAdd, &ctx, add(json!({ "evidenceIds": ["a", "b"] }))).await;
        assert_eq!(status(&text), ("validated".to_owned(), 2, false));
        // What is stored is the downgraded status, not the requested one.
        let stored: Vec<String> = list_findings(&ctx)
            .iter()
            .map(|f| f.text("status").to_owned())
            .collect();
        assert_eq!(stored.iter().filter(|s| *s == "validated").count(), 1);
        assert_eq!(stored.len(), 3);
    }

    #[tokio::test]
    async fn passed_url_is_stored_on_finding_as_is() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let (_, text) = call(
            &FindingAdd,
            &ctx,
            json!({
                "title": "Admin panel exposed",
                "body": "GET /admin/secret.html",
                "url": "http://127.0.0.1:8777/admin/secret.html"
            }),
        )
        .await;
        assert!(!text.starts_with("not saved"), "{text}");
        let stored = list_findings(&ctx);
        assert_eq!(
            stored[0].text("url"),
            "http://127.0.0.1:8777/admin/secret.html"
        );
    }

    #[tokio::test]
    async fn rejects_bad_arguments_before_touching_store() {
        let dir = TempDir::new();
        let ctx = dir.ctx(None);
        let (is_error, text) = call(&FindingAdd, &ctx, json!({ "title": "t" })).await;
        assert!(is_error);
        assert!(
            text.starts_with("Input validation error: Invalid arguments for tool finding_add: ")
        );
        assert!(text.contains("Invalid input: expected string, received undefined"));
        let bad = json!({ "title": "t", "body": "b", "severity": "urgent", "tags": [1] });
        let (is_error, text) = call(&FindingAdd, &ctx, bad).await;
        assert!(is_error);
        assert!(text.contains(
            r#"Invalid option: expected one of \"info\"|\"low\"|\"medium\"|\"high\"|\"critical\""#
        ));
        assert!(text.contains("Invalid input: expected string, received number"));
        for (tool, args) in [
            (&FindingList as &dyn Tool, json!({ "category": "misc" })),
            (&FindingExport, json!({ "all": "yes" })),
            (&FindingRemove, json!({})),
            (&FindingRemove, Value::Null),
        ] {
            assert!(tool.call(&ctx, args).await.is_error);
        }
        assert!(!dir.path().join(STORE_FILE).exists());
    }

    #[tokio::test]
    async fn export_prefers_site_over_tab_and_all_drops_site_label() {
        let dir = seeded();
        let ctx = dir.ctx(Some("http://127.0.0.1:1337/x"));
        let site = json!({ "site": "https://www.shop.test/cart" });
        let (_, text) = call(&FindingExport, &ctx, site).await;
        assert!(text.starts_with("# Reversing Session Findings\n\n_site: shop.test_\n\n"));
        // A site that is a bare host is not the one of the tab either.
        let (_, text) = call(&FindingExport, &ctx, json!({ "site": "shop.test" })).await;
        assert!(text.starts_with("# Reversing Session Findings\n\n_site: shop.test_\n\n"));
        let all = json!({ "site": "https://www.shop.test/cart", "all": true });
        let (_, text) = call(&FindingExport, &ctx, all).await;
        assert!(text.starts_with("# Reversing Session Findings\n\n**2 confirmed"));

        let empty = TempDir::new();
        assert_eq!(
            call(&FindingExport, &empty.ctx(None), json!({ "all": true })).await,
            (false, "No findings recorded yet.".to_owned())
        );
    }

    #[test]
    fn export_findings_for_a_site_needs_no_tab_and_refuses_to_guess_the_scope() {
        let dir = seeded();
        let ctx = dir.ctx(None);
        let report =
            export_findings(&ctx, Some("https://www.shop.test/cart"), None, false).unwrap();
        assert!(
            report.starts_with("# Reversing Session Findings\n\n_site: shop.test_\n\n"),
            "{report}"
        );
    }

    #[test]
    fn export_findings_without_a_site_or_a_tab_is_an_error() {
        let ctx = seeded().ctx(None);
        assert!(export_findings(&ctx, None, None, false).is_err());
    }

    #[test]
    fn export_findings_for_a_site_without_findings_says_so() {
        let ctx = TempDir::new().ctx(None);
        assert_eq!(
            export_findings(&ctx, Some("http://127.0.0.1:1/"), None, false),
            // A loopback address reads as `localhost`, as everywhere a scope is shown.
            Ok("No findings recorded yet for localhost:1.".to_owned())
        );
    }

    #[tokio::test]
    async fn stores_concurrent_same_endpoint_only_once() {
        let dir = TempDir::new();
        let ctx = Arc::new(dir.ctx(Some("https://shop.test/")));
        let workers: Vec<_> = (0..8)
            .map(|n| {
                let ctx = ctx.clone();
                std::thread::spawn(move || {
                    let args = json!({
                        "title": format!("tab {n}: GET https://api.shop.test/v1/items"),
                        "body": "public", "category": "endpoint"
                    });
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .build()
                        .unwrap();
                    runtime.block_on(FindingAdd.call(&ctx, args))
                })
            })
            .collect();
        for worker in workers {
            assert!(!worker.join().unwrap().is_error);
        }
        assert_eq!(list_findings(&ctx).len(), 1);
    }

    #[test]
    fn unknown_severity_and_category_blank_in_details_undefined_in_recon_line() {
        // What the TypeScript rendered for this store: Array.join drops the
        // undefined label, the template literal of the recon line spells it out.
        let odd = |id: &str, status: &str, created_at: u64| {
            Finding(
                json!({
                    "id": id, "title": id, "body": "b", "severity": "urgent",
                    "category": "misc", "status": status, "tags": [], "evidenceIds": [],
                    "createdAt": created_at
                })
                .as_object()
                .cloned()
                .unwrap(),
            )
        };
        let report = render_markdown(
            &[odd("odd", "accepted_risk", 1), odd("odd2", "candidate", 2)],
            None,
            &RobotsNotes::default(),
        );
        assert!(
            report.ends_with(
                "### odd2\n_ ·  · status: candidate_\n\nb\n\n\
                 ## Attack surface & recon (1)\n\n\
                 - **odd** _(undefined, undefined)_\n"
            ),
            "{report}"
        );
    }

    #[test]
    fn report_duplicate_merge_note_distinguishes_singular_and_plural() {
        let endpoint = |id: &str, created_at: u64| {
            Finding(
                json!({
                    "id": id, "title": "GET https://a.test/x", "severity": "info",
                    "category": "endpoint", "body": "b", "evidenceIds": [],
                    "status": "candidate", "tags": [], "createdAt": created_at
                })
                .as_object()
                .cloned()
                .unwrap(),
            )
        };
        let two = [endpoint("a", 1), endpoint("b", 2)];
        assert!(
            render_markdown(&two, None, &RobotsNotes::default()).contains(
                "**0 confirmed · 0 to verify · 1 recon** _(1 duplicate report merged)_\n"
            )
        );
        let three = [endpoint("a", 1), endpoint("b", 2), endpoint("c", 3)];
        assert!(render_markdown(&three, Some("a.test"), &RobotsNotes::default()).contains(
            "_site: a.test_\n\n**0 confirmed · 0 to verify · 1 recon** _(2 duplicate reports merged)_\n"
        ));
    }

    #[test]
    fn robots_disallowed_path_finding_gets_note() {
        let ctx = ToolContext::for_tests();
        let patch = rever_core::traffic::RequestPatch {
            request_id: "r1".to_owned(),
            url: Some("http://a.test/robots.txt".to_owned()),
            method: Some("GET".to_owned()),
            status: Some(200),
            response_body: Some("User-agent: *\nDisallow: /admin\n".to_owned()),
            started_at: Some(1),
            ..Default::default()
        };
        ctx.traffic
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .upsert(patch, 1);
        let notes = RobotsNotes::from_traffic(&ctx);

        let finding = |url: &str| {
            Finding(
                json!({
                    "id": url, "title": format!("GET {url}"), "severity": "info",
                    "category": "endpoint", "body": "b", "evidenceIds": [],
                    "status": "candidate", "tags": [], "createdAt": 1, "url": url,
                    "origin": "a.test"
                })
                .as_object()
                .cloned()
                .unwrap(),
            )
        };
        let report = render_markdown(
            &[
                finding("http://a.test/admin/panel"),
                finding("http://a.test/public"),
            ],
            Some("a.test"),
            &notes,
        );
        assert!(
            report.contains("robots-disallowed"),
            "disallowed recon line carries the mark: {report}"
        );
        assert!(
            report.contains("GET http://a.test/public"),
            "allowed path stays unmarked: {report}"
        );
    }

    #[test]
    fn no_capture_means_no_robots_note() {
        // No captured robots.txt means no claim, even for /admin paths.
        let finding = Finding(
            json!({
                "id": "f", "title": "Admin panel exposed", "severity": "high",
                "category": "access", "body": "b", "evidenceIds": [],
                "status": "candidate", "tags": [], "createdAt": 1,
                "url": "http://a.test/admin", "origin": "a.test"
            })
            .as_object()
            .cloned()
            .unwrap(),
        );
        let report = render_markdown(&[finding], None, &RobotsNotes::default());
        assert!(
            !report.contains("robots: disallowed path"),
            "no capture means no claim: {report}"
        );
    }
}
