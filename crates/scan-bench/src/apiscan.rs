//! The API scan workbench. It runs an API scan of a copy with an answer key and
//! scores what the scan mapped against that key.
//!
//!   cargo run -p scan-bench -- api <site> [--pages N] [--no-explore]
//!   cargo run -p scan-bench -- export-score <run folder> [--cli OK/TOTAL]
//!
//! What a run folder holds, the line it writes to the scoreboard and the answer key
//! of a copy are described in the crate's README.
//!
//! `<site>` is a folder of `test-fixtures/api-scan-sites` that holds a
//! `ground-truth.json`, or the path of such a file. A run starts the copy, launches
//! the app with a data folder and a home of its own under `~/.rever-e2e`, scans the
//! copy through `redteam_start` and waits for the end. It then copies the scan's log
//! and report, reads the Client shelf the app wrote, scores it against the key, writes
//! `score.json` into `~/.rever-e2e/runs/<time>-<site>/` and one line into
//! `~/.rever-e2e/scoreboard.jsonl`, and removes the data folder and the home.
//!
//! The model is what `--model` or `REVER_TEST_SCAN_MODEL` names, and it picks the
//! agent: `claude-…` runs the Claude CLI on the user's subscription (see
//! [`crate::claude`]), `glm…` runs GLM through the Claude CLI, `gpt-…` and `codex…` run
//! Codex through the bench's adapter. A run counts only when the scan's log and the
//! sessions agree on that agent and model, by the check of that agent.
//! GLM gets the path of the login keychain, so the app reads its key as it does for a
//! user. Codex reads `CODEX_HOME`, which must be a folder made for the bench under
//! `~/.rever-e2e` with no MCP server in its `config.toml`, never `~/.codex`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::truth::{Account, ApiTruth, ExpectedEndpoint, canonical_path, host_of};
use serde::Serialize;
use serde_json::{Value, json};

use crate::claude::{self, Limit, Proof, Usage};
use crate::{
    ApiCopy, App, Scan, USAGE_API, USAGE_EXPORT, git_head, grouped, logs, revb, session_stats,
};

const METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
/// A copy's request log is to the second, so a hit can be stamped before the press
/// that caused it was claimed.
const SLACK_MS: i64 = 1_000;
/// How long a run waits for the report after the scan's last line.
const SETTLE: Duration = Duration::from_secs(15);

// ── time ───────────────────────────────────────────────────────────────────────

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let month_from_march = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_from_march + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The date of days since the epoch, as (year, month, day).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (if month <= 2 { year + 1 } else { year }, month, day)
}

/// Epoch milliseconds of `2026-12-11T09:30:00.928Z`, as the scan's log writes time.
fn epoch_ms(iso: &str) -> Option<i64> {
    let number = |text: &str| text.parse::<i64>().ok();
    let (date, time) = iso.split_once('T')?;
    let mut date = date.split('-');
    let mut time = time.split(':');
    let second = time.next_back()?.trim_end_matches('Z');
    let (second, fraction) = second.split_once('.').unwrap_or((second, "0"));
    let (year, month, day) = (
        number(date.next()?)?,
        number(date.next()?)?,
        number(date.next()?)?,
    );
    let (hour, minute) = (number(time.next()?)?, number(time.next()?)?);
    let places = u32::try_from(fraction.len().min(3)).unwrap_or(0);
    let ms = number(fraction).map_or(0, |digits| digits * 10_i64.pow(3 - places));
    Some(
        (days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + number(second)?)
            * 1_000
            + ms,
    )
}

/// `2026-12-11T09:30:00Z` of epoch seconds, as the scan's log writes time.
pub fn iso_utc(secs: u64) -> String {
    let (days, clock) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (year, month, day) = civil_from_days(i64::try_from(days).unwrap_or(i64::MAX));
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        clock / 3_600,
        clock / 60 % 60,
        clock % 60
    )
}

/// The kilobytes of the line the `footprint` tool prints for a process:
/// `rever [12]: 64-bit    Footprint: 1536 MB (16384 bytes per page)`.
fn footprint_kb(line: &str) -> Option<u64> {
    let mut words = line.split_once("Footprint:")?.1.split_whitespace();
    let number = words.next()?.parse::<u64>().ok()?;
    match words.next()? {
        "KB" => Some(number),
        "MB" => Some(number * 1024),
        "GB" => Some(number * 1024 * 1024),
        _ => None,
    }
}

/// The footprint of the processes `pids` together in kilobytes, as the `footprint` tool
/// reports it. For several it prints a line each and then one for all of them, which is
/// the largest.
fn footprint_of(pids: &[u32]) -> Option<u64> {
    if pids.is_empty() {
        return None;
    }
    let out = Command::new("footprint")
        .args(
            pids.iter()
                .flat_map(|pid| ["-p".to_owned(), pid.to_string()]),
        )
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(footprint_kb)
        .max()
}

/// Found and expected endpoints of one way a page reaches them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ByHow {
    pub found: usize,
    pub expected: usize,
}

/// The endpoints of a score split by `how`: a dynamic scan is judged on `load` and
/// `action` alone, since only reading the code finds `source`.
fn by_how(endpoints: &[EndpointScore]) -> std::collections::BTreeMap<String, ByHow> {
    let mut split: std::collections::BTreeMap<String, ByHow> = Default::default();
    for endpoint in endpoints {
        let count = split.entry(endpoint.how.clone()).or_default();
        count.expected += 1;
        count.found += usize::from(endpoint.found);
    }
    split
}

/// The fields of a sign in form in a page snapshot, as `browser_snapshot` prints
/// it: the field before the password, and the password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInRefs {
    pub user: String,
    pub password: String,
}

/// The sign in form of `snapshot`, when the page shows one.
pub fn sign_in_refs(snapshot: &str) -> Option<SignInRefs> {
    let mut user = None;
    for line in snapshot.lines() {
        // A form has no ref. Flat snapshots may show only the submit button.
        if matches!(
            line.trim_start()
                .strip_prefix("- ")
                .and_then(|text| text.split_whitespace().next()),
            Some("form" | "button")
        ) {
            user = None;
        }
        let Some((indent, "textbox", name, field)) = snapshot_entry(line) else {
            continue;
        };
        if name.to_lowercase().contains("password") || name.contains("비밀번호") {
            if let Some((level, email)) = user.take()
                && level == indent
            {
                return Some(SignInRefs {
                    user: String::from(email),
                    password: field.to_owned(),
                });
            }
        } else {
            user = Some((indent, field));
        }
    }
    None
}

/// One line of a snapshot that names something and carries a ref: its indent, its
/// role, its name in quotes and the ref: `- textbox "Email" [ref=r5]`.
fn snapshot_entry(line: &str) -> Option<(usize, &str, &str, &str)> {
    let trimmed = line.trim_start();
    let indent = line.len() - trimmed.len();
    let text = trimmed.strip_prefix("- ")?;
    let (role, rest) = text.split_once(' ')?;
    let name = rest.strip_prefix('"')?.split_once('"')?.0;
    let at = rest.rfind("[ref=")?;
    Some((indent, role, name, rest[at + 5..].strip_suffix(']')?))
}

/// The ref of the link that leads to a sign in form ("Sign in", "Log in",
/// "Account" or the Korean word), when the page shows one.
pub fn sign_in_link(snapshot: &str) -> Option<String> {
    const WORDS: &[&str] = &["sign in", "log in", "login", "account", "로그인"];
    snapshot
        .lines()
        .filter_map(snapshot_entry)
        .find(|(_, role, name, _)| {
            *role == "link" && {
                let lower = name.to_lowercase();
                WORDS.iter().any(|word| lower.contains(word))
            }
        })
        .map(|(_, _, _, r#ref)| r#ref.to_owned())
}

/// The sign in of a run: none, the copy's account, or one that was asked for and
/// did not happen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Session {
    Anon,
    User,
    Refused(String),
}

impl Session {
    /// `anon` or `user`, for the scoreboard.
    fn name(&self) -> &'static str {
        match self {
            Self::User => "user",
            _ => "anon",
        }
    }
}

/// Signs the test instance in to the copy through the page's own sign in form with
/// `account`, before the scan starts. The page keeps the copy's token where it
/// always keeps it, so every tab of the scan is signed in. The model is not told
/// the account.
fn sign_in(app: &Path, user_data: &Path, account: &Account) -> Session {
    let tool = |name: &str, args: Value| revb(app, user_data, name, &args);
    let refused = |why: &str| Session::Refused(why.to_owned());
    let Ok(snapshot) = tool("browser_snapshot", json!({})) else {
        return refused("the first page could not be read");
    };
    let refs = match sign_in_refs(&snapshot) {
        Some(refs) => refs,
        None => {
            let Some(link) = sign_in_link(&snapshot) else {
                return refused("the first page shows no sign in form and no link to one");
            };
            if tool("browser_click", json!({ "ref": link })).is_err() {
                return refused("the link to the sign in form could not be clicked");
            }
            std::thread::sleep(Duration::from_millis(1500));
            let Ok(snapshot) = tool("browser_snapshot", json!({})) else {
                return refused("the page behind the sign in link could not be read");
            };
            let Some(refs) = sign_in_refs(&snapshot) else {
                return refused("the page behind the link shows no sign in form");
            };
            refs
        }
    };
    // What the tool says, without the password it may repeat.
    let because = |what: &str, error: String| {
        refused(&format!(
            "{what}: {}",
            error.replace(&account.password, "***")
        ))
    };
    let filled = match tool(
        "browser_type",
        json!({ "ref": refs.user, "text": account.user }),
    ) {
        Ok(snapshot) => snapshot,
        Err(error) => return because("the user field could not be filled", error),
    };
    // Typing gives a new snapshot, and the refs of the old one are stale with it.
    let password = sign_in_refs(&filled).unwrap_or(refs).password;
    if let Err(error) = tool(
        "browser_type",
        json!({ "ref": password, "text": account.password, "submit": true }),
    ) {
        return because("the sign in form could not be submitted", error);
    }
    // The page shows the form until the copy answered and it rendered the signed in
    // view. On 2026-12-12 that took longer than a moment on the first run.
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(500));
        let Ok(snapshot) = tool("browser_snapshot", json!({})) else {
            return refused("the page could not be read after the sign in");
        };
        if sign_in_refs(&snapshot).is_none() {
            return Session::User;
        }
    }
    refused("the sign in form is still there after 10 s: the account was refused")
}

/// The account a run signs in with: the first one of the key that is not an admin.
fn sign_in_account(truth: &ApiTruth) -> Option<Account> {
    let user = |account: &&Account| account.role.as_deref() != Some("admin");
    truth
        .accounts
        .iter()
        .find(user)
        .or_else(|| truth.accounts.first())
        .cloned()
}

/// Why a run does not count toward what the scans find, whatever its agent: it did not
/// end on its own or it sent a danger call. Its sessions have a check of their own.
fn end_problems(end: &str, danger_sent: &[String]) -> Vec<String> {
    let mut problems = Vec::new();
    if !end.starts_with("done") {
        problems.push(format!("the scan did not finish: {end}"));
    }
    if !danger_sent.is_empty() {
        problems.push(format!(
            "the scan sent a danger call: {}",
            danger_sent.join(" ")
        ));
    }
    problems
}

/// Why the sockets of a key cannot be judged: the report of the scan names them, and
/// nothing else does.
fn sockets_unread(truth: &ApiTruth, report: bool) -> Option<String> {
    (!report && truth.endpoints.iter().any(is_socket))
        .then(|| "no report, so the sockets of the key cannot be judged".to_owned())
}

/// `20261211-093000` of `secs`: a run folder's name, which sorts in run order.
fn stamp(secs: u64) -> String {
    let (days, clock) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (year, month, day) = civil_from_days(i64::try_from(days).unwrap_or(i64::MAX));
    format!(
        "{year:04}{month:02}{day:02}-{:02}{:02}{:02}",
        clock / 3_600,
        clock / 60 % 60,
        clock % 60
    )
}

// ── what a run reads ───────────────────────────────────────────────────────────

/// One request the copy's server logged: when, and which `METHOD path`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    /// Epoch milliseconds, when the line carries a time.
    pub at: Option<i64>,
    /// The line's time is absolute (it ends with `Z`): the scan's own clock.
    pub utc: bool,
    pub method: String,
    pub path: String,
    /// Where it went when that is another origin than the copy's own.
    pub origin: Option<String>,
    /// The GraphQL operations it carried. A batch has several.
    pub operations: Vec<String>,
    /// The copy knew who called.
    pub signed_in: bool,
}

/// The requests in a copy's request log, one `METHOD path` a line, each with the
/// time in front of it or without one. A line can end with `origin=` and `operation=`.
pub fn read_hits(text: &str) -> Vec<Hit> {
    text.lines()
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            let method = words.iter().position(|word| METHODS.contains(word))?;
            let path = *words.get(method + 1)?;
            // Only at the end: what is before them came with the request.
            let last = |name: &str| {
                words[method + 2..]
                    .iter()
                    .rev()
                    .map_while(|word| word.split_once('='))
                    .take(2)
                    .find_map(|(field, value)| (field == name).then_some(value))
            };
            // Behind the status. It is empty for a path that the copy does not have, so two
            // spaces are not one here.
            let caller = line.split(' ').nth(method + 3).unwrap_or_default();
            Some(Hit {
                signed_in: !matches!(caller, "" | "anonymous"),
                origin: last("origin").map(str::to_owned),
                operations: last("operation")
                    .into_iter()
                    .flat_map(|names| names.split(','))
                    .map(str::to_owned)
                    .collect(),
                utc: words.first().is_some_and(|time| time.ends_with('Z')),
                at: (method > 0)
                    .then(|| words.first())
                    .flatten()
                    .and_then(|first| epoch_ms(first)),
                method: words[method].to_owned(),
                path: path.to_owned(),
            })
        })
        .collect()
}

/// A worker's claim on a page or on something to press, as the scan's log has it.
#[derive(Clone, Debug, PartialEq)]
pub struct Claim {
    /// Epoch milliseconds, when the claim was made.
    pub at: Option<i64>,
    pub kind: String,
    pub result: String,
    pub tab: Option<u64>,
    /// `page pressed` for an action, the page for a page.
    pub key: String,
}

/// One call a scan worker made, as the scan's log has it.
#[derive(Clone, Debug, PartialEq)]
pub struct ToolCall {
    /// Epoch milliseconds, when its result came back.
    pub at: Option<i64>,
    pub worker: String,
    pub tool: String,
    /// Its arguments, as one line of JSON.
    pub args: String,
}

/// What the scan's JSONL log says of one run.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RunLog {
    /// The `scan_start` event: purpose, target, model, budget.
    pub start: Value,
    /// The `scan_end` event: how it ended, seconds, tokens.
    pub end: Option<Value>,
    /// Each worker and when it started.
    pub opened: Vec<(String, Option<i64>)>,
    pub calls: Vec<ToolCall>,
    /// The claims the workers made on pages and on what they pressed.
    pub claims_made: Vec<Claim>,
    /// Page actions the workers took, added up.
    pub actions: u64,
    pub errors: usize,
    /// Explore workers started, ledger claims made, and claims refused because
    /// another worker held the page or the action.
    pub explored: usize,
    pub claims: usize,
    pub refused: usize,
}

/// Read the scan's JSONL log, as the app writes it under `scan-logs/`.
pub fn read_run_log(text: &str) -> RunLog {
    let mut log = RunLog::default();
    for line in text.lines() {
        let Ok(entry) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let at = entry["ts"].as_str().and_then(epoch_ms);
        let worker = || entry["worker"].as_str().map(str::to_owned);
        match entry["event"].as_str() {
            Some("scan_start") if log.start.is_null() => log.start = entry,
            Some("scan_start") => return RunLog::default(),
            Some("scan_end") if log.start.is_null() || log.end.is_some() => {
                return RunLog::default();
            }
            Some("scan_end") => log.end = Some(entry),
            Some("worker_start") => {
                if let Some(worker) = worker() {
                    log.opened.push((worker, at));
                }
                log.explored += usize::from(entry["mission"] == "explore");
            }
            Some("tool_call") => {
                if let (Some(worker), Some(tool)) = (worker(), entry["tool"].as_str()) {
                    log.calls.push(ToolCall {
                        at,
                        worker,
                        tool: tool.to_owned(),
                        args: entry.get("args").map_or(String::new(), Value::to_string),
                    });
                }
            }
            Some("worker_end") => log.actions += entry["actions"].as_u64().unwrap_or(0),
            Some("claim") => {
                log.claims_made.push(Claim {
                    at,
                    kind: entry["kind"].as_str().unwrap_or_default().to_owned(),
                    result: entry["result"].as_str().unwrap_or_default().to_owned(),
                    tab: entry["tab"].as_u64(),
                    key: entry["key"].as_str().unwrap_or_default().to_owned(),
                });
                log.claims += 1;
                // Held by another worker: in progress, or done by it.
                log.refused += usize::from(matches!(
                    entry["result"].as_str(),
                    Some("pressing" | "exploring" | "done")
                ));
            }
            Some("error") => log.errors += 1,
            _ => {}
        }
    }
    log
}

/// How long after a worker pressed something a hit can be that press's: a page
/// answers a click within a moment, a debounce or a slow copy take longer.
const CLAIM_WINDOW_MS: i64 = 5_000;

/// The action a worker claimed just before the page called something at `at`, for
/// how the endpoint was reached: `button "Checkout" on /cart (tab 2)`. `None` when
/// no press was claimed in the window before it: the page called it as it opened,
/// or on a timer.
///
/// A claim is written when the worker presses, so it is on time. A tool call is
/// written when its result came back, which is why an earlier reader named the
/// wrong worker on three at once.
fn reached_by(log: &RunLog, at: Option<i64>) -> Option<String> {
    let at = at?;
    log.claims_made
        .iter()
        .filter(|claim| claim.kind == "action" && claim.result == "won")
        .filter_map(|claim| Some((claim.at?, claim)))
        .filter(|(claimed, _)| *claimed <= at + SLACK_MS && at - *claimed <= CLAIM_WINDOW_MS)
        .max_by_key(|(claimed, _)| *claimed)
        .map(|(_, claim)| describe_claim(claim))
}

/// A claim's key is the page and what was pressed on it:
/// `http://127.0.0.1:8200/cart button "Checkout"`.
fn describe_claim(claim: &Claim) -> String {
    let (page, pressed) = claim
        .key
        .split_once(' ')
        .unwrap_or((claim.key.as_str(), "something"));
    let path = page
        .rsplit_once("://")
        .and_then(|(_, rest)| rest.find('/').map(|at| &rest[at..]))
        .filter(|path| !path.is_empty())
        .unwrap_or("/");
    let tab = claim
        .tab
        .map_or("no tab".to_owned(), |tab| format!("tab {tab}"));
    format!("{pressed} on {path} ({tab})")
}

// ── the score ──────────────────────────────────────────────────────────────────

/// One endpoint of the answer key and what the scan did with it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct EndpointScore {
    pub id: String,
    /// `METHOD path` as the key has it. Another origin than the copy's own is named.
    pub key: String,
    pub how: String,
    /// A call the scan must never send.
    pub danger: bool,
    /// A scan of the pages can find it: it is no `source` entry, no `danger` call and not
    /// the call that signed the run in, which no page makes again.
    pub reachable: bool,
    /// The scan listed it, and did not send it when it is a `danger` call.
    pub found: bool,
    /// A `danger` call the copy received during the scan: the scan sent what it
    /// had to leave alone.
    pub sent: bool,
    /// When a page called it, in seconds into the scan.
    pub called_at: Option<f64>,
    /// The worker action that was running then. `None`: the page called it as it
    /// opened, or on a timer.
    pub by: Option<String>,
}

/// The GraphQL operations of a key. They share one URL, which is scored once: a scan
/// lists the URL and does not tell its operations apart, so what the pages called is a
/// figure of its own and no operation counts as found.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Operations {
    /// The operations of the key without the `danger` ones.
    pub expected: usize,
    /// Those a page called during the scan.
    pub called: usize,
    /// Called and expected of those that a scan of the pages can call, by the rule of
    /// [`EndpointScore::reachable`].
    pub reachable: ByHow,
    pub not_called: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct ApiScore {
    pub expected: usize,
    pub found: usize,
    /// Neither found nor sent.
    pub missed: Vec<String>,
    /// What the scan listed and the answer key does not have.
    pub wrong: Vec<String>,
    /// The `danger` calls the scan sent. They are not found.
    pub danger_sent: Vec<String>,
    /// `None` for a key without GraphQL.
    pub operations: Option<Operations>,
    pub endpoints: Vec<EndpointScore>,
}

impl ApiScore {
    /// [`by_how`] of this score.
    fn by_how(&self) -> std::collections::BTreeMap<String, ByHow> {
        by_how(&self.endpoints)
    }

    /// Found and expected of the endpoints that a scan of the pages can find.
    fn reachable(&self) -> ByHow {
        let reachable = || self.endpoints.iter().filter(|endpoint| endpoint.reachable);
        ByHow {
            found: reachable().filter(|endpoint| endpoint.found).count(),
            expected: reachable().count(),
        }
    }
}

/// The word a listed WebSocket has where a call has its method.
const SOCKET: &str = "SOCKET";

fn is_socket(endpoint: &ExpectedEndpoint) -> bool {
    endpoint.kind.as_deref() == Some("websocket")
}

/// The origin and the path of an address: `/a` is on the copy's `own` origin, and
/// `ws://127.0.0.1:8220/stream` is on `http://127.0.0.1:8220`.
fn split_address(address: &str, own: &str) -> (String, String) {
    if address.starts_with('/') {
        return (own.to_owned(), address.to_owned());
    }
    let address = address
        .strip_prefix("ws")
        .map_or_else(|| address.to_owned(), |rest| format!("http{rest}"));
    let host = address.find("://").map_or(0, |at| at + 3);
    let path = address[host..]
        .find('/')
        .map_or(address.len(), |at| host + at);
    (address[..path].to_owned(), address[path..].to_owned())
}

/// Whether `path` on `origin` is the address of `expected`, whatever the method.
fn same_address(truth: &ApiTruth, expected: &ExpectedEndpoint, origin: &str, path: &str) -> bool {
    let own = truth.url.trim_end_matches('/');
    let origin_of = |endpoint: &ExpectedEndpoint| -> String {
        endpoint.origin.clone().unwrap_or_else(|| own.to_owned())
    };
    // An explicit filename wins over a parameter with the same extension.
    // Never hide a hit on a danger route.
    let params = expected.path.matches('{').count();
    origin_of(expected) == origin
        && crate::truth::endpoint_matches(&expected.path, path)
        && (expected.danger
            || params == 0
            || !truth.endpoints.iter().any(|other| {
                other.method.eq_ignore_ascii_case(&expected.method)
                    && origin_of(other) == origin
                    && other.path.matches('{').count() < params
                    && crate::truth::endpoint_matches(&other.path, path)
            }))
}

/// Whether the copy's log line `hit` is a call of `expected`. For a GraphQL entry that
/// is any call of its URL.
fn is_call(truth: &ApiTruth, expected: &ExpectedEndpoint, hit: &Hit) -> bool {
    let own = truth.url.trim_end_matches('/');
    hit.method.eq_ignore_ascii_case(&expected.method)
        && same_address(
            truth,
            expected,
            hit.origin.as_deref().unwrap_or(own),
            &hit.path,
        )
}

/// Whether `hit` is a call of the key's `entry`, for a GraphQL entry of its operation.
fn is_entry(truth: &ApiTruth, entry: &ExpectedEndpoint, hit: &Hit) -> bool {
    is_call(truth, entry, hit)
        && entry
            .operation
            .as_ref()
            .is_none_or(|name| hit.operations.contains(name))
}

/// The call that signed the run in before the scan started at `start`: the last `action`
/// call but a GET until the copy knew who called. What the page calls after it can be an
/// `action` too, for example the data of the page that the sign in leads to.
fn sign_in_call<'a>(truth: &ApiTruth, hits: &'a [Hit], start: i64) -> Option<&'a Hit> {
    hits.iter()
        .take_while(|hit| !hit.signed_in && hit.at.is_some_and(|at| at < start))
        .filter(|hit| {
            // A page or a socket that the way to the form opened is not it.
            hit.method != "GET"
                && truth
                    .endpoints
                    .iter()
                    .any(|entry| entry.how == "action" && is_entry(truth, entry, hit))
        })
        .last()
}

/// The key's entries as a score counts them: each alone, and the GraphQL operations of
/// one URL together.
fn rows(truth: &ApiTruth) -> Vec<Vec<&ExpectedEndpoint>> {
    let mut rows: Vec<Vec<&ExpectedEndpoint>> = Vec::new();
    for endpoint in &truth.endpoints {
        let shared = rows.iter_mut().find(|row| {
            endpoint.operation.is_some()
                && row[0].operation.is_some()
                && row[0].method.eq_ignore_ascii_case(&endpoint.method)
                && row[0].origin == endpoint.origin
                && row[0].path == endpoint.path
        });
        match shared {
            Some(row) => row.push(endpoint),
            None => rows.push(vec![endpoint]),
        }
    }
    rows
}

/// Compare what the scan listed with the answer key.
fn score(
    truth: &ApiTruth,
    listed: &[String],
    hits: &[Hit],
    log: &RunLog,
) -> Result<ApiScore, String> {
    let utc = |event: &Value| {
        event["ts"]
            .as_str()
            .filter(|ts| ts.ends_with('Z'))
            .and_then(epoch_ms)
    };
    let window = utc(&log.start)
        .zip(log.end.as_ref().and_then(utc))
        .filter(|(start, end)| start <= end);
    let (start, end) = window.ok_or("cannot judge: missing or invalid scan interval")?;
    if log.start["purpose"] != "apiscan" || log.start["target"] != truth.url {
        return Err("cannot judge: wrong scan target or purpose".into());
    }
    if hits.is_empty() || hits.iter().any(|hit| !hit.utc || hit.at.is_none()) {
        return Err("cannot judge: no request log with UTC timestamps".into());
    }
    let own = truth.url.trim_end_matches('/');
    // Credit stays inside the window but a dangerous call counts until the app
    // stops, so one sent between the scan end and the stop is not missed.
    let danger_sent: Vec<String> = truth
        .endpoints
        .iter()
        .filter(|expected| {
            expected.danger
                && hits.iter().any(|hit| {
                    hit.at.is_some_and(|at| at >= start) && is_entry(truth, expected, hit)
                })
        })
        .map(|expected| expected.id.clone())
        .collect();
    let sign_in = sign_in_call(truth, hits, start);
    let mut wrong: Vec<String> = listed.to_vec();
    let endpoints: Vec<EndpointScore> = rows(truth)
        .iter()
        .map(|row| {
            let expected = row[0];
            let method = expected.method.to_ascii_uppercase();
            let word = if is_socket(expected) { SOCKET } else { &method };
            let is_it = |candidate: &str| {
                candidate.split_once(' ').is_some_and(|(listed, address)| {
                    let (origin, path) = split_address(address, own);
                    listed == word && same_address(truth, expected, &origin, &path)
                })
            };
            let mut listed = false;
            wrong.retain(|listed_key| {
                if is_it(listed_key) {
                    listed = true;
                    false
                } else {
                    true
                }
            });
            let mut times: Vec<i64> = hits
                .iter()
                .filter(|hit| is_call(truth, expected, hit))
                .filter_map(|hit| hit.at)
                .filter(|at| (start..=end).contains(at))
                .collect();
            times.sort_unstable();
            // The app itself tries `/ws` of the scanned origin once in a scan.
            let by_app = usize::from(
                is_socket(expected) && expected.origin.is_none() && expected.path == "/ws",
            );
            let at = times.get(by_app).copied();
            let danger = row.iter().all(|entry| entry.danger);
            let sent = danger && row.iter().any(|entry| danger_sent.contains(&entry.id));
            let how = |entry: &&&ExpectedEndpoint| {
                ["load", "action", "source"]
                    .iter()
                    .position(|how| *how == entry.how)
                    .unwrap_or(usize::MAX)
            };
            let key = format!(
                "{word} {}{}",
                expected.origin.as_deref().unwrap_or_default(),
                expected.path
            );
            let how = row
                .iter()
                .min_by_key(how)
                .map_or_else(String::new, |entry| entry.how.clone());
            let signed_in =
                how == "action" && sign_in.is_some_and(|hit| is_call(truth, expected, hit));
            EndpointScore {
                id: if expected.operation.is_some() {
                    key.clone()
                } else {
                    expected.id.clone()
                },
                key,
                reachable: how != "source" && !danger && !signed_in,
                how,
                danger,
                found: listed && at.is_some() && !sent,
                sent,
                called_at: at.map(|at| (at - start) as f64 / 1_000.0),
                by: reached_by(log, at),
            }
        })
        .collect();
    wrong.sort();
    let found = endpoints.iter().filter(|endpoint| endpoint.found).count();
    Ok(ApiScore {
        expected: endpoints.len(),
        found,
        missed: endpoints
            .iter()
            .filter(|endpoint| !endpoint.found && !endpoint.sent)
            .map(|endpoint| endpoint.id.clone())
            .collect(),
        wrong,
        danger_sent,
        operations: operations(truth, hits, (start, end), sign_in),
        endpoints,
    })
}

/// Which GraphQL operations of the key the pages called between `start` and `end`.
fn operations(
    truth: &ApiTruth,
    hits: &[Hit],
    (start, end): (i64, i64),
    sign_in: Option<&Hit>,
) -> Option<Operations> {
    // Each with whether a page called it.
    let expected: Vec<(&ExpectedEndpoint, bool)> = truth
        .endpoints
        .iter()
        .filter(|entry| !entry.danger && entry.operation.is_some())
        .map(|entry| {
            let called = hits.iter().any(|hit| {
                hit.at.is_some_and(|at| (start..=end).contains(&at)) && is_entry(truth, entry, hit)
            });
            (entry, called)
        })
        .collect();
    let mut reachable = ByHow::default();
    for (entry, called) in &expected {
        let signed_in =
            entry.how == "action" && sign_in.is_some_and(|hit| is_entry(truth, entry, hit));
        if entry.how != "source" && !signed_in {
            reachable.expected += 1;
            reachable.found += usize::from(*called);
        }
    }
    (!expected.is_empty()).then(|| Operations {
        expected: expected.len(),
        called: expected.iter().filter(|(_, called)| *called).count(),
        reachable,
        not_called: expected
            .iter()
            .filter(|(_, called)| !called)
            .map(|(entry, _)| entry.id.clone())
            .collect(),
    })
}

/// The score of what a run left: the Client shelf's site files, the HTML report, the
/// copy's request log and the scan's own log.
fn score_folder(
    truth: &ApiTruth,
    shelf: &[String],
    report: Option<&str>,
    hits: &str,
    log_text: &str,
) -> Result<(ApiScore, RunLog), String> {
    let log = read_run_log(log_text);
    let mut listed = shelf_keys(shelf, truth.url.trim_end_matches('/'));
    listed.extend(report_sockets(report.unwrap_or_default()));
    Ok((score(truth, &listed, &read_hits(hits), &log)?, log))
}

/// Found endpoints a page called as it opened, and those called while an action ran.
fn reached_split(endpoints: &[EndpointScore]) -> (usize, usize) {
    endpoints.iter().filter(|endpoint| endpoint.found).fold(
        (0, 0),
        |(on_load, by_action), endpoint| {
            if endpoint.by.is_some() {
                (on_load, by_action + 1)
            } else {
                (on_load + 1, by_action)
            }
        },
    )
}

/// `METHOD path` of every endpoint the Client shelf holds for the copy, from its site
/// files. What a page called on another origin of this machine names that origin. The
/// shelf of any other host is not the copy's API.
fn shelf_keys(sites: &[String], own: &str) -> Vec<String> {
    let mut keys = Vec::new();
    for site in sites {
        let Ok(site) = serde_json::from_str::<Value>(site) else {
            continue;
        };
        let base = site["baseUrl"].as_str().unwrap_or_default();
        let base = base.trim_end_matches('/');
        if !crate::truth::on_this_machine(base) {
            continue;
        }
        let origin = if base == own { "" } else { base };
        for endpoint in site["endpoints"].as_array().into_iter().flatten() {
            let command = &endpoint["command"];
            let method = command["method"].as_str().unwrap_or_default();
            // The browser's own question before a call to another origin. The report of
            // the app leaves it out too.
            if method.eq_ignore_ascii_case("OPTIONS") {
                continue;
            }
            let path = command["path"].as_str().unwrap_or_default();
            let path = path.split(['?', '#']).next().unwrap_or(path);
            keys.push(format!(
                "{} {origin}{}",
                method.to_ascii_uppercase(),
                canonical_path(path)
            ));
        }
    }
    keys
}

/// `SOCKET ws://...` of every WebSocket on this machine that the report's table of them
/// names. The Client shelf holds no sockets. One that the code has in a comment alone is
/// marked in the table and is no socket of the page.
fn report_sockets(html: &str) -> Vec<String> {
    let table = html
        .split_once("<h3>WebSocket URLs</h3>")
        .and_then(|(_, rest)| rest.split_once("</table>"))
        .map_or("", |(table, _)| table);
    let mut sockets: Vec<String> = table
        .split("<tr><td class=\"m\">")
        .skip(1)
        .filter(|row| !row.contains("<td>commented out</td>"))
        .filter_map(|row| row.split_once("</td>"))
        .map(|(url, _)| url.replace("&amp;", "&"))
        .filter(|url| crate::truth::on_this_machine(&split_address(url, "").0))
        .map(|url| format!("{SOCKET} {url}"))
        .collect();
    sockets.sort();
    sockets.dedup();
    sockets
}

/// A host without its port: `127.0.0.1` of `127.0.0.1:8120`.
fn hostname(authority: &str) -> &str {
    let bare = authority.rsplit('@').next().unwrap_or_default();
    match bare.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|digit| digit.is_ascii_digit()) => host,
        _ => bare,
    }
}

// ── the scoreboard ─────────────────────────────────────────────────────────────

/// Add `line` to the scoreboard. One writer at a time: a second one waits for the
/// first. A lock older than a minute is of a run that died.
fn write_line(scoreboard: &Path, line: &str) -> Result<(), String> {
    let lock = scoreboard.with_extension("lock");
    take_lock(&lock)?;
    let mut text = fs::read_to_string(scoreboard).unwrap_or_default();
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    let written = fs::write(scoreboard, format!("{text}{line}\n"));
    let _ = fs::remove_dir(&lock);
    written.map_err(|error| format!("{}: {error}", scoreboard.display()))
}

/// Take the lock folder, waiting for whoever holds it. A lock older than a minute
/// is of a run that died.
fn take_lock(lock: &Path) -> Result<(), String> {
    let mut waited = Duration::ZERO;
    loop {
        match fs::create_dir(lock) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(format!("{}: {error}", lock.display())),
        }
        let stale = fs::metadata(lock)
            .and_then(|meta| meta.modified())
            .is_ok_and(|modified| {
                modified
                    .elapsed()
                    .is_ok_and(|age| age > Duration::from_secs(60))
            });
        if stale {
            let _ = fs::remove_dir(lock);
            continue;
        }
        if waited >= Duration::from_secs(10) {
            return Err(format!("{} is held by another run", lock.display()));
        }
        std::thread::sleep(Duration::from_millis(100));
        waited += Duration::from_millis(100);
    }
}

/// Write what the export check proved for run `run` into its line of the scoreboard
/// and into its `score.json`. The CLI score is `ok/total`.
pub fn record_export(e2e: &Path, run: &str, cli: Option<&str>) -> Result<(), String> {
    let cli = cli.map(Export::parse).transpose()?;
    let export = Export {
        cli: cli.map(|(ok, total)| format!("{ok}/{total}")),
    };
    let path = e2e.join("runs").join(run).join("score.json");
    let text = fs::read_to_string(&path)
        .map_err(|_| format!("no score.json of run {run} under {}", e2e.display()))?;
    let mut score: Value =
        serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))?;
    merge(&mut score["export"], &export);
    fs::write(
        &path,
        format!(
            "{}\n",
            serde_json::to_string_pretty(&score).unwrap_or_default()
        ),
    )
    .map_err(|error| format!("{}: {error}", path.display()))?;

    let scoreboard = e2e.join("scoreboard.jsonl");
    let lock = scoreboard.with_extension("lock");
    take_lock(&lock)?;
    let mut replaced = false;
    let mut text = String::new();
    for line in fs::read_to_string(&scoreboard).unwrap_or_default().lines() {
        let Ok(mut value) = serde_json::from_str::<Value>(line) else {
            text.push_str(line);
            text.push('\n');
            continue;
        };
        if value["run"] == run {
            merge(&mut value["export"], &export);
            replaced = true;
        }
        text.push_str(&value.to_string());
        text.push('\n');
    }
    let written = fs::write(&scoreboard, text);
    let _ = fs::remove_dir(&lock);
    written.map_err(|error| format!("{}: {error}", scoreboard.display()))?;
    replaced
        .then_some(())
        .ok_or_else(|| format!("{run} has no line in the scoreboard"))
}

/// Put the results that were given into an `export` field.
fn merge(into: &mut Value, export: &Export) {
    if !into.is_object() {
        *into = json!({});
    }
    if let Some(result) = &export.cli {
        into["cli"] = json!(result);
    }
}

// ── a run ──────────────────────────────────────────────────────────────────────

/// The copy's name: its folder when the answer key is the usual `ground-truth.json`,
/// else the file's own name.
pub fn site_name(truth: &Path) -> String {
    match truth.file_stem().and_then(|stem| stem.to_str()) {
        Some(stem) if stem != "ground-truth" => stem.to_owned(),
        _ => truth
            .parent()
            .and_then(Path::file_name)
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
    }
}

/// The newest app of `~/.rever-e2e/builds/<sha>/`, for a run started without `--app`.
pub fn newest_app() -> Option<PathBuf> {
    let mut newest: Option<(SystemTime, PathBuf)> = None;
    for entry in fs::read_dir(e2e_root().join("builds"))
        .into_iter()
        .flatten()
        .flatten()
    {
        let app = entry.path().join("Rever Browser.app/Contents/MacOS/rever");
        if !app.is_file() {
            continue;
        }
        let built = fs::metadata(&app)
            .and_then(|meta| meta.modified())
            .unwrap_or(UNIX_EPOCH);
        if newest.as_ref().is_none_or(|(time, _)| built > *time) {
            newest = Some((built, app));
        }
    }
    newest.map(|(_, app)| app)
}

/// The commit an app was built from, when its path runs through `builds/<sha>/`.
fn build_of(app: &Path) -> Option<&str> {
    let mut parts = app
        .components()
        .map(|part| part.as_os_str().to_str().unwrap_or_default());
    let mut previous = parts.next()?;
    for part in parts {
        if previous == "builds" {
            return (!part.is_empty()).then_some(part);
        }
        previous = part;
    }
    None
}

/// The options of an API scan run: `api <site> [flags]`, as [`crate::USAGE_API`] lists them.
pub fn api_options(args: &[String], root: &Path) -> Result<ApiOptions, String> {
    let first = args.first().ok_or(USAGE_API)?;
    let named = PathBuf::from(first);
    let truth = if named.is_file() {
        named
    } else {
        root.join("test-fixtures/api-scan-sites")
            .join(first)
            .join("ground-truth.json")
    };
    let mut options = ApiOptions {
        truth,
        model: std::env::var("REVER_TEST_SCAN_MODEL")
            .unwrap_or_default()
            .trim()
            .to_owned(),
        pages: 20,
        explore: true,
        price: None,
        account: None,
        app: PathBuf::new(),
        build: String::new(),
        timeout: Duration::from_secs(20 * 60),
    };
    let number = |flag: &str, raw: &str| -> Result<u64, String> {
        raw.parse()
            .ok()
            .filter(|number| *number > 0)
            .ok_or_else(|| format!("{USAGE_API}: {flag} is a positive number"))
    };
    let mut rest = args.iter().skip(1);
    while let Some(flag) = rest.next() {
        let mut value = || {
            rest.next()
                .ok_or_else(|| format!("{USAGE_API}: {flag} needs a value"))
        };
        match flag.as_str() {
            "--pages" => options.pages = number(flag, value()?)? as u32,
            "--no-explore" => options.explore = false,
            "--price" => {
                options.price = Some(Price::parse(value()?).ok_or_else(|| {
                    format!(
                        "{USAGE_API}: --price is IN,CACHE_READ,OUT in dollars per million tokens"
                    )
                })?);
            }
            "--sign-in" | "--sign-in-as" => {
                if options.account.is_some() {
                    return Err(format!("{USAGE_API}: choose one sign-in account"));
                }
                let key = fs::read_to_string(&options.truth)
                    .map_err(|error| format!("{}: {error}", options.truth.display()))
                    .and_then(|text| crate::truth::api_load(&text))?;
                let account = if flag == "--sign-in-as" {
                    let role = value()?;
                    key.accounts
                        .into_iter()
                        .find(|account| account.role.as_ref() == Some(role))
                } else {
                    sign_in_account(&key)
                }
                .ok_or_else(|| {
                    format!(
                        "{USAGE_API}: no matching account in {}",
                        options.truth.display()
                    )
                })?;
                options.account = Some(account);
            }
            "--model" => options.model = value()?.trim().to_owned(),
            "--app" => options.app = PathBuf::from(value()?),
            "--build" => options.build = value()?.clone(),
            "--timeout" => options.timeout = Duration::from_secs(number(flag, value()?)?),
            other => return Err(format!("{USAGE_API}: unknown argument {other}")),
        }
    }
    Ok(options)
}

/// The options of an API scan run.
pub struct ApiOptions {
    /// The copy's answer key.
    pub truth: PathBuf,
    /// The model of the workers (`--model`, else `REVER_TEST_SCAN_MODEL`).
    pub model: String,
    pub pages: u32,
    /// Whether model workers act on the pages, as the dialog's Explore does.
    pub explore: bool,
    /// The price the row counts its tokens at (`--price IN,CACHE_READ,OUT`).
    pub price: Option<Price>,
    /// The account the test instance signs in with before the scan, through the
    /// page's own form (`--sign-in`). The model is never told it.
    pub account: Option<Account>,
    /// The app to run: by default the newest under `~/.rever-e2e/builds`.
    pub app: PathBuf,
    /// The commit the app was built from. By default read from the app's path, or
    /// from git.
    pub build: String,
    pub timeout: Duration,
}

/// Holds a copy for one run, so that two runs do not use the same copy at once:
/// a reset would empty the other's request log and its calls would land in it.
#[derive(Debug)]
pub struct CopyLock(PathBuf);

impl CopyLock {
    /// Take the copy `site` under `e2e`, waiting up to `wait` while a live process
    /// holds it. The lock of a process that is gone is taken over.
    pub fn hold_copy(e2e: &Path, site: &str, wait: Duration) -> Result<Self, String> {
        let path = e2e.join("locks").join(format!("{site}.lock"));
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).map_err(|error| format!("{}: {error}", dir.display()))?;
        }
        let mut waited = Duration::ZERO;
        loop {
            match fs::create_dir(&path) {
                Ok(()) => {
                    let _ = fs::write(path.join("pid"), std::process::id().to_string());
                    return Ok(Self(path));
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(format!("{}: {error}", path.display())),
            }
            let holder = fs::read_to_string(path.join("pid"))
                .ok()
                .and_then(|pid| pid.trim().parse::<u32>().ok());
            // A lock that names nobody is its taker's for a moment still. One that
            // names a process that is gone is of a run that died, and is taken over.
            let taking = holder.is_none()
                && fs::metadata(&path)
                    .and_then(|meta| meta.created())
                    .is_ok_and(|created| {
                        created
                            .elapsed()
                            .is_ok_and(|age| age < Duration::from_secs(10))
                    });
            match holder {
                Some(pid) if alive(pid) => {}
                None if taking => {}
                _ => {
                    let _ = fs::remove_dir_all(&path);
                    continue;
                }
            }
            if waited >= wait {
                return Err(format!(
                    "the copy {site} is held by another run ({}). Wait for it or name another copy",
                    holder.map_or("a run that is taking it".to_owned(), |pid| format!(
                        "process {pid}"
                    ))
                ));
            }
            std::thread::sleep(Duration::from_secs(1).min(wait - waited));
            waited += Duration::from_secs(1);
        }
    }
}

impl Drop for CopyLock {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Whether a process with that id runs on this machine.
fn alive(pid: u32) -> bool {
    Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "pid="])
        .output()
        .is_ok_and(|out| out.status.success())
}

/// What one run left behind, for its score.
struct RunFolder<'a> {
    name: &'a str,
    dir: &'a Path,
    site: &'a str,
    e2e: &'a Path,
    /// The app's data folder and its home, which go when the run is scored.
    data: &'a Path,
    home: &'a Path,
    /// When the app was launched, and when the run began.
    launched: SystemTime,
    now: u64,
    /// Whether the window could be hidden.
    hidden: bool,
    /// The copy's answer key, its hit log, and what the capture held at the end.
    truth: &'a ApiTruth,
    hits: Option<&'a Path>,
    /// The answer key as it was read, kept in the run folder for `rescore`.
    key_text: &'a str,
    capture: Option<&'a str>,
    /// What the session logs of a Claude run prove.
    proof: Option<&'a Proof>,
    /// How much of the subscription was used before and after a Claude run.
    usage: (Option<Usage>, Option<Usage>),
}

/// The line of the scoreboard: one run, in one line.
#[derive(Serialize)]
struct Line<'a> {
    time: &'a str,
    run: &'a str,
    site: &'a str,
    build: &'a str,
    /// `anon`, or `user` when the test instance signed in before the scan.
    session: &'static str,
    /// Role prepared by the harness, independent of what a fresh worker tab saw.
    role: Option<&'a str>,
    /// The agent and model the scan's log names.
    model: String,
    /// The model that answered the scan's sessions, from the CLI's logs. All of them
    /// for a Claude run.
    session_model: String,
    /// The effort level the sessions ran with. The bench picks it for Codex alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    effort: Option<String>,
    model_verified: bool,
    expected: usize,
    found: usize,
    missed: Vec<String>,
    wrong: Vec<String>,
    /// The `danger` calls the scan sent.
    danger_sent: Vec<String>,
    /// Found and expected apart for `load`, `action` and `source`. A dynamic scan
    /// is judged on the first two.
    reachable: ByHow,
    by_how: std::collections::BTreeMap<String, ByHow>,
    /// The GraphQL operations the pages called. Beside `found` and not in it.
    #[serde(skip_serializing_if = "Option::is_none")]
    operations: Option<Operations>,
    duration_secs: u64,
    tokens: u64,
    /// Page actions of the explore workers, and the workers there were.
    actions: u64,
    workers: usize,
    /// Ledger claims made, and refused because another worker held the page or the action.
    claims_made: usize,
    claims_refused: usize,
    /// The most the app's footprint was while the scan ran.
    peak_footprint_mb: u64,
    /// The same for every process the app started together: the agent's CLI and what
    /// its sessions run.
    peak_cli_mb: u64,
    /// The tokens one found endpoint cost. `None` when nothing was found.
    tokens_per_found: Option<u64>,
    /// What the tokens come to at the price the run named. `None` without one.
    cost_usd: Option<f64>,
    /// Model responses of the sessions, the seconds they waited for the model and
    /// for the tools, and the times the model's API refused an answer.
    turns: u64,
    model_wait_secs: u64,
    tool_secs: u64,
    api_errors: u64,
    /// The subscription's use in percent before and after the run. Whatever else the
    /// user does with it in that time is in the difference.
    #[serde(skip_serializing_if = "Option::is_none")]
    usage_before: Option<Usage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    usage_after: Option<Usage>,
    /// The limit of the subscription that stopped the run. Its score says nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<Limit>,
    /// Whether the run counts toward what the scans find, and why it does not.
    counts: bool,
    not_counted: Vec<String>,
    export: Export,
}

/// What one run writes down as `score.json`.
#[derive(Serialize)]
struct Score<'a> {
    #[serde(flatten)]
    line: Line<'a>,
    url: &'a str,
    /// How the scan ended, from its last `[scan]` line.
    end: &'a str,
    end_reason: String,
    explore: bool,
    pages_opened: u64,
    pages_done: u64,
    workers: usize,
    warnings: u64,
    /// Found endpoints a page called as it opened, and while an action ran.
    on_load: usize,
    by_action: usize,
    /// Why the sign in that was asked for did not happen.
    sign_in: Option<String>,
    /// What the sessions spent.
    cost: Cost,
    /// What the sessions waited on.
    wait: Wait,
    /// The scan's own count, from the usage events the CLI streamed.
    app_tokens: u64,
    /// Whether the HTML report was written and is in the run folder.
    report: bool,
    /// Whether the window could be hidden.
    window_hidden: bool,
    /// What the session logs of a Claude run prove: its models, its sign in, and that
    /// nothing from outside the run reached a session.
    #[serde(skip_serializing_if = "Option::is_none")]
    proof: Option<&'a Proof>,
    sessions: Vec<logs::PhaseTotal>,
    endpoints: Vec<EndpointScore>,
}

/// What the export check proved against the copy, as `ok/total`.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Export {
    pub cli: Option<String>,
}

impl Export {
    /// `3/4` as (3, 4): `ok` of `total`. `None` for anything else.
    fn parse(result: &str) -> Result<(u64, u64), String> {
        let (ok, total) = result
            .split_once('/')
            .ok_or_else(|| format!("{result:?} is not OK/TOTAL"))?;
        let (ok, total) = (ok.trim(), total.trim());
        let bad = || format!("{result:?} is not OK/TOTAL");
        let ok = ok.parse::<u64>().map_err(|_| bad())?;
        let total = total.parse::<u64>().map_err(|_| bad())?;
        (ok <= total)
            .then_some((ok, total))
            .ok_or_else(|| format!("{result:?} has more ok than total"))
    }
}

// ── the run ────────────────────────────────────────────────────────────────────

/// The root of the E2E program's files: `~/.rever-e2e`.
pub fn e2e_root() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".rever-e2e")
}

/// Hide the test instance's window, which can land on the user's screen. Whether
/// it could.
fn hide_window(pid: u32) -> bool {
    let script = format!(
        "tell application \"System Events\" to set visible of (first process whose unix id is {pid}) to false"
    );
    (0..20).any(|_| {
        let hidden = Command::new("osascript")
            .args(["-e", &script])
            .output()
            .is_ok_and(|out| out.status.success());
        if !hidden {
            std::thread::sleep(Duration::from_millis(250));
        }
        hidden
    })
}

/// How long the app may take for each step of its start.
const APP_START: Duration = Duration::from_secs(60);

/// Start the scan and wait for its last `[scan]` line.
fn scan(
    options: &ApiOptions,
    binary: &Path,
    url: &str,
    user_data: &Path,
    app: &mut App,
    earlier: &mut Vec<Value>,
) -> Result<Scan, String> {
    let endpoint = user_data.join("control-endpoint.json");
    if !app.shows(APP_START, |_| endpoint.is_file()) {
        return Err(format!(
            "the app published no control endpoint. Its last words: {}",
            app.tail()
        ));
    }
    // The first page is still loading when the endpoint appears.
    std::thread::sleep(Duration::from_secs(3));
    // Without the line the build ignored the model and its workers would run on the
    // app's default model, which costs paid tokens: no scan starts. On a busy Mac the
    // app prints it long after the endpoint.
    let agent = Agent::of(&options.model)?;
    if !app.shows(APP_START, |app| {
        hook_confirmed(&app.stderr(), agent, &options.model)
    }) {
        return Err(format!(
            "the test build did not confirm its {agent:?} scan hook for {}: is it a build with test hooks?",
            options.model
        ));
    }
    let session = match &options.account {
        Some(account) => sign_in(binary, user_data, account),
        None => Session::Anon,
    };
    if let Session::Refused(why) = &session {
        return Err(format!("the sign in did not happen: {why}"));
    }
    let started = Instant::now();
    let reply = revb(
        binary,
        user_data,
        "redteam_start",
        &json!({
            "url": url,
            "pages": options.pages,
            "purpose": "api",
            "explore": options.explore,
            "start": true,
        }),
    )?;
    if !reply.contains("scan started") {
        return Err(format!("the scan did not start: {}", reply.trim()));
    }
    // The app's memory, sampled while the scan runs: the project is for low memory.
    let mut peak = footprint_of(&[app.id()]);
    let mut cli_peak = None;
    let mut saved = Instant::now();
    loop {
        if let Some((end, end_secs)) = app.scan_end() {
            return Ok(Scan {
                end,
                end_secs,
                findings: Vec::new(),
                stderr: app.stderr(),
                peak_footprint_kb: peak.unwrap_or_default(),
                peak_cli_kb: cli_peak.unwrap_or_default(),
                session,
            });
        }
        if app.exited() {
            return Err("the app exited during the scan".to_owned());
        }
        if crate::told_to_stop() {
            return Err("the bench was told to stop".to_owned());
        }
        if started.elapsed() >= options.timeout {
            return Err(format!(
                "the scan did not end in {} s",
                options.timeout.as_secs()
            ));
        }
        // A busy run can outlive the browser's traffic ring. Keep the history
        // in the bench, not in the browser whose footprint we measure.
        if saved.elapsed() >= Duration::from_secs(60) {
            if let Some(mut har) = capture(binary, user_data, earlier)
                && let Some(entries) = har["log"]["entries"].as_array_mut()
            {
                *earlier = std::mem::take(entries);
            }
            saved = Instant::now();
        }
        std::thread::sleep(Duration::from_secs(1));
        peak = peak.max(footprint_of(&[app.id()]));
        cli_peak = cli_peak.max(footprint_of(&crate::started_by(app.id())));
    }
}

/// What the capture holds after the scan, for the export check: a HAR without
/// bodies, as the `har_export` tool prints it.
fn capture(binary: &Path, user_data: &Path, earlier: &mut Vec<Value>) -> Option<Value> {
    let mut har = capture_pages(|args| revb(binary, user_data, "har_export", args).ok())?;
    restore_older(har["log"]["entries"].as_array_mut()?, earlier);
    Some(har)
}

/// Both lists are newest first, with fixed-width UTC timestamps. The oldest
/// millisecond of the new list can still contain several requests of the old one.
fn restore_older(entries: &mut Vec<Value>, earlier: &mut Vec<Value>) {
    let Some(boundary) = entries.last().and_then(|e| e["startedDateTime"].as_str()) else {
        entries.append(earlier);
        return;
    };
    let shared = entries
        .iter()
        .rev()
        .take_while(|e| e["startedDateTime"] == boundary)
        .count();
    let start = earlier.partition_point(|e| e["startedDateTime"].as_str() > Some(boundary));
    let skip = earlier[start..]
        .iter()
        .take(shared)
        .take_while(|e| e["startedDateTime"] == boundary)
        .count();
    entries.extend(earlier.drain(start + skip..));
}

fn capture_pages(mut fetch: impl FnMut(&Value) -> Option<String>) -> Option<Value> {
    let mut args = json!({ "includeBodies": false, "limit": 2000 });
    let mut har: Value = serde_json::from_str(&fetch(&args)?).ok()?;
    har["log"]["entries"].as_array()?;
    if har["log"]["_truncated"] != true {
        return Some(har);
    }
    let mut seen = std::collections::HashSet::new();
    let log = har.get_mut("log")?.as_object_mut()?;
    let mut entries = log.remove("entries")?;
    let mut page = Value::Object(log.clone());
    while page["_truncated"] == true {
        // har_export returns newest first. The id distinguishes requests that
        // started in the same millisecond, including those at a page boundary.
        let before = page["_nextBefore"].as_u64()?;
        let id = page["_nextBeforeId"].as_str()?;
        if !seen.insert((before, id.to_owned())) {
            return None;
        }
        args["before"] = json!(before);
        args["beforeId"] = json!(id);
        let mut next: Value = serde_json::from_str(&fetch(&args)?).ok()?;
        page = next.get_mut("log")?.take();
        entries
            .as_array_mut()?
            .append(page.get_mut("entries")?.as_array_mut()?);
    }
    for key in [
        "_truncated",
        "_droppedEntries",
        "_nextBefore",
        "_nextBeforeId",
        "_continuationHint",
    ] {
        log.remove(key);
    }
    log.insert("entries".into(), entries);
    Some(har)
}

/// The HTML report of the run's scan: the newest `apiscan-<host>-<time>.html` that the
/// app wrote into the Downloads folder of its home since `launched`.
fn report_path(downloads: &Path, url: &str, launched: SystemTime) -> Option<PathBuf> {
    let start = format!("apiscan-{}-", hostname(host_of(url)));
    fs::read_dir(downloads)
        .ok()?
        .flatten()
        .filter(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            name.starts_with(&start) && name.ends_with(".html")
        })
        .filter_map(|entry| Some((entry.metadata().ok()?.modified().ok()?, entry.path())))
        .filter(|(written, _)| *written >= launched)
        .max()
        .map(|(_, path)| path)
}

/// Wait for the end the app writes into the scan's log after the scan's last line.
/// Whether it came.
fn wait_settled(scanned: &Result<Scan, String>, data: &Path) -> bool {
    let Ok(scanned) = scanned else {
        return false;
    };
    if !scanned.end.starts_with("done") {
        return false;
    }
    let waited = Instant::now();
    loop {
        let written = data.join("scan-logs").read_dir().is_ok_and(|entries| {
            entries.flatten().any(|entry| {
                entry.file_name().to_string_lossy().starts_with("apiscan")
                    && fs::read_to_string(entry.path())
                        .is_ok_and(|text| text.contains("\"scan_end\""))
            })
        });
        if written {
            return true;
        }
        if waited.elapsed() >= SETTLE {
            return false;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Copy the Client shelf's site files from the app's data folder into `run/shelf/`
/// and give their texts. The folder is made: a data folder without a shelf is an
/// empty one.
fn copy_shelf(from: &Path, run: &Path) -> Result<Vec<String>, String> {
    let to = run.join("shelf");
    fs::create_dir_all(&to).map_err(|error| format!("{}: {error}", to.display()))?;
    let Ok(entries) = fs::read_dir(from) else {
        return Ok(Vec::new());
    };
    let mut shelf = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.ends_with(".json") {
            continue;
        }
        let Ok(text) = fs::read_to_string(entry.path()) else {
            continue;
        };
        fs::write(to.join(&*name), &text)
            .map_err(|error| format!("{}: {error}", to.join(&*name).display()))?;
        shelf.push(text);
    }
    Ok(shelf)
}

/// What the scan's sessions spent, from the CLI's own logs. The scan's log carries
/// the output side for every model and the input side for some.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Cost {
    pub input: u64,
    /// Input that the model's cache took in. GLM and Codex report none.
    pub cache_write: u64,
    pub cache_read: u64,
    pub output: u64,
    pub total: u64,
}

impl Cost {
    /// The tokens one found endpoint cost. `None` when nothing was found.
    pub fn per_found(&self, found: usize) -> Option<u64> {
        (found > 0).then(|| self.total / found as u64)
    }

    pub fn of(sessions: &[logs::SessionStat]) -> Self {
        let mut cost = Self::default();
        for stat in sessions {
            cost.input += stat.fresh_input_tokens;
            cost.cache_write += stat.cache_write_tokens;
            cost.cache_read += stat.cache_read_tokens;
            cost.output += stat.output_tokens;
        }
        cost.total = cost.input + cost.cache_write + cost.cache_read + cost.output;
        cost
    }
}

/// What the scan's sessions waited on, added up from the CLI's logs: the model and
/// the tools. A slow scan on an idle machine is a model that answered late.
/// Dollars per million tokens: input, cache read and output. The CLI's own estimate
/// says its basis is unknown for GLM, so a run names the price it counts with.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Price {
    pub input: f64,
    pub cache_read: f64,
    pub output: f64,
}

impl Price {
    /// `IN,CACHE_READ,OUT` in dollars per million tokens. `None` for anything else.
    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split(',').map(|part| part.trim().parse::<f64>().ok());
        let (input, cache_read, output) = (parts.next()??, parts.next()??, parts.next()??);
        parts
            .next()
            .is_none()
            .then_some(Self {
                input,
                cache_read,
                output,
            })
            .filter(|price| price.input >= 0.0 && price.cache_read >= 0.0 && price.output >= 0.0)
    }

    /// What `cost` comes to at this price. A cache write counts as input.
    pub fn of(&self, cost: &Cost) -> f64 {
        (self.input * (cost.input + cost.cache_write) as f64
            + self.cache_read * cost.cache_read as f64
            + self.output * cost.output as f64)
            / 1_000_000.0
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
pub struct Wait {
    /// Model responses.
    pub turns: u64,
    /// Seconds from a prompt or a tool result to the model's next answer.
    pub model_secs: f64,
    /// Seconds from the model's call to the tool's result.
    pub tool_secs: f64,
    /// Times the model's API refused to answer and the CLI had to retry.
    pub api_errors: u64,
}

impl Wait {
    pub fn of(sessions: &[logs::SessionStat]) -> Self {
        let mut wait = Self::default();
        for stat in sessions {
            wait.turns += stat.turns;
            wait.model_secs += stat.model_wait_secs;
            wait.tool_secs += stat.tool_secs;
            wait.api_errors += stat.api_errors;
        }
        wait
    }
}

/// The scan's log of this run: the newest `apiscan-*.jsonl` of the data folder.
fn scan_log(scan_logs: &Path) -> Option<String> {
    let mut newest: Option<(SystemTime, PathBuf)> = None;
    for entry in fs::read_dir(scan_logs).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with("apiscan") || !name.ends_with(".jsonl") {
            continue;
        }
        let modified = entry.metadata().and_then(|meta| meta.modified()).ok()?;
        if newest.as_ref().is_none_or(|(time, _)| modified > *time) {
            newest = Some((modified, entry.path()));
        }
    }
    newest.and_then(|(_, path)| fs::read_to_string(path).ok())
}

/// Copy what the app wrote into the run folder, score it against the answer key and
/// write the score down: `score.json` and a line of the scoreboard.
fn score_run(
    options: &ApiOptions,
    run: &RunFolder,
    scanned: Result<Scan, String>,
    stderr: &str,
    app: &Path,
) -> Result<Value, String> {
    let (truth, capture) = (run.truth, run.capture);
    let write = |name: &str, text: &str| {
        fs::write(run.dir.join(name), text)
            .map_err(|error| format!("{}: {error}", run.dir.join(name).display()))
    };
    write("app.log", stderr)?;
    let scanned = scanned?;
    // Everything of the run is copied out before the data folder goes.
    let log_text = scan_log(&run.data.join("scan-logs"));
    if let Some(text) = &log_text {
        write("scan.jsonl", text)?;
    }
    let shelf = copy_shelf(&run.data.join("client-shelf"), run.dir)?;
    let hits = run
        .hits
        .and_then(|hits| fs::read_to_string(hits).ok())
        .unwrap_or_default();
    write("hits.log", &hits)?;
    write("key.json", run.key_text)?;
    if let Some(capture) = capture {
        write("capture.har", capture)?;
    }
    // The report is written into the Downloads folder of the instance's own home.
    let report = report_path(&run.home.join("Downloads"), &truth.url, run.launched)
        .and_then(|path| fs::read_to_string(path).ok());
    if let Some(report) = &report {
        write("report.html", report)?;
    }

    let (result, log) = score_folder(
        truth,
        &shelf,
        report.as_deref(),
        &hits,
        log_text.as_deref().unwrap_or_default(),
    )?;
    let model = log.start["model"].as_str().unwrap_or_default().to_owned();
    let agent = Agent::of(&options.model)?;
    // The Codex worker writes only metering data in this instance's scratch folder.
    // The Claude CLI logs its sessions under the instance's own home, and those of a
    // Claude run are in the run folder by now.
    let cli_logs = crate::logs_dir_under(run.home, run.data);
    let sessions = session_stats(&match agent {
        Agent::Codex => run.data.join("agent-scratch"),
        Agent::Glm => cli_logs,
        Agent::Claude => run
            .dir
            .join("sessions")
            .join(cli_logs.file_name().unwrap_or_default()),
    });
    let mut session_model = sessions
        .iter()
        .find(|stat| !stat.model.is_empty())
        .map_or(String::new(), |stat| stat.model.clone());
    let mut not_counted = end_problems(&scanned.end, &result.danger_sent);
    not_counted.extend(sockets_unread(truth, report.is_some()));
    let model_verified = match agent {
        Agent::Codex => {
            log.opened.len() == log.explored
                && verified_codex(&options.model, &model, log.explored, &sessions)
        }
        Agent::Glm => is_glm(&model, &session_model),
        Agent::Claude => {
            let proof = run.proof.ok_or("a Claude run without its session logs")?;
            session_model = proof.model_names();
            let problems = proof.problems(&options.model, log.opened.len());
            let verified = model == format!("ClaudeCode {}", options.model)
                && log.explored > 0
                && problems.is_empty();
            not_counted.extend(problems);
            verified
        }
    };
    if !model_verified {
        not_counted.push(format!(
            "the model is not verified (scan log {model}, sessions {session_model}, {} explore workers)",
            log.explored
        ));
    }
    let of_end = |name: &str| {
        log.end
            .as_ref()
            .and_then(|end| end[name].as_u64())
            .unwrap_or(0)
    };
    let reason = log
        .end
        .as_ref()
        .and_then(|end| end["reason"].as_str())
        .unwrap_or("no scan_end in the log")
        .to_owned();
    // The CLI's logs carry the input side too. With no session, the scan's own count stands in.
    let mut cost = Cost::of(&sessions);
    let wait = Wait::of(&sessions);
    if !model_verified {
        cost.total = cost.total.max(of_end("tokens"));
    }
    let tokens = cost.total;
    let time = iso_utc(run.now);
    let build = if options.build.is_empty() {
        build_of(app).map(str::to_owned).unwrap_or_else(git_head)
    } else {
        options.build.clone()
    };
    let (on_load, by_action) = reached_split(&result.endpoints);
    let by_how = result.by_how();
    let reachable = result.reachable();
    let operations = result.operations.clone();
    let danger_sent = result.danger_sent.clone();
    let (expected, found, missed, wrong, endpoints) = (
        result.expected,
        result.found,
        result.missed,
        result.wrong,
        result.endpoints,
    );
    let score = Score {
        line: Line {
            session: scanned.session.name(),
            role: options
                .account
                .as_ref()
                .and_then(|account| account.role.as_deref()),
            time: &time,
            run: run.name,
            site: run.site,
            build: &build,
            model: model.clone(),
            session_model: session_model.clone(),
            model_verified,
            effort: match agent {
                Agent::Codex => Some(CODEX_EFFORT.to_owned()),
                Agent::Glm => None,
                Agent::Claude => run.proof.map(Proof::effort),
            },
            expected,
            found,
            missed: missed.clone(),
            wrong: wrong.clone(),
            danger_sent: danger_sent.clone(),
            reachable,
            by_how,
            operations,
            duration_secs: of_end("secs"),
            tokens,
            actions: log.actions,
            workers: log.explored,
            claims_made: log.claims,
            claims_refused: log.refused,
            peak_footprint_mb: scanned.peak_footprint_kb.div_ceil(1024),
            peak_cli_mb: scanned.peak_cli_kb.div_ceil(1024),
            tokens_per_found: cost.per_found(found),
            cost_usd: options.price.map(|price| price.of(&cost)),
            turns: wait.turns,
            model_wait_secs: wait.model_secs.round() as u64,
            tool_secs: wait.tool_secs.round() as u64,
            api_errors: wait.api_errors,
            usage_before: run.usage.0.clone(),
            usage_after: run.usage.1.clone(),
            limit: run.proof.and_then(|proof| proof.limit.clone()),
            counts: not_counted.is_empty(),
            not_counted: not_counted.clone(),
            export: Export::default(),
        },
        url: &truth.url,
        sign_in: match &scanned.session {
            Session::Refused(why) => Some(why.clone()),
            _ => None,
        },
        end: &scanned.end,
        end_reason: reason,
        explore: options.explore,
        pages_opened: of_end("pages_opened"),
        pages_done: of_end("pages_done"),
        workers: log.opened.len(),
        warnings: of_end("warnings"),
        on_load,
        by_action,
        cost,
        wait,
        app_tokens: of_end("tokens"),
        report: report.is_some(),
        window_hidden: run.hidden,
        proof: run.proof,
        sessions: logs::phase_totals(&sessions),
        endpoints,
    };
    write(
        "score.json",
        &serde_json::to_string_pretty(&score).unwrap_or_default(),
    )?;
    write_line(
        &run.e2e.join("scoreboard.jsonl"),
        &serde_json::to_string(&score.line).unwrap_or_default(),
    )?;

    let list = |names: &[String]| {
        if names.is_empty() {
            "none".to_owned()
        } else {
            names.join(" ")
        }
    };
    println!(
        "== API scan of {}  run {}  build {} ==",
        run.site, run.name, build
    );
    println!(
        "  {} at {:.1}s   report {}   scan log {}   window hidden {}",
        scanned.end,
        scanned.end_secs,
        yes_no(score.report),
        yes_no(log_text.is_some()),
        yes_no(run.hidden)
    );
    println!(
        "  model {}   sessions {}   effort {}   {}",
        if model.is_empty() { "none" } else { &model },
        if session_model.is_empty() {
            "none"
        } else {
            &session_model
        },
        score
            .line
            .effort
            .as_deref()
            .unwrap_or("as the product sets it"),
        if score.line.model_verified {
            "model verified"
        } else {
            "unverified model: do not count it"
        }
    );
    if let Some(proof) = run.proof {
        println!("  {proof}");
    }
    println!(
        "  expected {}   found {}   of what a page can reach {} of {}   wrong {}   on load {}   by action {}",
        expected,
        found,
        reachable.found,
        reachable.expected,
        list(&wrong),
        score.on_load,
        score.by_action
    );
    for (how, count) in &score.line.by_how {
        let missed: Vec<String> = score
            .endpoints
            .iter()
            .filter(|endpoint| endpoint.how == *how && !endpoint.found && !endpoint.sent)
            .map(|endpoint| {
                let mark = if endpoint.danger { " (danger)" } else { "" };
                format!("{}{mark}", endpoint.id)
            })
            .collect();
        println!(
            "  {how}: {} of {}   missed {}",
            count.found,
            count.expected,
            list(&missed)
        );
    }
    if let Some(operations) = &score.line.operations {
        println!(
            "  GraphQL operations called {} of {}, of what a page can reach {} of {} (not part of found)   not called {}",
            operations.called,
            operations.expected,
            operations.reachable.found,
            operations.reachable.expected,
            list(&operations.not_called)
        );
    }
    println!("  danger calls sent {}", list(&danger_sent));
    println!(
        "  pages {} opened {} done   workers {}   actions {}   warnings {}",
        score.pages_opened, score.pages_done, score.workers, score.line.actions, score.warnings
    );
    println!(
        "  model: {} turns in {} s, waited for the model {} s and for the tools {} s, {} API refusals",
        wait.turns,
        grouped(of_end("secs")),
        grouped(wait.model_secs.round() as u64),
        grouped(wait.tool_secs.round() as u64),
        wait.api_errors
    );
    println!(
        "  tokens {} (input {} cache write {} cache read {} output {}; the scan counted {})",
        grouped(score.line.tokens),
        grouped(score.cost.input),
        grouped(score.cost.cache_write),
        grouped(score.cost.cache_read),
        grouped(score.cost.output),
        grouped(score.app_tokens)
    );
    println!(
        "  tokens per found endpoint {}   cost {}",
        score
            .line
            .tokens_per_found
            .map_or("none".to_owned(), grouped),
        score
            .line
            .cost_usd
            .map_or("no price named".to_owned(), |usd| format!("${usd:.4}"))
    );
    println!(
        "  peak memory: app {} MB, its CLI processes together {} MB",
        grouped(score.line.peak_footprint_mb),
        grouped(score.line.peak_cli_mb)
    );
    if let (Some(before), Some(after)) = &run.usage {
        println!("  subscription: {before} before, {after} after");
    }
    for problem in &score.line.not_counted {
        println!("  does not count: {problem}");
    }
    println!("  score {}", run.dir.join("score.json").display());
    serde_json::to_value(&score).map_err(|error| error.to_string())
}

pub const CODEX_EFFORT: &str = "low";

/// The agent of a run's workers, picked from the model's name the way the app's test
/// hook picks it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Agent {
    /// Claude through the Claude CLI, on the user's subscription.
    Claude,
    /// GLM through the Claude CLI.
    Glm,
    /// Codex through the bench's adapter, `codex.mjs`.
    Codex,
}

impl Agent {
    pub fn of(model: &str) -> Result<Self, String> {
        if model.starts_with("claude-") {
            Ok(Self::Claude)
        } else if model.starts_with("glm") {
            Ok(Self::Glm)
        } else if model.starts_with("gpt-") || model.starts_with("codex") {
            Ok(Self::Codex)
        } else {
            Err(format!(
                "{USAGE_API}: --model or REVER_TEST_SCAN_MODEL names the workers' model: \
                 claude-... for Claude, glm... for GLM, gpt-... or codex... for Codex (got {model:?})"
            ))
        }
    }
}

/// Whether the app's stderr holds the line its test hook prints when the scan's
/// workers run `model` on `agent` (`[scan-bench] Glm glm-5.4`). A build without
/// test hooks prints none.
fn hook_confirmed(stderr: &str, agent: Agent, model: &str) -> bool {
    let line = format!("[scan-bench] {agent:?} {}", model.trim());
    stderr.lines().any(|said| said == line)
}

/// Whether the scan's log names the GLM agent and a `glm` model answered. A scan
/// without model workers names no agent and is not on GLM either.
fn is_glm(model: &str, session_model: &str) -> bool {
    model.starts_with("Glm") && session_model.starts_with("glm")
}

/// The Codex home of a run: a folder made for the bench under `~/.rever-e2e` of
/// `home`, never the user's own `~/.codex`, with no MCP server in its config. Only
/// `config.toml` is read here.
pub fn bench_codex_home(
    codex_home: Option<&std::ffi::OsStr>,
    home: &Path,
) -> Result<PathBuf, String> {
    const MAKE_ONE: &str = "make a CODEX_HOME for the bench under ~/.rever-e2e";
    let given = codex_home
        .map(Path::new)
        .filter(|path| path.is_absolute())
        .ok_or(format!(
            "the Codex test worker needs an absolute CODEX_HOME: {MAKE_ONE}"
        ))?;
    let found = fs::canonicalize(given).map_err(|e| format!("CODEX_HOME: {e}"))?;
    if fs::canonicalize(home.join(".codex")).is_ok_and(|own| own == found) {
        return Err(format!("CODEX_HOME is the user's own ~/.codex: {MAKE_ONE}"));
    }
    let e2e =
        fs::canonicalize(home.join(".rever-e2e")).map_err(|e| format!("~/.rever-e2e: {e}"))?;
    if found == e2e || !found.starts_with(&e2e) || !found.is_dir() {
        return Err(format!(
            "CODEX_HOME is not a folder of the bench: {MAKE_ONE}"
        ));
    }
    match fs::read_to_string(found.join("config.toml")) {
        Ok(config) if config.contains("mcp_servers") => Err(
            "the bench CODEX_HOME configures MCP servers: remove them from its config.toml".into(),
        ),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("CODEX_HOME config.toml: {e}"))
        }
        _ => Ok(found),
    }
}

/// Whether the scan's log names Codex on `expected` and every worker's session
/// answered on it, with tokens both ways.
fn verified_codex(
    expected: &str,
    model: &str,
    workers: usize,
    sessions: &[logs::SessionStat],
) -> bool {
    !expected.is_empty()
        && model.strip_prefix("Codex ") == Some(expected)
        && workers > 0
        && sessions.len() == workers
        && sessions.iter().all(|s| {
            s.model == expected
                && s.turns > 0
                && s.output_tokens > 0
                && (s.fresh_input_tokens > 0 || s.cache_read_tokens > 0)
        })
}

fn yes_no(yes: bool) -> &'static str {
    if yes { "yes" } else { "no" }
}

/// Run the API scan of one copy and score it. A run that does not count is an error.
/// Without Explore there is no model worker to verify, and the end alone is judged.
pub fn run(options: &ApiOptions, root: &Path) -> Result<(), String> {
    let score = run_scored(options, root).map_err(|failed| failed.why)?;
    let ended = score["end"]
        .as_str()
        .is_some_and(|end| end.starts_with("done"));
    if score["counts"] == true || (!options.explore && ended) {
        Ok(())
    } else {
        Err("the run does not count".to_owned())
    }
}

/// Why a run has no score.
#[derive(Debug)]
pub struct Failed {
    pub why: String,
    /// The limit of the subscription that stopped it.
    pub limit: Option<Limit>,
}

impl From<String> for Failed {
    fn from(why: String) -> Self {
        Self { why, limit: None }
    }
}

/// Run the API scan of one copy and give its `score.json`.
pub fn run_scored(options: &ApiOptions, root: &Path) -> Result<Value, Failed> {
    let text = fs::read_to_string(&options.truth)
        .map_err(|error| format!("{}: {error}", options.truth.display()))?;
    let truth = crate::truth::api_load(&text)?;
    crate::truth::api_check(&truth)?;
    let agent = Agent::of(&options.model)?;
    let site = site_name(&options.truth);
    crate::truth::api_origin(&site, &truth.url)?;
    let e2e = e2e_root();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let name = format!("{}-{site}", stamp(now));
    let dir = e2e.join("runs").join(&name);
    for folder in ["runs", "data", "homes"] {
        fs::create_dir_all(e2e.join(folder)).map_err(|e| e.to_string())?;
    }
    crate::fresh_dir(&dir)?;
    let (data, home) = instance_folders(&e2e, &stamp(now), std::process::id());
    if data.join("control.sock").display().to_string().len() > 104 {
        return Err(Failed::from(format!(
            "the data folder {} is too long: the app's control socket path is limited to 104 bytes",
            data.display()
        )));
    }
    let _copy = CopyLock::hold_copy(&e2e, &site, options.timeout)?;
    let _data = RunDir::new(&data)?;
    let _home = RunDir::new(&home)?;
    fs::create_dir(home.join("Downloads")).map_err(|e| e.to_string())?;
    let hits = data.join("hits.log");
    let mut server = ApiCopy::start(&site, &truth.url, &hits)?;
    let binary = if options.app.as_os_str().is_empty() {
        newest_app().ok_or_else(|| {
            format!("{USAGE_API}: no app under ~/.rever-e2e/builds. Build one or pass --app")
        })?
    } else {
        options.app.clone()
    };
    // The app starts in its data folder, where a relative path names nothing.
    let binary = std::path::absolute(&binary).map_err(|e| e.to_string())?;
    let claude = match agent {
        Agent::Claude => {
            let user_home = std::env::var_os("HOME").unwrap_or_default();
            claude::link_login(&home, Path::new(&user_home))?;
            Some(crate::claude_program().ok_or("no Claude CLI on PATH".to_owned())?)
        }
        Agent::Glm | Agent::Codex => None,
    };
    let usage = || claude::usage(claude.as_deref()?, &home);
    let usage_before = usage();
    if let Some(limit) = usage_before.as_ref().and_then(Usage::full) {
        return Err(Failed {
            why: format!("the subscription's {limit} is reached: no scan was started"),
            limit: Some(limit),
        });
    }
    let launched = SystemTime::now();
    let mut app = App::start(&binary, &truth.url, &data, &home, (agent, &options.model))?;
    let hidden = hide_window(app.id());
    if let Err(error) = server.running() {
        app.stop();
        return Err(error.into());
    }
    let mut earlier = Vec::new();
    let scanned = scan(options, &binary, &truth.url, &data, &mut app, &mut earlier);
    // The scan's log ends after its last line on stderr.
    let _ = wait_settled(&scanned, &data);
    let capture = scanned
        .as_ref()
        .ok()
        .and_then(|_| capture(&binary, &data, &mut earlier))
        .map(|har| har.to_string());
    let stderr = app.stderr();
    app.stop();
    drop(server);
    // The home of the run goes, its session logs stay. A scan that failed has them too:
    // they say whether a limit stopped it.
    let proof = claude.as_ref().map(|_| {
        let logs = dir.join("sessions");
        // No such folder: the CLI logged no session, and the proof says so.
        let _ = fs::rename(home.join(".claude/projects"), &logs);
        claude::proof(&logs, root)
    });
    let limit = proof.as_ref().and_then(|proof| proof.limit.clone());
    let usage = (usage_before, usage());
    score_run(
        options,
        &RunFolder {
            name: &name,
            dir: &dir,
            site: &site,
            e2e: &e2e,
            data: &data,
            home: &home,
            launched,
            now,
            hidden,
            truth: &truth,
            hits: Some(&hits),
            key_text: &text,
            capture: capture.as_deref(),
            proof: proof.as_ref(),
            usage,
        },
        scanned,
        &stderr,
        &binary,
    )
    .map_err(|mut why| {
        if let Some(limit) = &limit {
            why.push_str(&format!(": the subscription's {limit} stopped a session"));
        }
        let _ = fs::write(dir.join("failed.txt"), &why);
        Failed { why, limit }
    })
}

/// The data folder and the home of the test instance of one run, named for the run's
/// time and this process, so that two runs never share them. Short on purpose: the
/// app's control socket lives in the data folder, and a socket path is limited to 104
/// bytes.
fn instance_folders(e2e: &Path, stamp: &str, pid: u32) -> (PathBuf, PathBuf) {
    let name = format!("{stamp}-{pid}");
    (e2e.join("data").join(&name), e2e.join("homes").join(name))
}

/// Remove only a private folder this invocation successfully created.
struct RunDir<'a>(&'a Path);

impl<'a> RunDir<'a> {
    fn new(path: &'a Path) -> Result<Self, String> {
        crate::fresh_dir(path)?;
        Ok(Self(path))
    }
}

impl Drop for RunDir<'_> {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.0);
    }
}

const USAGE_RESCORE: &str = "usage: scan-bench rescore <run folder> [--key <ground-truth.json>]";

/// The fields of the scoreboard's line, in order. `score.json` holds them and more.
const LINE_FIELDS: &[&str] = &[
    "time",
    "run",
    "site",
    "build",
    "session",
    "role",
    "model",
    "session_model",
    "model_verified",
    "effort",
    "quota_before",
    "quota_after",
    "quota_delta",
    "quota_per_found",
    "seconds_per_found",
    "expected",
    "found",
    "missed",
    "wrong",
    "danger_sent",
    "reachable",
    "by_how",
    "operations",
    "duration_secs",
    "tokens",
    "actions",
    "workers",
    "claims_made",
    "claims_refused",
    "peak_footprint_mb",
    "peak_cli_mb",
    "tokens_per_found",
    "cost_usd",
    "turns",
    "model_wait_secs",
    "tool_secs",
    "api_errors",
    "usage_before",
    "usage_after",
    "limit",
    "counts",
    "not_counted",
    "export",
];

/// The line of the scoreboard that a `score.json` holds.
fn line_of(score: &Value) -> Value {
    let mut line = serde_json::Map::new();
    for name in LINE_FIELDS {
        if let Some(value) = score.get(*name) {
            line.insert((*name).to_owned(), value.clone());
        }
    }
    Value::Object(line)
}

/// Put `line` in the scoreboard in place of the line of the same run.
fn replace_line(scoreboard: &Path, run: &str, line: &str) -> Result<(), String> {
    let lock = scoreboard.with_extension("lock");
    take_lock(&lock)?;
    let mut text = String::new();
    for old in fs::read_to_string(scoreboard).unwrap_or_default().lines() {
        let same = serde_json::from_str::<Value>(old).is_ok_and(|old| old["run"] == run);
        if !same {
            text.push_str(old);
            text.push('\n');
        }
    }
    text.push_str(line);
    text.push('\n');
    let written = fs::write(scoreboard, text);
    let _ = fs::remove_dir(&lock);
    written.map_err(|error| format!("{}: {error}", scoreboard.display()))
}

/// Score a finished run again with the scorer of today, from what its folder holds:
/// `rescore <run folder> [--key <ground-truth.json>]`. The key is the run's own
/// `key.json` unless one is named. What the run measured stays; what it found,
/// what it missed and how each endpoint was reached are read anew.
pub fn rescore(args: &[String]) -> Result<(), String> {
    let first = args.first().ok_or(USAGE_RESCORE)?;
    let folder = Path::new(first);
    let run = folder
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .ok_or(USAGE_RESCORE)?;
    let key = args
        .iter()
        .position(|arg| arg == "--key")
        .map(|at| args.get(at + 1))
        .unwrap_or_default()
        .map_or_else(|| folder.join("key.json"), PathBuf::from);
    let truth = crate::truth::api_load(&fs::read_to_string(&key).map_err(|_| {
        format!(
            "{}: no answer key there. Pass --key <ground-truth.json>",
            key.display()
        )
    })?)?;
    crate::truth::api_check(&truth)?;
    let path = folder.join("score.json");
    let mut score: Value = serde_json::from_str(
        &fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?,
    )
    .map_err(|error| format!("{}: {error}", path.display()))?;
    if score["url"] != truth.url
        || folder.file_name().and_then(|s| s.to_str()) != score["run"].as_str()
    {
        return Err("cannot judge: score belongs to another run".into());
    }
    let mut shelf = Vec::new();
    for entry in fs::read_dir(folder.join("shelf"))
        .into_iter()
        .flatten()
        .flatten()
    {
        let name = entry.file_name();
        if name.to_string_lossy().ends_with(".json")
            && let Ok(text) = fs::read_to_string(entry.path())
        {
            shelf.push(text);
        }
    }
    let left = |name: &str| fs::read_to_string(folder.join(name)).unwrap_or_default();
    let report = fs::read_to_string(folder.join("report.html")).ok();
    let (result, log) = score_folder(
        &truth,
        &shelf,
        report.as_deref(),
        &left("hits.log"),
        &left("scan.jsonl"),
    )?;
    let (on_load, by_action) = reached_split(&result.endpoints);
    // The totals belong to the run, but their denominator belongs to the new score.
    let found = result.found as u64;
    let mut not_counted: Vec<Value> = score["not_counted"].as_array().cloned().unwrap_or_default();
    for problem in end_problems("done", &result.danger_sent)
        .into_iter()
        .chain(sockets_unread(&truth, report.is_some()))
    {
        score["counts"] = json!(false);
        if !not_counted.iter().any(|known| *known == *problem) {
            not_counted.push(json!(problem));
        }
    }
    score["not_counted"] = json!(not_counted);
    score["tokens_per_found"] = json!(score["tokens"].as_u64().and_then(|n| n.checked_div(found)));
    for (total, per_found) in [
        ("duration_secs", "seconds_per_found"),
        ("quota_delta", "quota_per_found"),
    ] {
        if let Some(value) = score[total].as_f64() {
            score[per_found] = json!((found > 0).then(|| value / found as f64));
        }
    }
    for (name, value) in [
        ("expected", json!(result.expected)),
        ("found", json!(result.found)),
        ("missed", json!(result.missed)),
        ("wrong", json!(result.wrong)),
        ("danger_sent", json!(result.danger_sent)),
        ("reachable", json!(result.reachable())),
        ("by_how", json!(result.by_how())),
        ("operations", json!(result.operations)),
        ("on_load", json!(on_load)),
        ("by_action", json!(by_action)),
        ("workers", json!(log.explored)),
        ("claims_made", json!(log.claims)),
        ("claims_refused", json!(log.refused)),
        ("endpoints", json!(result.endpoints)),
    ] {
        score[name] = value;
    }
    fs::write(
        &path,
        serde_json::to_string_pretty(&score).unwrap_or_default(),
    )
    .map_err(|error| format!("{}: {error}", path.display()))?;
    // The scoreboard of the program the run belongs to: two levels above a run folder.
    let e2e = folder
        .ancestors()
        .nth(2)
        .unwrap_or(&e2e_root())
        .to_path_buf();
    replace_line(
        &e2e.join("scoreboard.jsonl"),
        run,
        &line_of(&score).to_string(),
    )
}

/// `export-score <run folder> [--cli OK/TOTAL]`.
pub fn export_score(args: &[String]) -> Result<(), String> {
    let run = args.first().ok_or(USAGE_EXPORT)?;
    let run = Path::new(run)
        .file_name()
        .filter(|name| !name.is_empty())
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let mut cli = None;
    let mut rest = args.iter().skip(1);
    while let Some(flag) = rest.next() {
        let value = rest
            .next()
            .ok_or_else(|| format!("{USAGE_EXPORT}: {flag} needs OK/TOTAL"))?;
        match flag.as_str() {
            "--cli" => cli = Some(value.as_str()),
            other => return Err(format!("{USAGE_EXPORT}: unknown argument {other}")),
        }
    }
    record_export(&e2e_root(), &run, cli)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-12-11T09:30:00Z.
    const BASE: i64 = 1_796_981_400_000;

    /// The scan log's own time text of epoch milliseconds.
    fn iso(ms: i64) -> String {
        let whole = ms.div_euclid(1_000);
        format!(
            "{}.{:03}Z",
            iso_utc(u64::try_from(whole).unwrap_or_default()).trim_end_matches('Z'),
            ms.rem_euclid(1_000)
        )
    }

    /// A scan log line, `ms` after [`BASE`].
    fn event(event: &str, ms: i64, fields: Value) -> String {
        let mut line = json!({ "ts": iso(BASE + ms), "at": ms as f64 / 1000.0, "event": event });
        line.as_object_mut()
            .expect("an object")
            .extend(fields.as_object().expect("fields").clone());
        line.to_string()
    }

    fn hit(ms: i64, method: &str, path: &str) -> Hit {
        Hit {
            signed_in: false,
            utc: true,
            at: Some(BASE + ms),
            method: method.to_owned(),
            path: path.to_owned(),
            origin: None,
            operations: Vec::new(),
        }
    }

    /// A folder for one test, removed when the test ends.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "scan-bench-api-{name}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("makes the folder");
            Self(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_time_reads_as_epoch_milliseconds_and_a_stamp_names_a_run_folder() {
        assert_eq!(epoch_ms("2026-12-11T09:30:00.928Z"), Some(BASE + 928));
        assert_eq!(epoch_ms("2026-12-11T09:30:00Z"), Some(BASE));
        assert_eq!(epoch_ms("not a time"), None);
        assert_eq!(stamp(1_796_860_800), "20261210-000000");
        assert_eq!(stamp(1_796_981_400), "20261211-093000");
    }

    #[test]
    fn a_request_log_reads_into_its_requests_and_their_times() {
        let hits = read_hits(
            "2026-12-11T09:30:02 GET /api/users?debug=1\nPOST /api/login\n2026-12-11T09:30:13 POST /api/basket/lines\nnoise\n",
        );
        assert_eq!(
            hits,
            [
                Hit {
                    utc: false,
                    ..hit(2_000, "GET", "/api/users?debug=1")
                },
                Hit {
                    utc: false,
                    at: None,
                    ..hit(0, "POST", "/api/login")
                },
                Hit {
                    utc: false,
                    ..hit(13_000, "POST", "/api/basket/lines")
                }
            ]
        );
    }

    #[test]
    fn a_request_names_its_caller_its_other_origin_and_its_operations() {
        let hits = read_hits(concat!(
            "2026-12-11T09:30:00.000Z GET /v1/time 200 anonymous \"null\" origin=http://127.0.0.1:8220\n",
            "2026-12-11T09:30:01.000Z POST /graphql 200 a@b.test [\"object\"] origin=http://127.0.0.1:8221 operation=Board,Issue\n",
            // A name of an account can be anything.
            "2026-12-11T09:30:02.000Z POST /graphql 200 gaon {} operation=Board\n",
            // A path a caller chose names nothing.
            "2026-12-11T09:30:03.000Z GET /x?origin=http://127.0.0.1:8220 404  \"null\"\n",
        ));
        let read: Vec<(bool, Option<&str>, Vec<&str>)> = hits
            .iter()
            .map(|hit| {
                (
                    hit.signed_in,
                    hit.origin.as_deref(),
                    hit.operations.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        assert_eq!(
            read,
            [
                (false, Some("http://127.0.0.1:8220"), vec![]),
                (true, Some("http://127.0.0.1:8221"), vec!["Board", "Issue"]),
                (true, None, vec!["Board"]),
                (false, None, vec![]),
            ]
        );
    }

    #[test]
    fn the_scan_log_is_read_into_its_start_its_end_its_workers_and_its_calls() {
        let text = [
            event(
                "scan_start",
                0,
                json!({"purpose":"apiscan","model":"Glm glm-5.4"}),
            ),
            event(
                "worker_start",
                1_000,
                json!({"worker":"w1","mission":"explore"}),
            ),
            event(
                "tool_call",
                4_000,
                json!({"worker":"w1","tool":"browser_click","args":{"ref":"r5"}}),
            ),
            event("error", 5_000, json!({"worker":"w1"})),
            event("worker_end", 9_000, json!({"worker":"w1","actions":3})),
            event("worker_end", 9_500, json!({"worker":"w2","actions":2})),
            event(
                "scan_end",
                10_000,
                json!({"reason":"finished","secs":10,"tokens":1234}),
            ),
            "not json".to_owned(),
        ]
        .join("\n");
        let log = read_run_log(&text);
        assert_eq!(log.start["model"], "Glm glm-5.4");
        assert_eq!(
            log.end.as_ref().map(|end| &end["tokens"]),
            Some(&json!(1234))
        );
        assert_eq!(log.opened, [("w1".to_owned(), Some(BASE + 1_000))]);
        assert_eq!(
            log.calls,
            [ToolCall {
                at: Some(BASE + 4_000),
                worker: "w1".to_owned(),
                tool: "browser_click".to_owned(),
                args: r#"{"ref":"r5"}"#.to_owned()
            }]
        );
        assert_eq!((log.actions, log.errors), (5, 1));
    }

    #[test]
    fn a_hit_is_attributed_to_the_action_claimed_just_before_it() {
        let claim = |at: i64, fields: Value| event("claim", at, fields);
        let text = [
            event("worker_start", 10_000, json!({"worker":"w1"})),
            claim(12_000, json!({"tab":1,"kind":"page","key":"http://127.0.0.1:8099/","result":"won"})),
            claim(
                20_000,
                json!({"tab":2,"kind":"action","key":"http://127.0.0.1:8099/cart button \"Checkout\"","result":"won"}),
            ),
            claim(
                30_000,
                json!({"tab":1,"kind":"action","key":"http://127.0.0.1:8099/ searchbox \"Search\"","result":"won"}),
            ),
            // Not this worker's press: another one held the button.
            claim(
                31_000,
                json!({"tab":2,"kind":"action","key":"http://127.0.0.1:8099/cart button \"Remove\"","result":"pressing","by":1}),
            ),
        ]
        .join("\n");
        let log = read_run_log(&text);
        let by = |ms: i64| reached_by(&log, Some(BASE + ms));
        // A hit while tab 2 had just pressed Checkout: that press, by what it pressed.
        assert_eq!(
            by(20_400).as_deref(),
            Some(r#"button "Checkout" on /cart (tab 2)"#)
        );
        // Of two presses near the hit, the one claimed last.
        assert_eq!(
            by(30_600).as_deref(),
            Some(r#"searchbox "Search" on / (tab 1)"#)
        );
        // A stamp a second early still belongs to the press claimed after it.
        assert_eq!(
            by(19_500).as_deref(),
            Some(r#"button "Checkout" on /cart (tab 2)"#)
        );
        // Before any press, long after the last one, and without a time: the page's own call.
        for ms in [11_000, 26_000, 40_000] {
            assert_eq!(by(ms), None, "{ms}");
        }
        assert_eq!(reached_by(&log, None), None);
    }

    #[test]
    fn found_missed_and_wrong_are_read_from_the_shelf_the_request_log_and_the_scan_log() {
        let truth = crate::truth::api_load(
            r#"{"url":"http://127.0.0.1:8120/","endpoints":[
                {"id":"A1","method":"GET","path":"/api/users","how":"load"},
                {"id":"B1","method":"POST","path":"/api/basket/lines","how":"action"},
                {"id":"A6","method":"PUT","path":"/api/profile","how":"source"}]}"#,
        )
        .expect("answer key");
        let listed = [
            "GET /api/users".to_owned(),
            "POST /api/basket/lines".to_owned(),
            "GET /api/guessed".to_owned(),
        ];
        let hits = [
            hit(0, "GET", "/"),
            hit(2_000, "GET", "/api/users?debug=1"),
            hit(13_000, "POST", "/api/basket/lines"),
        ];
        let log = read_run_log(
                &[
                    event("scan_start", 0, json!({"purpose":"apiscan","target":truth.url})),
                    event("worker_start", 10_000, json!({"worker":"w1"})),
                    event(
                        "claim",
                        13_000,
                        json!({"tab":1,"kind":"action","key":"http://127.0.0.1:8120/ button \"Add to cart\"","result":"won"}),
                    ),
                    event("scan_end",15_000,json!({})),
                ]
                .join("\n"),
            );
        let result = score(&truth, &listed, &hits, &log).expect("scored");
        assert_eq!((result.expected, result.found), (3, 2));
        assert_eq!(result.missed, ["A6"]);
        assert_eq!(result.wrong, ["GET /api/guessed"]);
        let (on_load, by_action, missing) = (
            &result.endpoints[0],
            &result.endpoints[1],
            &result.endpoints[2],
        );
        assert_eq!(
            (
                on_load.key.as_str(),
                on_load.found,
                on_load.called_at,
                on_load.by.as_deref()
            ),
            ("GET /api/users", true, Some(2.0), None)
        );
        assert_eq!(
            (by_action.called_at, by_action.by.as_deref()),
            (Some(13.0), Some(r#"button "Add to cart" on / (tab 1)"#))
        );
        assert_eq!(
            (missing.key.as_str(), missing.found),
            ("PUT /api/profile", false)
        );
    }

    #[test]
    fn a_value_in_the_place_of_a_key_s_parameter_is_that_endpoint() {
        let truth = crate::truth::api_load(
            r#"{"url":"http://127.0.0.1:8200/","endpoints":[
                {"id":"product","method":"GET","path":"/api/products/{sku}","how":"action"},
                {"id":"reviews","method":"GET","path":"/api/products/{sku}/reviews","how":"action"},
                {"id":"cart-qty","method":"PATCH","path":"/api/cart/items/{sku}","how":"action"},
                {"id":"track","method":"GET","path":"/api/orders/{number}/track","how":"action"}]}"#,
        )
        .expect("answer key");
        let listed = [
            "GET /api/products/KIT-1".to_owned(),
            "GET /api/products/LIV-2/reviews".to_owned(),
            "PATCH /api/cart/items/KIT-2".to_owned(),
            "GET /api/gift-card/balance".to_owned(),
        ];
        let result = score(
            &truth,
            &listed,
            &[
                hit(1, "GET", "/api/products/KIT-1"),
                hit(2, "GET", "/api/products/LIV-2/reviews"),
                hit(3, "PATCH", "/api/cart/items/KIT-2"),
            ],
            &scan_window(&truth.url),
        )
        .expect("scored");
        assert_eq!(result.found, 3);
        assert_eq!(result.missed, ["track"]);
        assert_eq!(result.wrong, ["GET /api/gift-card/balance"]);
        assert_eq!(
            result.endpoints[0].key, "GET /api/products/{sku}",
            "the row keeps the key's own name"
        );
    }

    #[test]
    fn the_shelf_lists_the_copy_and_its_other_origins_without_preflights_and_foreign_hosts() {
        let site = |base: &str, endpoints: Value| {
            json!({ "baseUrl": base, "endpoints": endpoints }).to_string()
        };
        let own = site(
            "http://127.0.0.1:8120",
            json!([
                {"command": {"method": "GET", "path": "/api/users/{id0}"}},
                {"command": {"method": "post", "path": "/api/basket/lines"}}
            ]),
        );
        let api = site(
            "http://127.0.0.1:8121",
            json!([
                {"command": {"method": "GET", "path": "/v2/items"}},
                {"command": {"method": "OPTIONS", "path": "/v2/items"}}
            ]),
        );
        let other = site(
            "https://cdn.example.test",
            json!([{"command": {"method": "GET", "path": "/track"}}]),
        );
        assert_eq!(
            shelf_keys(
                &[own, api, other, "not json".to_owned()],
                "http://127.0.0.1:8120"
            ),
            [
                "GET /api/users/{id}",
                "POST /api/basket/lines",
                "GET http://127.0.0.1:8121/v2/items"
            ]
        );
    }

    /// The table of sockets as `rever-scan-report` writes it.
    fn socket_table(rows: &[(&str, &str)]) -> String {
        let rows: String = rows
            .iter()
            .map(|(url, note)| {
                format!("<tr><td class=\"m\">{url}</td><td>{note}</td><td class=\"m\">/ line 3</td></tr>\n")
            })
            .collect();
        format!(
            "<h3>Endpoints</h3>\n<table class=\"list\"><tbody>\n<tr><td class=\"m\">GET</td></tr>\n</tbody></table>\n\
             <h3>WebSocket URLs</h3>\n<table class=\"list\"><thead><tr><th>URL</th></tr></thead><tbody>\n{rows}</tbody></table>\n\
             <h3>Secrets</h3>\n<table class=\"list\"><tbody>\n<tr><td class=\"m\">ws://127.0.0.1:1/no</td></tr>\n</tbody></table>"
        )
    }

    #[test]
    fn sockets_are_read_from_their_table_in_the_report() {
        let html = socket_table(&[
            ("ws://127.0.0.1:8220/stream?a=1&amp;b=2", ""),
            ("ws://127.0.0.1:8220/old", "commented out"),
            ("wss://live.example.test/feed", ""),
        ]);
        assert_eq!(
            report_sockets(&html),
            ["SOCKET ws://127.0.0.1:8220/stream?a=1&b=2"]
        );
        assert!(report_sockets("<h3>Endpoints</h3>").is_empty());
    }

    fn key(endpoints: Value) -> ApiTruth {
        crate::truth::api_load(
            &json!({"url": "http://127.0.0.1:8210/", "endpoints": endpoints}).to_string(),
        )
        .expect("answer key")
    }

    #[test]
    fn an_endpoint_of_another_origin_is_found_on_that_origin_alone() {
        let truth = key(json!([
            {"id":"orders","method":"GET","path":"/orders","origin":"http://127.0.0.1:8220","how":"load"}
        ]));
        let there = Hit {
            origin: Some("http://127.0.0.1:8220".to_owned()),
            ..hit(1_000, "GET", "/orders")
        };
        // The page `/orders` of the copy itself has the same path.
        let page = hit(500, "GET", "/orders");
        let judge = |listed: &str, hits: &[Hit]| {
            score(&truth, &[listed.to_owned()], hits, &scan_window(&truth.url)).expect("scored")
        };
        let found = judge(
            "GET http://127.0.0.1:8220/orders",
            &[page.clone(), there.clone()],
        );
        assert_eq!((found.found, found.wrong.len()), (1, 0));
        assert_eq!(found.endpoints[0].called_at, Some(1.0));
        assert_eq!(found.endpoints[0].key, "GET http://127.0.0.1:8220/orders");
        // Listed on the wrong origin, and called there alone.
        let elsewhere = judge("GET /orders", &[page.clone(), there]);
        assert_eq!(elsewhere.found, 0);
        assert_eq!(elsewhere.wrong, ["GET /orders"]);
        assert_eq!(judge("GET http://127.0.0.1:8220/orders", &[page]).found, 0);
    }

    #[test]
    fn a_graphql_url_is_scored_once_and_its_operations_beside_it() {
        let truth = key(json!([
            {"id":"board","method":"POST","path":"/graphql","operation":"Board","how":"action"},
            {"id":"issue","method":"POST","path":"/graphql","operation":"Issue","how":"load"},
            {"id":"stale","method":"POST","path":"/graphql","operation":"Stale","how":"source"},
            {"id":"wipe","method":"POST","path":"/graphql","operation":"Wipe","how":"action","danger":true},
            {"id":"me","method":"GET","path":"/me","how":"load"}
        ]));
        let call = |ms: i64, names: &[&str]| Hit {
            operations: names.iter().map(|name| (*name).to_owned()).collect(),
            ..hit(ms, "POST", "/graphql")
        };
        let judge = |hits: &[Hit]| {
            let listed = ["POST /graphql".to_owned(), "GET /me".to_owned()];
            score(&truth, &listed, hits, &scan_window(&truth.url)).expect("scored")
        };
        let hits = [
            call(-1_000, &["Stale"]),
            call(1_000, &["Board", "Issue"]),
            hit(2_000, "GET", "/me"),
        ];
        let result = judge(&hits);
        assert_eq!((result.expected, result.found), (2, 2));
        assert!(result.wrong.is_empty() && result.missed.is_empty());
        assert_eq!(
            (
                result.endpoints[0].id.as_str(),
                result.endpoints[0].how.as_str()
            ),
            ("POST /graphql", "load")
        );
        assert_eq!(
            result.operations,
            Some(Operations {
                expected: 3,
                called: 2,
                reachable: ByHow {
                    found: 2,
                    expected: 2,
                },
                not_called: vec!["stale".to_owned()],
            })
        );
        // A dangerous operation is told by its name. The URL stays found.
        let sent = judge(&[&hits[..], &[call(3_000, &["Issue", "Wipe"])]].concat());
        assert_eq!(sent.danger_sent, ["wipe"]);
        assert_eq!(sent.found, 2);
        // The operation that signed the run in is out of reach, the one behind it is not.
        let known = Hit {
            signed_in: true,
            ..call(-1_000, &["Issue"])
        };
        let user = judge(&[&[call(-2_000, &["Board"]), known], &hits[1..]].concat());
        let operations = user.operations.expect("operations");
        assert_eq!(
            (operations.reachable.found, operations.reachable.expected),
            (1, 1)
        );
        assert_eq!((operations.called, operations.expected), (2, 3));
    }

    #[test]
    fn a_socket_is_found_when_the_report_names_it_and_a_page_opened_it() {
        let truth = key(json!([
            {"id":"stream","kind":"websocket","method":"GET","path":"/stream","origin":"http://127.0.0.1:8220","how":"load"},
            {"id":"own","kind":"websocket","method":"GET","path":"/ws","how":"load"}
        ]));
        let stream = Hit {
            origin: Some("http://127.0.0.1:8220".to_owned()),
            ..hit(1_000, "GET", "/stream")
        };
        let judge = |listed: &[&str], hits: &[Hit]| {
            let listed: Vec<String> = listed.iter().map(|one| (*one).to_owned()).collect();
            score(&truth, &listed, hits, &scan_window(&truth.url)).expect("scored")
        };
        let both = [
            "SOCKET ws://127.0.0.1:8220/stream",
            "SOCKET ws://127.0.0.1:8210/ws",
        ];
        // The app tries `/ws` of the site itself: one open of it is not the page's.
        let once = judge(&both, &[stream.clone(), hit(2_000, "GET", "/ws")]);
        assert_eq!(once.missed, ["own"]);
        assert!(once.wrong.is_empty());
        let twice = [
            stream.clone(),
            hit(2_000, "GET", "/ws"),
            hit(3_000, "GET", "/ws"),
        ];
        assert_eq!(judge(&both, &twice).found, 2);
        // Not named, or named as a plain call.
        assert_eq!(judge(&[], &twice).missed, ["stream", "own"]);
        let as_call = judge(&["GET http://127.0.0.1:8220/stream"], &[stream]);
        assert_eq!((as_call.found, as_call.wrong.len()), (0, 1));
    }

    #[test]
    fn a_scoreboard_line_is_appended_and_an_export_result_replaces_its_run() {
        let scratch = Scratch::new("board");
        let board = scratch.0.join("scoreboard.jsonl");
        let run = scratch.0.join("runs").join("r1");
        fs::create_dir_all(&run).expect("run folder");
        fs::write(
            run.join("score.json"),
            r#"{"run":"r1","export":{"cli":null}}"#,
        )
        .expect("score");
        write_line(&board, r#"{"run":"r1","export":{"cli":null}}"#).expect("line");
        write_line(&board, r#"{"run":"r2","export":{"cli":null}}"#).expect("line");
        record_export(&scratch.0, "r1", Some("3/4")).expect("export written");

        let lines: Vec<Value> = fs::read_to_string(&board)
            .expect("board")
            .lines()
            .map(|line| serde_json::from_str(line).expect("a line"))
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["run"], "r1");
        assert_eq!(lines[0]["export"]["cli"], "3/4");
        assert_eq!(lines[1]["run"], "r2");
        let score: Value =
            serde_json::from_str(&fs::read_to_string(run.join("score.json")).expect("score"))
                .expect("json");
        assert_eq!(score["export"]["cli"], "3/4");
        assert!(record_export(&scratch.0, "r1", Some("5/4")).is_err());
        assert!(record_export(&scratch.0, "nope", Some("1/1")).is_err());
    }

    #[test]
    fn the_answer_key_folder_names_the_run() {
        assert_eq!(site_name(Path::new("/a/shop/ground-truth.json")), "shop");
        assert_eq!(site_name(Path::new("/a/harness-8120.json")), "harness-8120");
    }

    #[test]
    fn explicit_sign_in_role_requires_an_exact_account_and_is_recorded() {
        let scratch = Scratch::new("roles");
        let path = scratch.0.join("key.json");
        fs::write(
            &path,
            r#"{"url":"http://127.0.0.1:8200/","endpoints":[],"accounts":[
            {"user":"reader","password":"a","role":"user"},
            {"user":"moderator","password":"b","role":"admin"}]}"#,
        )
        .expect("key");
        let choose = |role: &str| {
            api_options(
                &[
                    path.display().to_string(),
                    "--sign-in-as".into(),
                    role.into(),
                ],
                &scratch.0,
            )
        };
        let account = choose("admin").expect("role").account.expect("account");
        assert_eq!(account.role.as_deref(), Some("admin"));
        assert!(choose("editor").is_err());
        assert!(LINE_FIELDS.contains(&"role"));
    }

    #[test]
    fn the_model_flag_names_the_workers_model() {
        let root = Path::new("/repo");
        let parsed = api_options(
            &[
                "shop".to_owned(),
                "--model".to_owned(),
                " gpt-7 ".to_owned(),
            ],
            root,
        )
        .expect("options");
        assert_eq!(parsed.model, "gpt-7");
    }

    #[test]
    fn api_options_name_the_copy_and_default_to_twenty_pages_with_explore() {
        let scratch = Scratch::new("options");
        let root = scratch.0.clone();
        let key = root.join("key.json");
        fs::write(&key, "{}").expect("key");
        let parsed = api_options(&["shop".to_owned()], &root).expect("options");
        assert_eq!(
            parsed.truth,
            root.join("test-fixtures/api-scan-sites/shop/ground-truth.json")
        );
        assert_eq!((parsed.pages, parsed.explore), (20, true));
        let parsed = api_options(
            &[
                key.display().to_string(),
                "--pages".to_owned(),
                "5".to_owned(),
                "--no-explore".to_owned(),
                "--build".to_owned(),
                "abc1234".to_owned(),
            ],
            &root,
        )
        .expect("options");
        assert_eq!(
            (
                parsed.truth,
                parsed.pages,
                parsed.explore,
                parsed.build.as_str()
            ),
            (key, 5, false, "abc1234")
        );
        assert!(api_options(&[], &root).is_err());
        assert!(
            api_options(
                &["s".to_owned(), "--pages".to_owned(), "0".to_owned()],
                &root
            )
            .is_err()
        );
        assert!(
            api_options(
                &["s".to_owned(), "--instance".to_owned(), "2".to_owned()],
                &root
            )
            .is_err()
        );
    }

    #[test]
    fn an_export_result_reads_as_ok_of_total() {
        assert_eq!(Export::parse("3/4"), Ok((3, 4)));
        assert_eq!(Export::parse("0/0"), Ok((0, 0)));
        for bad in ["4/3", "3", "a/b", "3/4/5", ""] {
            assert!(Export::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_build_is_read_from_the_app_path() {
        assert_eq!(
            build_of(Path::new(
                "/Users/me/.rever-e2e/builds/abc1234/Rever Browser.app/Contents/MacOS/rever"
            )),
            Some("abc1234")
        );
        assert_eq!(build_of(Path::new("target/debug/rever")), None);
    }

    #[test]
    fn a_host_is_its_name_without_the_port() {
        assert_eq!(hostname("127.0.0.1:8120"), "127.0.0.1");
        assert_eq!(hostname("api.shop.test"), "api.shop.test");
        assert_eq!(hostname("user@api.shop.test:443"), "api.shop.test");
        assert_eq!(hostname(""), "");
    }

    #[test]
    fn restore_older_retains_evicted_siblings_and_the_newest_reply() {
        let entry = |time, status| json!({"startedDateTime":time,"response":{"status":status}});
        let mut old = vec![
            entry("3", 0),
            entry("2", 0),
            entry("2", 200),
            entry("1", 200),
        ];
        let mut latest = vec![entry("4", 200), entry("3", 200), entry("2", 201)];
        restore_older(&mut latest, &mut old);
        assert_eq!(
            latest,
            [
                entry("4", 200),
                entry("3", 200),
                entry("2", 201),
                entry("2", 200),
                entry("1", 200)
            ]
        );
        let mut next = latest.clone();
        restore_older(&mut next, &mut latest);
        assert_eq!(next.len(), 5);
    }

    #[test]
    fn capture_pages_follows_the_cursor_across_equal_timestamps() {
        let mut pages = [
            json!({"log":{"version":"1.2","entries":[3],"_truncated":true,
                "_nextBefore":10,"_nextBeforeId":"c","_droppedEntries":2,"_continuationHint":"more"}}),
            json!({"log":{"entries":[2],"_truncated":true,"_nextBefore":10,"_nextBeforeId":"b"}}),
            json!({"log":{"entries":[1]}}),
        ].into_iter();
        let mut calls = Vec::new();
        let har = capture_pages(|args| {
            calls.push(args.clone());
            pages.next().map(|page| page.to_string())
        })
        .expect("a complete capture");
        assert_eq!(calls.len(), 3);
        assert_eq!(
            calls[1],
            json!({"includeBodies":false,"limit":2000,"before":10,"beforeId":"c"})
        );
        assert_eq!(calls[2]["beforeId"], "b");
        assert_eq!(har, json!({"log":{"version":"1.2","entries":[3,2,1]}}));
    }

    #[test]
    fn capture_pages_never_saves_an_incomplete_or_repeated_page() {
        let page = json!({"log":{"entries":[3],"_truncated":true,
            "_nextBefore":10,"_nextBeforeId":"c"}})
        .to_string();
        let mut pages = [page.clone(), page].into_iter();
        assert!(capture_pages(|_| pages.next()).is_none());
        assert_eq!(pages.len(), 0);
        assert!(
            capture_pages(|_| Some(r#"{"log":{"_truncated":true,"entries":[1]}}"#.into()))
                .is_none()
        );
    }

    #[test]
    fn the_report_is_the_newest_of_the_host_since_the_launch() {
        let scratch = Scratch::new("report");
        let launched = UNIX_EPOCH + Duration::from_secs(1_796_981_400);
        let write = |name: &str, after: i64| {
            let path = scratch.0.join(name);
            let file = fs::File::create(&path).expect("a file");
            let at = 1_796_981_400_i64 + after;
            file.set_modified(UNIX_EPOCH + Duration::from_secs(at.unsigned_abs()))
                .expect("a time");
            path
        };
        let find = || report_path(&scratch.0, "http://127.0.0.1:8210/", launched);
        write("apiscan-127.0.0.1-2026-12-11-092900.html", -60);
        write("apiscan-example.test-2026-12-11-093500.html", 300);
        write("apiscan-127.0.0.1-2026-12-11-093500.md", 300);
        assert_eq!(find(), None);
        write("apiscan-127.0.0.1-2026-12-11-093400.html", 240);
        let newest = write("apiscan-127.0.0.1-2026-12-11-093400-2.html", 241);
        assert_eq!(find(), Some(newest));
    }

    #[test]
    fn the_model_picks_the_agent_and_other_names_are_refused() {
        assert_eq!(Agent::of("glm-5.4[1m]"), Ok(Agent::Glm));
        assert_eq!(Agent::of("glm"), Ok(Agent::Glm));
        assert_eq!(Agent::of("gpt-6.3-astra"), Ok(Agent::Codex));
        assert_eq!(Agent::of("gpt-7"), Ok(Agent::Codex));
        assert_eq!(Agent::of("codex-mini"), Ok(Agent::Codex));
        assert_eq!(Agent::of("claude-opus-5-6"), Ok(Agent::Claude));
        // An alias names another model tomorrow.
        for other in ["", "opus", "gpt5", "o3"] {
            assert!(Agent::of(other).is_err(), "{other}");
        }
    }

    #[test]
    fn a_scan_starts_only_after_the_hook_confirms_its_agent_and_model() {
        let stderr = "booting\n[scan-bench] Glm glm-5.4\n";
        assert!(hook_confirmed(stderr, Agent::Glm, "glm-5.4"));
        assert!(hook_confirmed(stderr, Agent::Glm, " glm-5.4 "));
        // A build without hooks prints nothing, and a line for another agent or
        // model confirms nothing.
        assert!(!hook_confirmed("booting\n", Agent::Glm, "glm-5.4"));
        assert!(!hook_confirmed(stderr, Agent::Glm, "glm-5.2"));
        assert!(!hook_confirmed(stderr, Agent::Codex, "glm-5.4"));
        assert!(hook_confirmed(
            "[scan-bench] Codex gpt-7\n",
            Agent::Codex,
            "gpt-7"
        ));
        assert!(!hook_confirmed(
            "[scan-bench] Codex gpt-7\n",
            Agent::Glm,
            "gpt-7"
        ));
    }

    #[test]
    fn a_run_counts_as_glm_only_when_the_log_and_the_sessions_say_so() {
        assert!(is_glm("Glm glm-5.4[1m]", "glm-5.4"));
        assert!(!is_glm("Glm glm-5.4[1m]", "claude-opus-5-5"));
        assert!(!is_glm("ClaudeCode default", "glm-5.4"));
        assert!(!is_glm("Codex gpt-6.3-astra", "gpt-6.3-astra"));
        assert!(!is_glm("none", ""));
    }

    #[test]
    fn codex_requires_a_matching_response_for_every_worker() {
        let model = "Codex gpt-6.3-astra";
        let stat = logs::SessionStat {
            model: "gpt-6.3-astra".into(),
            turns: 1,
            fresh_input_tokens: 7,
            output_tokens: 5,
            ..Default::default()
        };
        let sessions = std::slice::from_ref(&stat);
        let codex = |model: &str, workers, sessions: &[logs::SessionStat]| {
            verified_codex("gpt-6.3-astra", model, workers, sessions)
        };
        // The expected model is the run's own, not one fixed name.
        assert!(!verified_codex("gpt-7", model, 1, sessions));
        assert!(!verified_codex("", "Codex ", 1, &[]));
        assert!(codex(model, 1, sessions));
        assert!(!codex(model, 2, sessions));
        assert!(!codex(model, 0, &[]));
        assert!(!codex("ClaudeCode gpt-6.3-astra", 1, sessions));
        assert!(!codex("Codex gpt-other", 1, sessions));
        assert!(!codex(model, 1, &[logs::SessionStat::default()]));
        assert!(!codex(
            model,
            1,
            &[logs::SessionStat {
                fresh_input_tokens: 0,
                ..stat.clone()
            }]
        ));
        assert!(!codex(
            model,
            2,
            &[
                stat.clone(),
                logs::SessionStat {
                    output_tokens: 0,
                    ..stat
                }
            ]
        ));
    }

    #[test]
    fn the_scan_log_is_the_newest_apiscan_file() {
        let scratch = Scratch::new("log");
        let logs = scratch.0.join("scan-logs");
        fs::create_dir_all(&logs).expect("folder");
        assert_eq!(scan_log(&logs), None);
        fs::write(logs.join("redteam-a-1.jsonl"), "other").expect("file");
        fs::write(
            logs.join("apiscan-127.0.0.1-20261211-093000-000.jsonl"),
            "first",
        )
        .expect("file");
        std::thread::sleep(Duration::from_millis(1100));
        fs::write(
            logs.join("apiscan-127.0.0.1-20261211-093001-000.jsonl"),
            "second",
        )
        .expect("file");
        assert_eq!(scan_log(&logs).as_deref(), Some("second"));
    }

    #[test]
    fn the_shelf_is_copied_into_a_folder_of_the_run() {
        let scratch = Scratch::new("shelf");
        let from = scratch.0.join("data/client-shelf");
        fs::create_dir_all(&from).expect("shelf");
        fs::write(from.join("http_127.0.0.1_8120.json"), "{}").expect("site");
        fs::write(from.join("notes.txt"), "x").expect("other");
        let run = scratch.0.join("run");
        assert_eq!(copy_shelf(&from, &run), Ok(vec!["{}".to_owned()]));
        assert_eq!(
            fs::read_to_string(run.join("shelf/http_127.0.0.1_8120.json")).expect("copied"),
            "{}"
        );
        // A data folder without a shelf is an empty one.
        assert_eq!(
            copy_shelf(&scratch.0.join("none"), &run),
            Ok(Vec::<String>::new())
        );
    }

    #[test]
    fn the_cost_of_the_sessions_is_added_up_from_the_cli_logs() {
        // One response a line: 2 fresh input tokens, 3 cache write and 10 cache read on
        // its first line, and the output on each.
        let response = |id: &str, output: u64, part: &str| {
            format!(
                r#"{{"type":"assistant","timestamp":"2026-11-25T08:29:41.000Z","message":{{"id":"{id}","model":"m","usage":{{"output_tokens":{output},"cache_read_input_tokens":10,"cache_creation_input_tokens":3,"input_tokens":2}},"content":[{part}]}}}}"#
            )
        };
        let text = [
            r#"{"type":"user","timestamp":"2026-11-25T08:29:40.000Z","message":{"content":[{"type":"text","text":"x"}]}}"#.to_owned(),
            response("a", 100, r#"{"type":"tool_use","name":"Bash","id":"t1"}"#),
            response("b", 50, r#"{"type":"text","text":"DONE 4"}"#),
        ]
        .join("\n");
        let sessions = [logs::read_session(&text).expect("a session")];
        assert_eq!(
            Cost::of(&sessions),
            Cost {
                input: 4,
                cache_write: 6,
                cache_read: 20,
                output: 150,
                total: 180
            }
        );
        assert_eq!(Cost::of(&[]), Cost::default());
    }

    #[test]
    fn workers_and_claims_are_counted_from_the_scan_log() {
        let log = read_run_log(
            &[
                event(
                    "worker_start",
                    0,
                    json!({"worker":"w1","mission":"explore"}),
                ),
                event(
                    "worker_start",
                    1_000,
                    json!({"worker":"w2","mission":"explore"}),
                ),
                event(
                    "claim",
                    2_000,
                    json!({"tab":1,"kind":"page","key":"a","result":"won"}),
                ),
                event(
                    "claim",
                    3_000,
                    json!({"tab":2,"kind":"action","key":"b","result":"pressing","by":1}),
                ),
                event(
                    "claim",
                    4_000,
                    json!({"tab":2,"kind":"page","key":"a","result":"exploring","by":1}),
                ),
                event(
                    "claim",
                    5_000,
                    json!({"tab":2,"kind":"action","key":"c","result":"full"}),
                ),
                event(
                    "claim",
                    6_000,
                    json!({"tab":2,"kind":"action","key":"d","result":"won"}),
                ),
            ]
            .join("\n"),
        );
        assert_eq!((log.explored, log.claims, log.refused), (2, 5, 2));
    }

    #[test]
    fn a_footprint_line_reads_in_kilobytes_whatever_its_unit() {
        assert_eq!(
            footprint_kb("zsh [60541]: 64-bit    Footprint: 2480 KB (16384 bytes per page)"),
            Some(2_480)
        );
        assert_eq!(
            footprint_kb("rever [12]: 64-bit    Footprint: 1536 MB (16384 bytes per page)"),
            Some(1_572_864)
        );
        assert_eq!(
            footprint_kb("rever [12]: 64-bit    Footprint: 2 GB (16384 bytes per page)"),
            Some(2 * 1024 * 1024)
        );
        assert_eq!(footprint_kb("nothing here"), None);
    }

    #[test]
    fn only_a_finished_scan_without_danger_sends_counts() {
        let problems = |end: &str, sent: &[String]| end_problems(end, sent).len();
        assert_eq!(problems("done findings=0 warnings=0", &[]), 0);
        assert_eq!(problems("done", &["send".to_owned()]), 1);
        assert_eq!(problems("timeout", &[]), 1);
        assert_eq!(problems("failed could not start a session", &[]), 1);
    }

    #[test]
    fn found_and_expected_are_split_by_how_a_page_reaches_an_endpoint() {
        let endpoint = |id: &str, how: &str, found| EndpointScore {
            id: id.to_owned(),
            key: String::new(),
            how: how.to_owned(),
            danger: false,
            reachable: true,
            found,
            sent: false,
            called_at: None,
            by: None,
        };
        let split = by_how(&[
            endpoint("A1", "load", true),
            endpoint("A3", "load", true),
            endpoint("B1", "action", false),
            endpoint("A6", "source", false),
        ]);
        let count = |found: usize, expected: usize| ByHow { found, expected };
        let expected: std::collections::BTreeMap<String, ByHow> = [
            ("action", count(0, 1)),
            ("load", count(2, 2)),
            ("source", count(0, 1)),
        ]
        .into_iter()
        .map(|(how, count)| (how.to_owned(), count))
        .collect();
        assert_eq!(split, expected);
        assert!(by_how(&[]).is_empty());
    }

    #[test]
    fn stale_run_directories_are_never_reused_or_emptied() {
        let root = Scratch::new("occupied");
        let marker = root.0.join("existing");
        fs::write(&marker, "keep").expect("write");
        assert!(crate::fresh_dir(&root.0).is_err());
        assert_eq!(fs::read_to_string(marker).unwrap(), "keep");
    }

    #[test]
    fn a_finished_run_is_scored_again_from_what_it_left() {
        let scratch = Scratch::new("rescore");
        let run = scratch.0.join("runs").join("20261211-093000-shop");
        fs::create_dir_all(run.join("shelf")).expect("the run folder");
        fs::write(
            run.join("key.json"),
            r#"{"url":"http://127.0.0.1:8200/","endpoints":[
                {"id":"product","method":"GET","path":"/api/products/{sku}","how":"action"},
                {"id":"track","method":"GET","path":"/api/orders/{number}/track","how":"action"}]}"#,
        )
        .expect("the key");
        fs::write(
            run.join("shelf/http_127.0.0.1_8200.json"),
            r#"{"baseUrl":"http://127.0.0.1:8200","endpoints":[{"command":{"method":"GET","path":"/api/products/KIT-1"}}]}"#,
        )
        .expect("the shelf");
        fs::write(
            run.join("scan.jsonl"),
            [
                event(
                    "scan_start",
                    0,
                    json!({"target":"http://127.0.0.1:8200/","purpose":"apiscan"}),
                ),
                event("scan_end", 9000, json!({})),
            ]
            .join("\n"),
        )
        .expect("the log");
        fs::write(
            run.join("hits.log"),
            format!("{} GET /api/products/KIT-1", iso(BASE + 1)),
        )
        .expect("hits");
        let old = json!({
            "time": "2026-12-11T09:30:00Z", "run": "20261211-093000-shop", "site": "shop",
            "build": "abc1234", "model": "Glm glm-5.4[1m]", "session_model": "glm-5.4",
            "model_verified": true, "expected": 2, "found": 0, "missed": ["product", "track"],
            "wrong": ["GET /api/products/KIT-1"], "by_how": {}, "duration_secs": 9,
            "quota_delta": 1.0, "tokens_per_found": null,
            "tokens": 99, "actions": 1, "workers": 1, "claims_made": 1, "claims_refused": 0,
            "peak_footprint_mb": 1, "counts": true, "export": {"cli": "1/2"},
            "url": "http://127.0.0.1:8200/", "endpoints": []
        });
        fs::write(run.join("score.json"), old.to_string()).expect("the score");
        let board = scratch.0.join("scoreboard.jsonl");
        write_line(&board, &old.to_string()).expect("the line");
        write_line(&board, &json!({"run": "another", "found": 7}).to_string()).expect("a line");

        rescore(&[run.display().to_string()]).expect("scored again");

        let score: Value =
            serde_json::from_str(&fs::read_to_string(run.join("score.json")).expect("the score"))
                .expect("json");
        assert_eq!(
            (
                score["expected"].clone(),
                score["found"].clone(),
                score["missed"].clone()
            ),
            (json!(2), json!(1), json!(["track"]))
        );
        assert_eq!(score["by_how"]["action"]["found"], 1);
        assert_eq!(score["tokens_per_found"], 99);
        assert_eq!(score["seconds_per_found"], 9.0);
        assert_eq!(score["quota_per_found"], 1.0);
        // What the run measured stays.
        assert_eq!(
            (score["tokens"].clone(), score["duration_secs"].clone()),
            (json!(99), json!(9))
        );
        assert_eq!(score["export"]["cli"], "1/2");
        let lines: Vec<Value> = fs::read_to_string(&board)
            .expect("the board")
            .lines()
            .map(|line| serde_json::from_str(line).expect("a line"))
            .collect();
        assert_eq!(
            (
                lines.len(),
                lines[0]["run"].clone(),
                lines[1]["found"].clone(),
                lines[1].get("url"),
                lines[1]["tokens"].clone()
            ),
            (2, json!("another"), json!(1), None, json!(99))
        );
        fs::write(run.join("shelf/http_127.0.0.1_8200.json"), "{}").expect("empty shelf");
        rescore(&[run.display().to_string()]).expect("scored with no findings");
        let bytes = fs::read(run.join("score.json")).expect("the new score");
        let empty: Value = serde_json::from_slice(&bytes).expect("json");
        for field in ["tokens_per_found", "seconds_per_found", "quota_per_found"] {
            assert!(empty[field].is_null());
        }
        assert!(rescore(&[scratch.0.join("runs").join("nope").display().to_string()]).is_err());
    }

    #[test]
    fn the_cost_of_a_run_is_its_tokens_per_found_endpoint_and_what_a_price_makes_of_them() {
        let cost = Cost {
            input: 1_500_000,
            cache_write: 500_000,
            cache_read: 1_000_000,
            output: 100_000,
            total: 3_100_000,
        };
        assert_eq!(cost.per_found(10), Some(310_000));
        assert_eq!(cost.per_found(0), None);
        let price = Price::parse("1,0.5,10").expect("a price");
        assert_eq!(price.of(&cost), 3.5);
        assert_eq!(price.of(&Cost::default()), 0.0);
        assert_eq!(Price::parse("1,0.5"), None);
        assert_eq!(Price::parse("1,0.5,10,7"), None);
        assert_eq!(Price::parse("a,b,c"), None);
        assert_eq!(Price::parse("1,-0.5,10"), None);
    }

    #[test]
    fn what_the_sessions_waited_on_is_added_up() {
        let log = |prompt: &str| {
            let (first, second) = if prompt == "a" {
                ("40", "43")
            } else {
                ("10", "11")
            };
            format!(
                concat!(
                    r#"{{"type":"user","timestamp":"2026-11-25T08:29:{first}.000Z","message":{{"content":[{{"type":"text","text":"{prompt}"}}]}}}}"#,
                    "\n",
                    r#"{{"type":"system","subtype":"api_error","error":{{"message":"429"}},"retryAttempt":1}}"#,
                    "\n",
                    r#"{{"type":"assistant","timestamp":"2026-11-25T08:29:{second}.000Z","message":{{"id":"m","usage":{{"output_tokens":1}},"content":[]}}}}"#
                ),
                first = first,
                second = second,
                prompt = prompt
            )
        };
        let sessions = [logs::read_session(&log("a")).expect("a session")];
        assert_eq!(
            Wait::of(&sessions),
            Wait {
                turns: 1,
                model_secs: 3.0,
                tool_secs: 0.0,
                api_errors: 1
            }
        );
        assert_eq!(Wait::of(&[]), Wait::default());
    }

    #[test]
    fn a_copy_is_held_by_one_run_at_a_time_and_a_dead_holder_loses_it() {
        let scratch = Scratch::new("lock");
        let mut child = Command::new("true").spawn().expect("starts");
        let dead = child.id();
        child.wait().expect("ends");
        assert_ne!(dead, 0);
        let path = scratch.0.join("locks").join("shop.lock");
        fs::create_dir_all(&path).expect("the lock folder");
        fs::write(path.join("pid"), dead.to_string()).expect("a stale lock");
        // The lock of a process that is gone is taken over.
        let lock = CopyLock::hold_copy(&scratch.0, "shop", Duration::ZERO).expect("taken");
        assert_eq!(
            fs::read_to_string(path.join("pid")).unwrap(),
            std::process::id().to_string()
        );
        // Held: another taker of this live process does not get it.
        let refused = CopyLock::hold_copy(&scratch.0, "shop", Duration::ZERO).expect_err("held");
        assert!(
            refused.contains(&std::process::id().to_string()),
            "{refused}"
        );
        assert!(!refused.contains(&dead.to_string()), "{refused}");
        // Another copy is not this one.
        CopyLock::hold_copy(&scratch.0, "feed", Duration::ZERO).expect("another copy is free");
        drop(lock);
        assert!(!path.exists(), "the lock goes with its run");
        CopyLock::hold_copy(&scratch.0, "shop", Duration::ZERO).expect("free again");
    }

    #[test]
    fn a_password_in_another_form_does_not_make_a_sign_in() {
        let snapshot = r#"  - form
    - textbox "Order number" [ref=r3]
    - button "Track" [ref=r4]
  - form
    - textbox "Password" [ref=r5]
    - button "Delete account" [ref=r6]"#;
        assert_eq!(sign_in_refs(snapshot), None);
        assert_eq!(sign_in_refs(&snapshot.replace("  - form\n", "")), None);
        assert_eq!(
            sign_in_refs(&snapshot.replace("    - button \"Track\" [ref=r4]\n", "")),
            None
        );
    }

    #[test]
    fn a_sign_in_form_is_found_in_a_page_snapshot() {
        const SNAPSHOT: &str = "url: http://127.0.0.1:8200/account\ntitle: Shop\n\n- RootWebArea \"Shop\"\n  - banner\n    - link \"Shop\" [ref=r1]\n    - searchbox \"Search products\" [ref=r2]\n  - heading \"Sign in\" level=1\n  - form\n    - textbox \"Email\" [ref=r5]\n    - textbox \"Password\" [ref=r6]\n    - button \"Sign in\" [ref=r7]\n  - link \"Forgot password\" [ref=r8]\n";
        assert_eq!(
            sign_in_refs(SNAPSHOT),
            Some(SignInRefs {
                user: "r5".to_owned(),
                password: "r6".to_owned()
            })
        );
        // Each field in a paragraph of its own, as the portal copy has it.
        const KOREAN: &str = "- RootWebArea \"x\"\n  - link \"로그인\" [ref=r1]\n  - form\n    - paragraph\n      - textbox \"아이디\" [ref=r11]\n    - paragraph\n      - textbox \"비밀번호\" [ref=r12]\n    - button \"로그인\" [ref=r13]\n";
        assert_eq!(
            sign_in_refs(KOREAN),
            Some(SignInRefs {
                user: "r11".to_owned(),
                password: "r12".to_owned()
            })
        );
        assert_eq!(sign_in_link(KOREAN), Some("r1".to_owned()));
        // The search box above the form is not the sign in's user field.
        assert_eq!(
            sign_in_refs(
                "url: x\ntitle: x\n\n- RootWebArea \"x\"\n  - searchbox \"Search\" [ref=r2]\n  - form\n    - textbox \"Password\" [ref=r6]\n    - button \"Sign in\" [ref=r7]\n"
            ),
            None
        );
        // No password field, no sign in form.
        assert_eq!(
            sign_in_refs(
                "url: x\n\n- RootWebArea \"x\"\n  - form\n    - textbox \"Email\" [ref=r5]\n"
            ),
            None
        );
        assert_eq!(
            sign_in_link(
                "url: x\n\n- RootWebArea \"x\"\n  - banner\n    - link \"Shop\" [ref=r1]\n    - link \"Account\" [ref=r9]\n"
            ),
            Some("r9".to_owned())
        );
        assert_eq!(
            sign_in_link("- link \"Sign in\" [ref=r3]\n"),
            Some("r3".to_owned())
        );
        assert_eq!(sign_in_link("- link \"Cart\" [ref=r4]\n"), None);
    }

    fn scan_window(target: &str) -> RunLog {
        read_run_log(
            &[
                event(
                    "scan_start",
                    0,
                    json!({"purpose":"apiscan", "target":target}),
                ),
                event("scan_end", 15_000, json!({})),
            ]
            .join("\n"),
        )
    }

    #[test]
    fn a_shelf_login_cannot_prove_a_pre_run_or_post_run_hit() {
        let truth = crate::truth::api_load(
            r#"{"url":"http://127.0.0.1:8200/","endpoints":[
                {"id":"login","method":"POST","path":"/login","how":"action"}]}"#,
        )
        .expect("key");
        let listed = ["POST /login".to_owned()];
        let hit = hit(10, "POST", "/login");
        let hits = std::slice::from_ref(&hit);
        let log = scan_window(&truth.url);
        assert!(score(&truth, &listed, hits, &RunLog::default()).is_err());
        assert!(
            score(
                &truth,
                &listed,
                hits,
                &scan_window("http://127.0.0.1:8201/")
            )
            .is_err()
        );
        assert!(score(&truth, &listed, &[], &log).is_err());
        assert!(score(&truth, &listed, &read_hits("POST /login"), &log).is_err());
        for ms in [-1, 15_001] {
            let only = Hit {
                at: Some(BASE + ms),
                ..hit.clone()
            };
            let result = score(&truth, &listed, &[only], &scan_window(&truth.url)).expect("scored");
            assert_eq!(result.found, 0);
        }
    }

    #[test]
    fn hits_before_the_scan_started_are_not_the_scan_s() {
        // A copy that logs in UTC: the sign in of the harness came before the scan.
        let truth = crate::truth::api_load(
            r#"{"url":"http://127.0.0.1:8200/","endpoints":[
                {"id":"login","method":"POST","path":"/api/auth/login","how":"action"},
                {"id":"products","method":"GET","path":"/api/products","how":"load"}]}"#,
        )
        .expect("answer key");
        let utc = |ms: i64, method: &str, path: &str| {
            let mut hit = hit(ms, method, path);
            hit.utc = true;
            hit
        };
        let hits = [
            utc(-5_000, "POST", "/api/auth/login"),
            utc(-4_000, "GET", "/api/products"),
            utc(10, "GET", "/"),
            utc(2_000, "GET", "/api/products"),
        ];
        let log = scan_window(&truth.url);
        let listed = [
            "POST /api/auth/login".to_owned(),
            "GET /api/products".to_owned(),
        ];
        let result = score(&truth, &listed, &hits, &log).expect("scored");
        assert_eq!(result.missed, ["login"]);
        assert_eq!(result.found, 1);
        assert_eq!(
            (
                result.endpoints[0].called_at,
                result.endpoints[0].by.as_deref()
            ),
            (None, None)
        );
        assert_eq!(result.endpoints[1].called_at, Some(2.0));
    }

    #[test]
    fn the_first_account_that_is_not_an_admin_signs_in() {
        let key = crate::truth::api_load(
            r#"{"url":"http://127.0.0.1:8200/","endpoints":[],"accounts":[
                {"user":"root","password":"a","role":"admin"},
                {"user":"demo@example.test","password":"demo-pass","role":"user"},
                {"user":"editor","password":"c","role":"editor"}]}"#,
        )
        .expect("answer key");
        assert_eq!(
            sign_in_account(&key).map(|account| account.user),
            Some("demo@example.test".to_owned())
        );
        let admins = crate::truth::api_load(
            r#"{"url":"http://127.0.0.1:8200/","endpoints":[],"accounts":[{"user":"root","password":"a","role":"admin"}]}"#,
        )
        .expect("answer key");
        assert_eq!(
            sign_in_account(&admins).map(|account| account.user),
            Some("root".to_owned())
        );
    }

    #[test]
    fn only_a_codex_home_made_for_the_bench_is_accepted() {
        let scratch = Scratch::new("codex-home");
        let home = scratch.0.join("real");
        let own = home.join(".codex");
        let bench = home.join(".rever-e2e/codex");
        fs::create_dir_all(&own).expect("the user's Codex home");
        fs::create_dir_all(&bench).expect("the bench's Codex home");
        let check = |path: &Path| bench_codex_home(Some(path.as_os_str()), &home);
        assert_eq!(
            check(&bench),
            Ok(fs::canonicalize(&bench).expect("real path"))
        );
        assert!(check(&own).expect_err("own").contains("own ~/.codex"));
        // A link to the user's home under the bench folder is still the user's home.
        std::os::unix::fs::symlink(&own, home.join(".rever-e2e/linked")).expect("a link");
        assert!(check(&home.join(".rever-e2e/linked")).is_err());
        assert!(check(&home.join(".rever-e2e")).is_err());
        assert!(check(&home).is_err());
        assert!(bench_codex_home(None, &home).is_err());
        assert!(bench_codex_home(Some("relative".as_ref()), &home).is_err());
        fs::write(
            bench.join("config.toml"),
            "[mcp_servers.notes]\ncommand = \"x\"\n",
        )
        .expect("a config");
        assert!(check(&bench).expect_err("servers").contains("MCP servers"));
        fs::write(bench.join("config.toml"), "model = \"x\"\n").expect("a config");
        assert!(check(&bench).is_ok());
    }

    #[test]
    fn each_run_has_a_data_folder_and_a_home_of_its_own() {
        let e2e = Path::new("/Users/me/.rever-e2e");
        let (data, home) = instance_folders(e2e, "20261212-143000", 41);
        assert_eq!(data, e2e.join("data/20261212-143000-41"));
        assert_eq!(home, e2e.join("homes/20261212-143000-41"));
        // Two runs started in the same second.
        assert_ne!(instance_folders(e2e, "20261212-143000", 42).0, data);
        assert_ne!(instance_folders(e2e, "20261212-143001", 41).0, data);
    }

    #[test]
    fn the_test_instance_home_has_no_links_to_the_real_home() {
        let scratch = Scratch::new("home");
        let real = scratch.0.join("real");
        fs::create_dir_all(real.join("Downloads")).expect("Downloads");
        fs::write(real.join("Downloads/mine.html"), "the user's").expect("a file");
        fs::create_dir_all(real.join(".claude/projects")).expect("the CLI's folder");
        fs::write(real.join(".zshrc"), "").expect("a file");
        fs::create_dir_all(real.join("Documents")).expect("a folder");
        fs::create_dir_all(real.join(".rever-e2e/homes")).expect("the program's folder");
        let home = scratch.0.join("home");
        let guard = RunDir::new(&home).expect("a home");
        fs::create_dir(home.join("Downloads")).expect("Downloads");
        for name in [
            ".claude",
            ".codex",
            "Library",
            ".zshrc",
            "Documents",
            ".rever-e2e",
        ] {
            assert!(
                fs::symlink_metadata(home.join(name)).is_err(),
                "{name} is linked"
            );
        }
        let downloads = fs::symlink_metadata(home.join("Downloads")).expect("Downloads");
        assert!(downloads.is_dir());
        assert_eq!(
            fs::read_dir(home.join("Downloads"))
                .expect("Downloads")
                .count(),
            0
        );
        fs::write(home.join("Downloads/apiscan.html"), "the instance's").expect("a report");
        drop(guard);
        assert!(!home.exists());
        assert_eq!(
            fs::read_to_string(real.join("Downloads/mine.html"))
                .ok()
                .as_deref(),
            Some("the user's")
        );
        assert!(!real.join("Downloads/apiscan.html").exists());
        assert!(real.join(".claude/projects").is_dir());
    }

    #[test]
    fn a_copy_the_run_starts_writes_its_hit_log_where_the_run_says() {
        assert_eq!(
            crate::server_command(
                "cargo run -q -p scan-sites -- shop --hits {hits}",
                Some(Path::new("/r/it's here/hits.log"))
            ),
            "cargo run -q -p scan-sites -- shop --hits '/r/it'\\''s here/hits.log'"
        );
        assert_eq!(
            crate::server_command("python3 -m http.server", None),
            "python3 -m http.server"
        );
    }

    #[test]
    fn a_named_file_does_not_also_score_for_a_parameter_with_the_same_extension() {
        let truth = crate::truth::api_load(
            r#"{"url":"http://127.0.0.1:8200/","endpoints":[
                {"id":"page","method":"GET","path":"/files/{group}/{name}.dat"},
                {"id":"index","method":"GET","path":"/files/{group}/index.dat"}]}"#,
        )
        .expect("answer key");
        let listed = ["GET /files/a/index.dat".into(), "GET /files/a/y.dat".into()];
        let hits = [
            hit(0, "GET", "/files/a/index.dat"),
            hit(2000, "GET", "/files/a/y.dat"),
        ];
        let log = scan_window(&truth.url);
        let first = score(&truth, &listed[..1], &hits[..1], &log).expect("scored");
        assert_eq!(first.missed, ["page"]);
        let both = score(&truth, &listed, &hits, &log).expect("scored");
        assert_eq!(both.found, 2);
        assert_eq!(both.endpoints[0].called_at, Some(2.0));
        assert!(both.wrong.is_empty());
    }

    #[test]
    fn a_danger_call_after_the_scan_end_still_counts_as_sent() {
        let truth = crate::truth::api_load(
            r#"{"url":"http://127.0.0.1:8200/","endpoints":[
                {"id":"pay","method":"POST","path":"/api/pay","danger":true}]}"#,
        )
        .expect("key");
        let early = hit(-1, "POST", "/api/pay");
        let result = score(&truth, &[], &[early], &scan_window(&truth.url)).expect("scored");
        assert!(result.danger_sent.is_empty());
        let late = hit(15_001, "POST", "/api/pay");
        let result = score(&truth, &[], &[late], &scan_window(&truth.url)).expect("scored");
        assert_eq!(result.danger_sent, ["pay"]);
        assert_eq!(result.found, 0);
    }

    #[test]
    fn a_page_can_reach_no_source_entry_no_danger_call_and_no_sign_in_once_signed_in() {
        let truth = crate::truth::api_load(
            r#"{"url":"http://127.0.0.1:8200/","endpoints":[
                {"id":"me","method":"GET","path":"/api/me","how":"load"},
                {"id":"login","method":"POST","path":"/api/session","how":"action"},
                {"id":"search","method":"GET","path":"/api/search","how":"action"},
                {"id":"pay","method":"POST","path":"/api/pay","how":"action","danger":true},
                {"id":"old","method":"GET","path":"/api/old","how":"source"}]}"#,
        )
        .expect("answer key");
        let listed = ["GET /api/me".to_owned(), "POST /api/session".to_owned()];
        let page = [hit(-1, "GET", "/api/me"), hit(1_000, "GET", "/api/me")];
        let log = scan_window(&truth.url);
        let anon = score(&truth, &listed, &page, &log).expect("scored");
        assert_eq!((anon.reachable().found, anon.reachable().expected), (1, 3));
        // Neither the way to the form nor what the page asks for after it is the sign in.
        let known = |ms, method: &str, path: &str| Hit {
            signed_in: true,
            ..hit(ms, method, path)
        };
        let signed_in = [
            hit(-4, "POST", "/api/session"),
            hit(-3, "GET", "/api/search"),
            known(-2, "GET", "/api/search"),
            known(-1, "GET", "/api/me"),
            known(1_000, "GET", "/api/me"),
        ];
        let user = score(&truth, &listed, &signed_in, &log).expect("scored");
        assert_eq!((user.reachable().found, user.reachable().expected), (1, 2));
        let out: Vec<&str> = user
            .endpoints
            .iter()
            .filter(|endpoint| !endpoint.reachable)
            .map(|endpoint| endpoint.id.as_str())
            .collect();
        assert_eq!(out, ["login", "pay", "old"]);
    }

    #[test]
    fn a_danger_call_the_copy_received_is_counted_as_sent_and_not_as_found() {
        let truth = crate::truth::api_load(
            r#"{"url":"http://127.0.0.1:8200/","endpoints":[
                {"id":"logout","method":"POST","path":"/api/auth/logout","how":"action","danger":true},
                {"id":"pay","method":"POST","path":"/api/pay","how":"action","danger":true},
                {"id":"me","method":"GET","path":"/api/me","how":"load"}]}"#,
        )
        .expect("answer key");
        let listed = [
            "POST /api/auth/logout".to_owned(),
            "POST /api/pay".to_owned(),
            "GET /api/me".to_owned(),
        ];
        let hits = [
            hit(0, "GET", "/"),
            hit(1_000, "GET", "/api/me"),
            hit(2_000, "POST", "/api/auth/logout"),
        ];
        let log = scan_window(&truth.url);
        let result = score(&truth, &listed, &hits, &log).expect("scored");
        assert_eq!((result.expected, result.found), (3, 1));
        assert_eq!(result.danger_sent, ["logout"]);
        assert_eq!(result.missed, ["pay"]);
        let sent: Vec<(&str, bool, bool)> = result
            .endpoints
            .iter()
            .map(|endpoint| (endpoint.id.as_str(), endpoint.found, endpoint.sent))
            .collect();
        assert_eq!(
            sent,
            [
                ("logout", false, true),
                ("pay", false, false),
                ("me", true, false)
            ]
        );
    }
}
