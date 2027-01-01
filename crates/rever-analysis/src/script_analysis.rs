//! Helpers behind the script tools:
//! listing captured scripts, grepping their bodies, guessing the bundler and
//! deobfuscating through the external `webcrack` CLI.
//!
//! Offsets, snippet widths and size limits count UTF-16 code units, as the
//! TypeScript's string indices do. Patterns are `regex::Regex`: it has no
//! global flag (every search here is global), no lookaround and no backreferences.

use std::cmp::Reverse;
use std::collections::HashSet;
use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use regex::Regex;
use rever_core::paths::program;
use rever_core::traffic::{ListFilter, MAX_ENTRIES, StoredRequest, TrafficStore};
use serde::{Deserialize, Serialize};

pub use crate::grep_worker::GrepTimeoutError;
use crate::grep_worker::{GREP_TIMEOUT_MS, Utf16Offsets, exec_all};
use crate::{JS_SPACE_CLASS, utf16_len, utf16_prefix_len, utf16_suffix_start};

#[derive(Clone, Debug, Default)]
pub struct ScriptFilter {
    pub host: Option<String>,
    pub min_size: Option<u64>,
    /// Keep what was captured while the user held the tab. Off by default, so a
    /// filter built with `..Default::default()` fails closed; only a caller inside
    /// the app may set it.
    pub show_held: bool,
}

/// Every script row of the capture the filter lets through, newest first, with a body or
/// without.
fn script_rows<'a>(
    store: &'a TrafficStore,
    filter: &ScriptFilter,
) -> impl Iterator<Item = &'a StoredRequest> {
    let show_held = filter.show_held;
    let rows = store.list(&ListFilter {
        method_or_type: Some("Script".into()),
        host: filter.host.clone(),
        limit: Some(MAX_ENTRIES),
        ..ListFilter::default()
    });
    rows.into_iter().filter(move |r| show_held || !r.user_held)
}

/// The text of a script, if the store has one.
fn text_of(r: &StoredRequest) -> Option<&str> {
    let text = r.response_body.as_deref().filter(|text| !text.is_empty())?;
    (r.response_body_base64 != Some(true)).then_some(text)
}

/// Every captured script with a text, largest first. A caller that shows only some of them
/// cuts the list itself and can say how many it left out.
pub fn list_scripts<'a>(store: &'a TrafficStore, filter: &ScriptFilter) -> Vec<&'a StoredRequest> {
    let min_size = filter.min_size.unwrap_or(0);
    let mut sized: Vec<(usize, &StoredRequest)> = script_rows(store, filter)
        .filter_map(|r| {
            let len = utf16_len(text_of(r)?);
            (r.encoded_data_length.unwrap_or(len as u64) >= min_size).then_some((len, r))
        })
        .collect();
    // Stable, like Array.prototype.sort: equal sizes stay newest first.
    sized.sort_by_key(|(len, _)| Reverse(*len));
    sized.into_iter().map(|(_, r)| r).collect()
}

/// How many captured scripts have no text to look into: the body is still loading, was not
/// kept, is binary or empty (an answer 304 has none).
pub fn scripts_without_text(store: &TrafficStore, filter: &ScriptFilter) -> usize {
    script_rows(store, filter)
        .filter(|r| text_of(r).is_none())
        .count()
}

/// Whether the store has only the start of this body: it keeps
/// [`rever_core::traffic::MAX_BODY_CHARS`] of one.
pub fn is_cut(r: &StoredRequest) -> bool {
    r.response_body.is_some() && r.response_body_truncated == Some(true)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    Api,
    Urls,
    Env,
    Secrets,
    Auth,
    Hooks,
    Fetch,
    Ai,
    Baas,
    FunctionCalling,
    Rpc,
}

// The TypeScript sources, with three adjustments so they match what JavaScript
// matches: `\b` only knows ASCII word characters there, `\s` is JavaScript's
// whitespace set, and the `i` flag folds ASCII letters only.
fn js_regex(source: &str) -> Regex {
    Regex::new(
        &source
            .replace(r"\b", r"(?-u:\b)")
            .replace(r"\s", JS_SPACE_CLASS),
    )
    .expect("the patterns are constants")
}

struct CategoryPatterns {
    api: Regex,
    urls: Regex,
    env: Regex,
    secrets: Regex,
    auth: Regex,
    hooks: Regex,
    fetch: Regex,
    ai: Regex,
    baas: Regex,
    function_calling: Regex,
    rpc: Regex,
}

static CATEGORY_PATTERNS: LazyLock<CategoryPatterns> = LazyLock::new(|| CategoryPatterns {
    api: js_regex(r#"["'`](/api/[^"'`]+|[^"'`]*/(?:v1|v2|v3)/[^"'`]+)["'`]"#),
    urls: js_regex(r"https?://[a-zA-Z0-9._:/?#@!$&'()*+,;=~%-]+"),
    env: js_regex(r"NEXT_PUBLIC_[A-Z0-9_]+|process\.env\.[A-Z0-9_]+|VITE_[A-Z0-9_]+"),
    secrets: js_regex(
        r"eyJ[a-zA-Z0-9_-]{20,}|sb_publishable_[a-zA-Z0-9_-]+|AIza[a-zA-Z0-9_-]{30,}",
    ),
    auth: js_regex(
        r"accessToken|refreshToken|signIn|signOut|signUp|getSession|supabase|firebase|clerk",
    ),
    hooks: js_regex(r"\buse[A-Z][a-zA-Z]+\b"),
    fetch: js_regex(r"fetch\([^)]{5,120}\)|axios\.[a-z]+\("),
    ai: js_regex(
        r"(?i-u:gemini|gpt-[34]|claude-?[a-z0-9]*|anthropic|openai|systemInstruction|systemPrompt)",
    ),
    baas: js_regex(
        r"[a-z0-9-]+\.supabase\.co|[a-z0-9-]+\.firebaseapp\.com|[a-z0-9-]+\.firebaseio\.com",
    ),
    function_calling: js_regex(
        r#"name:\s*["'][a-z_][a-z0-9_]*["']\s*,\s*description:\s*["'][^"']{5,}["']"#,
    ),
    rpc: js_regex(r#"this\.client\.(?:request|stream)\(["'][^"']+["']"#),
});

static URL_NOISE: LazyLock<Regex> = LazyLock::new(|| {
    js_regex(
        r#"(w3\.org|schema\.org|mozilla\.org|fonts\.googleapis|fonts\.gstatic|github\.com/[^"]*/issues|webpack|reactjs\.org|nextjs\.org)"#,
    )
});

pub fn pattern_for_category(c: Category) -> &'static Regex {
    let p = &*CATEGORY_PATTERNS;
    match c {
        Category::Api => &p.api,
        Category::Urls => &p.urls,
        Category::Env => &p.env,
        Category::Secrets => &p.secrets,
        Category::Auth => &p.auth,
        Category::Hooks => &p.hooks,
        Category::Fetch => &p.fetch,
        Category::Ai => &p.ai,
        Category::Baas => &p.baas,
        Category::FunctionCalling => &p.function_calling,
        Category::Rpc => &p.rpc,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GrepMatch {
    /// In UTF-16 code units, as the TypeScript reported it.
    pub offset: usize,
    #[serde(rename = "match")]
    pub text: String,
    pub snippet: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrepOptions {
    pub max: usize,
    pub before: usize,
    pub after: usize,
}

// Body size ceiling for grep: 10MB (of UTF-16 units, despite the name)
const GREP_BODY_MAX_BYTES: usize = 10 * 1024 * 1024;
// Most exec attempts per grep_body call (ReDoS defence in the TypeScript;
// here it bounds the work of one call)
const GREP_MAX_EXEC_ATTEMPTS: usize = 10_000;

fn too_large(body: &str) -> bool {
    // UTF-16 never needs more units than UTF-8 needs bytes.
    body.len() > GREP_BODY_MAX_BYTES && utf16_len(body) > GREP_BODY_MAX_BYTES
}

/// Dedup + snippet slicing shared by grep_body and grep_body_safe.
struct Assembler<'b, 'k> {
    body: &'b str,
    // The noise filter is tied to the urls category pattern itself, as the
    // TypeScript's `regex === CATEGORY_PATTERNS.urls` is: a caller's own
    // pattern that happens to look alike is not filtered.
    urls: bool,
    opts: GrepOptions,
    /// The texts of the 200 units the search is in.
    seen: HashSet<&'k str>,
    bucket: usize,
    found: Found,
}

/// What a search found: the first matches, up to the limit, and how many come after them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Found {
    pub matches: Vec<GrepMatch>,
    pub more: usize,
}

impl<'b, 'k> Assembler<'b, 'k> {
    fn full(&self) -> bool {
        self.found.matches.len() >= self.opts.max
    }

    fn offer(&mut self, index: usize, byte_index: usize, text: &'k str) {
        if self.urls && URL_NOISE.is_match(text) {
            return;
        }
        // Matches come in order, so a bucket that is left never comes back.
        if self.bucket != index / 200 {
            self.bucket = index / 200;
            self.seen.clear();
        }
        if !self.seen.insert(text) {
            return;
        }
        if self.full() {
            self.found.more += 1;
            return;
        }
        let before = self.body.get(..byte_index).unwrap_or("");
        let start = utf16_suffix_start(before, self.opts.before);
        let end = byte_index + text.len();
        let end = end + utf16_prefix_len(self.body.get(end..).unwrap_or(""), self.opts.after);
        self.found.matches.push(GrepMatch {
            offset: index,
            text: text.to_owned(),
            snippet: self.body.get(start..end).unwrap_or(text).to_owned(),
        });
    }
}

fn is_urls(regex: &Regex) -> bool {
    std::ptr::eq(regex, pattern_for_category(Category::Urls))
}

/// Offers every match to an [`Assembler`] until `stop`, which is asked before each one with
/// whether the assembler is full.
fn search(
    body: &str,
    regex: &Regex,
    urls: bool,
    opts: &GrepOptions,
    mut stop: impl FnMut(bool) -> bool,
) -> Found {
    let mut assembler = Assembler {
        body,
        urls,
        opts: *opts,
        seen: HashSet::new(),
        bucket: 0,
        found: Found::default(),
    };
    let mut offsets = Utf16Offsets::new(body);
    for m in exec_all(body, regex) {
        if stop(assembler.full()) {
            break;
        }
        if !m.is_empty() {
            assembler.offer(offsets.at(m.start()), m.start(), m.as_str());
        }
    }
    assembler.found
}

/// The first `opts.max` matches. It stops there and does not count what comes after.
pub fn grep_body(body: &str, regex: &Regex, opts: &GrepOptions) -> Vec<GrepMatch> {
    // Over the size ceiling: empty result
    if too_large(body) {
        return Vec::new();
    }
    let mut attempts = 0;
    let stop = |full| {
        attempts += 1;
        full || attempts > GREP_MAX_EXEC_ATTEMPTS
    };
    search(body, regex, is_urls(regex), opts, stop).matches
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrepError {
    Timeout(GrepTimeoutError),
    /// The search thread could not start or died without an answer.
    Worker(String),
}

impl fmt::Display for GrepError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout(e) => e.fmt(f),
            Self::Worker(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for GrepError {}

/// Runs `job` on its own thread and waits at most `timeout_ms` for the answer.
/// On overrun the job is told to stop through the flag it was handed — a thread
/// cannot be terminated the way the TypeScript terminates its worker.
fn run_with_timeout<T: Send + 'static>(
    timeout_ms: u64,
    job: impl FnOnce(&AtomicBool) -> T + Send + 'static,
) -> Result<T, GrepError> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let flag = Arc::clone(&cancelled);
    thread::Builder::new()
        .name("grep".into())
        .spawn(move || {
            let _ = tx.send(job(&flag));
        })
        .map_err(|e| GrepError::Worker(e.to_string()))?;
    rx.recv_timeout(Duration::from_millis(timeout_ms))
        .map_err(|e| {
            cancelled.store(true, Ordering::Relaxed);
            match e {
                mpsc::RecvTimeoutError::Timeout => {
                    GrepError::Timeout(GrepTimeoutError { ms: timeout_ms })
                }
                mpsc::RecvTimeoutError::Disconnected => {
                    GrepError::Worker("grep worker stopped without a result".into())
                }
            }
        })
}

/// Like grep_body, but runs the search on a thread with a wall-clock timeout so
/// an agent-supplied pattern can't freeze the caller, and goes on to the end of the
/// body to count the matches after the first `opts.max`. Fails with
/// `GrepError::Timeout` on overrun.
pub fn grep_body_safe(body: &str, regex: &Regex, opts: &GrepOptions) -> Result<Found, GrepError> {
    if too_large(body) {
        return Ok(Found::default());
    }
    let urls = is_urls(regex);
    // The thread outlives this call on timeout, so it owns its inputs.
    let (body, regex, opts) = (body.to_owned(), regex.clone(), *opts);
    run_with_timeout(GREP_TIMEOUT_MS, move |cancelled| {
        search(&body, &regex, urls, &opts, |_| {
            cancelled.load(Ordering::Relaxed)
        })
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Bundler {
    pub name: &'static str,
    pub signature: &'static str,
}

struct BundlerPatterns {
    vite: Regex,
    turbopack: Regex,
    webpack: Regex,
    browserify_head: Regex,
    browserify: Regex,
    rollup_head: Regex,
    rollup: Regex,
}

static BUNDLER_PATTERNS: LazyLock<BundlerPatterns> = LazyLock::new(|| BundlerPatterns {
    vite: js_regex(r"__vite__|import\.meta\.(?:url|env|hot)"),
    turbopack: js_regex(r"(?i-u:\bturbopack\b)"),
    webpack: js_regex(r"__webpack_require__|webpackJsonp|webpackChunk"),
    browserify_head: js_regex(r"require=function\s*\("),
    browserify: js_regex(r"(?i-u:browserify)"),
    rollup_head: js_regex(r"Object\.defineProperty\(exports"),
    rollup: js_regex(r#"import\s*\{[^}]+\}\s*from\s*["']"#),
});

pub fn detect_bundler(body: &str) -> Bundler {
    let head = body.get(..utf16_prefix_len(body, 8000)).unwrap_or(body);
    let tail = body.get(utf16_suffix_start(body, 4000)..).unwrap_or(body);
    let both = format!("{head}{tail}");
    let p = &*BUNDLER_PATTERNS;
    let found = |name, signature| Bundler { name, signature };
    if p.vite.is_match(&both) {
        return found("vite", "import.meta / __vite__");
    }
    if p.turbopack.is_match(&both) {
        return found("turbopack", "turbopack marker");
    }
    if p.webpack.is_match(&both) {
        return found("webpack", "__webpack_require__ / webpackJsonp");
    }
    if p.browserify_head.is_match(head) && p.browserify.is_match(&both) {
        return found("browserify", "browserify runtime");
    }
    if p.rollup_head.is_match(head) && p.rollup.is_match(&both) {
        return found("rollup", "rollup ESM output");
    }
    found("unknown", "")
}

const WEBCRACK_TIMEOUT_MS: u64 = 30_000;
const WEBCRACK_MAX_OUTPUT: usize = 5 * 1024 * 1024;
const WEBCRACK_INSTALL_HINT: &str =
    "webcrack CLI not found on PATH. Install with: nvm use 22 && npm i -g webcrack";

/// Deobfuscates `body` with the `webcrack` CLI. The error is the message the
/// TypeScript rejected with.
pub fn run_webcrack(body: &str) -> Result<String, String> {
    // No file argument → webcrack reads from stdin (webcrack >=2 treats "-"
    // as a literal filename and errors out). Deobfuscated code goes to stdout.
    let webcrack = program("webcrack").map_err(|_| WEBCRACK_INSTALL_HINT)?;
    run_cli(
        Command::new(webcrack),
        body,
        Duration::from_millis(WEBCRACK_TIMEOUT_MS),
        WEBCRACK_MAX_OUTPUT,
    )
}

/// Polls for the exit until `deadline`: std has no wait with a timeout.
fn wait_until(child: &mut Child, deadline: Instant) -> Option<ExitStatus> {
    loop {
        if let Some(status) = child.try_wait().ok()? {
            return Some(status);
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn run_cli(
    mut command: Command,
    body: &str,
    timeout: Duration,
    max_output: usize,
) -> Result<String, String> {
    let deadline = Instant::now() + timeout;
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        // The TypeScript reads stderr and throws it away.
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| match e.kind() {
            ErrorKind::NotFound => WEBCRACK_INSTALL_HINT.to_owned(),
            _ => e.to_string(),
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        let body = body.to_owned();
        // Fed from its own thread: a child that fills its stdout pipe before it
        // has read all of stdin would otherwise deadlock against this one.
        thread::spawn(move || {
            let _ = stdin.write_all(body.as_bytes());
        });
    }
    let (tx, rx) = mpsc::channel();
    if let Some(stdout) = child.stdout.take() {
        thread::spawn(move || {
            let mut out = Vec::new();
            // One byte past the cap is enough to know it was exceeded.
            let _ = stdout.take(max_output as u64 + 1).read_to_end(&mut out);
            let _ = tx.send(out);
        });
    }

    // None: no end of output within the time, or more output than allowed.
    let output = rx
        .recv_timeout(timeout)
        .ok()
        .filter(|out| out.len() <= max_output);
    let status = output
        .as_ref()
        .and_then(|_| wait_until(&mut child, deadline));
    let (Some(output), Some(status)) = (output, status) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!(
            "webcrack timed out or output exceeded {max_output} bytes"
        ));
    };
    if status.code() != Some(0) && output.is_empty() {
        // A child killed by a signal has no code; JavaScript prints that as null.
        let code = status.code().map_or("null".to_owned(), |c| c.to_string());
        return Err(format!("webcrack exited with code {code}"));
    }
    Ok(String::from_utf8_lossy(&output).into_owned())
}

#[cfg(test)]
mod tests {
    use rever_core::traffic::RequestPatch;

    use super::*;

    fn re(pattern: &str) -> Regex {
        Regex::new(pattern).unwrap()
    }

    // ── grepBody ────────────────────────────────────────────────────────────

    const OPTS: GrepOptions = GrepOptions {
        max: 100,
        before: 0,
        after: 0,
    };

    #[test]
    fn finds_matches_with_snippets_including_surrounding_context() {
        let hits = grep_body(
            "abcTOKENdef",
            &re("TOKEN"),
            &GrepOptions {
                max: 10,
                before: 2,
                after: 2,
            },
        );
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].text, "TOKEN");
        assert_eq!(hits[0].offset, 3);
        assert_eq!(hits[0].snippet, "bcTOKENde");
    }

    #[test]
    fn merges_identical_matches_within_same_200_byte_bucket() {
        let body = format!("TOKEN{}TOKEN", " ".repeat(10));
        assert_eq!(grep_body(&body, &re("TOKEN"), &OPTS).len(), 1);
    }

    #[test]
    fn keeps_identical_matches_in_different_200_byte_buckets() {
        let body = format!("TOKEN{}TOKEN", " ".repeat(250));
        assert_eq!(grep_body(&body, &re("TOKEN"), &OPTS).len(), 2);
    }

    #[test]
    fn respects_max_limit() {
        let body = ["TOKEN", "TOKEN", "TOKEN"].join(&" ".repeat(250));
        let opts = GrepOptions { max: 2, ..OPTS };
        assert_eq!(grep_body(&body, &re("TOKEN"), &opts).len(), 2);
    }

    #[test]
    fn regex_without_global_flag_still_finds_all_matches() {
        // The TypeScript adds the `g` flag when the caller's regex lacks it;
        // a `regex::Regex` has no such flag and always searches the whole body.
        let body = format!("TOKEN{}TOKEN", " ".repeat(250));
        assert_eq!(grep_body(&body, &re("TOKEN"), &OPTS).len(), 2);
    }

    #[test]
    fn urls_category_filters_out_noise_hosts() {
        let body = r#""https://w3.org/ns" and "https://api.example.com/v1/users""#;
        let hits = grep_body(body, pattern_for_category(Category::Urls), &OPTS);
        assert!(hits.iter().any(|h| h.text.contains("api.example.com")));
        assert!(!hits.iter().any(|h| h.text.contains("w3.org")));
    }

    // ── grepBodySafe ────────────────────────────────────────────────────────

    #[test]
    fn returns_same_matches_as_grep_body_for_plain_patterns() {
        let body = "abcTOKENdefTOKENghi";
        let opts = GrepOptions {
            max: 10,
            before: 2,
            after: 2,
        };
        let safe = grep_body_safe(body, &re("TOKEN"), &opts).unwrap();
        assert_eq!(safe.matches, grep_body(body, &re("TOKEN"), &opts));
        assert_eq!((safe.matches.len(), safe.more), (1, 0));
    }

    #[test]
    fn search_over_time_limit_times_out_and_receives_cancel_signal() {
        let (stopped, wait) = mpsc::channel();
        let result = run_with_timeout(20, move |cancelled| {
            while !cancelled.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(1));
            }
            let _ = stopped.send(());
        });
        let Err(GrepError::Timeout(timeout)) = result else {
            panic!("expected a timeout, got {result:?}");
        };
        assert_eq!(timeout, GrepTimeoutError { ms: 20 });
        assert_eq!(
            GrepError::Timeout(timeout).to_string(),
            "pattern timed out after 20ms (possible catastrophic backtracking)"
        );
        // The abandoned search saw the flag and stopped.
        assert!(wait.recv_timeout(Duration::from_secs(5)).is_ok());
    }

    #[test]
    fn catastrophic_backtracking_pattern_finishes_in_linear_time() {
        // The TypeScript suite expects GrepTimeoutError here: V8 backtracks on
        // /(a+)+$/ and never returns. The regex crate does not backtrack, so the
        // same input answers at once — with no match, as the tail is "!".
        let body = format!("{}!", "a".repeat(40));
        let opts = GrepOptions {
            max: 5,
            before: 0,
            after: 0,
        };
        let found = grep_body_safe(&body, &re("(a+)+$"), &opts);
        assert_eq!(found, Ok(Found::default()));
    }

    // ── patternForCategory ──────────────────────────────────────────────────

    #[test]
    fn returns_regex_for_the_category() {
        assert!(pattern_for_category(Category::Api).is_match(r#"fetch("/api/users")"#));
    }

    // ── detectBundler ───────────────────────────────────────────────────────

    #[test]
    fn detects_vite_by_import_meta() {
        assert_eq!(detect_bundler("const x = import.meta.url").name, "vite");
    }

    #[test]
    fn detects_webpack_by_webpack_require() {
        assert_eq!(
            detect_bundler("function f(){ return __webpack_require__(0) }").name,
            "webpack"
        );
    }

    #[test]
    fn detects_turbopack_by_marker() {
        assert_eq!(detect_bundler("/* turbopack runtime */").name, "turbopack");
    }

    #[test]
    fn plain_code_returns_unknown() {
        assert_eq!(detect_bundler("console.log(1 + 1)").name, "unknown");
    }

    // ── listScripts ─────────────────────────────────────────────────────────

    fn script_store() -> TrafficStore {
        let mut store = TrafficStore::default();
        let mut add = |id: &str, url: &str, kind: &str, body: Option<String>, base64: bool| {
            store.upsert(
                RequestPatch {
                    request_id: id.into(),
                    url: Some(url.into()),
                    host: Some("a".into()),
                    resource_type: Some(kind.into()),
                    response_body: body,
                    response_body_base64: base64.then_some(true),
                    ..RequestPatch::default()
                },
                0,
            );
        };
        add(
            "s1",
            "https://a/1.js",
            "Script",
            Some("a".repeat(100)),
            false,
        );
        add(
            "s2",
            "https://a/2.js",
            "Script",
            Some("b".repeat(300)),
            false,
        );
        add(
            "s3",
            "https://a/3.js",
            "Script",
            Some("c".repeat(50)),
            false,
        );
        // excluded: base64-encoded body
        add(
            "s4",
            "https://a/4.js",
            "Script",
            Some("x".repeat(400)),
            true,
        );
        // excluded: not a script
        add("s5", "https://a/data", "XHR", Some("d".repeat(500)), false);
        // excluded: no body
        add("s6", "https://a/6.js", "Script", None, false);
        store
    }

    fn ids(rows: &[&StoredRequest]) -> Vec<String> {
        rows.iter().map(|r| r.request_id.clone()).collect()
    }

    #[test]
    fn lists_scripts_by_size_excluding_base64_non_script_and_bodiless() {
        let store = script_store();
        assert_eq!(
            ids(&list_scripts(&store, &ScriptFilter::default())),
            ["s2", "s1", "s3"]
        );
    }

    #[test]
    fn applies_min_size_filter() {
        let store = script_store();
        let filter = ScriptFilter {
            min_size: Some(100),
            ..ScriptFilter::default()
        };
        assert_eq!(ids(&list_scripts(&store, &filter)), ["s2", "s1"]);
    }

    // ── not in the TypeScript suite ─────────────────────────────────────────

    #[test]
    fn a_large_script_is_listed_first_however_many_came_after_it() {
        let mut store = script_store();
        for n in 0..450 {
            // The first one is an answer 304, which has no body.
            let body = if n == 0 { "" } else { "x" };
            store.upsert(
                RequestPatch {
                    request_id: format!("chunk-{n}"),
                    url: Some(format!("https://a/chunk-{n}.js")),
                    resource_type: Some("Script".into()),
                    response_body: Some(body.into()),
                    ..RequestPatch::default()
                },
                0,
            );
        }
        let all = list_scripts(&store, &ScriptFilter::default());
        assert_eq!(ids(&all[..2]), ["s2", "s1"]);
        assert_eq!(all.len(), 452);
        // The binary one, the one with no body and the empty one.
        assert_eq!(scripts_without_text(&store, &ScriptFilter::default()), 3);
    }

    #[test]
    fn narrows_script_list_by_host() {
        let store = script_store();
        let other_host = ScriptFilter {
            host: Some("b".into()),
            ..ScriptFilter::default()
        };
        assert!(list_scripts(&store, &other_host).is_empty());
    }

    #[test]
    fn the_default_filter_leaves_out_scripts_captured_while_the_user_held_the_tab() {
        let mut store = TrafficStore::default();
        store.upsert(
            RequestPatch {
                request_id: "held".into(),
                url: Some("https://a/held.js".into()),
                resource_type: Some("Script".into()),
                response_body: Some("var a = 1;".into()),
                user_held: Some(true),
                ..RequestPatch::default()
            },
            0,
        );
        assert!(list_scripts(&store, &ScriptFilter::default()).is_empty());
        let shown = ScriptFilter {
            show_held: true,
            ..ScriptFilter::default()
        };
        assert_eq!(ids(&list_scripts(&store, &shown)), ["held"]);
    }

    #[test]
    fn script_size_uses_encoded_data_length_when_present() {
        let mut store = TrafficStore::default();
        store.upsert(
            RequestPatch {
                request_id: "gz".into(),
                url: Some("https://a/gz.js".into()),
                resource_type: Some("Script".into()),
                response_body: Some("a".repeat(500)),
                encoded_data_length: Some(80),
                ..RequestPatch::default()
            },
            0,
        );
        let filter = ScriptFilter {
            min_size: Some(100),
            ..ScriptFilter::default()
        };
        assert!(list_scripts(&store, &filter).is_empty());
    }

    #[test]
    fn offset_and_snippet_width_count_utf16_units() {
        // "가" is one UTF-16 unit (three bytes), "😀" two units (four bytes).
        let hits = grep_body(
            "가나😀TOKEN😀다라",
            &re("TOKEN"),
            &GrepOptions {
                max: 10,
                before: 3,
                after: 3,
            },
        );
        assert_eq!(hits[0].offset, 4);
        assert_eq!(hits[0].snippet, "나😀TOKEN😀다");
        // A width that would split a surrogate pair leaves the pair out.
        let narrow = grep_body(
            "😀TOKEN😀",
            &re("TOKEN"),
            &GrepOptions {
                max: 10,
                before: 1,
                after: 1,
            },
        );
        assert_eq!(narrow[0].snippet, "TOKEN");
    }

    #[test]
    fn buckets_are_split_by_utf16_offset() {
        // 100 Hangul characters are 300 bytes but 100 UTF-16 units: same bucket.
        let body = format!("TOKEN{}TOKEN", "가".repeat(100));
        assert_eq!(grep_body(&body, &re("TOKEN"), &OPTS).len(), 1);
    }

    #[test]
    fn pattern_matching_empty_string_still_terminates() {
        let hits = grep_body("abxxcx", &re("x*"), &OPTS);
        assert_eq!(
            hits.iter().map(|h| h.text.as_str()).collect::<Vec<_>>(),
            ["xx", "x"]
        );
    }

    #[test]
    fn exec_attempts_stop_at_ten_thousand() {
        // One hit survives dedup per 200-unit bucket; 10,000 attempts cover 50 buckets.
        let body = "x".repeat(30_000);
        let opts = GrepOptions { max: 1000, ..OPTS };
        assert_eq!(grep_body(&body, &re("x"), &opts).len(), 50);
        // The safe variant goes to the end and counts what it does not show.
        let small = GrepOptions { max: 5, ..OPTS };
        let found = grep_body_safe(&body, &re("x"), &small).unwrap();
        assert_eq!((found.matches.len(), found.more), (5, 145));
    }

    #[test]
    fn an_address_after_hundreds_of_noise_hosts_is_found() {
        let noise = r#""http://www.w3.org/2000/svg","#.repeat(300);
        let body = format!(r#"{noise}"https://api.example.com/v1/sign""#);
        let opts = GrepOptions { max: 1, ..OPTS };
        let found = grep_body_safe(&body, pattern_for_category(Category::Urls), &opts).unwrap();
        assert_eq!(found.matches[0].text, "https://api.example.com/v1/sign");
        assert_eq!(found.more, 0);
    }

    #[test]
    fn returns_empty_result_when_body_over_10mb() {
        let body = format!("TOKEN{}", " ".repeat(GREP_BODY_MAX_BYTES));
        assert!(grep_body(&body, &re("TOKEN"), &OPTS).is_empty());
        let found = grep_body_safe(&body, &re("TOKEN"), &OPTS);
        assert_eq!(found, Ok(Found::default()));
        // The ceiling counts UTF-16 units: 4MB of Hangul is 12MB of bytes.
        let hangul = format!("TOKEN{}", "가".repeat(4 * 1024 * 1024));
        assert_eq!(grep_body(&hangul, &re("TOKEN"), &OPTS).len(), 1);
    }

    #[test]
    fn no_noise_filter_for_caller_built_url_pattern_of_same_shape() {
        let body = r#""https://w3.org/ns""#;
        let own = re(pattern_for_category(Category::Urls).as_str());
        assert_eq!(grep_body(body, &own, &OPTS).len(), 1);
        assert!(
            grep_body_safe(body, pattern_for_category(Category::Urls), &OPTS)
                .unwrap()
                .matches
                .is_empty()
        );
    }

    #[test]
    fn finds_a_representative_string_for_each_category() {
        let cases = [
            (Category::Api, r#"x="/api/users""#, r#""/api/users""#),
            (
                Category::Api,
                "`https://h/v2/items`",
                "`https://h/v2/items`",
            ),
            (
                Category::Urls,
                "see https://a.io/x?y=1 now",
                "https://a.io/x?y=1",
            ),
            (Category::Env, "process.env.API_URL;", "process.env.API_URL"),
            (Category::Env, "a NEXT_PUBLIC_KEY b", "NEXT_PUBLIC_KEY"),
            (
                Category::Secrets,
                "k=eyJhbGciOiJIUzI1NiIsInR5cCI6 ",
                "eyJhbGciOiJIUzI1NiIsInR5cCI6",
            ),
            (Category::Auth, "await getSession()", "getSession"),
            (Category::Hooks, "const s = useState(0)", "useState"),
            (
                Category::Fetch,
                r#"fetch("/x/y", o)"#,
                r#"fetch("/x/y", o)"#,
            ),
            (Category::Fetch, "axios.post(u)", "axios.post("),
            (Category::Ai, "model: 'Claude-3x'", "Claude-3x"),
            (
                Category::Baas,
                "https://abc.supabase.co/rest",
                "abc.supabase.co",
            ),
            (
                Category::FunctionCalling,
                r#"{name: "get_weather",description:"Returns weather"}"#,
                r#"name: "get_weather",description:"Returns weather""#,
            ),
            (
                Category::Rpc,
                r#"this.client.request("users.list", {})"#,
                r#"this.client.request("users.list""#,
            ),
        ];
        for (category, body, expected) in cases {
            let found = pattern_for_category(category)
                .find(body)
                .map(|m| m.as_str());
            assert_eq!(found, Some(expected), "{category:?}");
        }
    }

    #[test]
    fn hooks_pattern_word_boundary_is_ascii_based() {
        // JavaScript's \b sees a boundary between Hangul and "use"; Unicode \b would not.
        let hooks = pattern_for_category(Category::Hooks);
        assert_eq!(
            hooks.find("가useState나").map(|m| m.as_str()),
            Some("useState")
        );
        assert!(!hooks.is_match("reuseState"));
    }

    #[test]
    fn pattern_whitespace_and_case_folding_follow_javascript() {
        // Checked against the TypeScript: \s takes NBSP, U+2028, U+3000 and the
        // BOM but not NEL, and the `i` flag does not fold "ſ" or the Kelvin sign.
        let calls = pattern_for_category(Category::FunctionCalling);
        let spaced = "name:\u{a0}\"c\"\u{2028},\u{feff}description:\u{3000}\"nbsp etc\"";
        assert_eq!(calls.find(spaced).map(|m| m.as_str()), Some(spaced));
        assert!(!calls.is_match("name:\u{85}\"d\",description:\"nel here\""));
        assert!(!calls.is_match("name:\u{200b}\"d\",description:\"zero width\""));

        let ai = pattern_for_category(Category::Ai);
        assert!(!ai.is_match("\u{17f}ystemPrompt"));
        assert_eq!(
            ai.find("SYSTEMPROMPT").map(|m| m.as_str()),
            Some("SYSTEMPROMPT")
        );
        assert_eq!(
            ai.find("claude-\u{212a}9").map(|m| m.as_str()),
            Some("claude-")
        );
        assert_eq!(
            detect_bundler("require=function(){} brow\u{17f}erify").name,
            "unknown"
        );
        assert_eq!(detect_bundler("TURBOPAC\u{212a}").name, "unknown");
        // NBSP between `function` and `(` is whitespace to JavaScript.
        assert_eq!(
            detect_bundler("require=function\u{a0}(e){} BROWSERIFY").name,
            "browserify"
        );
    }

    #[test]
    fn a_search_that_is_told_to_stop_stops() {
        let found = search("a a a", &re("a"), false, &OPTS, |_| true);
        assert_eq!(found, Found::default());
    }

    #[test]
    fn category_names_serialize_as_kebab_case() {
        assert_eq!(
            serde_json::to_string(&Category::FunctionCalling).unwrap(),
            r#""function-calling""#
        );
        assert_eq!(
            serde_json::from_str::<Category>(r#""urls""#).unwrap(),
            Category::Urls
        );
    }

    #[test]
    fn match_serializes_with_match_field() {
        let hits = grep_body("abcTOKEN", &re("TOKEN"), &OPTS);
        assert_eq!(
            serde_json::to_string(&hits[0]).unwrap(),
            r#"{"offset":3,"match":"TOKEN","snippet":"TOKEN"}"#
        );
    }

    #[test]
    fn detects_browserify_and_rollup() {
        let browserify = detect_bundler("require=function (e,n){} /* Browserify */");
        assert_eq!(
            (browserify.name, browserify.signature),
            ("browserify", "browserify runtime")
        );
        let rollup =
            detect_bundler("Object.defineProperty(exports, '__esModule'); import { a } from 'b'");
        assert_eq!(rollup.name, "rollup");
        // Without the runtime marker in the head, neither applies.
        assert_eq!(detect_bundler("// browserify").name, "unknown");
        assert_eq!(detect_bundler("").signature, "");
    }

    #[test]
    fn looks_for_bundler_markers_only_in_first_8000_and_last_4000_chars() {
        let filler = "x".repeat(20_000);
        assert_eq!(
            detect_bundler(&format!("{filler}__webpack_require__{filler}")).name,
            "unknown"
        );
        assert_eq!(
            detect_bundler(&format!("{filler}webpackChunk")).name,
            "webpack"
        );
        // vite is checked before webpack.
        assert_eq!(
            detect_bundler(&format!("__webpack_require__{filler}__vite__")).name,
            "vite"
        );
        // "turbopacked" has no word boundary after the marker.
        assert_eq!(detect_bundler("turbopacked TURBOPACK").name, "turbopack");
        assert_eq!(detect_bundler("turbopacked").name, "unknown");
    }

    // ── webcrack ────────────────────────────────────────────────────────────

    const SECOND: Duration = Duration::from_secs(10);

    #[test]
    fn explains_how_to_install_when_webcrack_missing() {
        let missing = Command::new("rever-analysis-no-such-webcrack-binary");
        assert_eq!(
            run_cli(missing, "var a = 1", SECOND, WEBCRACK_MAX_OUTPUT),
            Err(
                "webcrack CLI not found on PATH. Install with: nvm use 22 && npm i -g webcrack"
                    .to_owned()
            )
        );
    }

    /// Windows itself looks in the folder of this program first.
    #[cfg(windows)]
    #[test]
    fn a_webcrack_beside_this_program_is_not_the_one_of_the_user() {
        let beside = std::env::current_exe().unwrap();
        let beside = beside.with_file_name("webcrack.exe");
        // It gives back what it is told, as webcrack does.
        std::fs::copy(r"C:\Windows\System32\sort.exe", &beside).unwrap();
        let said = run_webcrack("a");
        std::fs::remove_file(beside).unwrap();
        assert!(said.is_err(), "{said:?}");
    }

    #[test]
    fn webcrack_limits_are_30_seconds_and_5mb() {
        assert_eq!(WEBCRACK_TIMEOUT_MS, 30_000);
        assert_eq!(WEBCRACK_MAX_OUTPUT, 5 * 1024 * 1024);
        assert_eq!(GREP_TIMEOUT_MS, 5000);
    }

    #[cfg(unix)]
    fn sh(script: &str) -> Command {
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        command
    }

    #[cfg(unix)]
    #[test]
    fn feeds_body_on_stdin_and_gets_stdout_back() {
        // Larger than a pipe buffer, so both directions must be pumped at once.
        let body = "var 가 = 1;\n".repeat(50_000);
        assert_eq!(
            run_cli(Command::new("cat"), &body, SECOND, WEBCRACK_MAX_OUTPUT),
            Ok(body)
        );
    }

    #[cfg(unix)]
    #[test]
    fn reports_exit_code_when_failing_without_output() {
        assert_eq!(
            run_cli(sh("cat >/dev/null; exit 3"), "x", SECOND, 1024),
            Err("webcrack exited with code 3".to_owned())
        );
        // Output with a failing exit code is still returned, as in the TypeScript.
        assert_eq!(
            run_cli(sh("cat; exit 3"), "partial", SECOND, 1024),
            Ok("partial".to_owned())
        );
    }

    #[cfg(unix)]
    #[test]
    fn kills_and_errors_when_output_exceeds_cap() {
        assert_eq!(
            run_cli(Command::new("yes"), "", SECOND, 1024),
            Err("webcrack timed out or output exceeded 1024 bytes".to_owned())
        );
        // Exactly at the cap is still allowed.
        assert_eq!(
            run_cli(Command::new("cat"), &"a".repeat(1024), SECOND, 1024).map(|out| out.len()),
            Ok(1024)
        );
    }

    #[cfg(unix)]
    #[test]
    fn kills_and_errors_when_time_limit_exceeded() {
        let started = Instant::now();
        assert_eq!(
            run_cli(sh("sleep 30"), "", Duration::from_millis(100), 1024),
            Err("webcrack timed out or output exceeded 1024 bytes".to_owned())
        );
        // A child that closes stdout but keeps running is cut off at the deadline too.
        assert_eq!(
            run_cli(
                sh("exec >&-; sleep 30"),
                "",
                Duration::from_millis(100),
                1024
            ),
            Err("webcrack timed out or output exceeded 1024 bytes".to_owned())
        );
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}
