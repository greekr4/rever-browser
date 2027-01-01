//! One JSONL file per scan under `<data dir>/scan-logs/`, so an agent can read what a
//! scan did after it ended: which worker got which page, what it called, what it
//! spent, why it was cut and why the scan ended. Secrets never reach the file.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use rever_cli_spec::cli_spec::secret_header;
use rever_core::secret_scan::{is_sensitive_field, redact_patterns, without_key_bodies};
use serde_json::{Map, Value, json};

use super::checks::CHECKS;

/// The newest runs kept in the folder. Older files go when a new one opens.
pub(crate) const KEEP: usize = 20;

/// The longest string a tool argument keeps in the log.
const ARG_CHARS: usize = 200;

pub(super) const MASK: &str = "‹redacted›";

/// A name, the quote or bracket that ends it, and the sign after it, as a header is written
/// in text: `Cookie: a=b`, `authorization=Bearer x`, `"x-auth-key":"x"`, `['x-auth-key'] =
/// 'x'`, `'x-auth-key' => 'x'`, `('x-auth-key', 'x')`, `"name":"x-auth-key","value":"x"` and
/// `name="x-auth-key" value="x"`.
static NAMED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(_*[a-z0-9][a-z0-9_-]*)((?:\\*["'`]\]?)?)[^\S\n]*(=>|[:=]|value\s*=|,(?:\s*\\*["'`]?value\\*["'`]?\s*:)?)[^\S\n]*"#,
    )
    .expect("a constant pattern")
});

/// A value up to the next space or sign, with the scheme before it (`Bearer x`).
static ONE_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^(?:(?i:bearer|basic|digest|token)\s+)?[^\s"'&,;]+"#).expect("a constant pattern")
});

/// Another attribute of a tag, which follows a value in quotes.
static ATTRIBUTE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s+[A-Za-z_:][A-Za-z0-9_:.-]*\s*=").expect("a constant pattern")
});

/// Line breaks and spaces, also as a text in quotes writes them.
static LINE_BREAKS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:\s|\\+[nrt])*").expect("a constant pattern"));

/// The start of a line that says there was no value (`missing on POST /api/items`), or that
/// goes on with a call (`POST /api/items`). Nothing in it can be one: fixed words, a method
/// and the path of an address without its query.
static NO_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    let call = r"(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\s+/[A-Za-z0-9_./:{}-]*";
    let none = "(?i:missing|absent|none|null|undefined|empty|not (?:sent|set|given|present|found))";
    let link = r"[.,;)]*\s+(?:on|in|for|from|at|of|and|or)\b";
    Regex::new(&format!(
        r"^(?:{none}(?:{link})*(?:[.,;)]*\s+{call})?|{call})[.,;)]*(?:\s+|$)"
    ))
    .expect("a constant pattern")
});

/// A value that begins with a quote or a bracket, after the prefix a language writes there:
/// `b'a'`, `&"a"`, `["a"]`, `Some("a")`. The quote in `user's` begins nothing.
static BEGINS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^[&*\\]*(?:(?i:[bruf]{1,2})?\\*["'`]|(?:(?:new\s+)?[A-Za-z_][A-Za-z0-9_.:]*)?[\[({])"#,
    )
    .expect("a constant pattern")
});

/// Lines of a value that ends (a private key of 8,192 bits has about 100), and lines hidden
/// of one that does not end within them: the text was cut, or the quote was none.
const LINES: usize = 200;
const CUT_LINES: usize = 10;

const QUOTES: [char; 3] = ['"', '\'', '`'];
const BRACKETS: [char; 3] = ['[', '{', '('];

/// Whether a quote behind `escapes` backslashes ends the text a quote behind `opened` of
/// them started. Each level of escaping doubles the backslashes of what stands inside.
fn closes(escapes: usize, opened: usize) -> bool {
    escapes >= opened && (escapes - opened).is_multiple_of(2 * (opened + 1))
}

/// Where the text in quotes at the start of `text` stands, without its quotes, and where it
/// goes on behind them. `None` for the second when no quote ends it, and for all when `text`
/// starts with no quote.
fn quoted(text: &str) -> Option<(Range<usize>, Option<usize>)> {
    let opened = text.len() - text.trim_start_matches('\\').len();
    let mark = text[opened..]
        .chars()
        .next()
        .filter(|c| QUOTES.contains(c))?;
    let start = opened + 1;
    for (at, _) in text[start..].match_indices(mark) {
        let bare = text[start..start + at].trim_end_matches('\\').len();
        if closes(at - bare, opened) {
            return Some((start..start + at - opened, Some(start + at + 1)));
        }
    }
    Some((start..text.len(), None))
}

/// How much of `text` a value takes that ends at `end`, when it does.
fn bounded(text: &str, end: Option<usize>) -> usize {
    let after = |lines: usize| text.match_indices('\n').nth(lines).map(|(at, _)| at);
    match end {
        Some(end) if after(LINES).is_none_or(|last| end <= last) => end,
        _ => after(CUT_LINES).unwrap_or(text.len()),
    }
}

/// Whether an expression goes on over the line break between `line` and `next`.
fn joined(line: &str, next: &str) -> bool {
    let (line, next) = (line.trim_end(), next.trim_start());
    line.ends_with(['+', '\\'])
        || chained(next)
        || (line.ends_with(QUOTES) && next.starts_with(QUOTES))
}

/// Whether a line goes on with the value of the line before it: `+ 'b'`, `.concat('b')`.
fn chained(line: &str) -> bool {
    line.starts_with('+')
        || line
            .strip_prefix('.')
            .is_some_and(|name| name.starts_with(char::is_alphabetic))
}

/// Where the expression at the start of `text` ends: with its line. One that [begins with a
/// quote or a bracket](BEGINS) goes on over the end of the line while that is open or the
/// next line goes on with it, for a [bounded] number of lines.
fn expression_end(text: &str) -> usize {
    if !BEGINS.is_match(text) {
        return text.lines().next().map_or(0, str::len);
    }
    let (mut brackets, mut quote, mut escapes) = (0_usize, None, 0);
    for (at, c) in text.char_indices() {
        if c == '\\' {
            escapes += 1;
            continue;
        }
        match quote {
            Some((mark, opened)) if c == mark && closes(escapes, opened) => quote = None,
            Some(_) => {}
            None if QUOTES.contains(&c) => quote = Some((c, escapes)),
            None if BRACKETS.contains(&c) => brackets += 1,
            None if [']', '}', ')'].contains(&c) => brackets = brackets.saturating_sub(1),
            None if c == '\n' && brackets == 0 && !joined(&text[..at], &text[at..]) => {
                return bounded(text, Some(at));
            }
            None => {}
        }
        escapes = 0;
    }
    let ended = brackets == 0 && quote.is_none();
    bounded(text, ended.then_some(text.len()))
}

/// Whether what stands in `after` still belongs to the value before it: `'a' + 'b'`,
/// `"""a"""`, `x or 'b'`. A sign that ends a value, the next line or another attribute of a
/// tag does not, and neither does a line without a quote: it holds names and no value.
fn goes_on(after: &str) -> bool {
    let next = after.trim_start();
    let line = after.lines().next().unwrap_or_default();
    // No sign ends the value: the quote before was one inside of it.
    if after.starts_with(char::is_alphanumeric) {
        return true;
    }
    // The first sign stands on a later line.
    if line.trim().is_empty() {
        return chained(next);
    }
    match next.chars().next() {
        Some('+' | '.' | '"' | '\'' | '`') => true,
        None | Some(',' | ';' | '}' | ']' | ')' | '>' | '/') => false,
        Some('&') if next.len() == after.len() => false,
        Some(_) => line.contains(QUOTES) && !ATTRIBUTE.is_match(after),
    }
}

/// Where the value of the secret header `name` stands in `text`, which follows the name, its
/// `end` and the `sign`. `before` is what stands in front of the name.
///
/// A value ends early only where a sign ends it for certain: one in quotes with them, and one
/// word with a space, a comma or the next field of an address. Any other goes to the end of
/// its expression ([`expression_end`]). A word too much is hidden before a part of a value is
/// shown.
fn value_in(name: &str, end: &str, sign: &str, before: &str, text: &str) -> Range<usize> {
    let lower = name.to_ascii_lowercase();
    // The value of these can hold spaces.
    let spaced =
        lower.ends_with("cookie") || lower.ends_with("authorization") || lower == "x-api-key";
    let header = spaced || lower.contains(['-', '_']);
    let line = text.lines().next().unwrap_or_default();
    let bare = end.is_empty() && sign == ":";
    let told = NO_VALUE.find(line).map_or(0, |told| told.end());
    // Behind a bare word one word is a value, so where that is none, nothing is hidden. With
    // a quote behind it the line can still hold one: `token: null || "a"`.
    if bare && !header && told > 0 && !line[told..].contains(QUOTES) {
        return 0..0;
    }
    // A raw `Header-Name: value` line, or a field of a program with its value below.
    if bare && header {
        let open = match line.starts_with(QUOTES) {
            true => chained(text[line.len()..].trim_start()),
            false => BEGINS.is_match(line),
        };
        let stop = match open {
            true => expression_end(text),
            false => line.len(),
        };
        return told..stop.max(told);
    }
    // Behind a comma stands a value when the name reads as a header or is the first argument
    // of a call or of a list, which then is a pair. A list of names has another one behind.
    if sign == "," {
        let front = before.trim_end_matches(QUOTES).trim_end_matches('\\');
        let first = front.trim_end_matches(['b', 'B', 'u', 'U', 'r', 'R']);
        let names = first.ends_with('[')
            && quoted(text)
                .and_then(|(_, after)| text.get(after?..))
                .is_some_and(|after| after.trim_start().starts_with(','));
        let value = header || (first.ends_with(['(', '[']) && !names) || text.starts_with(BRACKETS);
        if end.is_empty() || !value {
            return 0..0;
        }
    }
    // In a program or in JSON the value can stand on the next line.
    let gap = match end.is_empty() {
        true => 0,
        false => LINE_BREAKS.find(text).map_or(0, |breaks| breaks.end()),
    };
    let value = &text[gap..];
    if let Some((inner, after)) = quoted(value) {
        return match after {
            Some(after) if goes_on(&value[after..]) => gap..gap + expression_end(value),
            Some(_) => gap + inner.start..gap + bounded(value, Some(inner.end)),
            None if bare => 0..line.len(),
            None => gap + inner.start..gap + bounded(value, None),
        };
    }
    let word = ONE_VALUE.find(value).map_or("", |word| word.as_str());
    let after = &value[word.len()..];
    let address = sign == "=" && before.ends_with(['?', '&']);
    // `&"a"` and `&["a"]`. The `&` of an address stands before another name.
    let referred = value.trim_start_matches('&').trim_start_matches('\\');
    let reference = referred.starts_with(QUOTES) || referred.starts_with(BRACKETS);
    let more = reference
        || word.contains(BRACKETS)
        || after.starts_with(QUOTES)
        || (!address && goes_on(after));
    match spaced || more {
        true => gap..gap + expression_end(value),
        false => gap..gap + word.len(),
    }
}

/// Whether `name` before a `:` in a line of a scan reads as a secret and is none: a check
/// with the reason it failed for (`oauth: no answer`), a count (`max_tokens: 64000`), or the
/// end of the address in the title of a finding (`POST /login/session: no rate limit`).
fn own_word(name: &str, before: &str) -> bool {
    before.ends_with('/')
        || name.to_ascii_lowercase().ends_with("tokens")
        || CHECKS.iter().any(|check| check.id == name)
}

/// `text` with secrets masked: the patterns of `secret_scan` (tokens, keys, PII) and the value
/// of any secret header ([`secret_header`]) written in it, whatever the value looks like.
pub(crate) fn scrub(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    // The text since the last mask. The patterns read it alone: `"api_key":"‹redacted›"` is a
    // secret to them too.
    let mut shown = String::new();
    // Before a mask takes the BEGIN line, which alone tells that a key follows.
    let text = without_key_bodies(text);
    let mut rest = &*text;
    while let Some(found) = NAMED.captures(rest) {
        let (name, end, sign) = (&found[1], &found[2], &found[3]);
        let whole = found.get(0).expect("group 0 is the match");
        let after = &rest[whole.end()..];
        let before = &rest[..whole.start()];
        let own = end.is_empty() && sign == ":" && own_word(name, before);
        let hidden = match secret_header(name) && !own {
            true => value_in(name, end, sign, before, after),
            false => 0..0,
        };
        shown.push_str(&rest[..whole.end()]);
        shown.push_str(&after[..hidden.start]);
        if !hidden.is_empty() {
            out.push_str(&redact_patterns(&shown));
            out.push_str(MASK);
            shown.clear();
        }
        rest = &after[hidden.end..];
    }
    shown.push_str(rest);
    out + &redact_patterns(&shown)
}

/// A tool call's arguments as the log keeps them: the value of a secret header, also of one
/// written as a `name` and a `value`, or of a sensitive field (password, token, key) masked
/// whatever it is, and long strings cut short.
pub(crate) fn scrub_args(args: &Value) -> Value {
    // A switch such as `"auth": true` is no value of a header.
    let hides = |name: &str, value: &Value| {
        is_sensitive_field(name) || (secret_header(name) && !value.is_boolean())
    };
    match args {
        Value::Object(fields) => fields
            .iter()
            .map(|(key, value)| {
                let header = fields.get("name").and_then(Value::as_str);
                let pair = key == "value" && header.is_some_and(|name| hides(name, value));
                let value = if pair || hides(key, value) {
                    Value::String(MASK.to_owned())
                } else {
                    scrub_args(value)
                };
                (key.clone(), value)
            })
            .collect::<Map<_, _>>()
            .into(),
        Value::Array(items) => items.iter().map(scrub_args).collect(),
        Value::String(text) => Value::String(text.chars().take(ARG_CHARS).collect()),
        other => other.clone(),
    }
}

/// Every string of `value` through [`scrub`].
fn scrub_deep(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(scrub(text)),
        Value::Array(items) => items.iter().map(scrub_deep).collect(),
        Value::Object(fields) => fields
            .iter()
            .map(|(key, value)| (key.clone(), scrub_deep(value)))
            .collect::<Map<_, _>>()
            .into(),
        other => other.clone(),
    }
}

/// The open log of one scan.
pub struct RunLog {
    path: PathBuf,
    file: File,
}

impl RunLog {
    /// Open `<dir>/<purpose>-<host>-<time>.jsonl` and leave the newest [`KEEP`] runs
    /// in `dir`, this one included.
    pub fn create(dir: &Path, purpose: &str, target: &str, now_ms: u64) -> std::io::Result<Self> {
        fs::create_dir_all(dir)?;
        let host: String = url::Url::parse(&rever_core::address::normalize_address(target))
            .ok()
            .and_then(|url| {
                url.host_str().map(|host| match url.port() {
                    Some(port) => format!("{host}-{port}"),
                    None => host.to_owned(),
                })
            })
            .unwrap_or_else(|| "site".to_owned())
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        // 2026-12-11T03:49:24.928Z as 20261211-034924-928: sorts in run order.
        let stamp: String = rever_core::time::to_iso_string(now_ms)
            .unwrap_or_default()
            .chars()
            .filter(char::is_ascii_digit)
            .collect();
        let stamp = match (stamp.get(..8), stamp.get(8..14), stamp.get(14..)) {
            (Some(day), Some(time), Some(ms)) => format!("{day}-{time}-{ms}"),
            _ => now_ms.to_string(),
        };
        let path = dir.join(format!("{purpose}-{host}-{stamp}.jsonl"));
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        prune(dir, KEEP);
        Ok(Self { path, file })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append one event: `ts` (ISO time), `at` (seconds into the scan), `event`, then
    /// `fields` with every string scrubbed. Best effort: a failed write never stops
    /// the scan.
    pub fn write(&mut self, now_ms: u64, at: f64, event: &str, fields: Value) {
        let mut line = Map::new();
        line.insert(
            "ts".to_owned(),
            rever_core::time::to_iso_string(now_ms).map_or(Value::Null, Value::String),
        );
        line.insert("at".to_owned(), json!((at * 10.0).round() / 10.0));
        line.insert("event".to_owned(), Value::String(event.to_owned()));
        if let Value::Object(fields) = scrub_deep(&fields) {
            line.extend(fields);
        }
        let _ = writeln!(self.file, "{}", Value::Object(line));
    }
}

/// Delete all but the newest `keep` `.jsonl` files of `dir`. The names start with
/// the purpose, so the time in the file's metadata orders them.
fn prune(dir: &Path, keep: usize) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut runs: Vec<(std::time::SystemTime, PathBuf)> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "jsonl"))
        .filter_map(|path| {
            let modified = fs::metadata(&path).and_then(|meta| meta.modified()).ok()?;
            Some((modified, path))
        })
        .collect();
    runs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    for (_, path) in runs.into_iter().skip(keep) {
        let _ = fs::remove_file(path);
    }
}

/// A folder of its own for one test, removed when it drops. Never the user's data folder.
#[cfg(test)]
pub(crate) struct Scratch(PathBuf);

#[cfg(test)]
impl Scratch {
    pub(crate) fn new(name: &str) -> Self {
        use std::sync::atomic::{AtomicUsize, Ordering};
        // Tests side by side ask for the same name in the same millisecond.
        static MADE: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rever-scan-logs-{name}-{}-{}",
            std::process::id(),
            MADE.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("a temp folder");
        Self(dir)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(test)]
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(path: &Path) -> Vec<Value> {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn the_file_is_named_after_purpose_host_and_time() {
        let dir = Scratch::new("named");
        // 2026-12-11T03:49:24.928Z
        let log =
            RunLog::create(dir.path(), "apiscan", "127.0.0.1:8120", 1_796_960_964_928).unwrap();
        assert_eq!(
            log.path().file_name().unwrap(),
            "apiscan-127.0.0.1-8120-20261211-034924-928.jsonl"
        );
    }

    #[test]
    fn each_event_is_one_json_line_with_its_time() {
        let dir = Scratch::new("one_line");
        let mut log = RunLog::create(dir.path(), "apiscan", "http://a.test/", 0).unwrap();
        log.write(1_000, 1.25, "worker_start", json!({ "worker": "w1" }));
        let written = lines(log.path());
        assert_eq!(written.len(), 1);
        assert_eq!(written[0]["event"], "worker_start");
        assert_eq!(written[0]["worker"], "w1");
        assert_eq!(written[0]["at"], 1.3);
        assert_eq!(written[0]["ts"], "1970-01-01T00:00:01.000Z");
    }

    #[test]
    fn secrets_never_reach_the_file() {
        let dir = Scratch::new("secrets");
        let mut log = RunLog::create(dir.path(), "apiscan", "http://a.test/", 0).unwrap();
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlc2lnbmF0dXJl";
        log.write(
            0,
            0.0,
            "tool_call",
            json!({
                "args": scrub_args(&json!({
                    "headers": { "Cookie": "sid=cookie-value-1", "Authorization": "Bearer tok-value-2" },
                    "password": "hunter2-value-3",
                    "url": "http://a.test/x",
                })),
            }),
        );
        log.write(
            0,
            0.0,
            "log",
            json!({ "text": format!("replaying with Cookie: sid=cookie-value-4 and {jwt}") }),
        );
        let text = fs::read_to_string(log.path()).unwrap();
        for secret in [
            "cookie-value-1",
            "tok-value-2",
            "hunter2-value-3",
            "cookie-value-4",
            jwt,
        ] {
            assert!(!text.contains(secret), "{secret} leaked: {text}");
        }
        assert!(text.contains("http://a.test/x"));
    }

    /// Values that look like plain words. The name of the header alone hides them.
    #[test]
    fn a_secret_header_is_hidden_whatever_its_value_looks_like() {
        for name in [
            "Ocp-Apim-Subscription-Key",
            "Access-Key",
            "Session-Key",
            "X-Auth-Key",
            "X-Functions-Key",
            "X-JWT",
            "X-Auth-Token",
            "X-Session-Id",
            "csrf_token",
            "X-Api-Key",
            "Cookie",
            "Proxy-Authorization",
        ] {
            let dir = Scratch::new(name);
            let mut log = RunLog::create(dir.path(), "apiscan", "http://a.test/", 0).unwrap();
            let args = json!({
                "headers": { name: "plain words" },
                "list": [{ "name": name, "value": "plain words" }],
                "raw": format!("GET / HTTP/1.1\r\n{name}: plain words\r\nAccept: all\r\n"),
            });
            let text = format!("sent {name}: plain words\nnext line, {{\"{name}\":\"plain\"}}");
            log.write(0, 0.0, "tool_call", json!({ "args": scrub_args(&args) }));
            log.write(0, 0.0, "log", json!({ "text": text }));
            let file = fs::read_to_string(log.path()).unwrap();
            assert!(!file.contains("plain") && !file.contains("words"), "{file}");
            assert!(
                file.contains("Accept: all") && file.contains("next line"),
                "{file}"
            );
        }
    }

    #[test]
    fn a_secret_name_in_an_address_or_a_sentence_hides_one_value_alone() {
        for (text, hidden) in [
            (
                "GET https://a.test/x?session=abc&page=2 answered 200",
                "GET https://a.test/x?session=‹redacted›&page=2 answered 200",
            ),
            (
                "token: Bearer abc and 12:30, 3 pages",
                "token: ‹redacted› and 12:30, 3 pages",
            ),
            ("POST _csrf=abc&n=1", "POST _csrf=‹redacted›&n=1"),
            ("author: kim, page: 2", "author: kim, page: 2"),
            ("cookie:", "cookie:"),
            // Only the words that say there is no value stay, and the path of a call.
            (
                "x-api-key: missing, sent abc instead",
                "x-api-key: missing, ‹redacted›",
            ),
            ("Cookie: none; sid=abc", "Cookie: none; ‹redacted›"),
            (
                "x-auth-key: missing on GET /a?key=abc",
                "x-auth-key: missing on ‹redacted›",
            ),
            ("token: missing=abc", "token: ‹redacted›"),
            ("token: POST", "token: ‹redacted›"),
            (r#"token: null || "abc""#, "token: ‹redacted›"),
            // This word can be the secret that a check found.
            ("JWT secret: weak", "JWT secret: ‹redacted›"),
            ("x-jwt: abc def", "x-jwt: ‹redacted›"),
            // The line after an empty header is another one.
            (
                "X-Auth-Token:\r\nHost: a.test",
                "X-Auth-Token:\r\nHost: a.test",
            ),
        ] {
            assert_eq!(scrub(text), hidden);
        }
        let args = scrub_args(&json!({ "auth": true, "session": "abc" }));
        assert_eq!(args, json!({ "auth": true, "session": MASK }));
    }

    #[test]
    fn a_header_in_a_program_or_in_json_is_hidden_up_to_its_quote() {
        for (text, hidden) in [
            (
                r#"{"token":"two words","page":2}"#,
                r#"{"token":"‹redacted›","page":2}"#,
            ),
            (
                r#"{"jwt": "a\"b", "n": 1}"#,
                r#"{"jwt": "‹redacted›", "n": 1}"#,
            ),
            (
                r#"{\"x-auth-key\":\"abc\",\"n\":1}"#,
                r#"{\"x-auth-key\":\"‹redacted›\",\"n\":1}"#,
            ),
            (
                r#"[{"name":"X-Auth-Key","value":"abc"},{"name":"Accept","value":"all"}]"#,
                r#"[{"name":"X-Auth-Key","value":"‹redacted›"},{"name":"Accept","value":"all"}]"#,
            ),
            (
                "x.setRequestHeader('X-Auth-Key', 'abc'); x.send('go')",
                "x.setRequestHeader('X-Auth-Key', '‹redacted›'); x.send('go')",
            ),
            ("h.set('apikey', 'abc')", "h.set('apikey', '‹redacted›')"),
            (
                "{ name: 'session', value: 'abc' }",
                "{ name: 'session', value: '‹redacted›' }",
            ),
            ("['X-JWT' => 'abc']", "['X-JWT' => '‹redacted›']"),
            (
                r#"<input name="csrf_token" value="abc" id="t">"#,
                r#"<input name="csrf_token" value="‹redacted›" id="t">"#,
            ),
            (
                "headers['X-Auth-Key'] = 'abc'; next()",
                "headers['X-Auth-Key'] = '‹redacted›'; next()",
            ),
            // A value that does not start at a quote, or does not end with the first one.
            (
                r#"{"X-Api-Key":["plain-key-1"]}"#,
                r#"{"X-Api-Key":‹redacted›"#,
            ),
            (
                "{'X-Auth-Key': b'plainword'}\nnext",
                "{'X-Auth-Key': ‹redacted›\nnext",
            ),
            (
                r#""x-auth-key": {"value":"abc"}"#,
                r#""x-auth-key": ‹redacted›"#,
            ),
            (
                "{\"token\": [\n  \"abc\",\n  \"def\"\n],\n\"n\": 1}",
                "{\"token\": ‹redacted›\n\"n\": 1}",
            ),
            (
                "\"X-Api-Key\":\n  \"abc\", \"n\": 1",
                "\"X-Api-Key\":\n  \"‹redacted›\", \"n\": 1",
            ),
            (
                "x = { access_token: [\n  'abc'\n] }\nnext",
                "x = { access_token: ‹redacted›\nnext",
            ),
            (
                r#"HeaderMap {"token": Some("abc"), "n": 1}"#,
                r#"HeaderMap {"token": ‹redacted›"#,
            ),
            (
                "[(b'x-api-key', b'abc'), (b'token', b'def')]",
                "[(b'x-api-key', ‹redacted›",
            ),
            ("[(b'token', b'abc')]", "[(b'token', ‹redacted›"),
            (
                r#"[["token","abc"],["accept","all"]]"#,
                r#"[["token","‹redacted›"],["accept","all"]]"#,
            ),
            (r#"token = """abc""" # x"#, "token = ‹redacted›"),
            ("{'token': 'a' + 'b'}", "{'token': ‹redacted›"),
            ("token = env or 'abc'", "token = ‹redacted›"),
            (
                r#"{\"X-Api-Key\":[\"abc\"]}"#,
                r#"{\"X-Api-Key\":‹redacted›"#,
            ),
            (
                r#"{"token":"abc\\","n":1}"#,
                r#"{"token":"‹redacted›","n":1}"#,
            ),
            (
                "x = { token: new String('abc') }",
                "x = { token: ‹redacted›",
            ),
            ("{'token': &'abc'}", "{'token': ‹redacted›"),
            // The old mask hid this one to the end of its line too.
            ("x-api-key=abc def", "x-api-key=‹redacted›"),
            // A quote inside of a word opens nothing, and a sign at the end of a value that is
            // no text of a program goes on with nothing.
            (
                "session: user's cart was empty\nPOST /api/x answered 500",
                "session: ‹redacted›\nPOST /api/x answered 500",
            ),
            (
                "password = it's missing\nnext",
                "password = ‹redacted›\nnext",
            ),
            (
                "authorization=Basic dXNlcjpwYXNz=\nstatus 200",
                "authorization=‹redacted›\nstatus 200",
            ),
            (
                "Cookie: a=b\n+ a line of a diff",
                "Cookie: ‹redacted›\n+ a line of a diff",
            ),
            (
                "token = \"abc\"\n... and so on",
                "token = \"‹redacted›\"\n... and so on",
            ),
            // The rest of a value that was cut short.
            (r#"{"x-auth-key":"abc de"#, r#"{"x-auth-key":"‹redacted›"#),
            (
                r#"{"session": 12, "n": 1}"#,
                r#"{"session": ‹redacted›, "n": 1}"#,
            ),
            // A list of names holds no value.
            (
                r#"["token","session","page"]"#,
                r#"["token","session","page"]"#,
            ),
        ] {
            assert_eq!(scrub(text), hidden);
        }
    }

    #[test]
    fn a_quote_or_a_bracket_that_never_closes_hides_a_few_lines_and_not_the_rest() {
        let lines: Vec<String> = (0..60).map(|n| format!("line {n}")).collect();
        let lines = lines.join("\n");
        for start in [
            "password = 'tis",
            "{\"token\": [",
            "{\"token\": \"abc",
            "session: (see",
        ] {
            let shown = scrub(&format!("{start}\n{lines}"));
            assert!(shown.ends_with("line 58\nline 59"), "{shown}");
            assert!(!shown.contains("abc") && !shown.contains("tis"), "{shown}");
        }
        // One that closes is hidden whole, and what comes after it stays.
        let list = format!(
            "{{\"token\": [\n{}\n],\n\"n\": 1}}",
            "\"abc\",\n".repeat(30)
        );
        assert_eq!(scrub(&list), "{\"token\": ‹redacted›\n\"n\": 1}");
    }

    #[test]
    fn a_long_key_between_quotes_is_hidden_whole() {
        let key = "Ab0/Ab0/Ab0/Ab0/\n".repeat(60);
        for quote in ['"', '\'', '`'] {
            let text = format!("client_secret = {quote}{key}{quote}\nstatus 200");
            let shown = format!("client_secret = {quote}‹redacted›{quote}\nstatus 200");
            assert_eq!(scrub(&text), shown);
        }
    }

    #[test]
    fn a_private_key_is_hidden_without_quotes_and_behind_any_name() {
        let lines = "Ab0/Ab0/Ab0/Ab0/\n".repeat(60);
        let key = format!("-----BEGIN PRIVATE KEY-----\n{lines}-----END PRIVATE KEY-----");
        for start in ["client_secret: ", "secret: ", "private_key = '", ""] {
            let shown = scrub(&format!("{start}{key}\nstatus 200"));
            assert!(!shown.contains("Ab0"), "{shown}");
            assert!(shown.ends_with("\nstatus 200"), "{shown}");
        }
    }

    #[test]
    fn the_text_after_a_whole_private_key_stays_readable() {
        let key = "-----BEGIN PRIVATE KEY-----\nMIIEvQ==\n-----END PRIVATE KEY-----";
        for after in [
            "/var/www/app/config/keys/server.pem is world readable",
            "appConfigurationKeysServer is world readable",
            "done",
            "Version: 3 answered",
        ] {
            for end in ["", "\ncookie: a=1"] {
                let shown = scrub(&format!("{key}\n{after}\nb{end}"));
                assert!(!shown.contains("MIIEvQ"), "{shown}");
                assert!(shown.contains(&format!("›\n{after}\nb")), "{shown}");
            }
        }
    }

    /// What the scan itself writes behind a name that reads as a secret.
    #[test]
    fn a_reason_a_count_and_a_title_are_no_value_of_a_header() {
        for line in [
            "broken_auth: no captured request | sqli (30 times): timed out | oauth: no answer | csrf: no form | jwt: no token",
            "max_tokens: 64000 is over the limit",
            "POST /api/login/session: SQL injection",
            "GET /api/csrf-token: missing rate limit",
            "Missing CSRF token: POST /api/items",
            "x-csrf-token: missing on POST /api/items",
            "Authorization: not sent for GET /api/me.",
            "session: none",
            "phase auth, 2 tokens left",
        ] {
            assert_eq!(scrub(line), line);
        }
    }

    #[test]
    fn long_arguments_are_cut_short() {
        let args = scrub_args(&json!({ "text": "x".repeat(1_000) }));
        assert_eq!(args["text"].as_str().unwrap().len(), ARG_CHARS);
    }

    #[test]
    fn only_the_newest_runs_are_kept() {
        let dir = Scratch::new("newest");
        for n in 0..KEEP as u64 + 5 {
            let path = dir.path().join(format!("apiscan-a.test-{n:03}.jsonl"));
            fs::write(&path, "{}\n").unwrap();
            let at = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000 + n);
            File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(at)
                .unwrap();
        }
        fs::write(dir.path().join("notes.txt"), "kept").unwrap();
        let log = RunLog::create(dir.path(), "apiscan", "http://a.test/", 0).unwrap();
        let mut left: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(left.len(), KEEP + 1);
        assert!(left.contains(&"notes.txt".to_owned()));
        assert!(
            left.contains(
                &log.path()
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            )
        );
        // The six oldest went: the new run takes one of the twenty places.
        for n in 0..6 {
            assert!(!left.contains(&format!("apiscan-a.test-{n:03}.jsonl")));
        }
    }
}
