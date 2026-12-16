//! One JSONL file per scan under `<data dir>/scan-logs/`, so an agent can read what a
//! scan did after it ended: which worker got which page, what it called, what it
//! spent, why it was cut and why the scan ended. Secrets never reach the file.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use rever_core::secret_scan::{is_sensitive_field, redact};
use serde_json::{Map, Value, json};

/// The newest runs kept in the folder. Older files go when a new one opens.
pub(crate) const KEEP: usize = 20;

/// The longest string a tool argument keeps in the log.
const ARG_CHARS: usize = 200;

pub(super) const MASK: &str = "‹redacted›";

/// Header names whose values are credentials: the report's sign-in headers
/// ([`crate::scan_report::CREDENTIALS`]) and the two that carry them back or onward.
fn is_credential_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    crate::scan_report::CREDENTIALS
        .iter()
        .any(|(header, _)| *header == name)
        || name == "set-cookie"
        || name == "proxy-authorization"
}

/// A credential header written as text (`Cookie: a=b`, `authorization=Bearer x`).
static HEADER_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(cookie|set-cookie|authorization|proxy-authorization|x-api-key)(["']?\s*[:=]\s*)[^\n]+"#,
    )
    .expect("a constant pattern")
});

/// `text` with secrets masked: the session log's patterns (tokens, keys, PII) and
/// the value of any credential header written in it.
pub(crate) fn scrub(text: &str) -> String {
    let headers = HEADER_LINE.replace_all(text, |found: &regex::Captures| {
        format!("{}{}{MASK}", &found[1], &found[2])
    });
    redact(&headers)
}

/// A tool call's arguments as the log keeps them: the value of a credential header
/// or a sensitive field (password, token, key) masked whatever it is, and long
/// strings cut short.
pub(crate) fn scrub_args(args: &Value) -> Value {
    match args {
        Value::Object(fields) => fields
            .iter()
            .map(|(key, value)| {
                let value = if is_credential_header(key) || is_sensitive_field(key) {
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
    pub(crate) pending_api: Vec<(u64, f64, String)>,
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
        Ok(Self {
            path,
            file,
            pending_api: Vec::new(),
        })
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
        let dir = std::env::temp_dir().join(format!(
            "rever-scan-logs-{name}-{}-{}",
            std::process::id(),
            crate::app::now_ms()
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
