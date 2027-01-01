//! The files the page downloaded.
//!
//! The TypeScript read the download list its Electron session kept, fed by
//! `will-download`. Servo has no download event, so the app detects a download
//! from the network it taps (a top-level navigation answered with
//! `Content-Disposition: attachment`) and records it in [`DownloadState`], which
//! these tools read. Files are saved to `~/Downloads/Rever`.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use percent_encoding::percent_decode_str;
use rever_core::paths::file_name;
use rever_tools_api::caller::{AgentId, is_external, sender};
use rever_tools_api::tool::{ToolDef, ToolRegistry};
use serde::Serialize;
use serde_json::{Value, json};

use crate::{now_ms, pretty, schema};

const MAX_RECORDS: usize = 100;
/// `wait_for_download` ignores downloads that finished longer ago than this.
const RECENT_MS: u64 = 30_000;
/// The longest file name macOS and Linux take, less the room for the ` (n)` that
/// [`unique_filename`] adds.
const NAME_BYTES: usize = 255 - " (9999)".len();
/// A longer ending is no file type, and is cut like the rest of the name.
const ENDING_BYTES: usize = 32;

pub fn register(registry: &mut ToolRegistry) {
    registry.register(ListDownloads);
    registry.register(WaitForDownload);
}

/// One download, as the tools print it. Mirrors `DownloadRecord` in downloads.ts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadRecord {
    pub id: u64,
    pub url: String,
    pub filename: String,
    pub mime: String,
    pub total_bytes: u64,
    pub received_bytes: u64,
    /// "completed" or "interrupted" — Servo hands over a finished body.
    pub state: String,
    pub save_path: String,
    /// Epoch milliseconds.
    pub started_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<u64>,
    /// Made while the user held its tab: a caller outside the app never sees it.
    #[serde(skip)]
    pub user_held: bool,
    /// The tab it came in, by its WebView key.
    #[serde(skip)]
    pub tab: Option<u64>,
    /// When its request went out, in epoch milliseconds: whoever acted in the tab then
    /// started it.
    #[serde(skip)]
    pub sent_at: u64,
    /// Its row in the captured traffic.
    #[serde(skip)]
    pub row: String,
}

/// A file a site sends, as the answer describes it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Incoming<'a> {
    pub url: &'a str,
    pub filename: &'a str,
    pub mime: &'a str,
    pub user_held: bool,
    pub tab: Option<u64>,
    pub sent_at: u64,
    pub row: &'a str,
}

impl Incoming<'_> {
    /// The record of this file when all of it came and it needed no place of its own.
    fn ended(&self, id: u64, size: u64, now: u64) -> DownloadRecord {
        DownloadRecord {
            id,
            url: self.url.to_owned(),
            filename: self.filename.to_owned(),
            mime: self.mime.to_owned(),
            total_bytes: size,
            received_bytes: size,
            state: "completed".to_owned(),
            save_path: String::new(),
            started_at: now,
            ended_at: Some(now),
            user_held: self.user_held,
            tab: self.tab,
            sent_at: self.sent_at,
            row: self.row.to_owned(),
        }
    }
}

type Listener = Box<dyn Fn(&DownloadRecord) + Send + Sync>;

/// The downloads the app detected, shared with the tools (`ctx.state::<DownloadState>()`).
pub struct DownloadState {
    records: Mutex<Vec<DownloadRecord>>,
    /// Hears of every download whose body came. The app connects it at start.
    listener: Mutex<Option<Listener>>,
    /// The downloads `wait_for_download` has not returned yet, each with who started it.
    unseen: Mutex<Vec<(u64, Option<AgentId>)>>,
    next_id: AtomicU64,
    /// `~/Downloads/Rever`, see [`folder_in`].
    dir: PathBuf,
    /// When on, a download is recorded but not written (no save dialog here yet).
    ask_where_to_save: Mutex<bool>,
}

impl Default for DownloadState {
    fn default() -> Self {
        let home = std::env::var("HOME").unwrap_or_default();
        // macOS starts nothing that lies beside the program.
        let program = std::env::current_exe().ok().filter(|_| cfg!(windows));
        Self::in_dir(folder_in(
            &Path::new(&home).join("Downloads"),
            program.as_deref().and_then(Path::parent),
        ))
    }
}

/// `Rever` in `downloads`, unless the program itself was unpacked there: what a page saves
/// beside it would be taken for a part of it, such as a library of Windows or an agent.
fn folder_in(downloads: &Path, program: Option<&Path>) -> PathBuf {
    let dir = downloads.join("Rever");
    let taken = |program: &Path| match (program.canonicalize(), dir.canonicalize()) {
        (Ok(program), Ok(dir)) => program.starts_with(dir),
        _ => false,
    };
    if program.is_some_and(taken) {
        return downloads.join("Rever downloads");
    }
    dir
}

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// `name`, or `name (n)` before the extension, whichever `taken` does not claim.
pub fn unique_filename(name: &str, taken: impl Fn(&str) -> bool) -> String {
    if !taken(name) {
        return name.to_owned();
    }
    let ext = Path::new(name)
        .extension()
        .map(|ext| format!(".{}", ext.to_string_lossy()))
        .unwrap_or_default();
    let base = &name[..name.len() - ext.len()];
    for i in 1.. {
        let candidate = format!("{base} ({i}){ext}");
        if !taken(&candidate) {
            return candidate;
        }
    }
    unreachable!()
}

/// What a quoted value holds, and the text behind its closing quote. Only `\"` and `\\`
/// are escapes: a lone backslash is one of a Windows path.
fn unquote(quoted: &str) -> (String, &str) {
    let mut value = String::new();
    let mut chars = quoted.char_indices().peekable();
    while let Some((at, char)) = chars.next() {
        match char {
            '"' => return (value, &quoted[at + 1..]),
            '\\' => {
                let escaped = chars.next_if(|(_, next)| matches!(next, '"' | '\\'));
                value.push(escaped.map_or('\\', |(_, next)| next));
            }
            char => value.push(char),
        }
    }
    (value, "")
}

/// The parameter `wanted` of a `Content-Disposition` value, without its quotes. A `;`
/// inside quotes ends nothing.
fn parameter(disposition: &str, wanted: &str) -> Option<String> {
    let mut rest = disposition;
    while let Some(end) = rest.find([';', '=']) {
        let (name, after) = (rest[..end].trim(), &rest[end + 1..]);
        if rest[end..].starts_with(';') {
            // `attachment` itself.
            rest = after;
            continue;
        }
        let (value, after) = match after.trim_start().strip_prefix('"') {
            Some(quoted) => unquote(quoted),
            None => {
                let (value, _) = after.split_once(';').unwrap_or((after, ""));
                (value.trim().to_owned(), &after[value.len()..])
            }
        };
        if name.eq_ignore_ascii_case(wanted) {
            return Some(value);
        }
        rest = after.split_once(';').map_or("", |(_, next)| next);
    }
    None
}

/// The name in a `filename*` value such as `UTF-8''%ED%95%9C.pdf`. `None` when it is not
/// UTF-8: the plain `filename` next to it is better than a guess.
fn decoded(value: &str) -> Option<String> {
    let mut parts = value.splitn(3, '\'');
    let (charset, _language, name) = (parts.next()?, parts.next()?, parts.next()?);
    if !charset.trim().eq_ignore_ascii_case("utf-8") {
        return None;
    }
    let name = percent_decode_str(name).decode_utf8().ok()?;
    Some(name.into_owned())
}

/// Whether `char` draws nothing or turns the text around it: a name with one reads as
/// another name, one that ends in `.pdf` for a file that ends in `.exe`.
fn is_invisible(char: char) -> bool {
    char.is_control()
        || matches!(char, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

/// `name` as a name in the download folder, whatever a site put into it: the last part
/// of a path, without what cannot be seen and short enough to be saved. A leading dot
/// goes too, Finder would hide the file. `None` when nothing is left of it.
fn safe_name(name: &str) -> Option<String> {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let base: String = base.chars().filter(|char| !is_invisible(*char)).collect();
    let base = base.trim_start_matches(|char: char| char == '.' || char.is_whitespace());
    let base = base.trim_end();
    (!base.is_empty()).then(|| file_name(&cut(base)).into_owned())
}

/// `name` cut to [`NAME_BYTES`] with its ending kept.
fn cut(name: &str) -> String {
    if name.len() <= NAME_BYTES {
        return name.to_owned();
    }
    let ending = name
        .rfind('.')
        .map(|dot| &name[dot..])
        .filter(|ending| ending.len() <= ENDING_BYTES)
        .unwrap_or_default();
    let stem = &name[..name.floor_char_boundary(NAME_BYTES - ending.len())];
    format!("{stem}{ending}")
}

/// A safe file name from a `Content-Disposition` value (`filename*` goes before
/// `filename`, as in other browsers), or the URL's last segment.
pub fn download_filename(disposition: &str, url: &str) -> String {
    // The capture joins repeated headers with a newline.
    let named = |wanted: &str| {
        disposition
            .lines()
            .find_map(|header| parameter(header, wanted))
    };
    let from_url = || {
        let last = url.rsplit('/').next()?;
        safe_name(last.split(['?', '#']).next()?)
    };
    named("filename*")
        .and_then(|value| safe_name(&decoded(&value)?))
        .or_else(|| safe_name(&named("filename")?))
        .or_else(from_url)
        .unwrap_or_else(|| "download".to_owned())
}

impl DownloadState {
    /// Downloads that are saved to `dir`.
    pub fn in_dir(dir: PathBuf) -> Self {
        Self {
            records: Mutex::new(Vec::new()),
            listener: Mutex::new(None),
            unseen: Mutex::new(Vec::new()),
            next_id: AtomicU64::new(1),
            dir,
            ask_where_to_save: Mutex::new(false),
        }
    }

    pub fn set_ask_where_to_save(&self, enabled: bool) {
        *locked(&self.ask_where_to_save) = enabled;
    }

    /// Have `listener` told of every download whose body came, saved or not. It runs on
    /// the thread the download came on.
    pub fn connect(&self, listener: impl Fn(&DownloadRecord) + Send + Sync + 'static) {
        *locked(&self.listener) = Some(Box::new(listener));
    }

    /// Record a download and, unless the user asked to be prompted, write its
    /// body to `~/Downloads/Rever`. Returns the record.
    pub fn record(&self, file: &Incoming, body: &[u8], now: u64) -> DownloadRecord {
        let ask = *locked(&self.ask_where_to_save);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let part = (!ask).then(|| self.write_part(id, body));
        // Held until the download is on the list: two of one name that come at once must
        // not both take that name.
        let mut records = locked(&self.records);
        let saved =
            part.map(|part| part.and_then(|part| self.name_part(&part, file.filename, &records)));
        let size = body.len() as u64;
        let mut record = file.ended(id, size, now);
        match saved {
            None => {}
            Some(Ok(path)) => {
                let name = path.file_name().unwrap_or_default();
                record.filename = name.to_string_lossy().into_owned();
                record.save_path = path.to_string_lossy().into_owned();
            }
            Some(Err(error)) => {
                eprintln!("[download] could not save the file: {error}");
                record.state = "interrupted".to_owned();
                record.received_bytes = 0;
            }
        }
        self.add(&mut records, record.clone());
        drop(records);
        if let Some(listener) = locked(&self.listener).as_ref() {
            listener(&record);
        }
        record
    }

    /// Record a download that broke off, of `size` bytes as far as the site said: nothing is
    /// saved. The listener does not hear of it: who calls this knows.
    pub fn broke_off(&self, file: &Incoming, size: u64, now: u64) -> DownloadRecord {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let record = DownloadRecord {
            state: "interrupted".to_owned(),
            received_bytes: 0,
            ..file.ended(id, size, now)
        };
        self.add(&mut locked(&self.records), record.clone());
        record
    }

    fn add(&self, records: &mut Vec<DownloadRecord>, record: DownloadRecord) {
        records.push(record);
        if records.len() > MAX_RECORDS {
            let dropped = records.remove(0);
            locked(&self.unseen).retain(|(id, _)| *id != dropped.id);
        }
    }

    /// Who started the download `id`: an agent, or `None` for the user and the app itself.
    /// Only the window knows, so `wait_for_download` returns none before it said so.
    pub fn started_by(&self, id: u64, who: Option<AgentId>) {
        locked(&self.unseen).push((id, who));
    }

    /// Write `body` to a file of its own next to where it goes, so nobody takes half a
    /// file for the whole one. A failed write leaves no file.
    fn write_part(&self, id: u64, body: &[u8]) -> io::Result<PathBuf> {
        std::fs::create_dir_all(&self.dir)?;
        // Another window of the app is another process, and saves to the same folder.
        let part = self
            .dir
            .join(format!(".rever-{}-{id}.part", std::process::id()));
        std::fs::write(&part, body)
            .inspect_err(|_| drop(std::fs::remove_file(&part)))
            .map(|()| part)
    }

    /// Give the written `part` its `filename`, or `filename (n)` when that is taken.
    fn name_part(
        &self,
        part: &Path,
        filename: &str,
        records: &[DownloadRecord],
    ) -> io::Result<PathBuf> {
        let name = unique_filename(filename, |candidate| {
            let path = self.dir.join(candidate);
            path.exists()
                || records
                    .iter()
                    .any(|taken| taken.save_path == path.to_string_lossy())
        });
        let path = self.dir.join(&name);
        // Whatever the name is, the file is one of the folder.
        let inside = path.parent() == Some(&*self.dir) && path.file_name() == Some(name.as_ref());
        let named = if inside {
            std::fs::rename(part, &path)
        } else {
            Err(io::ErrorKind::InvalidFilename.into())
        };
        named
            .inspect_err(|_| drop(std::fs::remove_file(part)))
            .map(|()| path)
    }

    /// Where the download `id` was saved, for as long as it is on the list.
    pub fn saved_file(&self, id: u64) -> Option<PathBuf> {
        locked(&self.records)
            .iter()
            .find(|record| record.id == id && !record.save_path.is_empty())
            .map(|record| PathBuf::from(&record.save_path))
    }

    /// The newest `limit` downloads the caller may see, oldest first.
    pub fn list(&self, limit: usize) -> Vec<DownloadRecord> {
        let outside = is_external();
        let records: Vec<_> = locked(&self.records)
            .iter()
            .filter(|record| !(outside && record.user_held))
            .cloned()
            .collect();
        records[records.len().saturating_sub(limit)..].to_vec()
    }

    /// The next finished download the caller started, not yet returned, that ended in the
    /// last 30s.
    fn take_next(&self, now: u64) -> Option<DownloadRecord> {
        let records = locked(&self.records);
        let mut unseen = locked(&self.unseen);
        let (caller, outside) = (sender(), is_external());
        let mine = |id: u64| {
            unseen
                .iter()
                .position(|(unseen, who)| *unseen == id && *who == caller)
        };
        let (at, found) = records
            .iter()
            .filter(|record| {
                !(outside && record.user_held)
                    && record.state != "progressing"
                    && record.ended_at.unwrap_or(0) >= now.saturating_sub(RECENT_MS)
            })
            .find_map(|record| Some((mine(record.id)?, record)))?;
        unseen.remove(at);
        Some(found.clone())
    }
}

tool!(
    ListDownloads,
    ToolDef::new(
        "list_downloads",
        "List files the page downloaded (newest last): filename, url, mime, bytes, state (progressing/completed/cancelled/interrupted) and savePath. Downloads are saved to ~/Downloads/Rever without a save dialog unless the user turned on \"ask where to save\".",
        schema(
            json!({
                "limit": {
                    "description": "Default 20",
                    "type": "integer",
                    "exclusiveMinimum": 0,
                    "maximum": 100
                }
            }),
            &[]
        )
    ),
    |ctx, args| {
        let limit = args.0.get("limit").and_then(Value::as_u64).unwrap_or(20) as usize;
        let state = ctx.state::<DownloadState>();
        Ok(pretty(&json!({
            "askWhereToSave": *locked(&state.ask_where_to_save),
            "downloads": state.list(limit),
        })))
    }
);

tool!(
    WaitForDownload,
    ToolDef::new(
        "wait_for_download",
        "Wait until a download you started finishes and return it (savePath, bytes, state). Call right after the click that starts a download. Returns a download that finished in the last 30s if you have not seen it yet, so calling it after a fast download is fine. Each download is returned once. list_downloads also has those of the user and of other agents.",
        schema(
            json!({
                "timeoutMs": {
                    "description": "Default 30000",
                    "type": "integer",
                    "exclusiveMinimum": 0,
                    "maximum": 120000
                }
            }),
            &[]
        )
    ),
    |ctx, args| {
        let timeout = args
            .0
            .get("timeoutMs")
            .and_then(Value::as_u64)
            .unwrap_or(30_000);
        let state = ctx.state::<DownloadState>();
        let deadline = Instant::now() + Duration::from_millis(timeout);
        loop {
            if let Some(download) = state.take_next(now_ms()) {
                return Ok(pretty(&json!(download)));
            }
            if Instant::now() >= deadline {
                return Ok("no download you started finished before the timeout. list_downloads shows the others".to_owned());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
);

#[cfg(test)]
mod tests {
    use rstest::rstest;
    use serde_json::json;

    use super::*;
    use crate::test_support::{
        FakeBrowser, call, context, invalid, not_int, rejected, too_big, too_small,
    };

    const NOW: u64 = 1_791_421_323_000;

    fn temp() -> DownloadState {
        use std::sync::atomic::AtomicU32;
        static N: AtomicU32 = AtomicU32::new(0);
        let unique = N.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("rever-dl-{}-{unique}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        DownloadState::in_dir(dir)
    }

    fn file<'a>(url: &'a str, filename: &'a str) -> Incoming<'a> {
        Incoming {
            url,
            filename,
            mime: "application/zip",
            ..Incoming::default()
        }
    }

    #[test]
    fn keeps_name_when_unique_and_adds_number_on_clash() {
        assert_eq!(unique_filename("a.zip", |_| false), "a.zip");
        let taken = ["a.zip", "a (1).zip"];
        assert_eq!(
            unique_filename("a.zip", |name| taken.contains(&name)),
            "a (2).zip"
        );
        // No extension.
        assert_eq!(
            unique_filename("README", |name| name == "README"),
            "README (1)"
        );
    }

    #[test]
    fn extracts_filename_from_content_disposition_and_blocks_path_escape() {
        assert_eq!(
            download_filename("attachment; filename=\"report.zip\"", "http://x/d"),
            "report.zip"
        );
        // A traversal attempt keeps only the base name.
        assert_eq!(
            download_filename("attachment; filename=\"../../etc/passwd\"", "http://x/d"),
            "passwd"
        );
        // No usable filename: the URL's last segment, else "download".
        assert_eq!(
            download_filename("attachment", "http://x/a/b/file.bin?q=1"),
            "file.bin"
        );
        assert_eq!(
            download_filename("attachment; filename=\"..\"", "http://x/"),
            "download"
        );
    }

    #[rstest]
    // The Korean word for Korean writing, as Spring and others send it.
    #[case("filename*=UTF-8''%ED%95%9C%EA%B8%80.pdf", "\u{d55c}\u{ae00}.pdf")]
    #[case(
        "filename=\"plain.pdf\"; filename*=utf-8'ko'%ED%95%9C%EA%B8%80.pdf",
        "\u{d55c}\u{ae00}.pdf"
    )]
    // Not UTF-8, or not what it says it is: the plain name.
    #[case("filename*=ISO-8859-1''%A3.pdf; filename=\"pounds.pdf\"", "pounds.pdf")]
    #[case("filename*=UTF-8''%ff.pdf; filename=\"plain.pdf\"", "plain.pdf")]
    #[case("filename=\"a;b=c.pdf\"; size=3", "a;b=c.pdf")]
    #[case(r#"filename="say \"hi\"; ok.pdf""#, "say \"hi\"; ok.pdf")]
    #[case(r#"name="filename=x"; filename=real.pdf"#, "real.pdf")]
    #[case("FileName = report 1.pdf ; size=3", "report 1.pdf")]
    #[case("filename=\"no end.pdf", "no end.pdf")]
    #[case("filename=\"../../x\"", "x")]
    #[case(r#"filename="C:\temp\x.pdf""#, "x.pdf")]
    #[case("filename*=UTF-8''%2e%2e%2fx", "x")]
    #[case("filename*=UTF-8''%2e%2e%5cx", "x")]
    // Only `filename*` is percent encoded: here this is a name, and stays in the folder.
    #[case("filename=\"%2e%2e%2fx\"", "%2e%2e%2fx")]
    #[case("filename*=UTF-8''a%00%0a%1bb.pdf", "ab.pdf")]
    // Turned around on the screen, or with a letter nobody sees.
    #[case("filename*=UTF-8''invoice%E2%80%AEfdp.exe", "invoicefdp.exe")]
    #[case("filename*=UTF-8''a%E2%80%8Bb%E2%81%A6c%EF%BB%BF.pdf", "abc.pdf")]
    // Finder hides a file with a leading dot.
    #[case("filename=\".report.pdf\"", "report.pdf")]
    #[case("filename=\". ..env\"", "env")]
    // Nothing is left of the name: the address, `/d` here.
    #[case("filename=\"...\"", "d")]
    #[case("filename=\"\"", "d")]
    #[case("filename*=UTF-8''", "d")]
    #[case("filename*=UTF-8''..%2f.%00.", "d")]
    fn reads_the_name_a_site_gives_a_download(#[case] parameters: &str, #[case] name: &str) {
        let header = format!("attachment; {parameters}");
        // Windows has no name with a quote in it.
        let name = name.replace('"', if cfg!(windows) { "_" } else { "\"" });
        assert_eq!(download_filename(&header, "http://x/d"), name);
    }

    #[cfg(windows)]
    #[rstest]
    // To Windows this is a place on the drive C, and not in the folder it is joined to.
    #[case("C:tool.cmd", "C_tool.cmd")]
    #[case("a.txt:b", "a.txt_b")]
    #[case("a<b>c|d?e*f.txt", "a_b_c_d_e_f.txt")]
    // Devices, with and without an ending.
    #[case("con", "_con")]
    #[case("NUL.txt", "_NUL.txt")]
    #[case("com1.tar.gz", "_com1.tar.gz")]
    #[case("aux .txt", "_aux .txt")]
    #[case("console.log", "console.log")]
    // Windows leaves these out at the end, and the file would have another name.
    #[case("setup.exe. .", "setup.exe")]
    fn a_name_that_windows_reads_otherwise_becomes_a_plain_one(
        #[case] sent: &str,
        #[case] name: &str,
    ) {
        let sent: String = sent.bytes().map(|byte| format!("%{byte:02x}")).collect();
        let header = format!("attachment; filename*=UTF-8''{sent}");
        assert_eq!(download_filename(&header, "http://x/d"), name);
    }

    #[test]
    fn a_name_that_leads_out_of_the_folder_is_not_saved() {
        let state = temp();
        let beside = state.dir.with_extension("beside");
        let name = format!("../{}", beside.file_name().unwrap().to_str().unwrap());
        for name in [name.as_str(), "C:rever-tool.cmd"] {
            let record = state.record(&file("http://x/a", name), b"A", NOW);
            // On other systems the last one is a name like any other.
            let inside = name.starts_with('C') && !cfg!(windows);
            assert_eq!(record.state == "completed", inside, "{name}");
        }
        assert!(!beside.exists());
        std::fs::remove_dir_all(&state.dir).unwrap();
    }

    #[test]
    fn a_name_too_long_for_a_file_keeps_its_ending_and_can_be_saved_twice() {
        // 300 bytes, and with letters of three bytes that end nowhere near the cut.
        for long in ["a".repeat(296) + ".pdf", "\u{d55c}".repeat(99) + ".xlsx"] {
            let name = download_filename(&format!("attachment; filename=\"{long}\""), "http://x/");
            let ending = &long[long.find('.').unwrap()..];
            assert!(name.ends_with(ending), "{name}");
            assert!(
                long.starts_with(name.strip_suffix(ending).unwrap()),
                "{name}"
            );
            assert!((200..=NAME_BYTES).contains(&name.len()), "{}", name.len());
            let state = temp();
            for turn in ["", " (1)"] {
                let saved = state.record(&file("http://x/", &name), b"A", NOW);
                assert!(saved.save_path.ends_with(&format!("{turn}{ending}")));
                assert_eq!(std::fs::read(&saved.save_path).unwrap(), b"A");
            }
            let _ = std::fs::remove_dir_all(&state.dir);
        }
        // No file type is this long.
        let dots = download_filename(&format!("filename=a.{}", "b".repeat(300)), "http://x/");
        assert_eq!(dots.len(), NAME_BYTES);
    }

    #[test]
    fn nothing_is_saved_beside_the_program() {
        let downloads = temp().dir;
        let usual = downloads.join("Rever");
        let inside = usual.join("bin");
        std::fs::create_dir_all(&inside).unwrap();
        for program in [&usual, &inside] {
            let dir = folder_in(&downloads, Some(program));
            assert_eq!(dir, downloads.join("Rever downloads"));
        }
        for program in [None, Some(downloads.as_path())] {
            assert_eq!(folder_in(&downloads, program), usual);
        }
        std::fs::remove_dir_all(&downloads).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_write_is_interrupted_and_leaves_no_file() {
        use std::os::unix::fs::PermissionsExt;
        let fails = |state: &DownloadState, name: &str| {
            let record = state.record(&file("http://x/a.zip", name), b"AAA", NOW);
            assert_eq!(
                (record.state.as_str(), record.save_path.as_str()),
                ("interrupted", "")
            );
            assert_eq!((record.received_bytes, record.total_bytes), (0, 3));
            assert_eq!(state.saved_file(record.id), None);
            state.started_by(record.id, None);
            // The agent that waits for it hears of the failure.
            assert_eq!(state.take_next(NOW), Some(record));
        };
        let files = |state: &DownloadState| std::fs::read_dir(&state.dir).unwrap().count();

        // Something else has the name of the folder.
        let state = temp();
        std::fs::write(&state.dir, "").unwrap();
        fails(&state, "a.zip");
        std::fs::remove_file(&state.dir).unwrap();

        // The folder takes no files.
        let state = temp();
        std::fs::create_dir(&state.dir).unwrap();
        let allow = |mode| {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(&state.dir, mode).unwrap();
        };
        allow(0o555);
        fails(&state, "a.zip");
        allow(0o755);
        assert_eq!(files(&state), 0);
        std::fs::remove_dir(&state.dir).unwrap();

        // The body is written, and then the file cannot get its name.
        let state = temp();
        fails(&state, "no-such-folder/a.zip");
        assert_eq!(files(&state), 0);
        std::fs::remove_dir(&state.dir).unwrap();
    }

    #[test]
    fn a_download_that_broke_off_is_listed_and_saves_nothing() {
        let state = temp();
        let record = state.broke_off(&file("http://x/a.zip", "a.zip"), 9, NOW);
        assert_eq!(
            (record.state.as_str(), record.save_path.as_str()),
            ("interrupted", "")
        );
        assert_eq!((record.received_bytes, record.total_bytes), (0, 9));
        assert_eq!(state.list(5), std::slice::from_ref(&record));
        state.started_by(record.id, None);
        assert_eq!(state.take_next(NOW), Some(record));
        assert!(!state.dir.exists());
    }

    #[test]
    fn downloads_of_one_name_at_once_keep_a_file_each() {
        let state = temp();
        std::thread::scope(|threads| {
            for n in 0..8_u8 {
                let state = &state;
                threads.spawn(move || {
                    let saved = state.record(&file("http://x/a.zip", "a.zip"), &[n; 4096], NOW);
                    assert_eq!(state.saved_file(saved.id), Some(saved.save_path.into()));
                });
            }
        });
        let mut bodies: Vec<_> = state
            .list(8)
            .iter()
            .map(|saved| std::fs::read(&saved.save_path).unwrap()[0])
            .collect();
        bodies.sort_unstable();
        assert_eq!(bodies, [0, 1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(std::fs::read_dir(&state.dir).unwrap().count(), 8);
        let _ = std::fs::remove_dir_all(&state.dir);
    }

    #[test]
    fn records_download_saves_it_to_file_and_lists_newest_first() {
        let state = temp();
        let a = state.record(&file("http://x/a.zip", "a.zip"), b"AAA", NOW);
        assert_eq!((a.id, a.total_bytes, a.state.as_str()), (1, 3, "completed"));
        assert_eq!(std::fs::read(&a.save_path).unwrap(), b"AAA");
        // A second download of the same name does not overwrite the first.
        let b = state.record(&file("http://x/a.zip", "a.zip"), b"BBBB", NOW + 1);
        assert!(b.save_path.ends_with("a (1).zip"));
        assert_eq!(std::fs::read(&a.save_path).unwrap(), b"AAA");
        assert_eq!(
            state.list(10).iter().map(|d| d.id).collect::<Vec<_>>(),
            [1, 2]
        );
        assert_eq!(state.list(1).iter().map(|d| d.id).collect::<Vec<_>>(), [2]);
        let _ = std::fs::remove_dir_all(&state.dir);
    }

    #[test]
    fn wait_returns_each_finished_download_once_and_skips_old_ones() {
        let state = temp();
        state.record(&file("http://x/a.zip", "a.zip"), b"A", NOW);
        // The window has not said yet who started it.
        assert_eq!(state.take_next(NOW).map(|d| d.id), None);
        state.started_by(1, None);
        // Returned once, then not again.
        assert_eq!(state.take_next(NOW).map(|d| d.id), Some(1));
        assert_eq!(state.take_next(NOW).map(|d| d.id), None);
        // A download that ended more than 30s ago is not returned.
        state.record(&file("http://x/b.zip", "b.zip"), b"B", NOW);
        state.started_by(2, None);
        assert_eq!(state.take_next(NOW + 31_000).map(|d| d.id), None);
        let _ = std::fs::remove_dir_all(&state.dir);
    }

    #[tokio::test]
    async fn each_agent_waits_for_the_download_it_started() {
        use rever_tools_api::caller::as_external_agent;
        let (_, ctx) = context(FakeBrowser::answering([]));
        let state = ctx.state::<DownloadState>();
        state.set_ask_where_to_save(true);
        let agents = ["pid:41:1", "pid:42:1"].map(|id| Some(AgentId::from_wire(Some(id))));
        let [first, second] = agents.clone();
        // The user's comes first, then one of each agent.
        for (name, who) in [
            ("user.pdf", None),
            ("first.pdf", first.clone()),
            ("second.pdf", second.clone()),
        ] {
            let ended = state.record(&file("https://a.test/", name), b"", now_ms());
            state.started_by(ended.id, who);
        }
        let wait = |who: &Option<AgentId>| {
            let who = who.clone().unwrap();
            let args = json!({ "timeoutMs": 1 });
            as_external_agent(who, call(&WaitForDownload, &ctx, args))
        };
        let got = wait(&second).await.unwrap();
        assert!(got.contains("second.pdf"), "{got}");
        let got = wait(&first).await.unwrap();
        assert!(got.contains("first.pdf"), "{got}");
        for who in &agents {
            let got = wait(who).await.unwrap();
            assert_eq!(
                got,
                "no download you started finished before the timeout. list_downloads shows the others"
            );
        }
        // The app itself takes what no agent started.
        let got = call(&WaitForDownload, &ctx, json!({ "timeoutMs": 1 })).await;
        assert!(got.unwrap().contains("user.pdf"));
    }

    #[tokio::test]
    async fn list_returns_empty_state_with_ask_setting() {
        let (_, ctx) = context(FakeBrowser::default());
        for (limit, issue) in [
            (json!(0), too_small("limit")),
            (json!(101), too_big("limit", 100)),
            (json!(2.5), not_int("limit")),
        ] {
            assert_eq!(
                call(&ListDownloads, &ctx, json!({ "limit": limit })).await,
                rejected("list_downloads", json!([issue]))
            );
        }
        assert_eq!(
            call(&ListDownloads, &ctx, json!({ "limit": "20" })).await,
            invalid("list_downloads", "limit", "number", "string")
        );
        let listed = call(&ListDownloads, &ctx, json!({})).await.unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&listed).unwrap(),
            json!({ "askWhereToSave": false, "downloads": [] })
        );
    }

    #[tokio::test]
    async fn wait_validates_args_and_reports_none_within_timeout() {
        let (_, ctx) = context(FakeBrowser::default());
        for (timeout, issue) in [
            (json!(0), too_small("timeoutMs")),
            (json!(120_001), too_big("timeoutMs", 120_000)),
            (json!(-1), too_small("timeoutMs")),
        ] {
            assert_eq!(
                call(&WaitForDownload, &ctx, json!({ "timeoutMs": timeout })).await,
                rejected("wait_for_download", json!([issue]))
            );
        }
        assert_eq!(
            call(&WaitForDownload, &ctx, json!({ "timeoutMs": 1 })).await,
            Ok("no download you started finished before the timeout. list_downloads shows the others".to_owned())
        );
    }

    #[tokio::test]
    async fn a_download_of_a_held_tab_is_hidden_from_an_outside_caller() {
        let (_, ctx) = context(FakeBrowser::answering([]));
        let state = ctx.state::<DownloadState>();
        state.set_ask_where_to_save(true);
        let held = Incoming {
            user_held: true,
            ..file("https://bank.test/statement", "MARKER.pdf")
        };
        for who in [Some(AgentId::legacy()), None] {
            let ended = state.record(&held, b"", now_ms());
            state.started_by(ended.id, who);
        }
        let outside = rever_tools_api::caller::as_external;
        let listed = outside(call(&ListDownloads, &ctx, json!({})));
        let listed = listed.await.unwrap();
        assert!(!listed.contains("MARKER"), "{listed}");
        let waited = outside(call(&WaitForDownload, &ctx, json!({ "timeoutMs": 200 })));
        let waited = waited.await.unwrap();
        assert!(!waited.contains("MARKER"), "{waited}");
        // The app's own agents and the user still see it, once.
        let inside = call(&WaitForDownload, &ctx, json!({})).await.unwrap();
        assert!(inside.contains("MARKER.pdf"), "{inside}");
    }

    #[tokio::test]
    async fn list_downloads_masks_signed_url_for_external_callers() {
        let (_, ctx) = context(FakeBrowser::answering([]));
        let state = ctx.state::<DownloadState>();
        // Ask where to save, so nothing is written to the Downloads folder.
        state.set_ask_where_to_save(true);
        state.record(
            &file(
                "https://cdn.test/f.zip?X-Amz-Signature=s3cr3t-sig&v=1",
                "f.zip",
            ),
            b"",
            NOW,
        );
        let inside = call(&ListDownloads, &ctx, json!({})).await.unwrap();
        assert!(inside.contains("s3cr3t-sig"), "{inside}");
        let outside = rever_tools_api::caller::as_external(call(&ListDownloads, &ctx, json!({})))
            .await
            .unwrap();
        assert!(
            outside.contains("https://cdn.test/f.zip?X-Amz-Signature=****&v=1"),
            "{outside}"
        );
    }
}
