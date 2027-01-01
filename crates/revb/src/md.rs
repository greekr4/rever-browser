//! `revb md` for an agent outside the app. It reads the page in a background tab of its
//! own and closes that tab, so the tab the user looks at never moves.

use std::thread::sleep;
use std::time::{Duration, Instant};

use rever_control::client::{ControlClient, opened_tab};
use serde_json::{Value, json};

use crate::result;

/// How long a page may take to come: the most a `browser_wait_for` may wait.
pub const LIMIT: Duration = Duration::from_secs(30);
/// How long to wait for the load event before reading what is there: the default of
/// `browser_wait_for`. An image that hangs must not cost the whole [`LIMIT`].
const LOAD_WAIT: Duration = Duration::from_secs(8);
/// Time between two looks at a page that is not there yet.
const POLL: Duration = Duration::from_millis(250);
/// Many pages ask for their content once they are loaded, so a page is read when it says
/// the same twice, this far apart. One that never does is read as it is after
/// [`SETTLE_LIMIT`].
const SETTLE: Duration = Duration::from_millis(750);
const SETTLE_LIMIT: Duration = Duration::from_secs(3);

/// How `browser_snapshot` starts while the next page is on its way.
const LOADING: &str = "[another page is loading in this tab";
const MARKDOWN: &str = "\n--- page markdown ---\n";
/// How the Markdown of a long page ends.
const CUT: &str = "[markdown truncated at ";
/// What the engine answers while one document makes way for the next.
const BETWEEN_PAGES: [&str; 3] = ["InternalError", "DocumentNotFound", "WebViewNotReady"];

#[derive(Debug, PartialEq)]
struct Page {
    url: String,
    title: String,
    markdown: String,
}

impl Page {
    /// The page in a snapshot with Markdown, or `None` while it is not there yet.
    fn parse(snapshot: &str) -> Option<Self> {
        if snapshot.starts_with(LOADING) {
            return None;
        }
        let (head, markdown) = snapshot.split_once(MARKDOWN)?;
        let mut lines = head.lines();
        let url = lines.next()?.strip_prefix("url: ")?;
        let title = lines.next()?.strip_prefix("title:")?;
        Some(Self {
            url: url.to_owned(),
            title: title.trim().to_owned(),
            markdown: markdown.trim().to_owned(),
        })
    }

    /// Why this is not the page that was asked for: the engine shows a page of its own
    /// for an address it could not load. `snapshot` is the text the page came in.
    fn failure(&self, snapshot: &str) -> Option<String> {
        let text = self.markdown.lines().next().unwrap_or_default();
        match self.title.as_str() {
            "Error loading page" if text.starts_with("Could not load the requested page") => {
                Some(text.to_owned())
            }
            "Certificate error" if snapshot.contains("Allow certificate temporarily") => {
                Some("its certificate is not valid. Ask the user about it.".to_owned())
            }
            "" if text.starts_with("Servo crashed") => Some("the page crashed.".to_owned()),
            "" => {
                let kind = self.markdown.strip_prefix("Unknown content type (")?;
                let kind = kind
                    .strip_suffix(").")
                    .filter(|kind| !kind.contains('\n'))?;
                Some(format!(
                    "it is no page but a file ({kind}). Rever saves a file the server sends as a download: check revb call list_downloads."
                ))
            }
            _ => None,
        }
    }
}

/// The Markdown of the page at `url`, with the notes the app gave on the way. Where the
/// page is and what it is called goes to stderr.
pub fn read(
    client: &mut ControlClient,
    url: &str,
    token: &str,
    limit: Duration,
) -> Result<Value, String> {
    client.closes_its_tabs();
    let mut reader = Reader {
        client,
        token,
        notes: Vec::new(),
    };
    let args = json!({"action":"open","url":url});
    let opened = reader.call("browser_tabs", args)?;
    // A window told here opened before this page could: it is of an earlier action.
    let mut notes = std::mem::take(&mut reader.notes);
    let tab = opened_tab(&opened)
        .ok_or("the app did not say which tab it opened. Check browser_tabs --action list.")?;
    let page = reader.page(tab, url, limit);
    let windows = reader.close(tab);
    notes.append(&mut reader.notes);
    notes.extend(windows);
    match page {
        Ok(page) => {
            reader.say(&format!("url: {}", page.url));
            reader.say(&format!("title: {}", page.title));
            let last = page.markdown.lines().last().unwrap_or_default();
            if last.starts_with(CUT) {
                reader.say("the page is longer. To read all of it open it with browser_tabs --action open and call browser_snapshot --full --tab with the id of that tab.");
            }
            Ok(result::with_notes(page.markdown.into(), notes))
        }
        Err(error) => {
            for note in &notes {
                reader.say(note);
            }
            Err(error)
        }
    }
}

/// Take the lines out of `notes` that name a window the page in one of the `ours` opened
/// (`[popup] tab t6 opened https://a.test/ (by the page in tab t5)`): its tab and what it
/// shows. A window of another tab, or of one the app does not name, keeps its line: another
/// action of the agent may wait for it.
fn take_windows(notes: &mut Vec<String>, ours: &[(String, String)]) -> Vec<(String, String)> {
    let known = |tab: &str| ours.iter().any(|(own, _)| own == tab);
    let mut windows: Vec<(String, String)> = Vec::new();
    for note in notes.iter_mut() {
        let mut kept = Vec::new();
        for line in note.lines() {
            let window = line.strip_prefix("[popup] tab ").and_then(|rest| {
                let (tab, rest) = rest.split_once(" opened ")?;
                // The last one is the app's. An address may hold the same words.
                let (page, opener) = rest.rsplit_once(" (by the page in tab ")?;
                known(opener.strip_suffix(')')?).then_some((tab, page))
            });
            match window {
                None => kept.push(line),
                Some((tab, _)) if known(tab) || windows.iter().any(|(seen, _)| seen == tab) => {}
                Some((tab, page)) => windows.push((tab.to_owned(), page.to_owned())),
            }
        }
        *note = kept.join("\n");
    }
    notes.retain(|note| !note.is_empty());
    windows
}

struct Reader<'a> {
    client: &'a mut ControlClient,
    token: &'a str,
    /// What the app told beside its answers: a popup, a dialog, a download.
    notes: Vec<String>,
}

impl Reader<'_> {
    fn call(&mut self, tool: &str, args: Value) -> Result<String, String> {
        let error = match result::read(self.client, tool, args, self.token) {
            Ok((text, notes)) => {
                self.notes.extend(notes);
                return Ok(text);
            }
            Err(error) => error,
        };
        // The app tells of a window once, also behind an error.
        let (notes, text): (Vec<&str>, Vec<&str>) =
            error.lines().partition(|line| line.starts_with("[popup] "));
        self.notes.extend(notes.into_iter().map(str::to_owned));
        Err(text.join("\n"))
    }

    fn say(&self, line: &str) {
        eprintln!("[revb] {}", line.replace(self.token, "[redacted]"));
    }

    /// Close `tab` and the windows its page opened, which are tabs of the agent too and
    /// would count for the few it may have. Returns a line for each window, which says
    /// whether it is gone.
    fn close(&mut self, tab: &str) -> Vec<String> {
        const MOST: usize = 20; // a window may open the next one before it closes
        let mut ours = vec![(tab.to_owned(), String::new())];
        let mut told = Vec::new();
        let mut at = 0;
        while let Some((tab, page)) = ours.get(at).cloned() {
            let closed = if at < MOST {
                self.call("browser_tabs", json!({"action":"close","tab":tab}))
            } else {
                Err("its page opens one window after the other.".to_owned())
            };
            match closed {
                Err(error) if at == 0 => self.say(&format!("could not close tab {tab}: {error}")),
                Ok(_) if at == 0 => {}
                Ok(_) => told.push(format!(
                    "[popup] the page opened a window ({page}). It is closed too."
                )),
                Err(error) => told.push(format!(
                    "[popup] the page opened a window ({page}). It is still open as tab {tab}: {error}"
                )),
            }
            ours.extend(take_windows(&mut self.notes, &ours));
            at += 1;
        }
        told
    }

    /// Whether the page in `tab` came to the load state `state` within `wait`. The
    /// snapshot after it tells what went wrong, so an error counts as no.
    fn came_to(&mut self, state: &str, tab: &str, wait: Duration) -> bool {
        let wait = u64::try_from(wait.as_millis()).unwrap_or(0).max(1);
        let args = json!({"tab":tab,"loadState":state,"timeoutMs":wait});
        self.call("browser_wait_for", args)
            .ok()
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .is_some_and(|answer| answer["ready"] == true)
    }

    fn snapshot(&mut self, tab: &str) -> Result<String, String> {
        let args = json!({"tab":tab,"markdown":true});
        self.call("browser_snapshot", args).or_else(|error| {
            let first = error.lines().next().unwrap_or_default();
            if BETWEEN_PAGES.contains(&first) {
                Ok(LOADING.to_owned())
            } else {
                Err(error)
            }
        })
    }

    /// The page at `url`, loading in `tab`, once it is there and stays as it is.
    fn page(&mut self, tab: &str, url: &str, limit: Duration) -> Result<Page, String> {
        let start = Instant::now();
        // The engine says nothing about an address that leads to no page. A tab without
        // one, and with none on its way, for this long gets none.
        let blank_limit = limit / 10;
        let mut blank: Option<Instant> = None;
        let mut loaded = false;
        let mut last: Option<(Page, Instant)> = None;
        loop {
            if last.is_none() {
                // A slow server gets the whole time, a page that is there less.
                self.came_to(
                    "domcontentloaded",
                    tab,
                    limit.saturating_sub(start.elapsed()),
                );
                loaded = self.came_to("load", tab, limit.min(LOAD_WAIT));
            }
            let snapshot = self.snapshot(tab)?;
            let page = Page::parse(&snapshot);
            if let Some(reason) = page.as_ref().and_then(|page| page.failure(&snapshot)) {
                return Err(format!("{url} did not load: {reason}"));
            }
            let empty = page.as_ref().is_some_and(|page| page.url == "about:blank");
            if !empty || url == "about:blank" {
                blank = None;
            } else if blank.get_or_insert_with(Instant::now).elapsed() >= blank_limit {
                return Err(format!(
                    "{url} opened no page. It may be a download or an empty answer: check revb call list_downloads."
                ));
            }
            // A page that has nothing to say yet and still loads is not there either.
            let there =
                page.filter(|page| blank.is_none() && (loaded || !page.markdown.is_empty()));
            let Some(page) = there else {
                if start.elapsed() >= limit {
                    return Err(format!(
                        "{url} did not load within {} s. Try again, or open it with browser_tabs --action open and wait for it with browser_wait_for.",
                        limit.as_secs()
                    ));
                }
                last = None;
                sleep(POLL.min(blank_limit));
                continue;
            };
            let since = last.as_ref().map_or_else(Instant::now, |(_, since)| *since);
            let stays = last.as_ref().is_some_and(|(before, _)| *before == page);
            if stays || since.elapsed() >= SETTLE_LIMIT {
                if !loaded {
                    self.say("the page had not finished loading, so something may be missing");
                }
                return Ok(page);
            }
            last = Some((page, since));
            sleep(SETTLE);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use rever_control::socket::{self, ControlServer, Reply};
    use tempfile::TempDir;

    use super::*;

    const SECRET: &str = "md-test-secret";
    const STILL_LOADING: &str = "[another page is loading in this tab: this is the page before it. Call browser_wait_for with loadState \"load\" and take a snapshot again.]\nurl: about:blank\ntitle: \n\n\n\n--- page markdown ---\n\n";

    /// Between the text of an answer and a note after it.
    const NOTE: char = '\u{0}';
    /// What the first call tells of an earlier action of the agent.
    const EARLIER: &str = "[popup] tab t4 opened https://b.test/";

    /// The Markdown and that note, as every read here ends.
    fn read_as(markdown: &str) -> Result<Value, String> {
        Ok(result::with_notes(
            markdown.into(),
            vec![EARLIER.to_owned()],
        ))
    }

    fn snapshot(url: &str, title: &str, markdown: &str) -> String {
        format!("url: {url}\ntitle: {title}\n\n- text\n\n--- page markdown ---\n{markdown}\n")
    }

    /// The app as one tab sees it: `browser_snapshot` gives `snapshots` in turn and stays
    /// at the last one.
    struct App {
        _dir: TempDir,
        server: ControlServer,
        calls: Arc<Mutex<Vec<String>>>,
    }

    fn app(ready: bool, snapshots: Vec<String>) -> App {
        // Short, for the path of a Unix socket.
        #[cfg(unix)]
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        #[cfg(windows)]
        let dir = tempfile::tempdir().unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let (log, left) = (calls.clone(), Mutex::new(snapshots));
        let answer = move |call: socket::Call, _: socket::Access, _: &socket::Client| {
            let args = &call.args;
            let tab = args["tab"].as_str().unwrap_or("-");
            let what = args["action"].as_str().unwrap_or(&call.tool);
            let state = args["loadState"].as_str().unwrap_or(tab);
            log.lock().unwrap().push(format!("{what} {state}"));
            let mut failed = false;
            let text = match what {
                // The app closes it, should revb end before it does.
                "open" if !call.temporary => return Reply::error("this tab would stay"),
                "open" => format!(
                    "opened background tab t5: {}\n0 * t1 user{NOTE}[popup] tab t4 opened https://b.test/",
                    args["url"]
                ),
                "browser_wait_for" => json!({"ready":ready}).to_string(),
                "browser_snapshot" => {
                    let mut left = left.lock().unwrap();
                    let next = left[0].clone();
                    if left.len() > 1 {
                        left.remove(0);
                    }
                    // A snapshot starts with a line of its own; anything else is an error.
                    failed = !next.contains(MARKDOWN);
                    next
                }
                // The window goes on to open one of its own.
                "close" if tab == "t6" => format!(
                    "closed{NOTE}[popup] tab t7 opened a page that is still loading (by the page in tab t6)"
                ),
                "close" if tab == "t8" => {
                    failed = true;
                    "the user has control of this tab (t8).".to_owned()
                }
                // One window after the other, without an end.
                "close" if tab.len() > 2 => {
                    let next = tab[1..].parse::<u32>().unwrap() + 1;
                    let line = opened(&format!("t{next}"), "https://a.test/", tab);
                    format!("closed{NOTE}{line}")
                }
                "close" => "closed".to_owned(),
                _ => return Reply::error("unexpected call"),
            };
            let blocks: Vec<Value> = text
                .split(NOTE)
                .map(|text| json!({"type":"text","text":text}))
                .collect();
            Reply::result(json!({"isError":failed,"content":blocks}))
        };
        let path = dir.path().join("c.sock");
        let server = socket::serve(&path, SECRET, None, Arc::new(answer)).unwrap();
        App {
            _dir: dir,
            server,
            calls,
        }
    }

    impl App {
        /// What `revb md` gives for `url`, and the calls it took.
        fn read(&self, url: &str, limit: Duration) -> (Result<Value, String>, Vec<String>) {
            let path = self.server.path();
            let mut client = ControlClient::connect(path.to_str().unwrap(), SECRET).unwrap();
            let read = read(&mut client, url, SECRET, limit);
            (read, self.calls.lock().unwrap().clone())
        }
    }

    #[test]
    fn a_page_is_read_once_it_is_there_and_stays_as_it_is() {
        let page = |text: &str| snapshot("https://a.test/", "A", text);
        let app = app(
            true,
            vec![
                STILL_LOADING.to_owned(),
                page("Loading"),
                page("# Rows"),
                page("# Rows"),
            ],
        );
        let (read, calls) = app.read("https://a.test/", LIMIT);
        assert_eq!(read, read_as("# Rows"));
        assert_eq!(
            calls,
            [
                "open -",
                "browser_wait_for domcontentloaded",
                "browser_wait_for load",
                "browser_snapshot t5",
                "browser_wait_for domcontentloaded",
                "browser_wait_for load",
                "browser_snapshot t5",
                "browser_snapshot t5",
                "browser_snapshot t5",
                "close t5"
            ]
        );
    }

    /// The app's line for the window `tab`, and what revb makes of one it closed.
    fn opened(tab: &str, page: &str, by: &str) -> String {
        format!("[popup] tab {tab} opened {page} (by the page in tab {by})")
    }
    fn closed(page: &str) -> String {
        format!("[popup] the page opened a window ({page}). It is closed too.")
    }

    /// `revb md` of a page with the text "text" whose first snapshot carries `notes`: what
    /// follows the text, line by line, and the tabs it closed.
    fn read_with(notes: &str) -> (Vec<String>, Vec<String>) {
        let page = snapshot("https://a.test/", "A", "text");
        let app = app(true, vec![format!("{page}{NOTE}{notes}"), page]);
        let (read, calls) = app.read("https://a.test/", LIMIT);
        let read = read.unwrap();
        let lines = read.as_str().unwrap().strip_prefix("text\n\n").unwrap();
        let tabs = calls.iter().filter_map(|call| call.strip_prefix("close "));
        (
            lines.lines().map(str::to_owned).collect(),
            tabs.map(str::to_owned).collect(),
        )
    }

    #[test]
    fn windows_the_page_opens_close_with_its_tab_and_no_earlier_one() {
        let more = "[popup] a page opened 2 window(s), and they were closed at once";
        let window = opened("t6", "https://a.test/ad", "t5");
        let (lines, tabs) = read_with(&format!("{window}\n{more}"));
        assert_eq!(tabs, ["t5", "t6", "t7"]);
        let gone = [
            closed("https://a.test/ad"),
            closed("a page that is still loading"),
        ];
        assert_eq!(lines[..2], [EARLIER, more]);
        assert_eq!(lines[2..], gone);
        // Also when the page is none.
        let failed = snapshot("about:blank", "", "");
        let app = app(true, vec![format!("{failed}{NOTE}{window}")]);
        let (read, calls) = app.read("https://a.test/", Duration::from_millis(600));
        assert!(read.is_err());
        assert_eq!(
            calls[calls.len() - 3..],
            ["close t5", "close t6", "close t7"]
        );
    }

    /// The agent clicked in another tab, and that page opens its sign in while md reads.
    #[test]
    fn a_window_of_another_action_stays_open_and_keeps_its_line() {
        for line in [
            opened("t9", "https://login.test/", "t1"),
            // The app does not say whose it is, or its address claims to be ours.
            "[popup] tab t9 opened https://login.test/".to_owned(),
            opened("t9", "data:,x (by the page in tab t5)", "t1"),
        ] {
            let (lines, tabs) = read_with(&line);
            assert_eq!(tabs, ["t5"], "{line}");
            assert_eq!(lines, [EARLIER, &line]);
        }
    }

    #[test]
    fn a_window_that_does_not_close_is_named_as_open() {
        // The user clicked into it: the app refuses to close it.
        let (lines, tabs) = read_with(&opened("t8", "https://a.test/ad", "t5"));
        assert_eq!(tabs, ["t5", "t8"]);
        assert_eq!(
            lines[1],
            "[popup] the page opened a window (https://a.test/ad). It is still open as tab t8: the user has control of this tab (t8)."
        );
        // One after the other: 19 are closed, and the last one is named and not tried.
        let (lines, tabs) = read_with(&opened("t10", "https://a.test/", "t5"));
        assert_eq!((tabs.len(), tabs.last().unwrap().as_str()), (20, "t28"));
        assert_eq!(lines.len(), 21);
        assert_eq!(lines[1..20], vec![closed("https://a.test/"); 19]);
        assert!(
            lines[20].contains("It is still open as tab t29: "),
            "{lines:?}"
        );
    }

    #[test]
    fn a_page_that_goes_on_to_another_one_while_it_is_read_is_waited_for() {
        let landed = snapshot("https://a.test/in", "In", "text");
        let app = app(
            true,
            vec![
                snapshot("https://a.test/", "", "Redirecting"),
                format!(
                    "DocumentNotFound\n{}",
                    opened("t9", "https://b.test/", "t5")
                ),
                landed.clone(),
                landed,
            ],
        );
        let (read, calls) = app.read("https://a.test/", LIMIT);
        // The window it opened is told behind that error, and closes.
        let text = format!("text\n\n{EARLIER}\n{}", closed("https://b.test/"));
        assert_eq!(read, Ok(json!(text)));
        assert_eq!(calls.last().map(String::as_str), Some("close t9"));
    }

    #[test]
    fn a_page_that_does_not_come_in_time_is_an_error_and_its_tab_closes() {
        // Not there at all, and there without a word while it still loads.
        let shell = snapshot("https://a.test/", "", "");
        for (snapshot, says) in [
            (STILL_LOADING.to_owned(), "did not load within"),
            (shell, "did not load within"),
            // An address that leads to a file: no page came and none is on its way.
            (snapshot("about:blank", "", ""), "opened no page"),
        ] {
            let app = app(false, vec![snapshot]);
            let (read, calls) = app.read("https://a.test/", Duration::from_millis(600));
            let error = read.unwrap_err();
            assert!(
                error.starts_with("https://a.test/ ") && error.contains(says),
                "{error}"
            );
            assert_eq!(calls.last().map(String::as_str), Some("close t5"));
        }
    }

    #[test]
    fn a_page_with_text_is_read_though_its_load_never_ends() {
        let app = app(false, vec![snapshot("https://a.test/", "A", "text")]);
        assert_eq!(app.read("https://a.test/", LIMIT).0, read_as("text"));
    }

    #[test]
    fn an_empty_page_is_no_error_when_it_was_asked_for_or_loaded() {
        for url in ["about:blank", "https://a.test/"] {
            let app = app(true, vec![snapshot(url, "", "")]);
            assert_eq!(app.read(url, LIMIT).0, read_as(""), "{url}");
        }
    }

    #[test]
    fn the_engines_own_error_pages_are_told_from_pages_about_errors() {
        let reason = |title: &str, tree: &str, markdown: &str| {
            let text = format!(
                "url: https://a.test/\ntitle: {title}\n\n{tree}\n\n--- page markdown ---\n{markdown}\n"
            );
            Page::parse(&text).unwrap().failure(&text)
        };
        let not_loaded = "Could not load the requested page: ConnectionFailure";
        assert_eq!(
            reason("Error loading page", "- text", not_loaded).as_deref(),
            Some(not_loaded)
        );
        let button = "- button \"Allow certificate temporarily\" [ref=r2]";
        let refused = reason("Certificate error", button, "client error (Connect)");
        assert!(refused.unwrap().contains("not valid. Ask the user"));
        let file = "Unknown content type (application/zip).";
        let refused = reason("", "- text", file).unwrap();
        assert!(refused.starts_with("it is no page but a file (application/zip)."));
        assert!(reason("", "- text", "Servo crashed!").is_some());
        for (title, markdown) in [
            ("Error loading page", "# How to fix this error"),
            ("Certificate error", "# What a certificate error means"),
            ("Help", not_loaded),
            ("Help", file),
            ("", "Unknown content type (a) is what it says.\n\nUse (b)."),
        ] {
            assert_eq!(reason(title, "- text", markdown), None, "{title}");
        }
    }
}
