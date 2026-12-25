//! Downloads on their way: page loads answered with an attachment, from their headers to
//! the end of their body. The network tap reports a body only when all of it came, and
//! nothing when the HTTP cache answers, so what a download comes to is followed here.
//!
//! Servo takes a download for a page and shows "Unknown content type" in the place of the
//! one it was asked for on. The tab goes back to that one at once, and the file goes on
//! coming in. The page is not left alone from the start because only a 204 does that in
//! Servo, and no hook of the app can set the status of an answer.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_TYPE, LOCATION};
use http::{HeaderMap, HeaderValue};
use net::tap::NetworkTapEvent;
use rever_core::traffic::{Headers, StoredRequest, TrafficStore, mime_of};
use rever_tools_page::downloads::{Incoming, download_filename};

use crate::engine::{Engine, TabId, same_document};

/// How long a file that is there waits for its page to come up, so that the tab can leave
/// it. The two are reported by different threads.
const PAGE_WAIT: Duration = Duration::from_secs(5);

/// How many chains of redirects are remembered, and how many pages.
const MOVED_KEPT: usize = 256;

/// Whether a `Content-Disposition` value asks to save the answer. Only its type says so,
/// not a file name such as `attachment-1.png`. Repeated headers come as lines.
pub fn is_attachment(disposition: &str) -> bool {
    disposition.lines().any(|header| {
        let kind = header.split(';').next().unwrap_or_default();
        kind.trim().eq_ignore_ascii_case("attachment")
    })
}

/// Whether an answer of this type may be the text of an error: a server that sets the
/// header first sends its error page with it. The status is known only at the end.
fn may_be_message(mime: &str) -> bool {
    mime.is_empty() || mime.starts_with("text/") || mime.ends_with("json") || mime.ends_with("xml")
}

/// The files on their way, shared by the network threads and the main thread.
#[derive(Clone)]
pub struct Arriving {
    files: Arc<Mutex<Vec<File>>>,
    /// The addresses whose last answer led on to another one.
    moved: Arc<Mutex<HashSet<String>>>,
    /// What the engine calls the pages the tabs asked for last, frames left out.
    pages: Arc<Mutex<VecDeque<String>>>,
    /// Whether the user hears how a download ends, by its row. Decided when it began: who
    /// works in the tab may have changed at its end, or the tab may be closed.
    told: Arc<Mutex<HashMap<String, bool>>>,
    /// Has the main thread look ([`Self::settle`]).
    wake: Arc<dyn Fn() + Send + Sync>,
}

#[derive(Clone, Debug)]
pub struct File {
    /// Its row in the captured traffic.
    id: String,
    tab: Option<u64>,
    /// The address the tab shows for it: the last one of a chain of redirects.
    url: String,
    filename: String,
    mime: String,
    /// How long the site says it is, 0 when it does not say.
    pub size: u64,
    pub user_held: bool,
    /// When its request went out, in epoch milliseconds.
    sent_at: u64,
    /// The site's own `Cache-Control`.
    cache_control: Vec<HeaderValue>,
    /// All of it came.
    whole: bool,
    /// Nobody reads its answer any more ([`Reader`]).
    over: Arc<AtomicBool>,
    /// Since when no more of it comes, and it is only here for its page.
    done: Option<Instant>,
    /// The tab left the page Servo made of it.
    left: bool,
    /// Whether the user hears how it ends, once its tab was looked at.
    pub told: Option<bool>,
}

impl File {
    pub fn incoming(&self) -> Incoming<'_> {
        Incoming {
            url: &self.url,
            filename: &self.filename,
            mime: &self.mime,
            user_held: self.user_held,
            tab: self.tab,
            sent_at: self.sent_at,
            row: &self.id,
        }
    }
}

/// The `Cache-Control` of a download, as its headers carry it while the body comes in.
/// Servo keeps the headers for as long as it reads the body, so with the last copy of
/// them the answer is over: whole, or broken off, which nothing else tells.
struct Reader {
    over: Arc<AtomicBool>,
    wake: Arc<dyn Fn() + Send + Sync>,
}

impl AsRef<[u8]> for Reader {
    fn as_ref(&self) -> &[u8] {
        b"no-store"
    }
}

impl Drop for Reader {
    // No lock here: the last copy may go while somebody holds one.
    fn drop(&mut self) {
        self.over.store(true, Ordering::Release);
        (self.wake)();
    }
}

/// The row of the page load that is answered now, in `rows`, newest first. Servo names the
/// first address of a chain of redirects with each of its answers, while each hop has a row
/// at its own. `moved`: the answer before this one led on to another address. `in_tab`:
/// whether a row is the page of a tab, and not of a frame in it.
fn row_of<'a>(
    rows: &'a [Arc<StoredRequest>],
    first: &str,
    moved: bool,
    in_tab: impl Fn(&StoredRequest) -> bool,
) -> Option<&'a StoredRequest> {
    let is_page = |row: &StoredRequest| row.resource_type == "Document";
    let waits = |row: &StoredRequest| is_page(row) && row.status.is_none();
    let at = rows
        .iter()
        .position(|row| is_page(row) && row.url == first)?;
    // The last one of its kind that the tab asked for since: its request was reported a
    // moment ago.
    let mut later = rows[..at].iter();
    let next = later.find(|row| {
        moved && waits(row) && row.tab_id == rows[at].tab_id && in_tab(row) == in_tab(&rows[at])
    });
    let row = next.unwrap_or(&rows[at]);
    waits(row).then_some(row.as_ref())
}

impl Arriving {
    /// `wake` has the main thread call [`Self::settle`] soon.
    pub fn new(wake: impl Fn() + Send + Sync + 'static) -> Self {
        Self {
            files: Arc::default(),
            moved: Arc::default(),
            pages: Arc::default(),
            told: Arc::default(),
            wake: Arc::new(wake),
        }
    }

    fn files(&self) -> MutexGuard<'_, Vec<File>> {
        self.files.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.files().is_empty()
    }

    /// Whether the answer before this one, for the same first address `url`, led on to
    /// another address. `leads_on`: this one does.
    fn was_moved(&self, url: &str, leads_on: bool) -> bool {
        let mut moved = self.moved.lock().unwrap_or_else(PoisonError::into_inner);
        if !leads_on {
            return moved.remove(url);
        }
        // Chains that broke off stay behind.
        if moved.len() >= MOVED_KEPT {
            moved.clear();
        }
        !moved.insert(url.to_owned())
    }

    /// The headers of an answer came, on a network thread. A page load that is a download
    /// is kept out of the HTTP cache: asked for again it is sent again, and saved. The
    /// captured traffic keeps what the site said ([`Self::tapped`]).
    pub fn headers_came(&self, store: &Mutex<TrafficStore>, url: &str, headers: &mut HeaderMap) {
        let moved = self.was_moved(url, headers.contains_key(LOCATION));
        let text = |value: &HeaderValue| String::from_utf8_lossy(value.as_bytes()).into_owned();
        let all: Vec<_> = headers
            .get_all(CONTENT_DISPOSITION)
            .iter()
            .map(text)
            .collect();
        let disposition = all.join("\n");
        if !is_attachment(&disposition) {
            return;
        }
        // The tap reported the request a moment ago. A fetch of an attachment is the
        // page's own business, and keeps its place in the cache.
        let (rows, pages) = {
            let store = store.lock().unwrap_or_else(PoisonError::into_inner);
            let asked = self.pages.lock().unwrap_or_else(PoisonError::into_inner);
            let pages: HashSet<_> = asked.iter().map(|id| store.row_of(id).to_owned()).collect();
            (store.live_snapshot(), pages)
        };
        let found = row_of(&rows, url, moved, |row| pages.contains(&row.request_id));
        let Some(row) = found else {
            return;
        };
        let kind = headers.get(CONTENT_TYPE).map(text);
        let kind = Headers::from_iter(kind.map(|kind| ("content-type".to_owned(), kind)));
        let length = headers.get(CONTENT_LENGTH).map(text);
        let over = Arc::new(AtomicBool::new(false));
        let file = File {
            id: row.request_id.clone(),
            tab: row.tab_id,
            url: row.url.clone(),
            filename: download_filename(&disposition, &row.url),
            mime: mime_of(&kind),
            size: length.and_then(|length| length.parse().ok()).unwrap_or(0),
            user_held: row.user_held,
            sent_at: row.started_at,
            cache_control: headers.get_all(CACHE_CONTROL).iter().cloned().collect(),
            whole: false,
            over: over.clone(),
            done: None,
            left: false,
            told: None,
        };
        let reader = Reader {
            over,
            wake: self.wake.clone(),
        };
        let no_store = HeaderValue::from_maybe_shared(Bytes::from_owner(reader));
        headers.insert(CACHE_CONTROL, no_store.expect("no-store is a header value"));
        let mut files = self.files();
        files.retain(|other| other.id != file.id);
        files.push(file);
    }

    /// What the tap reports, on a network thread, before `store` has it. With all of an
    /// answer its headers get back what the site said about the cache.
    pub fn tapped(&self, store: &Mutex<TrafficStore>, event: &mut NetworkTapEvent) {
        let (id, status, headers) = match event {
            NetworkTapEvent::Response {
                id,
                status,
                headers,
                ..
            } => (id, status, headers),
            NetworkTapEvent::Request {
                id, destination, ..
            } if destination.as_str() == "Document" => {
                let mut pages = self.pages.lock().unwrap_or_else(PoisonError::into_inner);
                if pages.len() == MOVED_KEPT {
                    pages.pop_front();
                }
                pages.push_back(id.clone());
                return;
            }
            _ => return,
        };
        // A request that a rule held and let go has a row of another name.
        let row = store
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .row_of(id)
            .to_owned();
        let said = {
            let mut files = self.files();
            let Some(at) = files.iter().position(|file| file.id == row) else {
                return;
            };
            // A redirect or an error page with such a header is no file.
            if (200..300).contains(&*status) {
                files[at].whole = true;
                std::mem::take(&mut files[at].cache_control)
            } else {
                files.remove(at).cache_control
            }
        };
        headers.remove(CACHE_CONTROL);
        for said in said {
            headers.append(CACHE_CONTROL, said);
        }
    }

    /// On the main thread, after each pump: leave the pages Servo made of downloads, and
    /// give the files that broke off. `told`: whether the user hears of a download in a
    /// tab.
    pub fn settle(&self, engine: &Engine, told: impl Fn(TabId) -> bool) -> Vec<File> {
        let mut broken = Vec::new();
        self.files().retain_mut(|file| {
            let tab = file.tab.and_then(|key| engine.tab_of(key));
            if let Some(tab) = tab {
                if file.told.is_none() {
                    let told = told(tab);
                    file.told = Some(told);
                    self.told().insert(file.id.clone(), told);
                }
                // What may be the message of an error stays until its status is known.
                let known =
                    file.whole || file.over.load(Ordering::Acquire) || !may_be_message(&file.mime);
                if known && !file.left {
                    if engine.shows_download(tab, &file.url) {
                        engine.leave_download(tab);
                        file.left = true;
                    } else {
                        engine.stay_on_download(tab, &file.url);
                    }
                }
            }
            if !file.whole && !file.over.load(Ordering::Acquire) {
                return true;
            }
            if file.done.is_none() && !file.whole {
                self.told().remove(&file.id);
                broken.push(file.clone());
            }
            let done = *file.done.get_or_insert_with(Instant::now);
            tab.is_some() && !file.left && done.elapsed() < PAGE_WAIT
        });
        broken
    }

    /// Whether what a tab shows at `url` is what Servo made of a file on its way, and no page.
    pub fn brings(&self, tab: Option<u64>, url: &str) -> bool {
        let files = self.files();
        let mut files = files.iter();
        files.any(|file| file.tab == tab && same_document(&file.url, url))
    }

    fn told(&self) -> MutexGuard<'_, HashMap<String, bool>> {
        self.told.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the user hears how the download of row `id` ended. Asked once, at its end.
    /// `None`: it was there before its tab was looked at.
    pub fn is_told(&self, id: &str) -> Option<bool> {
        self.told().remove(id)
    }
}

#[cfg(test)]
mod tests {
    use rever_core::traffic::{LetGo, RequestPatch};

    use super::*;

    fn asked(store: &Mutex<TrafficStore>, id: &str, url: &str, kind: &str) {
        let patch = RequestPatch {
            request_id: id.to_owned(),
            url: Some(url.to_owned()),
            method: Some("GET".to_owned()),
            resource_type: Some(kind.to_owned()),
            tab_id: Some(7),
            ..RequestPatch::default()
        };
        store.lock().unwrap().upsert(patch, 1);
    }

    fn answer(headers: &[(&'static str, &'static str)]) -> HeaderMap {
        headers
            .iter()
            .map(|&(name, value)| {
                let name = http::HeaderName::from_static(name);
                (name, HeaderValue::from_static(value))
            })
            .collect()
    }

    /// What the tap reports of answer `id`.
    fn answered(id: &str, url: &str, status: u16, headers: &HeaderMap) -> NetworkTapEvent {
        NetworkTapEvent::Response {
            id: id.to_owned(),
            url: url.parse().unwrap(),
            status,
            headers: headers.clone(),
            body: Vec::new(),
        }
    }

    #[test]
    fn a_download_stays_out_of_the_cache_and_the_traffic_shows_what_the_site_said() {
        let store = Mutex::new(TrafficStore::default());
        let arriving = Arriving::new(|| {});
        let url = "https://a.test/report";
        for (status, said, on_its_way) in [
            (200, Some("max-age=600"), 1),
            (200, None, 1),
            (404, Some("max-age=600"), 0),
        ] {
            asked(&store, "1", url, "Document");
            let mut headers = answer(&[
                ("content-disposition", "attachment; filename=\"r.pdf\""),
                ("content-type", "application/pdf; charset=x"),
                ("content-length", "42"),
                ("etag", "\"1\""),
            ]);
            if let Some(said) = said {
                headers.insert(CACHE_CONTROL, HeaderValue::from_static(said));
            }
            let sent = headers.clone();
            arriving.headers_came(&store, url, &mut headers);
            assert_eq!(headers[CACHE_CONTROL], "no-store");
            let file = arriving.files()[0].clone();
            let incoming = file.incoming();
            assert_eq!(
                (incoming.filename, incoming.mime),
                ("r.pdf", "application/pdf")
            );
            assert_eq!((incoming.tab, file.size), (Some(7), 42));
            assert_eq!(incoming.sent_at, 1, "whoever acted then started it");
            for (tab, shown, brings) in [
                (7, "https://a.test/report#top", true),
                (7, "https://a.test/", false),
                (8, url, false),
            ] {
                assert_eq!(arriving.brings(Some(tab), shown), brings, "{tab} {shown}");
            }

            let mut event = answered("1", url, status, &headers);
            arriving.tapped(&store, &mut event);
            let NetworkTapEvent::Response { headers: seen, .. } = event else {
                panic!("another event");
            };
            assert_eq!(seen, sent, "{status} {said:?}");
            assert_eq!(arriving.files().len(), on_its_way, "{status} {said:?}");
        }
    }

    #[test]
    fn a_download_that_a_rule_held_and_let_go_comes_in_whole() {
        let store = Mutex::new(TrafficStore::default());
        let arriving = Arriving::new(|| {});
        let url = "https://a.test/report";
        asked(&store, "servo-1", url, "Document");
        let goes = RequestPatch {
            request_id: "servo-1".to_owned(),
            let_go: Some(LetGo::OnItsWay(1)),
            ..RequestPatch::default()
        };
        store.lock().unwrap().upsert(goes, 1);
        // The engine sends it under a name of its own.
        let sent = ("GET", url, Some(7));
        store.lock().unwrap().find_let_go("42", sent, 1);
        let mut headers = answer(&[("content-disposition", "attachment")]);
        arriving.headers_came(&store, url, &mut headers);
        arriving.tapped(&store, &mut answered("42", url, 200, &headers));
        let file = arriving.files()[0].clone();
        assert_eq!((file.id.as_str(), file.whole), ("servo-1", true));
    }

    #[test]
    fn an_answer_is_over_when_nobody_reads_it_any_more() {
        let store = Mutex::new(TrafficStore::default());
        let woken = Arc::new(AtomicBool::new(false));
        let heard = woken.clone();
        let arriving = Arriving::new(move || heard.store(true, Ordering::Relaxed));
        let url = "https://a.test/report";
        asked(&store, "1", url, "Document");
        let mut headers = answer(&[("content-disposition", "attachment")]);
        arriving.headers_came(&store, url, &mut headers);
        let over = arriving.files()[0].over.clone();
        // One copy reads the body, one went to the page.
        let page = headers.clone();
        drop(headers);
        assert!(!over.load(Ordering::Relaxed) && !woken.load(Ordering::Relaxed));
        drop(page);
        assert!(over.load(Ordering::Relaxed) && woken.load(Ordering::Relaxed));
    }

    #[test]
    fn a_download_behind_redirects_is_the_row_of_its_last_address() {
        let (first, last) = ("https://a.test/download/1", "https://cdn.test/f/report.pdf");
        let file = [("content-disposition", "attachment")];
        // The capture may still wait for the end of the answer that led on.
        for answered in [true, false] {
            let store = Mutex::new(TrafficStore::default());
            let arriving = Arriving::new(|| {});
            asked(&store, "frame", "https://a.test/frame", "Document");
            for (id, url) in [("1", first), ("2", "https://a.test/signed")] {
                asked(&store, id, url, "Document");
                arriving.headers_came(&store, first, &mut answer(&[("location", "/on")]));
                let status = RequestPatch {
                    request_id: id.to_owned(),
                    status: answered.then_some(302),
                    ..RequestPatch::default()
                };
                store.lock().unwrap().upsert(status, 2);
            }
            asked(&store, "3", last, "Document");
            arriving.headers_came(&store, first, &mut answer(&file));
            let found = arriving.files()[0].clone();
            assert_eq!((found.id.as_str(), found.url.as_str()), ("3", last));
            assert_eq!(found.filename, "report.pdf");
            // Asked for again, and sent at once this time, while another page waits.
            asked(&store, "4", first, "Document");
            asked(&store, "5", "https://b.test/", "Document");
            arriving.headers_came(&store, first, &mut answer(&file));
            assert_eq!(arriving.files()[1].id, "4");
        }
    }

    #[test]
    fn a_frame_that_loads_meanwhile_is_not_taken_for_the_download() {
        let store = Mutex::new(TrafficStore::default());
        let arriving = Arriving::new(|| {});
        let first = "https://a.test/download";
        for (id, url, destination) in [
            ("1", first, "Document"),
            ("2", "https://a.test/report.pdf", "Document"),
            ("3", "https://ads.test/", "IFrame"),
        ] {
            asked(&store, id, url, "Document");
            let mut event = NetworkTapEvent::Request {
                id: id.to_owned(),
                url: url.parse().unwrap(),
                method: http::Method::GET,
                headers: HeaderMap::new(),
                body: Vec::new(),
                body_truncated: false,
                destination: destination.to_owned(),
                webview_id: Some(7),
            };
            arriving.tapped(&store, &mut event);
        }
        arriving.headers_came(&store, first, &mut answer(&[("location", "/report.pdf")]));
        let mut headers = answer(&[("content-disposition", "attachment")]);
        arriving.headers_came(&store, first, &mut headers);
        assert_eq!(arriving.files()[0].id, "2");
    }

    #[test]
    fn only_a_type_no_error_has_is_known_for_a_file_before_its_status() {
        for mime in [
            "text/html",
            "text/plain",
            "application/json",
            "application/problem+json",
            "application/xml",
            "",
        ] {
            assert!(may_be_message(mime), "{mime}");
        }
        for mime in [
            "application/pdf",
            "application/octet-stream",
            "application/zip",
            "image/png",
        ] {
            assert!(!may_be_message(mime), "{mime}");
        }
    }

    #[test]
    fn only_the_type_of_a_disposition_makes_a_download() {
        for (disposition, saves) in [
            ("attachment", true),
            ("Attachment ; filename=a.pdf", true),
            ("attachment;filename=\"a.pdf\"", true),
            ("inline\nattachment; filename=a.pdf", true),
            ("inline; filename=\"attachment-1.png\"", false),
            ("inline; filename=\"a; attachment\"", false),
            ("attachments; filename=a.pdf", false),
            ("", false),
        ] {
            assert_eq!(is_attachment(disposition), saves, "{disposition}");
        }
    }

    #[test]
    fn a_page_and_a_fetch_of_a_file_are_no_downloads_on_their_way() {
        let store = Mutex::new(TrafficStore::default());
        let arriving = Arriving::new(|| {});
        asked(&store, "1", "https://a.test/page", "Document");
        asked(&store, "2", "https://a.test/data", "XHR");
        for (url, disposition) in [
            ("https://a.test/page", "inline; filename=attachment.png"),
            ("https://a.test/data", "attachment"),
            ("https://a.test/unknown", "attachment"),
        ] {
            let mut headers = answer(&[("cache-control", "max-age=9")]);
            headers.insert(CONTENT_DISPOSITION, HeaderValue::from_static(disposition));
            arriving.headers_came(&store, url, &mut headers);
            assert_eq!(headers[CACHE_CONTROL], "max-age=9", "{url}");
        }
        assert!(arriving.files().is_empty());
    }
}
