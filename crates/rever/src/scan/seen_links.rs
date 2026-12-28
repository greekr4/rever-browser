//! What an exploring API scan does with the links its pages showed besides opening them: one
//! that ends the session is only listed, and one to a file is asked once, without a model and
//! without a tab.

use std::collections::HashSet;
use std::sync::Arc;

use rever_analysis::endpoint_template::is_file_address;
use rever_analysis::source_scan::pieces_not_loaded;
use rever_core::traffic::StoredRequest;
use rever_scope::fence;
use rever_scope::scope::port_key;
use serde_json::Value;

use super::{ScanRun, shape_of};

/// Files a scan asks for at most, and those of one page at once.
const FILES: usize = 40;
const AT_ONCE: usize = 8;

/// Pieces of scripts a scan fetches at most.
const PIECES: usize = 120;

/// A link to a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct FileLink {
    pub(super) url: String,
    /// The page it stands on.
    page: String,
    asked: bool,
}

impl ScanRun {
    /// Take up what the pages showed since the last call. Pages among it wait for
    /// [`Self::queue_seen_pages`]: the links of a page are chosen from when all are read.
    fn read_seen_links(&mut self) {
        let site = Some(self.site());
        for link in self.share.take_links() {
            if port_key(&link.url) != site {
                continue;
            }
            if fence::signs_out(&link.url) || fence::says_sign_out(&link.text) {
                self.ends.entry(link.url).or_insert(link.page);
            } else if link.download || is_file_address(&link.url) {
                self.note_file(link.url, link.page);
            } else {
                self.seen_pages.push(link.url);
            }
        }
    }

    /// The links in `text`, as the app read them on `page`, that lead to a file.
    fn read_file_links(&mut self, text: &str, page: &str) {
        let site = Some(self.site());
        let links = super::endpoints::json_array(text).unwrap_or_default();
        for link in links {
            let url = link
                .as_str()
                .or_else(|| link.get(0).and_then(Value::as_str));
            let Some(url) = url.filter(|url| port_key(url) == site) else {
                continue;
            };
            if is_file_address(url) && !fence::signs_out(url) {
                self.note_file(url.to_owned(), page.to_owned());
            }
        }
    }

    /// One of each shape: the file of an order says what those of the others are.
    fn note_file(&mut self, url: String, page: String) {
        let shape = shape_of(&url);
        let known = self.files.iter().any(|file| shape_of(&file.url) == shape);
        if !known && self.files.len() < FILES && !fence::deletes("GET", &url) {
            let asked = false;
            self.files.push(FileLink { url, page, asked });
        }
    }

    /// Whether `url` is asked for as a file, so no tab opens it.
    pub(super) fn is_file(&self, url: &str) -> bool {
        let shape = shape_of(url);
        self.files.iter().any(|file| shape_of(&file.url) == shape)
    }

    /// The files to ask for from the page in `tab`, whose links are `text`.
    pub(crate) fn files_on(&mut self, tab: usize, text: &str) -> Vec<String> {
        if !self.explore {
            return Vec::new();
        }
        let page = self.on_tab.get(&tab).unwrap_or(&self.target).clone();
        self.read_file_links(text, &page);
        self.files_to_ask()
    }

    /// The files to ask for now, from a page of the site.
    fn files_to_ask(&mut self) -> Vec<String> {
        self.read_seen_links();
        let new = self.files.iter_mut().filter(|file| !file.asked);
        new.take(AT_ONCE)
            .map(|file| {
                file.asked = true;
                file.url.clone()
            })
            .collect()
    }

    /// An answer to `request`: a page in the place of a file is one of the scan's pages.
    pub(super) fn file_answered(&mut self, request: &StoredRequest) {
        let html = |mime: &str| mime.to_ascii_lowercase().contains("html");
        let at = self.files.iter().position(|file| file.url == request.url);
        if let Some(at) = at
            && request.mime_type.as_deref().is_some_and(html)
        {
            let file = self.files.remove(at);
            self.queue_new_page(&file.url);
        }
    }

    /// Queue the pages whose links showed for a while only.
    pub(super) fn queue_seen_pages(&mut self) -> usize {
        self.read_seen_links();
        let seen = std::mem::take(&mut self.seen_pages).into_iter();
        seen.filter(|url| !super::endpoints::is_non_page_asset(url))
            .filter(|url| self.queue_new_page(url))
            .count()
    }

    /// The pieces of the site's scripts among `rows` that no page loaded, to fetch them from a
    /// page of the site: what a page needs that nobody opened stands in them. Each comes once.
    pub(crate) fn pieces_in(&mut self, rows: &[Arc<StoredRequest>]) -> Vec<String> {
        if !self.explore || self.pieces.len() >= PIECES {
            return Vec::new();
        }
        let site = Some(self.site());
        let bare = |url: &str| url.split(['?', '#']).next().unwrap_or_default().to_owned();
        let of_site = rows
            .iter()
            .filter(|row| crate::scan_report::is_script_file(row) && port_key(&row.url) == site);
        let loaded: HashSet<String> = of_site.clone().map(|row| bare(&row.url)).collect();
        let new: Vec<(&str, &str)> = of_site
            .filter(|row| !self.read_for_pieces.contains(&row.url))
            .filter_map(|row| Some((row.url.as_str(), row.response_body.as_deref()?)))
            .collect();
        let mut found = pieces_not_loaded(&new, &loaded);
        found.retain(|url| !self.pieces.contains(url));
        found.truncate(PIECES - self.pieces.len());
        let read = new.iter().map(|(url, _)| (*url).to_owned());
        self.read_for_pieces.extend(read);
        self.pieces.extend(found.iter().cloned());
        self.site_calls.fetched(&found);
        found
    }

    /// The links to files, each with its page.
    pub(crate) fn file_links(&self) -> impl Iterator<Item = (&str, &str)> {
        let files = self.files.iter();
        files.map(|file| (file.url.as_str(), file.page.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan() -> ScanRun {
        let mut scan = ScanRun::api_scan("https://a.test", None);
        scan.set_explore(true, false);
        scan
    }

    #[test]
    fn a_piece_of_a_script_is_fetched_once_and_then_read_itself() {
        let mut scan = ScanRun::api_scan("http://127.0.0.1:8099/", None);
        scan.set_explore(true, false);
        let script = |url: &str, kind: &str, body: &str| {
            Arc::new(StoredRequest {
                url: format!("http://127.0.0.1:8099{url}"),
                resource_type: kind.to_owned(),
                mime_type: Some("text/javascript".to_owned()),
                response_body: Some(body.to_owned()),
                ..StoredRequest::default()
            })
        };
        let main = script(
            "/js/main.js?v=1",
            "Script",
            r#"import("./a.js");import("./b.js")"#,
        );
        let loaded = script("/js/b.js", "Script", "1");
        let a = "http://127.0.0.1:8099/js/a.js";
        assert_eq!(scan.pieces_in(&[main.clone(), loaded.clone()]), [a]);
        assert!(scan.pieces_in(&[main.clone(), loaded.clone()]).is_empty());
        // What the scan fetched names another one.
        let fetched = script("/js/a.js", "XHR", r#"import("./c.js")"#);
        let next = scan.pieces_in(&[main, loaded, fetched]);
        assert_eq!(next, ["http://127.0.0.1:8099/js/c.js"]);
    }

    #[test]
    fn a_file_is_asked_for_once_and_a_page_in_its_place_is_queued() {
        let mut scan = scan();
        scan.share.start();
        let text = serde_json::json!([
            ["https://a.test/orders/7/export?as=csv", "", "Export"],
            ["https://a.test/orders/8/export?as=csv", "", "Export"],
            ["https://a.test/export", "", "Exports"],
            ["https://a.test/orders", "", "Orders"],
            ["https://b.test/may.csv", "", "May"],
            ["https://a.test/export/logout", "", ""],
        ]);
        scan.read_file_links(&text.to_string(), "https://a.test/home");
        let files = [
            "https://a.test/orders/7/export?as=csv",
            "https://a.test/export",
        ];
        assert_eq!(scan.files_to_ask(), files);
        assert!(scan.files_to_ask().is_empty());
        assert!(scan.is_file("https://a.test/orders/9/export?as=x"));
        scan.file_answered(&StoredRequest {
            url: files[1].to_owned(),
            mime_type: Some("text/html; charset=utf-8".to_owned()),
            ..StoredRequest::default()
        });
        let queued: Vec<&str> = scan.queue.iter().map(|job| job.url.as_str()).collect();
        assert_eq!(queued, [files[1]]);
        let left: Vec<(&str, &str)> = scan.file_links().collect();
        assert_eq!(left, [(files[0], "https://a.test/home")]);
    }
}
