//! What an exploring API scan does with the links its pages showed besides opening them: one
//! that ends the session is only listed, and one to a file is asked once, without a model and
//! without a tab.

use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::Arc;

use rever_analysis::endpoint_template::is_file_address;
use rever_analysis::source_scan::{Pieces, pieces_not_loaded};
use rever_core::traffic::StoredRequest;
use rever_scope::fence;
use rever_scope::scope::port_key;
use serde_json::Value;

use super::{ScanRun, shape_of};
use crate::scan_report::guarded;

/// Files a scan asks for at most, and those of one page at once.
const FILES: usize = 40;
const AT_ONCE: usize = 8;

/// Pieces of scripts a scan fetches at most.
pub(super) const PIECES: usize = 120;
/// The names of pieces that are kept at most: those that are left out are counted.
const NAMES: usize = 10_000;

/// The words in the name of a piece, or for its folder, that many pages share or that has no call.
const SHARED: [&str; 7] = [
    "vendor",
    "polyfill",
    "framework",
    "runtime",
    "node_modules",
    "npm.",
    "locale",
];

/// The [`turn`] of what the pages share.
pub(super) const SHARED_TURN: u8 = 2;

/// When the piece at `url` is fetched: one with the name of a page first, then one with a number or
/// a hash for a name, and last what the pages share.
pub(super) fn turn(url: &str) -> u8 {
    let url = url.to_ascii_lowercase();
    let path = url.split(['?', '#']).next().unwrap_or(&url);
    let path = path.split_once("://").map_or(path, |(_, path)| path);
    let (folders, name) = path.rsplit_once('/').unwrap_or(("", path));
    let first = name.split(['.', '-']).next().unwrap_or(name);
    let hash = first.len() > 7
        && first.bytes().all(|b| b.is_ascii_hexdigit())
        && first.bytes().any(|b| b.is_ascii_digit());
    // `/vendor-portal/` is a part of the site and `/vendors/` is none.
    let shared = |folder: &str| {
        let mut ends = SHARED.iter().filter_map(|word| folder.strip_prefix(word));
        ends.any(|end| matches!(end, "" | "s"))
    };
    let shared = folders.split('/').skip(1).any(shared);
    if shared || SHARED.iter().any(|word| name.contains(word)) {
        SHARED_TURN
    } else {
        u8::from(hash || first.bytes().all(|b| b.is_ascii_digit()))
    }
}

/// A link to a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct FileLink {
    pub(super) url: String,
    /// The page it stands on.
    page: String,
    asked: bool,
}

/// The scripts of the site that are read for the names of their pieces.
pub(crate) struct PieceSearch {
    /// The start and the site of the scan that asked. Another one can run when the search ends.
    scan: (u64, String),
    rows: Vec<Arc<StoredRequest>>,
    /// The addresses of the scripts that were loaded, without a query.
    loaded: HashSet<String>,
}

impl PieceSearch {
    /// Reads the scripts. It can take half a second, so the window does not wait for it.
    pub(crate) fn run(&self) -> Pieces {
        let scripts = self.rows.iter();
        let scripts = scripts.map(|row| {
            let body = row.response_body.as_deref().unwrap_or_default();
            (row.url.as_str(), body)
        });
        let scripts: Vec<(&str, &str)> = scripts.collect();
        let mut found = guarded(|| pieces_not_loaded(&scripts, &self.loaded));
        // One that the pass cannot read does not come back.
        found.read = found.read.max(1);
        found.urls.sort_by_cached_key(|url| turn(url));
        found.urls.truncate(NAMES);
        found
    }
}

/// `url` without its query and its fragment.
fn bare(url: &str) -> String {
    url.split(['?', '#']).next().unwrap_or_default().to_owned()
}

impl ScanRun {
    /// Take up what the pages showed since the last call. Pages among it wait for
    /// [`Self::queue_seen_pages`]: the links of a page are chosen from when all are read.
    fn read_seen_links(&mut self) {
        let (site, wide) = (Some(self.site()), self.holds_wide());
        for link in self.share.take_links() {
            if port_key(&link.url) != site {
                continue;
            }
            if super::endpoints::ends_session(&link.url, Some(&link.text)) {
                self.ends.entry(link.url).or_insert(link.page);
            } else if super::endpoints::stays_closed(&link.url, wide) {
                let page = super::endpoints::page_of_link(&link.url, wide);
                self.seen_pages.extend(page.map(Cow::into_owned));
                self.note_takes(link.url, &link.page);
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
            if is_file_address(url) && !super::endpoints::ends_session(url, None) {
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

    /// The scripts of the site among `rows` that were not read for the names of pieces so far. What
    /// a page needs that nobody opened stands in a piece that no page loaded.
    pub(crate) fn scripts_for_pieces(
        &mut self,
        rows: &[Arc<StoredRequest>],
    ) -> Option<PieceSearch> {
        if !self.explore {
            return None;
        }
        let site = Some(self.site());
        let of_site = rows
            .iter()
            .filter(|row| crate::scan_report::is_script_file(row) && port_key(&row.url) == site);
        let loaded: HashSet<String> = of_site.clone().map(|row| bare(&row.url)).collect();
        // A page can still load one of them.
        self.pieces_left.retain(|url| !loaded.contains(&bare(url)));
        // Another page can end while these are read, so they are marked now.
        let new = of_site
            .filter(|row| row.response_body.is_some())
            .filter(|row| self.read_for_pieces.insert(row.url.clone()));
        let rows: Vec<_> = new.cloned().collect();
        let scan = (self.since_ms, self.site());
        (!rows.is_empty()).then_some(PieceSearch { scan, rows, loaded })
    }

    /// The pieces that `search` `found`, to fetch them from a page of the site. Each comes once.
    pub(crate) fn pieces_found(&mut self, search: &PieceSearch, found: Pieces) -> Vec<String> {
        if search.scan != (self.since_ms, self.site()) {
            return Vec::new();
        }
        let unread = search.rows.get(found.read..).unwrap_or_default();
        for row in unread {
            self.read_for_pieces.remove(&row.url);
        }
        if !unread.is_empty() {
            let count = unread.len();
            self.note(format!(
                "The time to look for more scripts ended. {count} script(s) are read after the next page"
            ));
        }
        let mut found = found.urls;
        found.retain(|url| !self.pieces.contains(url));
        let room = PIECES.saturating_sub(self.pieces.len());
        let left = found.split_off(room.min(found.len()));
        self.pieces.extend(found.iter().cloned());
        self.site_calls.fetched(&found);
        let known = self.pieces_left.len();
        self.pieces_left
            .extend(left.into_iter().take(NAMES.saturating_sub(known)));
        if !found.is_empty() {
            let count = found.len();
            self.note(format!("Reading {count} script(s) that no page loaded"));
        }
        if self.pieces_left.len() > known {
            let left = self.pieces_left.len();
            self.note(format!(
                "Scripts left out so far that no page loaded: {left}. A scan reads {PIECES}"
            ));
        }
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

    /// What the app does when a page of the scan was read.
    fn pieces_in(scan: &mut ScanRun, rows: &[Arc<StoredRequest>]) -> Vec<String> {
        let search = scan.scripts_for_pieces(rows);
        search.map_or_else(Vec::new, |search| scan.pieces_found(&search, search.run()))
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
        assert_eq!(pieces_in(&mut scan, &[main.clone(), loaded.clone()]), [a]);
        assert!(pieces_in(&mut scan, &[main.clone(), loaded.clone()]).is_empty());
        // What the scan fetched names another one.
        let fetched = script("/js/a.js", "XHR", r#"import("./c.js")"#);
        let next = pieces_in(&mut scan, &[main, loaded, fetched]);
        assert_eq!(next, ["http://127.0.0.1:8099/js/c.js"]);
    }

    /// More pieces than a scan reads: the pages come first, and what is left out is counted.
    #[test]
    fn the_pages_of_a_large_build_are_read_first() {
        let mut scan = ScanRun::api_scan("http://127.0.0.1:8099/", None);
        scan.set_explore(true, false);
        let row = |path: &str, body: String| {
            Arc::new(StoredRequest {
                url: format!("http://127.0.0.1:8099{path}"),
                resource_type: "Script".to_owned(),
                response_body: Some(body),
                ..StoredRequest::default()
            })
        };
        let table = |names: &[String]| {
            let entries: Vec<String> = names
                .iter()
                .enumerate()
                .map(|(id, name)| format!(r#"{id}:"{name}""#))
                .collect();
            format!(r#"r.u=e=>"js/"+{{{}}}[e]+".js",r.p="/""#, entries.join(","))
        };
        let vendors = (0..40).map(|n| format!("vendors~page{n}"));
        let numbers = (0..40).map(|n| format!("{n}.5c1c"));
        let pages = (0..90).map(|n| format!("page{n}"));
        let names: Vec<String> = vendors.chain(numbers).chain(pages).collect();
        let main = row("/js/main.js", table(&names));
        let found = pieces_in(&mut scan, std::slice::from_ref(&main));
        assert_eq!(found.len(), PIECES);
        assert!(found[..90].iter().all(|url| url.contains("/js/page")));
        assert!(found[90..].iter().all(|url| url.ends_with(".5c1c.js")));
        assert_eq!(scan.pages_left_out().scripts, (50, PIECES));
        let last = scan.log.last().map(|line| line.text.as_str());
        assert!(last.is_some_and(|line| line.ends_with(": 50. A scan reads 120")));
        // Another script names one more, and a page loaded one of those that were left out.
        let other = row("/js/b.js", r#"import("/js/late.js")"#.to_owned());
        let loaded = row("/js/vendors~page7.js", String::new());
        assert!(pieces_in(&mut scan, &[main, other, loaded]).is_empty());
        assert_eq!(scan.pages_left_out().scripts, (50, PIECES));
    }

    /// Two pages end at almost the same time, and the time of the reading of the first one ends.
    #[test]
    fn a_script_is_read_for_pieces_by_one_page_and_later_when_the_time_ended() {
        let mut scan = ScanRun::api_scan("http://127.0.0.1:8099/", None);
        scan.set_explore(true, false);
        let row = |name: &str| {
            Arc::new(StoredRequest {
                url: format!("http://127.0.0.1:8099/js/{name}.js"),
                resource_type: "Script".to_owned(),
                response_body: Some(format!(r#"import("./of-{name}.js")"#)),
                ..StoredRequest::default()
            })
        };
        let rows = [row("a"), row("b")];
        let first = scan.scripts_for_pieces(&rows).unwrap();
        assert!(scan.scripts_for_pieces(&rows).is_none());
        let late = Pieces {
            urls: Vec::new(),
            read: 1,
        };
        assert!(scan.pieces_found(&first, late).is_empty());
        let next = pieces_in(&mut scan, &rows);
        assert_eq!(next, ["http://127.0.0.1:8099/js/of-b.js"]);
    }

    /// The user stops a scan while it searches and starts another one.
    #[test]
    fn what_a_search_found_is_only_for_the_scan_that_started_it() {
        let scan_of = |port: u16, since_ms: u64| {
            let mut scan = ScanRun::api_scan(&format!("http://127.0.0.1:{port}/"), None);
            scan.set_explore(true, false);
            scan.since_ms = since_ms;
            scan
        };
        let main = Arc::new(StoredRequest {
            url: "http://127.0.0.1:8099/js/main.js".to_owned(),
            resource_type: "Script".to_owned(),
            response_body: Some(r#"import("./a.js")"#.to_owned()),
            ..StoredRequest::default()
        });
        let mut first = scan_of(8099, 1);
        let search = first.scripts_for_pieces(&[main]).unwrap();
        for mut other in [scan_of(8098, 1), scan_of(8099, 2)] {
            assert!(other.pieces_found(&search, search.run()).is_empty());
            assert!(other.pieces.is_empty());
        }
        let found = first.pieces_found(&search, search.run());
        assert_eq!(found, ["http://127.0.0.1:8099/js/a.js"]);
    }

    #[test]
    fn a_word_in_the_name_of_the_site_makes_no_piece_a_shared_one() {
        for (url, first) in [
            ("https://vendor.a.test/vendor-portal/js/orders.5c1c.js", 0),
            ("https://a.test/runtime.a.b/12.5c1c.js?v=vendor", 1),
            ("https://a.test/js/vendors/chart.js", SHARED_TURN),
            ("https://a.test/js/chunk-vendors.5c1c.js", SHARED_TURN),
        ] {
            assert_eq!(turn(url), first, "{url}");
        }
    }

    #[test]
    fn a_link_that_reads_like_a_deletion_is_told_and_never_queued() {
        let mut scan = ScanRun::api_scan("https://a.test/remove-background", None);
        scan.set_explore(true, true);
        scan.share.start();
        let page = "https://a.test/cart";
        let shown = serde_json::json!({ "links": [
            ["https://a.test/orders", "Orders"],
            ["https://a.test/orders/7/cancel", "Cancel"],
            ["https://a.test/orders/8/cancel", "Cancel"],
            ["https://a.test/orders?status=cancelled", "Cancelled"],
            ["https://a.test/img/delete.png", ""],
            ["https://a.test/remove-background", "Start"],
            ["https://b.test/cart/clear", "Clear"],
            ["https://a.test/#/account/delete", "Close"],
            ["https://a.test/#/logout", "Bye"],
        ] });
        scan.share.saw_links(1, page, &shown);
        scan.queue_seen_pages();
        // A page that no link showed, such as one that a script names.
        for page in ["cart/clear", "#/cart/clear", "#/logout", "board/del.php"] {
            assert!(
                !scan.queue_new_page(&format!("https://a.test/{page}")),
                "{page}"
            );
        }
        let queued: Vec<&str> = scan.queue.iter().map(|job| job.url.as_str()).collect();
        assert_eq!(queued, ["https://a.test/orders"]);
        let told: Vec<(&str, &str)> = scan.takes().collect();
        // The request hook of an exploring scan would hold the page of the filter.
        let closed = [
            "https://a.test/#/account/delete",
            "https://a.test/orders/7/cancel",
            "https://a.test/orders?status=cancelled",
        ];
        assert_eq!(told, closed.map(|url| (url, page)));
        let ends: Vec<(&str, &str)> = scan.ends().collect();
        assert_eq!(ends, [("https://a.test/#/logout", page)]);
    }

    /// No other link leads to these pages. The page of the last one is known.
    #[test]
    fn a_shown_link_that_only_names_a_deletion_queues_its_page() {
        let mut scan = ScanRun::api_scan("https://a.test", None);
        scan.set_explore(true, true);
        scan.share.start();
        let named = [
            "https://a.test/index.php?page=orders&status=cancelled",
            "https://a.test/orders?status=cancelled",
            "https://a.test/orders?tab=cancel",
        ];
        let shown = serde_json::json!({ "links": named.map(|url| [url, "Cancelled"]) });
        scan.share.saw_links(1, "https://a.test/", &shown);
        assert_eq!(scan.queue_seen_pages(), 2);
        let queued: Vec<&str> = scan.queue.iter().map(|job| job.url.as_str()).collect();
        let pages = [
            "https://a.test/index.php?page=orders",
            "https://a.test/orders",
        ];
        assert_eq!(queued, pages);
        let told: Vec<&str> = scan.takes().map(|(url, _)| url).collect();
        assert_eq!(told, named);
    }

    #[test]
    fn a_link_of_a_visitor_and_a_window_of_a_press_that_only_name_a_deletion_queue_their_page() {
        let mut scan = ScanRun::api_scan("https://a.test", None);
        scan.set_explore(true, true);
        scan.share.start();
        let links = [
            "https://a.test/plans?status=cancelled",
            "https://a.test/plans",
            "https://a.test/account/delete",
            "https://a.test/list.php?mode=del&id=7",
        ];
        let said = serde_json::json!({ "read": ["https://a.test/"], "links": links });
        scan.visitor_links(&said.to_string());
        assert!(scan.queue_link("https://a.test/orders?status=cancelled&page=2", true));
        assert!(!scan.queue_link("https://a.test/orders/7/cancel?x=1", true));
        let queued: Vec<&str> = scan.queue.iter().map(|job| job.url.as_str()).collect();
        let pages = ["https://a.test/plans", "https://a.test/orders?page=2"];
        assert_eq!(queued, pages);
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
