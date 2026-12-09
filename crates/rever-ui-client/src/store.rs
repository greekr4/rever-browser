//! The shelf as the panel holds it: the sites, which one is picked, and which captured
//! calls were already taken in. The host keeps it in an entity that outlives the views.

use std::collections::HashSet;
use std::sync::Mutex;

use rever_cli_spec::cli_spec::CapturedCall;
use rever_cli_spec::shelf::{Shelf, ShelfEndpoint, ShelfSite};
use rever_core::traffic::{ListFilter, MAX_ENTRIES, StoredRequest, TrafficStore};

use crate::shelf_files::ShelfFiles;

/// A response body longer than this is not read for its top-level keys.
// shortcut: the keys of a larger body are not listed, so a refresh never parses megabytes
// on the window's thread. Read them off that thread if they are wanted.
const MAX_POINTER_BODY: usize = 256 * 1024;

/// XHR and fetch are what a page calls its API with; the capture names both "XHR".
fn is_api_call(row: &StoredRequest) -> bool {
    row.resource_type.eq_ignore_ascii_case("xhr") || row.resource_type.eq_ignore_ascii_case("fetch")
}

/// What the compiler reads of a captured request.
fn captured_call(row: &StoredRequest) -> CapturedCall {
    let headers = row.request_headers.as_ref();
    CapturedCall {
        request_id: row.request_id.clone(),
        method: row.method.clone(),
        url: row.url.clone(),
        resource_type: Some(row.resource_type.clone()),
        status: row.status,
        mime_type: row.mime_type.clone(),
        request_headers: headers.map(|headers| headers.clone().into_iter().collect()),
        request_post_data: row.request_post_data.clone(),
        response_body: match (row.response_body_base64, &row.response_body) {
            (Some(true), _) => None,
            (_, Some(body)) if body.len() <= MAX_POINTER_BODY => Some(body.clone()),
            _ => None,
        },
    }
}

#[derive(Debug, Default)]
pub struct ClientStore {
    shelf: Shelf,
    /// Where the shelf is kept. `None` keeps it in memory only.
    files: Option<ShelfFiles>,
    /// The answered API calls of the capture that were taken in, by request id.
    seen: HashSet<String>,
    /// The page in front: its sites are listed first.
    page_url: String,
    /// Base URL of the site the user picked.
    site: Option<String>,
    /// Command name of the endpoint the user picked in that site.
    endpoint: Option<String>,
}

impl ClientStore {
    /// Reads the shelf back from `files`. `None` starts empty and saves nothing.
    pub fn new(mut files: Option<ShelfFiles>) -> Self {
        let sites = files.as_mut().map(ShelfFiles::load).unwrap_or_default();
        Self {
            shelf: Shelf::from_saved(sites),
            files,
            ..Self::default()
        }
    }

    pub fn shelf(&self) -> &Shelf {
        &self.shelf
    }

    /// The sites in list order: the ones of the page in front first.
    pub fn sites(&self) -> Vec<&ShelfSite> {
        self.shelf.ordered(&self.page_url)
    }

    /// True when the page in front changed.
    pub fn set_page_url(&mut self, page_url: &str) -> bool {
        let moved = self.page_url != page_url;
        if moved {
            page_url.clone_into(&mut self.page_url);
        }
        moved
    }

    /// The site whose endpoints show: the picked one, or the first of the list.
    pub fn current_site(&self) -> Option<&ShelfSite> {
        self.site
            .as_deref()
            .and_then(|base_url| self.shelf.site(base_url))
            .or_else(|| self.sites().into_iter().next())
    }

    pub fn select_site(&mut self, base_url: &str) {
        if self.site.as_deref() != Some(base_url) {
            self.site = Some(base_url.to_owned());
            self.endpoint = None;
        }
    }

    /// The picked endpoint, while the site in view still has it.
    pub fn selected_endpoint(&self) -> Option<&ShelfEndpoint> {
        let name = self.endpoint.as_deref()?;
        self.current_site()?
            .endpoints
            .iter()
            .find(|endpoint| endpoint.command.name == name)
    }

    /// Picks an endpoint of the site in view by its command name.
    pub fn select_endpoint(&mut self, name: &str) {
        // The list's first site shows without a pick: picking in it picks the site too.
        self.site = self.current_site().map(|site| site.base_url.clone());
        self.endpoint = Some(name.to_owned());
    }

    /// The answered API calls of the capture this store has not handed out before.
    fn new_calls(&mut self, traffic: &TrafficStore) -> Vec<CapturedCall> {
        let filter = ListFilter {
            limit: Some(MAX_ENTRIES),
            ..ListFilter::default()
        };
        // The store lists newest first; the compiler reads calls in capture order.
        let answered: Vec<&StoredRequest> = traffic
            .list(&filter)
            .into_iter()
            .rev()
            .filter(|row| is_api_call(row) && row.status.is_some())
            .collect();
        let calls = answered
            .iter()
            .filter(|row| !self.seen.contains(&row.request_id))
            .map(|row| captured_call(row))
            .collect();
        // Rebuilt from what the capture holds now, so it never outgrows the capture.
        self.seen = answered.iter().map(|row| row.request_id.clone()).collect();
        calls
    }

    /// Takes the capture's new API calls in and writes the sites that changed. A call
    /// counts once it has an answer. True when the shelf changed.
    pub fn ingest(&mut self, traffic: &Mutex<TrafficStore>, now: u64) -> bool {
        let calls = {
            // A poisoned lock means a capture thread died mid-write: keep what is shown.
            let Ok(traffic) = traffic.lock() else {
                return false;
            };
            self.new_calls(&traffic)
            // The capture is free again before the shelf is compiled and written.
        };
        if calls.is_empty() {
            return false;
        }
        let change = self.shelf.ingest(&calls, now);
        if let Some(files) = &self.files {
            for base_url in &change.removed {
                if let Err(error) = files.remove(base_url) {
                    eprintln!("rever: the shelf file of {base_url} was not removed: {error}");
                }
            }
            // One small file per changed site and refresh, not per call.
            for site in change.changed.iter().filter_map(|url| self.shelf.site(url)) {
                if let Err(error) = files.save(site) {
                    eprintln!("rever: the shelf of {} was not saved: {error}", site.title);
                }
            }
        }
        !change.changed.is_empty() || !change.removed.is_empty()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use rever_core::traffic::RequestPatch;

    use super::*;

    /// One answered call of the capture.
    pub(crate) fn answered(id: &str, method: &str, url: &str, kind: &str) -> RequestPatch {
        RequestPatch {
            request_id: id.to_owned(),
            url: Some(url.to_owned()),
            method: Some(method.to_owned()),
            resource_type: Some(kind.to_owned()),
            status: Some(200),
            ..RequestPatch::default()
        }
    }

    pub(crate) fn capture(patches: Vec<RequestPatch>) -> Mutex<TrafficStore> {
        let mut traffic = TrafficStore::default();
        for (at, patch) in patches.into_iter().enumerate() {
            traffic.upsert(patch, 1_000 + at as u64);
        }
        Mutex::new(traffic)
    }

    fn titles(store: &ClientStore) -> Vec<&str> {
        store
            .sites()
            .iter()
            .map(|site| site.title.as_str())
            .collect()
    }

    #[test]
    fn only_answered_xhr_and_fetch_calls_become_endpoints() {
        let mut unanswered = answered("3", "GET", "https://pending.test/x", "XHR");
        unanswered.status = None;
        let traffic = capture(vec![
            answered("1", "GET", "https://api.test/users/1", "XHR"),
            answered("2", "GET", "https://page.test/index.html", "Document"),
            unanswered,
            answered("4", "POST", "https://api.test/users", "Fetch"),
        ]);
        let mut store = ClientStore::new(None);
        assert!(store.ingest(&traffic, 5_000));
        assert_eq!(titles(&store), ["api.test"]);
        assert_eq!(store.shelf().endpoint_count(), 2);
    }

    #[test]
    fn a_call_is_counted_once_however_often_the_capture_is_read() {
        let traffic = capture(vec![answered(
            "1",
            "GET",
            "https://api.test/users/1",
            "XHR",
        )]);
        let mut store = ClientStore::new(None);
        assert!(store.ingest(&traffic, 5_000));
        assert!(!store.ingest(&traffic, 6_000));
        traffic.lock().unwrap().upsert(
            answered("2", "GET", "https://api.test/users/2", "XHR"),
            7_000,
        );
        assert!(store.ingest(&traffic, 8_000));
        assert_eq!(store.shelf().sites()[0].endpoints[0].calls, 2);
    }

    #[test]
    fn a_call_answered_later_is_taken_in_then() {
        let mut pending = answered("1", "GET", "https://api.test/users/1", "XHR");
        pending.status = None;
        let traffic = capture(vec![pending]);
        let mut store = ClientStore::new(None);
        assert!(!store.ingest(&traffic, 5_000));
        traffic.lock().unwrap().upsert(
            answered("1", "GET", "https://api.test/users/1", "XHR"),
            6_000,
        );
        assert!(store.ingest(&traffic, 7_000));
    }

    #[test]
    fn a_large_response_body_is_not_read_for_keys() {
        let mut big = answered("1", "GET", "https://api.test/big", "XHR");
        big.response_body = Some(format!(r#"{{"k":"{}"}}"#, "x".repeat(MAX_POINTER_BODY)));
        let mut small = answered("2", "GET", "https://api.test/small", "XHR");
        small.response_body = Some(r#"{"k":1}"#.to_owned());
        let mut store = ClientStore::new(None);
        store.ingest(&capture(vec![big, small]), 5_000);
        let pointers: Vec<&[String]> = store.shelf().sites()[0]
            .endpoints
            .iter()
            .map(|endpoint| endpoint.command.response_pointers.as_slice())
            .collect();
        assert_eq!(pointers, [&[][..], &["/k".to_owned()][..]]);
    }

    #[test]
    fn first_listed_site_shows_until_one_is_picked() {
        let traffic = capture(vec![
            answered("1", "GET", "https://b.test/x", "XHR"),
            answered("2", "GET", "https://a.test/y", "XHR"),
        ]);
        let mut store = ClientStore::new(None);
        store.ingest(&traffic, 5_000);
        assert_eq!(store.current_site().unwrap().title, "a.test");
        store.set_page_url("https://b.test/home");
        assert_eq!(store.current_site().unwrap().title, "b.test");
        store.select_site("https://a.test");
        assert_eq!(store.current_site().unwrap().title, "a.test");
    }

    #[test]
    fn picking_an_endpoint_keeps_its_site_and_picking_a_site_drops_the_endpoint() {
        let traffic = capture(vec![
            answered("1", "GET", "https://a.test/y", "XHR"),
            answered("2", "GET", "https://b.test/x", "XHR"),
        ]);
        let mut store = ClientStore::new(None);
        store.ingest(&traffic, 5_000);
        store.select_endpoint("get-y");
        // The page moved on: the picked endpoint's site stays in view.
        store.set_page_url("https://b.test/home");
        assert_eq!(store.selected_endpoint().unwrap().command.path, "/y");
        store.select_site("https://b.test");
        assert!(store.selected_endpoint().is_none());
    }

    #[test]
    fn shelf_comes_back_from_disk_and_new_calls_add_to_it() {
        let dir =
            std::env::temp_dir().join(format!("rever-ui-client-test-{}-store", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let traffic = capture(vec![answered(
            "1",
            "GET",
            "https://api.test/users/1",
            "XHR",
        )]);
        ClientStore::new(Some(ShelfFiles::new(&dir))).ingest(&traffic, 5_000);

        // The next run: the capture is empty and its request ids start over.
        let mut store = ClientStore::new(Some(ShelfFiles::new(&dir)));
        let endpoint = &store.shelf().sites()[0].endpoints[0];
        assert_eq!(
            (
                endpoint.command.path.as_str(),
                endpoint.calls,
                endpoint.example_request_id()
            ),
            ("/users/{id0}", 1, None)
        );
        store.ingest(&traffic, 9_000);
        assert_eq!(store.shelf().sites()[0].endpoints[0].calls, 2);
    }
}
