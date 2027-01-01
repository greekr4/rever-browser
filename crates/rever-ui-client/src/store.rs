//! The shelf as the panel holds it: the sites, which one is picked, and which captured
//! calls were already taken in. The host keeps it in an entity that outlives the views.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use rever_api_export::capture::{captured_call, is_listed_call, stream_messages};
use rever_cli_spec::cli_spec::CapturedCall;
use rever_cli_spec::messages::Messages;
use rever_cli_spec::shelf::{SavedRequest, Shelf, ShelfEndpoint, ShelfRequest, ShelfSite};
use rever_core::call_kind::{CallKind, call_kind};
use rever_core::traffic::{MAX_ENTRIES, StoredRequest, TrafficStore, WsDirection, WsFrame};

use crate::shelf_files::ShelfFiles;

/// The messages of one socket whose fields one read takes in. The rest is counted only.
const MAX_READ_FRAMES: usize = 200;

#[derive(Default)]
pub struct ClientStore {
    shelf: Shelf,
    /// Where the shelf is kept. `None` keeps it in memory only.
    files: Option<ShelfFiles>,
    /// The base URLs of the sites that changed since their file was written.
    waiting: BTreeSet<String>,
    /// One of them changed since the last try to write them.
    waits: bool,
    /// The API calls of the capture that were taken in, by request id.
    seen: HashSet<String>,
    /// What was read of the messages of each socket and stream of the capture that has a
    /// status, by request id.
    messages: HashMap<String, Messages>,
    /// Socket messages from before this time were read.
    frames_until: u64,
    /// The page in front: its sites are listed first.
    page_url: String,
    /// Base URL of the site the user picked.
    site: Option<String>,
    /// Command name of the endpoint the user picked in that site.
    endpoint: Option<String>,
    /// Id of the saved request the user picked in that site. An endpoint and a saved
    /// request are never picked together.
    saved: Option<String>,
    /// The widths the user dragged the site column and the endpoint column to.
    columns: Option<(f32, f32)>,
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

    /// The widths of the site column and the endpoint column, once the user dragged a
    /// border. Kept here so a theme or language change does not reset them.
    pub fn columns(&self) -> Option<(f32, f32)> {
        self.columns
    }

    pub fn set_columns(&mut self, sites: f32, endpoints: f32) {
        self.columns = Some((sites, endpoints));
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

    /// The names of what the file of the site in view holds and this version cannot read.
    pub fn unread(&self) -> Vec<String> {
        self.files
            .as_ref()
            .zip(self.current_site())
            .map(|(files, site)| files.unread(&site.base_url))
            .unwrap_or_default()
    }

    pub fn select_site(&mut self, base_url: &str) {
        if self.site.as_deref() != Some(base_url) {
            self.site = Some(base_url.to_owned());
            self.endpoint = None;
            self.saved = None;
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
        self.saved = None;
    }

    /// The picked saved request, while the site in view still has it.
    pub fn selected_saved(&self) -> Option<&SavedRequest> {
        let id = self.saved.as_deref()?;
        self.current_site()?
            .saved
            .iter()
            .find(|saved| saved.id == id)
    }

    /// Picks a saved request of the site in view by its id.
    pub fn select_saved(&mut self, id: &str) {
        self.site = self.current_site().map(|site| site.base_url.clone());
        self.saved = Some(id.to_owned());
        self.endpoint = None;
    }

    /// Whether the calls of a site are not written yet. The owner of the store calls
    /// [`write_waiting`](Self::write_waiting) then: soon, and when the app ends.
    pub fn waits(&self) -> bool {
        self.waits
    }

    /// Writes the sites that wait. One that cannot be written is tried again with the next.
    pub fn write_waiting(&mut self) {
        self.waits = false;
        for base_url in self.waiting.clone() {
            if let Err(error) = self.write(&base_url) {
                eprintln!("rever: the shelf of {base_url} was not saved: {error}");
            }
        }
    }

    /// Writes the site's file, or deletes it when the shelf no longer has the site.
    fn write(&mut self, base_url: &str) -> Result<(), String> {
        let Some(files) = &self.files else {
            return Ok(());
        };
        match self.shelf.site(base_url) {
            Some(site) => files.save(site),
            None => files.remove(base_url),
        }
        .map_err(|error| error.to_string())?;
        self.waiting.remove(base_url);
        Ok(())
    }

    /// Writes the sites `changed`, also behind one that cannot be written: that one waits for
    /// the next [`write_waiting`](Self::write_waiting). Answers the first error.
    fn write_changed(&mut self, changed: Vec<String>) -> Result<(), String> {
        let mut written = Ok(());
        for base_url in changed {
            if let Err(error) = self.write(&base_url) {
                self.waiting.insert(base_url);
                written = written.and(Err(error));
            }
        }
        written
    }

    /// Keeps `request` with its header and body values in the site of its URL and
    /// brings that site into view. This is the one place values reach the disk, and
    /// only on the user's Save. `Err` says why it was not saved: the list then does
    /// not show it either.
    pub fn save_request(&mut self, request: ShelfRequest, now: u64) -> Result<String, String> {
        let endpoint = self
            .selected_endpoint()
            .map(|endpoint| endpoint.command.name.clone())
            .or_else(|| self.selected_saved()?.endpoint.clone());
        let (base_url, id) = self.shelf.save_request(request, endpoint.as_deref(), now)?;
        if let Err(error) = self.write(&base_url) {
            // Memory and disk agree: what was not written is not listed as saved.
            self.shelf.remove_saved(&base_url, &id);
            return Err(error);
        }
        if self.current_site().map(|site| site.base_url.as_str()) != Some(&base_url) {
            self.select_site(&base_url);
        }
        Ok(id)
    }

    /// Write the ids of the endpoints that `fold` knows as such, by the site, the method and the
    /// path: two calls with another code each are one endpoint.
    pub fn fold_by(
        &mut self,
        fold: impl Fn(&str, &str, &str) -> Option<String>,
    ) -> Result<(), String> {
        let changed = self.shelf.fold_by(fold);
        self.write_changed(changed)
    }

    /// Take out the endpoints that are `gone`: a scan put them there, and they are files of the site.
    pub fn forget(
        &mut self,
        gone: impl Fn(&str, &rever_cli_spec::shelf::ShelfEndpoint) -> bool,
    ) -> Result<(), String> {
        let changed = self.shelf.forget(gone);
        self.write_changed(changed)
    }

    /// Deletes a saved request, from the file too.
    pub fn remove_saved(&mut self, base_url: &str, id: &str) -> Result<(), String> {
        if !self.shelf.remove_saved(base_url, id) {
            return Ok(());
        }
        self.write_changed(vec![base_url.to_owned()])
    }

    /// The API calls of the capture this store has not handed out before.
    fn new_calls(&mut self, rows: &[Arc<StoredRequest>]) -> Vec<CapturedCall> {
        // Live snapshots are newest first. The compiler reads capture order.
        let listed: Vec<&StoredRequest> = rows
            .iter()
            .map(Arc::as_ref)
            .rev()
            .filter(|row| is_listed_call(row))
            .collect();
        let calls = listed
            .iter()
            .filter(|row| !self.seen.contains(&row.request_id))
            .map(|row| captured_call(row))
            .collect();
        // Rebuilt from what the capture holds now, so it never outgrows the capture.
        self.seen = listed.iter().map(|row| row.request_id.clone()).collect();
        calls
    }

    /// The sockets and streams of the capture with news, oldest first: their first status,
    /// the end of a stream, or messages (`frames`, by request id) since the last read.
    fn new_messages<'a>(
        &mut self,
        rows: &'a [Arc<StoredRequest>],
        mut frames: HashMap<&str, Vec<Arc<WsFrame>>>,
    ) -> Vec<(&'a StoredRequest, Messages)> {
        let mut known = std::mem::take(&mut self.messages);
        let mut news = Vec::new();
        for row in rows.iter().rev() {
            let kind = call_kind(row);
            if row.status.is_none() || !kind.is_some_and(CallKind::is_open_ended) {
                continue;
            }
            let read = known.remove(&row.request_id);
            let frames = frames.remove(row.request_id.as_str()).unwrap_or_default();
            let fresh = read.is_none() || !frames.is_empty();
            let mut messages = read.unwrap_or_else(|| stream_messages(row).unwrap_or_default());
            for (at, frame) in frames.iter().enumerate() {
                let sent = frame.direction == WsDirection::Sent;
                *(if sent {
                    &mut messages.sent
                } else {
                    &mut messages.received
                }) += 1;
                if at < MAX_READ_FRAMES && frame.opcode == 1 {
                    messages.read(sent, &frame.payload_data);
                }
            }
            if fresh {
                news.push((row.as_ref(), messages.clone()));
            }
            // Rebuilt like `seen`: a connection that left the capture is forgotten.
            self.messages.insert(row.request_id.clone(), messages);
        }
        news
    }

    /// Takes the capture's new API calls and messages in. The sites that changed wait for
    /// [`write_waiting`](Self::write_waiting): a page can call its API many times a second,
    /// and each write is the whole file of its site. A call counts once it has an answer, a
    /// socket and a stream once it was sent. True when the shelf changed.
    pub fn ingest(&mut self, traffic: &Mutex<TrafficStore>, now: u64) -> bool {
        let (snapshot, frames) = {
            let Ok(traffic) = traffic.lock() else {
                return false;
            };
            let snapshot = traffic.newest(MAX_ENTRIES);
            let frames: Vec<(usize, Vec<Arc<WsFrame>>)> = snapshot
                .iter()
                .enumerate()
                .filter(|(_, row)| row.resource_type == "WebSocket")
                .map(|(at, row)| {
                    let since = traffic.ws_frames(&row.request_id, Some(self.frames_until));
                    // One of this very millisecond may still be followed by another.
                    let read = since.into_iter().filter(|frame| frame.timestamp < now);
                    (at, read.cloned().collect())
                })
                .collect();
            (snapshot, frames)
        };
        let frames = frames
            .into_iter()
            .map(|(at, frames)| (snapshot[at].request_id.as_str(), frames))
            .collect();
        self.frames_until = now;
        let calls = self.new_calls(&snapshot);
        let news = self.new_messages(&snapshot, frames);
        if calls.is_empty() && news.is_empty() {
            return false;
        }
        let mut change = self.shelf.ingest(&calls, now);
        for (row, messages) in news {
            // The answer to a call that never went out is not one of the site.
            let status = row.status.filter(|_| !row.held_by_fence());
            let site = self
                .shelf
                .note_messages(&row.method, &row.url, status, messages);
            if let Some(site) = site.filter(|site| !change.changed.iter().any(|url| url == site)) {
                change.changed.push(site.to_owned());
            }
        }
        let changed = !change.changed.is_empty() || !change.removed.is_empty();
        if self.files.is_some() {
            self.waits |= changed;
            self.waiting.extend(change.changed);
            self.waiting.extend(change.removed);
        }
        changed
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
    fn a_page_and_an_unanswered_call_become_no_endpoints() {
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
    fn forms_files_streams_and_sockets_are_listed_once_under_their_site() {
        let mut stream = answered("3", "GET", "https://a.test/news", "XHR");
        stream.status = None;
        stream.request_headers =
            Some([("Accept".to_owned(), "text/event-stream".to_owned())].into());
        let mut again = answered("5", "GET", "wss://a.test/live?s=2", "WebSocket");
        again.status = None;
        let mut file = answered("2", "GET", "https://a.test/list.csv", "Document");
        file.mime_type = Some("text/csv".to_owned());
        let mut form = answered("1", "POST", "https://a.test/desk", "Document");
        form.mime_type = Some("text/html".to_owned());
        let traffic = capture(vec![
            form,
            file,
            stream,
            answered("4", "GET", "wss://a.test/live?s=1", "WebSocket"),
            again,
        ]);
        let mut store = ClientStore::new(None);
        assert!(store.ingest(&traffic, 5_000));
        assert_eq!(titles(&store), ["a.test"]);
        let mut listed: Vec<String> = store.shelf().sites()[0]
            .endpoints
            .iter()
            .map(|endpoint| {
                let command = &endpoint.command;
                format!("{} {} {}", command.method, command.path, command.kind)
            })
            .collect();
        listed.sort();
        assert_eq!(
            listed,
            [
                "GET /list.csv download",
                "GET /live WebSocket",
                "GET /news event stream",
                "POST /desk form post",
            ]
        );
    }

    #[test]
    fn a_socket_keeps_the_fields_and_counts_of_its_messages() {
        let traffic = capture(vec![answered("1", "GET", "wss://a.test/live", "WebSocket")]);
        let frame = |direction, text: &str, timestamp| WsFrame {
            direction,
            opcode: 1,
            payload_data: text.to_owned(),
            timestamp,
            mask: None,
        };
        let say = |frame| traffic.lock().unwrap().append_ws_frame("1", frame);
        say(frame(WsDirection::Sent, r#"{"join":"x"}"#, 2_000));
        let mut store = ClientStore::new(None);
        assert!(store.ingest(&traffic, 5_000));
        say(frame(WsDirection::Received, r#"{"level":3}"#, 5_000));
        say(frame(WsDirection::Received, r#"{"level":4}"#, 5_001));
        assert!(store.ingest(&traffic, 6_000));
        // Nothing new: neither read nor written again.
        assert!(!store.ingest(&traffic, 7_000));
        let messages = |store: &ClientStore| {
            store.shelf().sites()[0].endpoints[0]
                .command
                .messages
                .clone()
                .expect("a socket's messages are known")
        };
        let read = messages(&store);
        assert_eq!((read.sent, read.received), (1, 2));
        assert!(
            read.sent_fields.contains_key("join") && read.received_fields.contains_key("level")
        );
    }

    #[test]
    fn messages_go_to_the_socket_of_their_own_address() {
        let socket = |id: &str, room: &str| {
            answered(
                id,
                "GET",
                &format!("wss://a.test/rooms/{room}"),
                "WebSocket",
            )
        };
        let traffic = capture(vec![
            socket("1", "12"),
            socket("2", "13"),
            socket("3", "lobby"),
        ]);
        traffic.lock().unwrap().append_ws_frame(
            "3",
            WsFrame {
                direction: WsDirection::Received,
                opcode: 1,
                payload_data: r#"{"level":3}"#.to_owned(),
                timestamp: 2_000,
                mask: None,
            },
        );
        let mut store = ClientStore::new(None);
        assert!(store.ingest(&traffic, 5_000));
        let received = |path: &str| {
            let mut endpoints = store.shelf().sites()[0].endpoints.iter();
            let endpoint = endpoints.find(|e| e.command.path == path).expect(path);
            endpoint.command.messages.as_ref().map_or(0, |m| m.received)
        };
        assert_eq!((received("/rooms/lobby"), received("/rooms/{id0}")), (1, 0));
    }

    #[test]
    fn a_stream_keeps_its_newest_status_and_its_own_method() {
        let stream = |id: &str, method: &str, status: u16, body: &str| {
            let mut row = answered(id, method, "https://a.test/feed", "XHR");
            row.mime_type = Some("text/event-stream".to_owned());
            row.response_body = Some(body.to_owned());
            row.status = Some(status);
            row
        };
        let traffic = capture(vec![
            stream("1", "POST", 201, "data: {}\n\n"),
            stream("2", "GET", 401, ""),
            stream("3", "GET", 200, "data: {}\n\ndata: {}\n\n"),
        ]);
        let mut store = ClientStore::new(None);
        assert!(store.ingest(&traffic, 5_000));
        let mut seen: Vec<_> = store.shelf().sites()[0]
            .endpoints
            .iter()
            .map(|e| {
                let received = e.command.messages.as_ref().map(|m| m.received);
                (e.command.method.as_str(), e.last_status, received)
            })
            .collect();
        seen.sort();
        assert_eq!(seen, [("GET", 200, Some(2)), ("POST", 201, Some(1))]);
        // The fence held the next one: its 204 is not one of the site.
        let held = stream("servo-4", "POST", 204, "");
        traffic.lock().unwrap().upsert(held, 6_000);
        store.ingest(&traffic, 7_000);
        let endpoints = &store.shelf().sites()[0].endpoints;
        let mut last: Vec<_> = endpoints.iter().map(|e| e.last_status).collect();
        last.sort();
        assert_eq!(last, [200, 201]);
        // An intercept rule of the user answered these, and the user wrote their status.
        let mut by_rule = answered("servo-6", "GET", "https://a.test/orders", "XHR");
        by_rule.status = Some(418);
        let rows = [stream("servo-5", "POST", 200, ""), by_rule];
        for row in rows {
            traffic.lock().unwrap().upsert(row, 8_000);
        }
        store.ingest(&traffic, 9_000);
        let endpoints = &store.shelf().sites()[0].endpoints;
        let mut last: Vec<_> = endpoints.iter().map(|e| e.last_status).collect();
        last.sort();
        assert_eq!(last, [200, 200, 418]);
    }

    #[test]
    fn an_address_that_a_script_asks_and_a_socket_opens_can_still_be_called() {
        let asked = || answered("1", "GET", "https://a.test/live?transport=polling", "XHR");
        let opened = || {
            answered(
                "2",
                "GET",
                "wss://a.test/live?transport=websocket",
                "WebSocket",
            )
        };
        for reads in [
            vec![vec![asked(), opened()]],
            vec![vec![asked()], vec![opened()]],
            vec![vec![opened()], vec![asked()]],
        ] {
            let mut store = ClientStore::new(None);
            for (at, patches) in reads.into_iter().enumerate() {
                assert!(store.ingest(&capture(patches), 5_000 + at as u64));
            }
            let site = &store.shelf().sites()[0];
            assert_eq!(site.endpoints.len(), 1);
            let command = &site.endpoints[0].command;
            assert_eq!(
                (command.kind, command.answers()),
                (CallKind::WebSocket, true)
            );
        }
    }

    #[test]
    fn an_open_stream_gets_its_status_and_messages_when_it_ends() {
        let mut open = answered("1", "GET", "https://a.test/news", "XHR");
        open.status = None;
        open.request_headers = Some([("Accept".to_owned(), "text/event-stream".to_owned())].into());
        let traffic = capture(vec![open]);
        let mut store = ClientStore::new(None);
        assert!(store.ingest(&traffic, 5_000));
        assert!(!store.ingest(&traffic, 5_500));
        assert!(
            store.shelf().sites()[0].endpoints[0]
                .command
                .messages
                .is_none()
        );

        let mut ended = answered("1", "GET", "https://a.test/news", "XHR");
        ended.mime_type = Some("text/event-stream".to_owned());
        ended.response_body = Some("data: {\"level\":3}\n\n".to_owned());
        traffic.lock().unwrap().upsert(ended, 6_000);
        assert!(store.ingest(&traffic, 7_000));
        let endpoint = &store.shelf().sites()[0].endpoints[0];
        let messages = endpoint.command.messages.as_ref().unwrap();
        assert_eq!((endpoint.last_status, endpoint.calls), (200, 1));
        assert_eq!(messages.received, 1);
        assert!(messages.received_fields.contains_key("level"));
    }

    #[test]
    fn a_large_response_body_is_not_read_for_keys() {
        let mut big = answered("1", "GET", "https://api.test/big", "XHR");
        big.response_body = Some(format!(
            r#"{{"k":"{}"}}"#,
            "x".repeat(rever_api_export::capture::MAX_POINTER_BODY)
        ));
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

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rever-ui-client-test-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn request(url: &str) -> ShelfRequest {
        ShelfRequest {
            url: url.to_owned(),
            method: "GET".to_owned(),
            headers: [("Authorization".to_owned(), "Bearer t0ken".to_owned())]
                .into_iter()
                .collect(),
            body: None,
            body_base64: false,
        }
    }

    #[test]
    fn saved_request_is_on_disk_with_its_values_and_comes_back() {
        let dir = temp_dir("saved");
        let traffic = capture(vec![answered(
            "1",
            "GET",
            "https://api.test/users/1",
            "XHR",
        )]);
        let mut store = ClientStore::new(Some(ShelfFiles::new(&dir)));
        store.ingest(&traffic, 5_000);
        store.write_waiting();
        // Before a save the file holds the structure only.
        let file = dir.join("https_api.test.json");
        assert!(!std::fs::read_to_string(&file).unwrap().contains("t0ken"));

        store.select_endpoint("get-users-id0");
        let id = store
            .save_request(request("https://api.test/users/9"), 6_000)
            .unwrap();
        assert!(std::fs::read_to_string(&file).unwrap().contains("t0ken"));

        let reloaded = ClientStore::new(Some(ShelfFiles::new(&dir)));
        let saved = &reloaded.shelf().sites()[0].saved[0];
        assert_eq!(
            (
                saved.id.as_str(),
                saved.name.as_str(),
                saved.endpoint.as_deref(),
                saved
                    .request
                    .headers
                    .get("Authorization")
                    .map(String::as_str),
            ),
            (
                id.as_str(),
                "GET /users/9",
                Some("get-users-id0"),
                Some("Bearer t0ken"),
            )
        );
    }

    #[test]
    fn saving_for_another_origin_brings_that_site_into_view() {
        let traffic = capture(vec![answered(
            "1",
            "GET",
            "https://api.test/users/1",
            "XHR",
        )]);
        let mut store = ClientStore::new(None);
        store.ingest(&traffic, 5_000);
        store
            .save_request(request("https://other.test/x"), 6_000)
            .unwrap();
        assert_eq!(store.current_site().unwrap().title, "other.test");
    }

    #[test]
    fn request_that_could_not_be_written_is_not_listed_as_saved() {
        let dir = temp_dir("save-fails");
        std::fs::create_dir_all(&dir).unwrap();
        // A newer app wrote the site's file, so the store refuses to write over it.
        std::fs::write(dir.join("https_api.test.json"), r#"{"version":99}"#).unwrap();
        let mut store = ClientStore::new(Some(ShelfFiles::new(&dir)));
        assert!(
            store
                .save_request(request("https://api.test/x"), 6_000)
                .is_err()
        );
        assert!(store.shelf().sites().is_empty());
        assert!(store.save_request(request("not a url"), 6_000).is_err());
    }

    #[test]
    fn removed_saved_request_leaves_the_file_and_an_emptied_site_loses_its_file() {
        let dir = temp_dir("remove-saved");
        let mut store = ClientStore::new(Some(ShelfFiles::new(&dir)));
        let id = store
            .save_request(request("https://bare.test/x"), 6_000)
            .unwrap();
        let file = dir.join("https_bare.test.json");
        assert!(file.exists());
        store.select_saved(&id);
        assert!(store.selected_saved().is_some());
        store.remove_saved("https://bare.test", &id).unwrap();
        assert!(!file.exists());
        assert!(store.selected_saved().is_none());
    }

    #[test]
    fn a_removed_request_that_is_still_on_the_disk_goes_with_the_next_write() {
        let dir = temp_dir("removed-later");
        let mut store = ClientStore::new(Some(ShelfFiles::new(&dir)));
        let ids = ["https://a.test/gone", "https://a.test/stay"]
            .map(|url| store.save_request(request(url), 6_000).unwrap());
        // Nothing can be written for a while.
        std::fs::rename(&dir, dir.with_extension("away")).unwrap();
        std::fs::write(&dir, "").unwrap();
        assert!(store.remove_saved("https://a.test", &ids[0]).is_err());
        std::fs::remove_file(&dir).unwrap();
        std::fs::rename(dir.with_extension("away"), &dir).unwrap();

        store.write_waiting();
        let sites = ShelfFiles::new(&dir).load();
        let left: Vec<&str> = sites[0]
            .saved
            .iter()
            .map(|saved| saved.id.as_str())
            .collect();
        assert_eq!(left, [ids[1].as_str()]);
    }

    #[test]
    fn picking_a_saved_request_drops_the_picked_endpoint_and_the_other_way_round() {
        let traffic = capture(vec![answered(
            "1",
            "GET",
            "https://api.test/users/1",
            "XHR",
        )]);
        let mut store = ClientStore::new(None);
        store.ingest(&traffic, 5_000);
        store.select_endpoint("get-users-id0");
        let id = store
            .save_request(request("https://api.test/users/9"), 6_000)
            .unwrap();
        store.select_saved(&id);
        assert!(store.selected_endpoint().is_none());
        store.select_endpoint("get-users-id0");
        assert!(store.selected_saved().is_none());
    }

    /// A page that asks its API every second.
    #[test]
    fn the_calls_of_a_page_that_polls_wait_for_one_write() {
        let dir = temp_dir("polls");
        let file = dir.join("https_api.test.json");
        let traffic = capture(Vec::new());
        let mut store = ClientStore::new(Some(ShelfFiles::new(&dir)));
        let poll = |store: &mut ClientStore, id: usize| {
            let id = id.to_string();
            let call = answered(&id, "GET", "https://api.test/news", "XHR");
            traffic.lock().unwrap().upsert(call, 1_000);
            assert!(store.ingest(&traffic, 5_000));
        };
        let calls_on_disk = || {
            let sites = ShelfFiles::new(&dir).load();
            sites.first().map(|site| site.endpoints[0].calls)
        };
        assert!(!store.waits());
        for id in 0..100 {
            poll(&mut store, id);
        }
        assert!(store.waits() && !file.exists());
        store.write_waiting();
        assert!(!store.waits());
        assert_eq!(calls_on_disk(), Some(100));

        // What the user saves is written at once, with the calls that wait.
        poll(&mut store, 100);
        store
            .save_request(request("https://api.test/x"), 6_000)
            .unwrap();
        assert_eq!(calls_on_disk(), Some(101));
        assert!(store.waiting.is_empty());

        // What cannot be written now is written the next time.
        poll(&mut store, 101);
        std::fs::rename(&dir, dir.with_extension("away")).unwrap();
        std::fs::write(&dir, "").unwrap();
        store.write_waiting();
        std::fs::remove_file(&dir).unwrap();
        std::fs::rename(dir.with_extension("away"), &dir).unwrap();
        assert_eq!(calls_on_disk(), Some(101));
        store.write_waiting();
        assert_eq!(calls_on_disk(), Some(102));

        // A site that is gone when its turn comes loses its file.
        let mut store = ClientStore::new(Some(ShelfFiles::new(&dir)));
        store.waiting.insert("https://api.test".to_owned());
        store.shelf = Shelf::default();
        store.write_waiting();
        assert!(!file.exists());
    }

    #[test]
    fn what_was_forgotten_or_folded_and_not_written_waits_for_the_next_write() {
        let dir = temp_dir("folds");
        let urls = [
            "https://a.test/gone",
            "https://a.test/stay",
            "https://b.test/gone",
            "https://b.test/shop/blue",
            "https://c.test/shop/blue",
        ];
        let calls = urls.iter().enumerate();
        let calls = calls.map(|(at, url)| answered(&at.to_string(), "GET", url, "XHR"));
        let mut store = ClientStore::new(Some(ShelfFiles::new(&dir)));
        store.ingest(&capture(calls.collect()), 5_000);
        store.write_waiting();
        // Nothing can be written for a while. Each of both has a site of its own.
        std::fs::rename(&dir, dir.with_extension("away")).unwrap();
        std::fs::write(&dir, "").unwrap();
        let forgotten = store.forget(|_, endpoint| endpoint.command.path == "/gone");
        let item = |path: &str| (path == "/shop/blue").then(|| "/shop/:id".to_owned());
        let folded = store.fold_by(|_, _, path| item(path));
        assert!(forgotten.is_err() && folded.is_err());
        std::fs::remove_file(&dir).unwrap();
        std::fs::rename(dir.with_extension("away"), &dir).unwrap();

        store.write_waiting();
        let sites = ShelfFiles::new(&dir).load();
        let endpoints = sites.iter().flat_map(|site| &site.endpoints);
        let mut paths: Vec<&str> = endpoints.map(|e| e.command.path.as_str()).collect();
        paths.sort_unstable();
        assert_eq!(paths, ["/shop/{id0}", "/shop/{id0}", "/stay"]);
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
        let mut store = ClientStore::new(Some(ShelfFiles::new(&dir)));
        store.ingest(&traffic, 5_000);
        store.write_waiting();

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
