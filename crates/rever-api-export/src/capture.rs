//! A saved capture as the Client shelf reads it. The site file the Client tab keeps, or
//! a HAR file from any browser, becomes the one site an export is made of. A HAR goes
//! through the reader and the compiler of the shelf, so the export agrees with what the
//! tab shows for the same calls.

use std::path::{Path, PathBuf};

use rever_cli_spec::calls::body_to_compile;
pub use rever_cli_spec::calls::{is_api_call, is_listed_call};
use rever_cli_spec::cli_spec::CapturedCall;
use rever_cli_spec::messages::Messages;
use rever_cli_spec::shelf::{SHELF_VERSION, Shelf, ShelfSite};
use rever_core::call_kind::{call_kind, http_address};
use rever_core::har_import::{MAX_HAR_BYTES, har_text, har_to_entries};
use rever_core::kept_list::KeptList;
use rever_core::traffic::{RELEASED_BODY, StoredRequest};
use serde_json::Value;

use crate::bundle::LoadError;

/// A response body longer than this is not read for its top-level keys.
// shortcut: the keys of a larger body are not listed, so a refresh never parses megabytes
// on the window's thread. Read them off that thread if they are wanted.
pub const MAX_POINTER_BODY: usize = 256 * 1024;

/// A saved capture: the file it was read from, the sites the Client shelf made of its
/// API calls, and those calls. A site file holds its one site and none of the calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capture {
    path: PathBuf,
    sites: Vec<ShelfSite>,
    calls: Vec<CapturedCall>,
    /// The URLs of answered API calls whose body Rever released under memory pressure:
    /// their answers are missing from what was compiled.
    released: Vec<String>,
}

impl Capture {
    /// The capture in the file at `path`: a site file the Client tab saved, or a HAR
    /// file. A call counts once it is [listed](is_listed_call).
    pub fn load(path: &Path) -> Result<Self, LoadError> {
        let failed = |message: String| LoadError {
            path: path.to_owned(),
            message,
        };
        let text = read_text(path)?;
        let value: Value = serde_json::from_str(&text)
            .map_err(|error| failed(format!("neither a site file nor a HAR file: {error}")))?;
        if let Ok(imported) = har_to_entries(&value, "export") {
            let calls: Vec<CapturedCall> = imported
                .entries
                .iter()
                .filter(|row| is_listed_call(row))
                .map(captured_call)
                .collect();
            let released = imported
                .entries
                .iter()
                .filter(|row| released(row))
                .map(|row| row.url.clone())
                .collect();
            let now = imported
                .entries
                .iter()
                .map(|row| row.started_at)
                .max()
                .unwrap_or(0);
            // An export holds every endpoint of the file, past what the app's shelf keeps.
            let mut shelf = Shelf::uncapped();
            shelf.ingest(&calls, now);
            for row in &imported.entries {
                if let Some(messages) = stream_messages(row) {
                    shelf.note_messages(&row.method, &row.url, row.status, messages);
                }
            }
            return Ok(Self {
                path: path.to_owned(),
                sites: shelf.sites().to_vec(),
                calls,
                released,
            });
        }
        let site = serde_json::from_value::<ShelfSite>(value)
            .map_err(|error| failed(format!("neither a site file nor a HAR file: {error}")))?;
        Ok(Self {
            path: path.to_owned(),
            sites: vec![versioned(site, path)?],
            calls: Vec::new(),
            released: Vec::new(),
        })
    }

    /// How many answered calls to `base_url` lost their body to memory pressure.
    pub fn released_bodies(&self, base_url: &str) -> usize {
        self.released
            .iter()
            .filter(|url| on_site(url, base_url))
            .count()
    }

    /// The sites of the capture beside the one at `base_url`, each with how many endpoints
    /// it has, the most first.
    pub fn others(&self, base_url: &str) -> Vec<(&str, usize)> {
        let mut others: Vec<(&str, usize)> = self
            .sites
            .iter()
            .filter(|site| site.base_url != base_url && !site.endpoints.is_empty())
            .map(|site| (site.base_url.as_str(), site.endpoints.len()))
            .collect();
        others.sort_by_key(|(_, endpoints)| std::cmp::Reverse(*endpoints));
        others
    }

    /// The site of `origin` or, when `origin` is `None`, the first one with the most
    /// endpoints, and the calls of the capture. `Err` names the path when the
    /// capture has no such site.
    pub fn site(&self, origin: Option<&str>) -> Result<(&ShelfSite, &[CapturedCall]), LoadError> {
        let site = match origin {
            Some(origin) => self.sites.iter().find(|site| site.base_url == origin),
            None => self
                .sites
                .iter()
                .rev()
                .max_by_key(|site| site.endpoints.len())
                .filter(|site| !site.endpoints.is_empty()),
        };
        let Some(site) = site else {
            let held: Vec<&str> = self
                .sites
                .iter()
                .map(|site| site.base_url.as_str())
                .collect();
            let message = match (origin, held.is_empty()) {
                (Some(origin), false) => {
                    format!("it holds no site of {origin}. It holds {}.", held.join(" "))
                }
                (Some(_), true) => "it holds no site.".to_owned(),
                (None, _) => "it holds no site: no call of it was answered".to_owned(),
            };
            return Err(LoadError {
                path: self.path.clone(),
                message,
            });
        };
        Ok((site, &self.calls))
    }
}

/// The text of the file at `path` as the app's HAR import reads it: one past
/// [`MAX_HAR_BYTES`] is refused before it is read, and a stray byte or a lone
/// surrogate escape does not refuse it.
fn read_text(path: &Path) -> Result<String, LoadError> {
    let failed = |message: String| LoadError {
        path: path.to_owned(),
        message,
    };
    let size = std::fs::metadata(path)
        .map_err(|error| failed(format!("cannot read it: {error}")))?
        .len();
    if size > MAX_HAR_BYTES {
        return Err(failed(format!(
            "it is {size} bytes, over the {MAX_HAR_BYTES}-byte limit"
        )));
    }
    let bytes = std::fs::read(path).map_err(|error| failed(format!("cannot read it: {error}")))?;
    Ok(har_text(bytes))
}

/// [`read_site`] for the Client tab itself, which writes the file again. An endpoint or a
/// saved request that this version cannot read does not cost the others: it is left out, and
/// the two lists, of the endpoints and of the saved requests, put it back at the save.
pub fn read_site_keeping(path: &Path) -> Result<(ShelfSite, [KeptList; 2]), LoadError> {
    let failed = |error: serde_json::Error| LoadError {
        path: path.to_owned(),
        message: format!("not a site file: {error}"),
    };
    let mut file: Value = serde_json::from_str(&read_text(path)?).map_err(failed)?;
    // What is no list in their place makes it no site file, as in `read_site`.
    let mut take = |key: &str| match file.get_mut(key) {
        Some(Value::Array(list)) => std::mem::take(list),
        _ => Vec::new(),
    };
    let (endpoints, kept_endpoints) = KeptList::read(take("endpoints"));
    let (saved, kept_saved) = KeptList::read(take("saved"));
    let mut site: ShelfSite = serde_json::from_value(file).map_err(failed)?;
    site.endpoints = endpoints;
    site.saved = saved;
    Ok((versioned(site, path)?, [kept_endpoints, kept_saved]))
}

/// The site file the Client tab keeps at `path`. A file a newer version of the app
/// wrote is refused, so nothing of it is lost by reading it as an older one.
pub fn read_site(path: &Path) -> Result<ShelfSite, LoadError> {
    let text = read_text(path)?;
    let site = serde_json::from_str(&text).map_err(|error| LoadError {
        path: path.to_owned(),
        message: format!("not a site file: {error}"),
    })?;
    versioned(site, path)
}

/// `site`, [tidied](ShelfSite::tidy), when this rever reads its version.
fn versioned(mut site: ShelfSite, path: &Path) -> Result<ShelfSite, LoadError> {
    if site.version > SHELF_VERSION {
        return Err(LoadError {
            path: path.to_owned(),
            message: "written by a newer version of the app".to_owned(),
        });
    }
    site.tidy();
    Ok(site)
}

/// The messages of an event stream that ended. The capture has its text only then.
pub fn stream_messages(row: &StoredRequest) -> Option<Messages> {
    let streams = row.mime_type.as_deref().is_some_and(|mime| {
        let mime = mime.split(';').next().unwrap_or_default();
        mime.trim().eq_ignore_ascii_case("text/event-stream")
    });
    let body = row.response_body.as_deref()?;
    (streams && row.response_body_base64 != Some(true)).then(|| Messages::of_event_stream(body))
}

/// Whether `url` is an address of the site at `base_url`.
fn on_site(url: &str, base_url: &str) -> bool {
    url.strip_prefix(base_url)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '?', '#']))
}

/// How many answered API calls to `base_url` in `rows` lost their body to memory
/// pressure ([`RELEASED_BODY`]): an export compiled from them misses their answers.
pub fn released_count<'a>(
    rows: impl IntoIterator<Item = &'a StoredRequest>,
    base_url: &str,
) -> usize {
    rows.into_iter()
        .filter(|row| released(row) && on_site(&row.url, base_url))
        .count()
}

/// An answered API call whose body Rever released under memory pressure.
fn released(row: &StoredRequest) -> bool {
    is_api_call(row)
        && row.status.is_some()
        && row.response_body_error.as_deref() == Some(RELEASED_BODY)
}

/// What the compiler reads of a captured request.
pub fn captured_call(row: &StoredRequest) -> CapturedCall {
    let headers = row.request_headers.as_ref();
    CapturedCall {
        request_id: row.request_id.clone(),
        method: row.method.clone(),
        url: http_address(&row.url).into_owned(),
        kind: call_kind(row).unwrap_or_default(),
        resource_type: Some(row.resource_type.clone()),
        status: row.status,
        held: row.held_by_fence(),
        mime_type: row.mime_type.clone(),
        request_headers: headers.map(|headers| headers.clone().into_iter().collect()),
        request_post_data: body_to_compile(row),
        response_body: match (row.response_body_base64, &row.response_body) {
            (Some(true), _) => None,
            (_, Some(body)) if body.len() <= MAX_POINTER_BODY => Some(body.clone()),
            _ => None,
        },
    }
}

#[cfg(test)]
mod tests {
    use rever_core::call_kind::CallKind;

    use super::*;
    use crate::bundle::ApiBundle;
    use crate::test_support::{Scratch, har as har_text, har_entry, site_file};

    #[test]
    fn released_count_counts_answered_api_calls_of_the_site_that_lost_their_body() {
        let row = |url: &str, kind: &str, error: Option<&str>| StoredRequest {
            url: url.to_owned(),
            resource_type: kind.to_owned(),
            status: Some(200),
            response_body_error: error.map(str::to_owned),
            ..StoredRequest::default()
        };
        let rows = [
            row("https://a.test/api/1", "XHR", Some(RELEASED_BODY)),
            row("https://a.test/api/2?x=1", "Fetch", Some(RELEASED_BODY)),
            row("https://a.test/api/3", "XHR", None),
            row("https://a.test/app.js", "Script", Some(RELEASED_BODY)),
            row("https://a.testing/api/4", "XHR", Some(RELEASED_BODY)),
        ];
        assert_eq!(released_count(&rows, "https://a.test"), 2);
    }

    /// The sites of `capture` by base URL.
    fn origins(capture: &Capture) -> Vec<&str> {
        capture
            .sites
            .iter()
            .map(|site| site.base_url.as_str())
            .collect()
    }

    /// One entry of a HAR file that accepts JSON.
    fn entry(kind: Option<&str>, method: &str, url: &str, status: u16) -> Value {
        har_entry(kind, method, url, status, &[("Accept", "application/json")])
    }

    /// `entry` with the response text `body`.
    fn with_body(mut entry: Value, body: &str) -> Value {
        entry["response"]["content"]["text"] = Value::from(body);
        entry
    }

    /// A HAR file of `entries` at `dir/capture.har`.
    fn har(dir: &Path, entries: &[Value]) -> PathBuf {
        let path = dir.join("capture.har");
        std::fs::write(&path, har_text(entries)).expect("writes the HAR");
        path
    }

    mod load {
        use super::*;

        #[test]
        fn jsonp_is_an_api_call_but_script_assets_and_expressions_are_not() {
            let scratch = Scratch::new("capture-jsonp");
            let script = |url: &str| {
                let mut row = entry(None, "GET", url, 200);
                row["response"]["content"]["mimeType"] =
                    Value::from("application/javascript; charset=utf-8");
                row
            };
            let path = har(
                scratch.path(),
                &[
                    script("https://a.test/lookup?callback=app.$show_1&q=x"),
                    script("https://a.test/app.js?callback=init"),
                    script("https://a.test/bootstrap"),
                    script("https://a.test/bad?callback=run()"),
                    script("https://a.test/empty?callback="),
                    script("https://a.test/twice?callback=a&callback=b"),
                    with_body(script("https://a.test/plain?callback=cb"), "var cb = 1;"),
                    entry(
                        Some("script"),
                        "GET",
                        "https://a.test/other?callback=a",
                        200,
                    ),
                ],
            );
            let capture = Capture::load(&path).expect("reads the HAR");
            assert_eq!(capture.calls.len(), 1);
            assert_eq!(capture.calls[0].resource_type.as_deref(), Some("Script"));
            let path = har(
                scratch.path(),
                &[with_body(
                    script("https://a.test/data?callback=app.cb"),
                    " app.cb({\"a\":1})",
                )],
            );
            assert_eq!(Capture::load(&path).expect("reads the HAR").calls.len(), 1);
            assert_eq!(capture.sites[0].endpoints[0].command.name, "get-lookup");
        }

        #[test]
        fn a_script_fetched_binary_response_survives_a_har_without_resource_types() {
            let scratch = Scratch::new("capture-binary");
            let row = |destination| {
                let mut row = har_entry(
                    None,
                    "GET",
                    "https://a.test/records/1.bin",
                    200,
                    &[("Sec-Fetch-Dest", destination)],
                );
                row["response"]["content"]["mimeType"] = Value::from("application/octet-stream");
                row
            };
            let path = har(
                scratch.path(),
                &[row("empty"), row("image"), row("document")],
            );
            let capture = Capture::load(&path).expect("reads the HAR");
            // The script's fetch and the file the user opened. The picture is part of a page.
            assert_eq!(capture.calls.len(), 2);
            let command = &capture.sites[0].endpoints[0].command;
            assert_eq!(command.path, "/records/{id0}.bin");
            assert_eq!(command.kind, CallKind::Download);
        }

        #[test]
        fn a_har_without_resource_types_keeps_server_sent_events() {
            let scratch = Scratch::new("capture-events");
            let row = |method: &str, mime: &str| {
                let mut row = entry(None, method, "https://a.test/updates", 200);
                row["response"]["content"]["mimeType"] = Value::from(mime);
                row
            };
            let path = har(
                scratch.path(),
                &[
                    row("GET", "Text/Event-Stream; charset=utf-8"),
                    row("GET", "text/event-stream-extra"),
                    row("POST", "text/event-stream"),
                    row("GET", "text/plain"),
                ],
            );
            let capture = Capture::load(&path).expect("reads the HAR");
            assert_eq!(capture.calls.len(), 1);
            assert_eq!(capture.sites[0].endpoints[0].command.name, "get-updates");
        }

        #[test]
        fn a_site_file_loads_as_its_one_site_without_calls() {
            let scratch = Scratch::new("capture-site-file");
            let capture = Capture::load(&site_file(scratch.path())).expect("reads the site file");
            assert_eq!(
                (
                    origins(&capture),
                    capture.calls.len(),
                    capture.sites[0].endpoints.len()
                ),
                (vec!["https://a.test"], 0, 1)
            );
        }

        #[test]
        fn a_har_loads_the_sites_of_its_answered_api_calls() {
            let scratch = Scratch::new("capture-har");
            let path = har(
                scratch.path(),
                &[
                    entry(Some("xhr"), "GET", "https://a.test/api/items", 200),
                    entry(Some("script"), "GET", "https://a.test/app.js", 200),
                    // A call with no answer yet is not a call of the shelf.
                    entry(Some("xhr"), "GET", "https://a.test/api/pending", 0),
                    entry(Some("image"), "GET", "https://a.test/logo.png", 200),
                    // A HAR from another tool types an entry by its MIME type.
                    entry(None, "POST", "https://b.test/api/notes", 201),
                ],
            );
            let capture = Capture::load(&path).expect("reads the HAR");
            assert_eq!(
                (
                    origins(&capture),
                    capture.calls.len(),
                    capture.sites[0].endpoints[0].command.name.as_str(),
                    capture.sites[1].endpoints[0].command.name.as_str(),
                ),
                (
                    vec!["https://a.test", "https://b.test"],
                    2,
                    "get-api-items",
                    "post-api-notes"
                )
            );
        }

        #[test]
        fn har_with_250_endpoints_exports_250() {
            let scratch = Scratch::new("capture-250");
            let rows: Vec<Value> = (0..250)
                .map(|n| format!("https://a.test/entry{n}"))
                .map(|url| entry(Some("xhr"), "GET", &url, 200))
                .collect();
            let capture = Capture::load(&har(scratch.path(), &rows)).expect("reads the HAR");
            let (site, calls) = capture.site(None).expect("the site");
            assert_eq!(ApiBundle::from_capture(site, calls).endpoints.len(), 250);
        }

        #[test]
        fn a_har_with_60_origins_keeps_the_site_of_each() {
            let scratch = Scratch::new("capture-60");
            let rows: Vec<Value> = (0..60)
                .map(|n| format!("https://s{n}.test/api/items"))
                .map(|url| entry(Some("xhr"), "GET", &url, 200))
                .collect();
            let capture = Capture::load(&har(scratch.path(), &rows)).expect("reads the HAR");
            assert_eq!(
                (capture.sites.len(), origins(&capture)[0]),
                (60, "https://s0.test")
            );
        }

        #[test]
        fn a_file_that_is_neither_a_site_nor_a_har_is_named() {
            let scratch = Scratch::new("capture-neither");
            let path = scratch.path().join("notes.json");
            std::fs::write(&path, "{\"version\": 1}").expect("writes the file");
            let error = Capture::load(&path).expect_err("not a capture");
            assert_eq!(
                (error.path, error.message.as_str()),
                (
                    path,
                    "neither a site file nor a HAR file: missing field `baseUrl`"
                )
            );
        }

        #[test]
        fn a_file_that_is_not_json_says_it_is_neither() {
            let scratch = Scratch::new("capture-not-json");
            let path = scratch.path().join("site.json");
            std::fs::write(&path, "{ not json").expect("writes the file");
            let error = Capture::load(&path).expect_err("not a capture");
            assert_eq!(
                (
                    error.path,
                    error
                        .message
                        .starts_with("neither a site file nor a HAR file: ")
                ),
                (path, true)
            );
        }

        #[test]
        fn a_har_with_a_stray_byte_and_a_lone_surrogate_loads_as_the_app_reads_it() {
            let scratch = Scratch::new("capture-lossy");
            let text = har_text(&[entry(Some("xhr"), "GET", "https://a.test/api/items", 200)]);
            // The creator's name is the one `"test"` of the file.
            let at = text.find("\"test\"").expect("the creator's name");
            let mut bytes = text.as_bytes()[..at].to_vec();
            bytes.extend_from_slice(b"\"t\xff\\ud800t\"");
            bytes.extend_from_slice(&text.as_bytes()[at + "\"test\"".len()..]);
            let path = scratch.path().join("capture.har");
            std::fs::write(&path, bytes).expect("writes the HAR");
            let capture = Capture::load(&path).expect("reads the HAR");
            assert_eq!(origins(&capture), vec!["https://a.test"]);
        }

        #[test]
        fn a_file_over_the_har_limit_is_refused_before_it_is_read() {
            let scratch = Scratch::new("capture-big");
            let path = scratch.path().join("capture.har");
            // A sparse file: its length is past the limit, and no byte of it is written.
            std::fs::File::create(&path)
                .and_then(|file| file.set_len(300 * 1024 * 1024 + 1))
                .expect("a long file");
            let error = Capture::load(&path).expect_err("too long");
            assert!(error.message.contains("over the"), "{}", error.message);
        }

        #[test]
        fn a_missing_file_is_named() {
            let path = Path::new("/no/such/site.json");
            let error = Capture::load(path).expect_err("no file");
            assert_eq!(
                (error.path, error.message.starts_with("cannot read it: ")),
                (path.to_path_buf(), true)
            );
        }
    }

    mod site {
        use super::*;

        fn three_origins(name: &str) -> (Scratch, PathBuf, Capture) {
            let scratch = Scratch::new(name);
            let path = har(
                scratch.path(),
                &[
                    entry(Some("xhr"), "GET", "https://a.test/api/items", 200),
                    entry(Some("xhr"), "GET", "https://a.test/api/other", 200),
                    entry(Some("xhr"), "GET", "https://b.test/api/notes", 200),
                ],
            );
            let capture = Capture::load(&path).expect("reads the HAR");
            (scratch, path, capture)
        }

        #[test]
        fn the_site_of_an_origin_is_that_one() {
            let (_scratch, _path, capture) = three_origins("capture-origin");
            let (site, calls) = capture.site(Some("https://b.test")).expect("the site");
            assert_eq!(
                (site.base_url.as_str(), site.endpoints.len(), calls.len()),
                ("https://b.test", 1, 3)
            );
        }

        #[test]
        fn without_an_origin_the_site_with_the_most_endpoints_is_the_one() {
            let (_scratch, _path, capture) = three_origins("capture-most");
            let (site, _) = capture.site(None).expect("a site");
            assert_eq!(site.base_url, "https://a.test");
        }

        #[test]
        fn an_origin_the_capture_lacks_is_an_error_that_names_the_file() {
            let (_scratch, path, capture) = three_origins("capture-lacking");
            let error = capture
                .site(Some("https://c.test"))
                .expect_err("no such site");
            assert_eq!(
                (error.path, error.message.as_str()),
                (
                    path,
                    "it holds no site of https://c.test. It holds https://a.test https://b.test."
                )
            );
        }

        #[test]
        fn a_capture_without_a_site_is_an_error() {
            let scratch = Scratch::new("capture-empty");
            let mut page = entry(Some("document"), "GET", "https://a.test/", 200);
            page["response"]["content"]["mimeType"] = Value::from("text/html");
            let path = har(
                scratch.path(),
                &[
                    page,
                    entry(Some("xhr"), "GET", "https://a.test/api/pending", 0),
                ],
            );
            let capture = Capture::load(&path).expect("reads the HAR");
            let error = capture.site(None).expect_err("no site");
            assert_eq!(
                (error.path, error.message.as_str()),
                (path, "it holds no site: no call of it was answered")
            );
        }
    }

    mod read_site {
        use super::*;

        #[test]
        fn a_site_file_reads_back() {
            let scratch = Scratch::new("capture-reads");
            let path = site_file(scratch.path());
            let site = read_site(&path).expect("reads the site file");
            assert_eq!(site.base_url, "https://a.test");
        }

        #[test]
        fn a_site_file_of_a_newer_version_is_refused() {
            let scratch = Scratch::new("capture-newer");
            let path = site_file(scratch.path());
            let mut site = read_site(&path).expect("reads the site file");
            site.version = SHELF_VERSION + 1;
            let text = serde_json::to_string(&site).expect("a site of strings writes");
            std::fs::write(&path, text).expect("writes it back");
            let error = read_site(&path).expect_err("a newer version");
            assert_eq!(
                (error.path, error.message.as_str()),
                (path, "written by a newer version of the app")
            );
        }

        #[test]
        fn a_file_that_is_not_a_site_file_says_so() {
            let scratch = Scratch::new("capture-not-site");
            let path = scratch.path().join("site.json");
            std::fs::write(&path, "{\"version\": 1}").expect("writes the file");
            let error = read_site(&path).expect_err("not a site");
            assert_eq!(
                error.message,
                "not a site file: missing field `baseUrl` at line 1 column 14"
            );
        }
    }

    mod shelf {
        use rever_core::traffic::HOOK_ID;

        use super::*;

        #[test]
        fn is_api_call_takes_xhr_and_fetch_in_any_case() {
            let row = |kind: &str| StoredRequest {
                resource_type: kind.to_owned(),
                ..StoredRequest::default()
            };
            assert_eq!(
                (
                    is_api_call(&row("XHR")),
                    is_api_call(&row("fetch")),
                    is_api_call(&row("Script")),
                    is_api_call(&row("")),
                ),
                (true, true, false, false)
            );
        }

        #[test]
        fn captured_call_keeps_what_the_compiler_reads() {
            let row = StoredRequest {
                request_id: "7".to_owned(),
                method: "POST".to_owned(),
                url: "https://a.test/api/notes".to_owned(),
                resource_type: "Fetch".to_owned(),
                status: Some(201),
                mime_type: Some("application/json".to_owned()),
                request_headers: Some(
                    [("Content-Type".to_owned(), "application/json".to_owned())]
                        .into_iter()
                        .collect(),
                ),
                request_post_data: Some(r#"{"title":"Hat"}"#.to_owned()),
                response_body: Some(r#"{"id":9}"#.to_owned()),
                ..StoredRequest::default()
            };
            let call = captured_call(&row);
            assert_eq!(
                (
                    call.request_id.as_str(),
                    call.method.as_str(),
                    call.url.as_str(),
                    call.resource_type.as_deref(),
                    call.status,
                    call.mime_type.as_deref(),
                    call.request_headers
                        .as_ref()
                        .and_then(|headers| headers.get("Content-Type"))
                        .map(String::as_str),
                    call.request_post_data.as_deref(),
                    call.response_body.as_deref(),
                ),
                (
                    "7",
                    "POST",
                    "https://a.test/api/notes",
                    Some("Fetch"),
                    Some(201),
                    Some("application/json"),
                    Some("application/json"),
                    Some(r#"{"title":"Hat"}"#),
                    Some(r#"{"id":9}"#),
                )
            );
            // The fence answers 204, and an intercept rule what the user wrote.
            let held = |status: u16| {
                let row = StoredRequest {
                    request_id: format!("{HOOK_ID}7"),
                    status: Some(status),
                    ..row.clone()
                };
                captured_call(&row).held
            };
            assert!(held(204) && !held(200));
        }

        /// A HAR file has U+FFFD for the bytes of a picture, and the store cuts a large body.
        #[test]
        fn of_a_part_of_a_body_only_a_file_and_an_upload_are_passed_on() {
            let passed = |content_type: &str, body: &str| {
                let headers = [("content-type", content_type), ("content-length", "9999")];
                let row = StoredRequest {
                    method: "POST".to_owned(),
                    request_headers: Some(
                        headers
                            .map(|(name, value)| (name.to_owned(), value.to_owned()))
                            .into_iter()
                            .collect(),
                    ),
                    request_post_data: Some(body.to_owned()),
                    request_post_data_truncated: Some(true),
                    ..StoredRequest::default()
                };
                captured_call(&row).request_post_data.as_deref() == Some(body)
            };
            assert!(passed("multipart/form-data; boundary=x", "--x\r\n\u{fffd}"));
            assert!(passed("application/octet-stream", "\u{fffd}PNG"));
            assert!(!passed("application/json", r#"{"title":"Ha"#));
            assert!(!passed("text/plain", "title=Ha"));
        }

        #[test]
        fn captured_call_leaves_out_a_body_in_base64_and_a_huge_one() {
            let mut row = StoredRequest {
                response_body: Some("x".repeat(MAX_POINTER_BODY + 1)),
                ..StoredRequest::default()
            };
            assert_eq!(captured_call(&row).response_body, None);
            row.response_body = Some("eHg=".to_owned());
            row.response_body_base64 = Some(true);
            assert_eq!(captured_call(&row).response_body, None);
        }
    }
}
