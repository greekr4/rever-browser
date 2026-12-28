//! Port of `src/renderer/src/stores/repeater.ts` — the HTTP repeater's state: the request
//! being edited, where it came from, and the responses of the sends so far.
//!
//! The zustand store is a module-level object; here it is one [`RepeaterStore`] the host
//! puts in an entity. The two awaits of the TypeScript are the caller's:
//! `loadFromTraffic` gets the stored request it would have fetched over IPC, and `send`
//! is split into [`RepeaterStore::begin_send`] and [`RepeaterStore::finish_send`] around
//! the caller's own `repeater:send-raw`.

use std::fmt;

use rever_core::traffic::StoredRequest;
use serde::de::{MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub const MAX_HISTORY: usize = 20;

/// A key JavaScript treats as an array index: canonical decimal, below 2^32 - 1.
fn array_index(key: &str) -> Option<u32> {
    let canonical = key == "0" || (!key.starts_with('0') && !key.is_empty());
    if !canonical || !key.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    key.parse::<u32>().ok().filter(|index| *index < u32::MAX)
}

/// A `Record<string, string>` as JavaScript keeps it: one value per key, listed in the
/// order `Object.entries` gives (index-like keys first, ascending; then the rest in the
/// order they were first set). The header table shows and edits rows by that order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Headers(Vec<(String, String)>);

impl Headers {
    pub fn new() -> Self {
        Self::default()
    }

    /// `Object.entries(headers)`.
    pub fn entries(&self) -> &[(String, String)] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// `headers[key]`; the name is matched as written, case included.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    }

    pub fn contains(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    /// `headers[key] = value`: an existing key keeps its place.
    pub fn set(&mut self, key: impl Into<String>, value: impl Into<String>) {
        let (key, value) = (key.into(), value.into());
        if let Some(entry) = self.0.iter_mut().find(|(name, _)| *name == key) {
            entry.1 = value;
            return;
        }
        let at = match array_index(&key) {
            Some(index) => self
                .0
                .iter()
                .position(|(name, _)| array_index(name).is_none_or(|other| other > index))
                .unwrap_or(self.0.len()),
            None => self.0.len(),
        };
        self.0.insert(at, (key, value));
    }
}

impl<K: Into<String>, V: Into<String>> FromIterator<(K, V)> for Headers {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut headers = Self::new();
        for (key, value) in iter {
            headers.set(key, value);
        }
        headers
    }
}

impl Serialize for Headers {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (key, value) in &self.0 {
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Headers {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct HeadersVisitor;

        impl<'de> Visitor<'de> for HeadersVisitor {
            type Value = Headers;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("an object of header names and string values")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Headers, A::Error> {
                let mut headers = Headers::new();
                while let Some((key, value)) = map.next_entry::<String, String>()? {
                    headers.set(key, value);
                }
                Ok(headers)
            }
        }

        deserializer.deserialize_map(HeadersVisitor)
    }
}

/// The argument of `repeater:send-raw`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepeaterRequestSpec {
    pub url: String,
    pub method: String,
    pub headers: Headers,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// `body` is the base64 of a body that is no text, and goes out as its bytes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub body_base64: bool,
}

/// The answer of `repeater:send-raw`. A send that never got a response has status 0
/// and says why in `error`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RepeaterResponse {
    pub status: u32,
    pub status_text: String,
    pub headers: Headers,
    pub body: String,
    pub body_truncated: bool,
    pub body_byte_length: u64,
    pub time_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The locale key of a sentence that says what `error` means, for the usual cases.
    #[serde(skip)]
    pub error_key: Option<&'static str>,
    /// The tab it was sent from, as `t3 shop.test`, when a page sent it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sent_from: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryEntry {
    pub request: RepeaterRequestSpec,
    pub response: RepeaterResponse,
    /// Epoch milliseconds of the moment the response came back.
    pub ts: u64,
}

/// What the capture knows of the page that sent a request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Source {
    /// The number of its tab, the `3` of `t3`.
    pub tab: Option<u32>,
    /// The origin of the page, where that is known and need not be the one of the request.
    pub page: Option<String>,
}

#[derive(Debug, Default)]
pub struct RepeaterStore {
    active: Option<RepeaterRequestSpec>,
    source_request_id: Option<String>,
    source_label: Option<String>,
    source: Option<Source>,
    /// Why the loaded request came without its body: the capture has a part of it at most.
    /// It is not sent like that. A body the user enters takes its place.
    body_missing: Option<String>,
    // Bumped on every load_from_traffic so the UI can reliably switch to the
    // Repeater panel even when the SAME request is re-sent (source_request_id
    // would be unchanged and would not trigger a reaction on its own).
    load_nonce: u64,
    /// The load whose request is on its way.
    sending: u64,
    history: Vec<HistoryEntry>,
    loading: bool,
    error: Option<String>,
    /// The width the user dragged the request column to. `None` shares the row
    /// evenly with the response. Kept here so a theme or language change keeps it.
    request_width: Option<f32>,
}

impl RepeaterStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn request_width(&self) -> Option<f32> {
        self.request_width
    }

    pub fn set_request_width(&mut self, width: f32) {
        self.request_width = Some(width);
    }

    pub fn active(&self) -> Option<&RepeaterRequestSpec> {
        self.active.as_ref()
    }

    pub fn source_request_id(&self) -> Option<&str> {
        self.source_request_id.as_deref()
    }

    pub fn source_label(&self) -> Option<&str> {
        self.source_label.as_deref()
    }

    /// Where the loaded request came from. `None` for one that no page sent: it was typed.
    pub fn source(&self) -> Option<&Source> {
        self.source.as_ref()
    }

    /// The host's word on where the request it just loaded came from.
    pub fn set_source(&mut self, source: Option<Source>) {
        self.source = source;
    }

    /// Why the loaded request waits for a body, while it does: the capture did not keep its
    /// own whole.
    pub fn missing_body(&self) -> Option<&str> {
        let method = self.active.as_ref()?.method.as_str();
        let why = self.body_missing.as_deref();
        why.filter(|_| !matches!(method, "GET" | "HEAD"))
    }

    /// Whether the body is not the one the page sent, and waits for one.
    pub fn body_cut(&self) -> bool {
        self.missing_body().is_some()
    }

    pub fn load_nonce(&self) -> u64 {
        self.load_nonce
    }

    /// Newest first.
    pub fn history(&self) -> &[HistoryEntry] {
        &self.history
    }

    pub fn loading(&self) -> bool {
        self.loading
    }

    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// `stored` is what `window.rev.traffic.get(requestId)` answered.
    pub fn load_from_traffic(&mut self, request_id: &str, stored: Option<&StoredRequest>) {
        let Some(stored) = stored else {
            self.error = Some("request not found".to_owned());
            return;
        };
        let whole = stored.check_body_is_whole();
        let body = stored.request_post_data.clone().filter(|_| whole.is_ok());
        self.active = Some(RepeaterRequestSpec {
            url: stored.url.clone(),
            method: if stored.method.is_empty() {
                "GET".to_owned()
            } else {
                stored.method.clone()
            },
            headers: stored.request_headers.iter().flatten().collect(),
            body_base64: body.is_some() && stored.request_post_data_base64 == Some(true),
            body,
        });
        self.body_missing = whole.err();
        self.source = None;
        self.source_request_id = Some(request_id.to_owned());
        self.source_label = Some(format!("{} {}", stored.method, stored.url));
        self.load_nonce += 1;
        self.history.clear();
        self.error = None;
    }

    pub fn set_active(&mut self, request: RepeaterRequestSpec) {
        if request.body.is_some() {
            self.body_missing = None;
        }
        self.active = Some(request);
    }

    /// Loads a request that is not in the capture, such as one the user saved. `label`
    /// is what the toolbar shows as its source.
    pub fn load_request(&mut self, request: RepeaterRequestSpec, label: &str) {
        self.active = Some(request);
        self.body_missing = None;
        self.source = None;
        self.source_request_id = None;
        self.source_label = Some(label.to_owned());
        self.load_nonce += 1;
        self.history.clear();
        self.error = None;
    }

    /// The first half of `send`: the request to hand to `repeater:send-raw`, or nothing
    /// when no request is loaded, or when its body is missing, which [`Self::error`] then
    /// says. Pass the same request to [`Self::finish_send`], so the
    /// history shows what was sent even if the editor moved on meanwhile.
    pub fn begin_send(&mut self) -> Option<RepeaterRequestSpec> {
        let active = self.active.clone()?;
        if let Some(why) = self.missing_body().map(str::to_owned) {
            self.error = Some(why);
            return None;
        }
        self.loading = true;
        self.sending = self.load_nonce;
        self.error = None;
        Some(active)
    }

    /// The second half of `send`. `Err` is the IPC call itself failing (the `catch`). The
    /// answer to a request that made place for another one is dropped: the history is of the
    /// loaded one.
    pub fn finish_send(
        &mut self,
        request: RepeaterRequestSpec,
        result: Result<RepeaterResponse, String>,
        now_ms: u64,
    ) {
        self.loading = false;
        if self.sending != self.load_nonce {
            return;
        }
        match result {
            Ok(response) => {
                self.error = response.error.clone();
                self.history.insert(
                    0,
                    HistoryEntry {
                        request,
                        response,
                        ts: now_ms,
                    },
                );
                self.history.truncate(MAX_HISTORY);
            }
            Err(message) => self.error = Some(message),
        }
    }

    pub fn restore_from_history(&mut self, index: usize) {
        if let Some(entry) = self.history.get(index) {
            self.active = Some(entry.request.clone());
        }
    }

    /// Unloads the request. `loading` and the load counter stay as they are.
    pub fn clear(&mut self) {
        self.active = None;
        self.body_missing = None;
        self.source = None;
        self.source_request_id = None;
        self.source_label = None;
        self.history.clear();
        self.error = None;
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn stored(method: &str, url: &str) -> StoredRequest {
        StoredRequest {
            request_id: "r1".into(),
            url: url.into(),
            method: method.into(),
            request_headers: Some(
                [("accept", "*/*"), ("x-token", "abc")]
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    .collect(),
            ),
            request_post_data: Some("{\"a\":1}".into()),
            ..StoredRequest::default()
        }
    }

    fn response(status: u32) -> RepeaterResponse {
        RepeaterResponse {
            status,
            status_text: "OK".into(),
            body: "hi".into(),
            body_byte_length: 2,
            time_ms: 12,
            ..RepeaterResponse::default()
        }
    }

    fn loaded() -> RepeaterStore {
        let mut store = RepeaterStore::new();
        store.load_from_traffic("r1", Some(&stored("POST", "https://api.test/items")));
        store
    }

    // ── Headers ─────────────────────────────────────────────────────────────

    #[test]
    fn loading_saved_request_sets_its_label_and_drops_earlier_history() {
        let mut store = RepeaterStore::new();
        store.load_from_traffic("r1", Some(&stored("POST", "https://x.test/a")));
        let sent = store.begin_send().unwrap();
        store.finish_send(sent, Ok(RepeaterResponse::default()), 1);
        let nonce = store.load_nonce();

        let request = RepeaterRequestSpec {
            url: "https://x.test/saved".into(),
            method: "GET".into(),
            ..RepeaterRequestSpec::default()
        };
        store.load_request(request.clone(), "GET /saved");
        assert_eq!(
            (
                store.active(),
                store.source_request_id(),
                store.source_label(),
                store.history().len(),
                store.load_nonce(),
            ),
            (Some(&request), None, Some("GET /saved"), 0, nonce + 1)
        );
    }

    #[test]
    fn headers_keep_insertion_order_and_same_key_updates_value_in_place() {
        let mut headers = Headers::new();
        headers.set("b", "1");
        headers.set("a", "2");
        headers.set("b", "3");
        assert_eq!(
            headers.entries(),
            [("b".to_owned(), "3".to_owned()), ("a".into(), "2".into())]
        );
        assert_eq!(headers.get("a"), Some("2"));
        // 이름은 쓴 그대로 비교한다.
        assert_eq!(headers.get("A"), None);
        assert!(!headers.contains("A"));
        assert_eq!(headers.len(), 2);
    }

    #[test]
    fn numeric_keys_come_first_in_ascending_order_like_javascript() {
        let headers: Headers = [("x", ""), ("10", ""), ("2", ""), ("y", ""), ("01", "")]
            .into_iter()
            .collect();
        let keys: Vec<&str> = headers.entries().iter().map(|(k, _)| k.as_str()).collect();
        // "01" 은 정규형 정수가 아니라서 문자열 키다.
        assert_eq!(keys, ["2", "10", "x", "y", "01"]);
        assert_eq!(array_index("4294967294"), Some(4_294_967_294));
        // 2^32 - 1 부터는 배열 인덱스가 아니다.
        assert_eq!(array_index("4294967295"), None);
        assert_eq!(array_index(""), None);
        assert_eq!(array_index("-1"), None);
        assert_eq!(array_index("1.5"), None);
    }

    #[test]
    fn headers_round_trip_as_json_object_keeping_order() {
        let headers: Headers = serde_json::from_str(r#"{"b":"1","a":"2","b":"3"}"#).unwrap();
        assert_eq!(
            serde_json::to_string(&headers).unwrap(),
            r#"{"b":"3","a":"2"}"#
        );
        // 값이 문자열이 아니면 받아들이지 않는다(패닉은 없다).
        assert!(serde_json::from_str::<Headers>(r#"{"a":1}"#).is_err());
        assert!(serde_json::from_str::<Headers>("[]").is_err());
    }

    // ── IPC shapes ──────────────────────────────────────────────────────────

    #[test]
    fn request_serializes_as_camel_case_and_omits_body_when_absent() {
        let spec = RepeaterRequestSpec {
            url: "https://a.test/".into(),
            method: "GET".into(),
            headers: [("accept", "*/*")].into_iter().collect(),
            body: None,
            body_base64: false,
        };
        assert_eq!(
            serde_json::to_value(&spec).unwrap(),
            json!({ "url": "https://a.test/", "method": "GET", "headers": { "accept": "*/*" } })
        );
        let with_body = RepeaterRequestSpec {
            body: Some(String::new()),
            ..spec.clone()
        };
        // 빈 문자열 본문은 undefined 가 아니다.
        assert_eq!(serde_json::to_value(&with_body).unwrap()["body"], json!(""));
        let back: RepeaterRequestSpec =
            serde_json::from_value(serde_json::to_value(&spec).unwrap()).unwrap();
        assert_eq!(back, spec);
    }

    #[test]
    fn response_reads_camel_case_fields_tolerating_missing_and_unknown() {
        let full: RepeaterResponse = serde_json::from_value(json!({
            "status": 201,
            "statusText": "Created",
            "headers": { "content-type": "application/json" },
            "body": "{}",
            "bodyTruncated": true,
            "bodyByteLength": 70000,
            "timeMs": 31,
            "extra": 1
        }))
        .unwrap();
        assert_eq!(full.status, 201);
        assert_eq!(full.status_text, "Created");
        assert_eq!(full.headers.get("content-type"), Some("application/json"));
        assert!(full.body_truncated);
        assert_eq!(full.body_byte_length, 70_000);
        assert_eq!(full.time_ms, 31);
        assert_eq!(full.error, None);

        let failed: RepeaterResponse =
            serde_json::from_value(json!({ "status": 0, "error": "timeout" })).unwrap();
        assert_eq!(failed.error.as_deref(), Some("timeout"));
        assert_eq!(failed.body, "");
        // 오류가 없으면 error 필드를 내지 않는다.
        assert!(serde_json::to_value(&full).unwrap().get("error").is_none());
        assert_eq!(
            serde_json::to_value(&full).unwrap()["bodyByteLength"],
            json!(70000)
        );
    }

    #[test]
    fn history_entry_serializes_as_request_response_ts() {
        let entry = HistoryEntry {
            request: RepeaterRequestSpec::default(),
            response: response(200),
            ts: 1_700_000_000_000,
        };
        let value = serde_json::to_value(&entry).unwrap();
        assert_eq!(value["ts"], json!(1_700_000_000_000u64));
        assert_eq!(value["response"]["timeMs"], json!(12));
        assert_eq!(value["request"]["method"], json!(""));
    }

    // ── the store ───────────────────────────────────────────────────────────

    #[test]
    fn starts_with_no_loaded_request_or_history() {
        let store = RepeaterStore::new();
        assert_eq!(store.active(), None);
        assert_eq!(store.source_request_id(), None);
        assert_eq!(store.source_label(), None);
        assert_eq!(store.load_nonce(), 0);
        assert!(store.history().is_empty());
        assert!(!store.loading());
        assert_eq!(store.error(), None);
    }

    #[test]
    fn loading_from_traffic_fills_request_and_source() {
        let store = loaded();
        let active = store.active().expect("a request is loaded");
        assert_eq!(active.url, "https://api.test/items");
        assert_eq!(active.method, "POST");
        assert_eq!(active.headers.get("x-token"), Some("abc"));
        assert_eq!(active.body.as_deref(), Some("{\"a\":1}"));
        assert_eq!(store.source_request_id(), Some("r1"));
        assert_eq!(store.source_label(), Some("POST https://api.test/items"));
        assert_eq!(store.load_nonce(), 1);
    }

    #[test]
    fn a_binary_body_is_loaded_as_base64() {
        let mut request = stored("POST", "https://a.test/");
        request.request_post_data = Some("iVD/".to_owned());
        request.request_post_data_base64 = Some(true);
        let mut store = RepeaterStore::new();
        store.load_from_traffic("r1", Some(&request));
        let active = store.active().unwrap();
        assert_eq!(
            (active.body.as_deref(), active.body_base64),
            (Some("iVD/"), true)
        );
        let sent = serde_json::to_value(active).unwrap();
        assert_eq!(sent["bodyBase64"], true);
    }

    /// The capture cut the body, or emptied it to stay within its memory: a send would be
    /// another request.
    #[test]
    fn a_request_whose_body_was_not_kept_whole_waits_for_one() {
        for kept in [Some("{\"a\":1,\"b\":".to_owned()), None] {
            let mut request = stored("PUT", "https://a.test/items/7");
            request.request_post_data = kept;
            request.request_post_data_truncated = Some(true);
            let mut store = RepeaterStore::new();
            store.load_from_traffic("r1", Some(&request));
            assert_eq!(store.active().unwrap().body, None);
            assert!(store.missing_body().is_some() && store.error().is_none());
            assert_eq!(store.begin_send(), None);
            assert!(!store.loading());
            assert!(store.error().unwrap().contains("was not kept whole"));

            // Another edit brings no body back. One the user enters is theirs.
            let mut edited = store.active().unwrap().clone();
            edited.url = "https://a.test/items/8".into();
            store.set_active(edited.clone());
            assert_eq!(store.begin_send(), None);
            edited.body = Some("{}".into());
            store.set_active(edited.clone());
            assert_eq!(store.missing_body(), None);
            assert_eq!(store.begin_send(), Some(edited));
        }
        // Sent as a GET it has none to miss.
        let mut request = stored("POST", "https://a.test/");
        request.request_post_data_truncated = Some(true);
        let mut store = RepeaterStore::new();
        store.load_from_traffic("r1", Some(&request));
        let mut edited = store.active().unwrap().clone();
        edited.method = "GET".into();
        store.set_active(edited);
        assert!(store.begin_send().is_some());
        // The next request is judged on its own.
        store.load_from_traffic("r2", Some(&stored("POST", "https://a.test/")));
        assert!(store.begin_send().is_some());
    }

    #[test]
    fn the_source_of_a_request_goes_with_the_request() {
        let mut store = loaded();
        let source = Source {
            tab: Some(3),
            page: Some("https://a.test".into()),
        };
        assert_eq!(store.source(), None);
        store.set_source(Some(source.clone()));
        assert_eq!(store.source(), Some(&source));
        store.load_from_traffic("r2", Some(&stored("GET", "https://a.test/")));
        assert_eq!(store.source(), None);
        store.set_source(Some(source));
        store.load_request(RepeaterRequestSpec::default(), "GET /saved");
        assert_eq!(store.source(), None);
    }

    #[test]
    fn an_answer_that_comes_after_another_load_is_not_shown_as_of_that_one() {
        let mut store = loaded();
        let sent = store.begin_send().unwrap();
        store.load_from_traffic("r2", Some(&stored("GET", "https://b.test/")));
        store.finish_send(sent, Ok(response(200)), 1);
        assert!(store.history().is_empty() && !store.loading());
        let sent = store.begin_send().unwrap();
        store.finish_send(sent, Ok(response(204)), 2);
        assert_eq!(store.history()[0].request.url, "https://b.test/");
    }

    #[test]
    fn empty_method_becomes_get_but_source_label_stays_as_received() {
        let mut store = RepeaterStore::new();
        let mut request = stored("", "https://a.test/");
        request.request_headers = None;
        request.request_post_data = None;
        store.load_from_traffic("r9", Some(&request));
        let active = store.active().expect("a request is loaded");
        assert_eq!(active.method, "GET");
        assert!(active.headers.is_empty());
        assert_eq!(active.body, None);
        assert_eq!(store.source_label(), Some(" https://a.test/"));
    }

    #[test]
    fn a_body_the_store_cut_is_marked_for_as_long_as_the_request_is_loaded() {
        let whole = stored("POST", "https://a.test/");
        let mut left_out = whole.clone();
        (
            left_out.request_post_data,
            left_out.request_post_data_truncated,
        ) = (None, Some(true));
        let mut store = RepeaterStore::new();
        store.load_from_traffic("r1", Some(&left_out));
        assert!(store.body_cut());
        // An edit does not bring the rest back.
        let mut edited = store.active().unwrap().clone();
        edited.method = "PUT".into();
        store.set_active(edited);
        assert!(store.body_cut());
        store.load_from_traffic("r2", Some(&whole));
        assert!(!store.body_cut());
        store.load_from_traffic("r1", Some(&left_out));
        store.load_request(RepeaterRequestSpec::default(), "saved");
        assert!(!store.body_cut());
        store.load_from_traffic("r1", Some(&left_out));
        store.clear();
        assert!(!store.body_cut());
    }

    #[test]
    fn missing_request_only_sets_error_and_leaves_the_rest() {
        let mut store = loaded();
        store.load_from_traffic("gone", None);
        assert_eq!(store.error(), Some("request not found"));
        assert_eq!(store.source_request_id(), Some("r1"));
        assert_eq!(store.load_nonce(), 1);
        assert!(store.active().is_some());
    }

    #[test]
    fn reloading_same_request_bumps_nonce_and_clears_history_and_error() {
        let mut store = loaded();
        let request = store.begin_send().unwrap();
        store.finish_send(request, Err("boom".into()), 1);
        let request = store.begin_send().unwrap();
        store.finish_send(request, Ok(response(200)), 2);
        store.load_from_traffic("gone", None);
        assert_eq!(store.history().len(), 1);
        assert!(store.error().is_some());

        store.load_from_traffic("r1", Some(&stored("POST", "https://api.test/items")));
        assert_eq!(store.load_nonce(), 2);
        assert!(store.history().is_empty());
        assert_eq!(store.error(), None);
    }

    #[test]
    fn send_does_nothing_without_loaded_request() {
        let mut store = RepeaterStore::new();
        assert_eq!(store.begin_send(), None);
        assert!(!store.loading());
    }

    #[test]
    fn starting_send_sets_loading_and_clears_previous_error() {
        let mut store = loaded();
        let request = store.begin_send().unwrap();
        store.finish_send(request, Err("boom".into()), 1);
        assert_eq!(store.error(), Some("boom"));
        assert!(!store.loading());

        let request = store.begin_send().expect("a request is loaded");
        assert_eq!(request.url, "https://api.test/items");
        assert!(store.loading());
        assert_eq!(store.error(), None);
    }

    #[test]
    fn response_is_pushed_to_front_of_history() {
        let mut store = loaded();
        let request = store.begin_send().unwrap();
        store.finish_send(request, Ok(response(200)), 100);
        let request = store.begin_send().unwrap();
        store.finish_send(request, Ok(response(404)), 200);
        let statuses: Vec<u32> = store.history().iter().map(|h| h.response.status).collect();
        assert_eq!(statuses, [404, 200]);
        assert_eq!(store.history()[0].ts, 200);
        assert!(!store.loading());
        assert_eq!(store.error(), None);
    }

    #[test]
    fn history_keeps_only_latest_20() {
        let mut store = loaded();
        for n in 0..25u64 {
            let request = store.begin_send().unwrap();
            store.finish_send(request, Ok(response(200)), n);
        }
        assert_eq!(store.history().len(), MAX_HISTORY);
        assert_eq!(store.history()[0].ts, 24);
        assert_eq!(store.history()[19].ts, 5);
    }

    #[test]
    fn history_keeps_request_as_sent_without_later_edits() {
        let mut store = loaded();
        let request = store.begin_send().unwrap();
        // 응답을 기다리는 동안 편집기가 바뀐다.
        let mut edited = request.clone();
        edited.url = "https://api.test/other".into();
        edited.headers.set("x-token", "changed");
        store.set_active(edited);
        store.finish_send(request, Ok(response(200)), 1);
        let sent = &store.history()[0].request;
        assert_eq!(sent.url, "https://api.test/items");
        assert_eq!(sent.headers.get("x-token"), Some("abc"));
        assert_eq!(store.active().unwrap().url, "https://api.test/other");
    }

    #[test]
    fn response_with_error_is_recorded_and_also_raised_as_error() {
        let mut store = loaded();
        let request = store.begin_send().unwrap();
        let failed = RepeaterResponse {
            error: Some("net::ERR_FAILED".into()),
            ..RepeaterResponse::default()
        };
        store.finish_send(request, Ok(failed), 1);
        assert_eq!(store.error(), Some("net::ERR_FAILED"));
        assert_eq!(store.history().len(), 1);
        assert_eq!(store.history()[0].response.status, 0);
    }

    #[test]
    fn failed_send_call_leaves_only_error_without_history() {
        let mut store = loaded();
        let request = store.begin_send().unwrap();
        store.finish_send(request, Err("ipc closed".into()), 1);
        assert!(store.history().is_empty());
        assert_eq!(store.error(), Some("ipc closed"));
        assert!(!store.loading());
    }

    #[test]
    fn restoring_from_history_makes_sent_request_editable() {
        let mut store = loaded();
        let request = store.begin_send().unwrap();
        store.finish_send(request, Ok(response(200)), 1);
        let mut edited = store.active().unwrap().clone();
        edited.method = "DELETE".into();
        store.set_active(edited);
        let request = store.begin_send().unwrap();
        store.finish_send(request, Ok(response(204)), 2);

        store.restore_from_history(1);
        assert_eq!(store.active().unwrap().method, "POST");
        // 복원은 기록을 건드리지 않는다.
        assert_eq!(store.history().len(), 2);
        // 범위 밖 인덱스는 무시한다.
        store.restore_from_history(7);
        assert_eq!(store.active().unwrap().method, "POST");
    }

    #[test]
    fn clear_empties_request_and_history_but_keeps_loading_and_nonce() {
        let mut store = loaded();
        let request = store.begin_send().unwrap();
        store.finish_send(request, Ok(response(500)), 1);
        store.begin_send();
        store.clear();
        assert_eq!(store.active(), None);
        assert_eq!(store.source_request_id(), None);
        assert_eq!(store.source_label(), None);
        assert!(store.history().is_empty());
        assert_eq!(store.error(), None);
        assert!(store.loading());
        assert_eq!(store.load_nonce(), 1);
    }
}
