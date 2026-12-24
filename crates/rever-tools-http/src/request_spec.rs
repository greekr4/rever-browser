//! Port of the SAFE subset of `src/main/repeater.ts` — turning a captured
//! request (plus optional overrides) into a [`RequestSpec`] the probes can
//! send. The attack-delivery paths of repeater.ts (`repeaterSend`, `burst`,
//! `intruder`) are deliberately left out; they live elsewhere.
//!
//! Unlike the TypeScript, the spec is sent by [`crate::send`] over `reqwest`,
//! not an in-page `fetch()`. `fetch()` refuses a long list of request headers
//! (host, cookie2, user-agent, referer, origin, sec-*, …) and silently re-adds
//! cookies/UA from the browser; `reqwest` does neither. So we keep the captured
//! auth-bearing headers (Cookie, Authorization, User-Agent, Referer, Origin)
//! that carry the session, and drop only the few headers the client must own.

use rever_core::traffic::{Headers, StoredRequest, TrafficStore};
use serde_json::Value;

/// The safe subset of repeater.ts's `RepeaterModifications`: field overrides a
/// caller layers on the captured base request. No send/burst/intruder knobs.
#[derive(Clone, Debug, Default)]
pub struct Mods {
    pub url: Option<String>,
    pub method: Option<String>,
    pub set_headers: Option<Headers>,
    pub remove_headers: Option<Vec<String>>,
    /// `Some(value)` sets the body, `Some(None)` clears it, `None` leaves the
    /// captured body alone — modelling repeater.ts's `'body' in mods` check.
    pub body: Option<Option<String>>,
}

/// A request ready to send: same fields as `rever-ui-repeater`'s
/// `RepeaterRequestSpec`, kept local so a tools crate need not depend on a UI one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestSpec {
    pub url: String,
    pub method: String,
    pub headers: Headers,
    pub body: Option<String>,
}

/// Headers `reqwest` sets itself; a stale captured copy would contradict the
/// request it builds. Everything else (Cookie, Authorization, User-Agent,
/// Referer, Origin, sec-*) is kept — it carries the session the probe needs.
pub fn client_owned(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "host"
            | "content-length"
            | "connection"
            | "transfer-encoding"
            | "keep-alive"
            | "te"
            | "trailer"
            | "upgrade"
            | "accept-encoding"
    ) || lower.starts_with("proxy-")
}

fn keep_client_safe(headers: &Headers) -> Headers {
    headers
        .iter()
        .filter(|(name, _)| !client_owned(name))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

/// A request typed into an editor, made ready for [`crate::send`]: the method in
/// upper case, and without the headers the client writes itself.
pub fn replay_spec(
    url: String,
    method: &str,
    headers: impl IntoIterator<Item = (String, String)>,
    body: Option<String>,
) -> RequestSpec {
    RequestSpec {
        url,
        method: if method.is_empty() {
            "GET".to_owned()
        } else {
            method.to_uppercase()
        },
        headers: headers
            .into_iter()
            .filter(|(name, _)| !client_owned(name))
            .collect(),
        body,
    }
}

/// Remove every header whose name case-insensitively equals `name`.
fn remove_ci(headers: &mut Headers, name: &str) {
    let lower = name.to_ascii_lowercase();
    headers.retain(|existing, _| existing.to_ascii_lowercase() != lower);
}

/// The request to start from: a captured one, or — with no `request_id` — a
/// blank GET to `mods.url`, so a URL not yet captured can still be sent.
fn base_request(
    store: &TrafficStore,
    request_id: Option<&str>,
    mods: Option<&Mods>,
) -> Result<StoredRequest, String> {
    if let Some(id) = request_id {
        return store
            .get(id)
            .cloned()
            .ok_or_else(|| format!("unknown requestId: {id}"));
    }
    if let Some(url) = mods.and_then(|m| m.url.clone()) {
        return Ok(StoredRequest {
            url,
            method: "GET".to_owned(),
            ..StoredRequest::default()
        });
    }
    Err("pass a requestId or modifications.url".to_owned())
}

/// Build a sendable [`RequestSpec`] from a captured request plus overrides.
pub fn build_request_spec(
    store: &TrafficStore,
    request_id: Option<&str>,
    mods: Option<&Mods>,
) -> Result<RequestSpec, String> {
    let stored = base_request(store, request_id, mods)?;
    if mods.is_none_or(|m| m.body.is_none()) {
        stored.check_body_is_whole()?;
    }

    let url = mods.and_then(|m| m.url.clone()).unwrap_or(stored.url);
    let method = mods
        .and_then(|m| m.method.clone())
        .or(Some(stored.method))
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| "GET".to_owned())
        .to_uppercase();

    let mut headers = stored
        .request_headers
        .as_ref()
        .map(keep_client_safe)
        .unwrap_or_default();
    // A captured body is stored as text, so neither that text nor a body a caller puts
    // in its place is in the encoding the capture names. One set below is sent.
    remove_ci(&mut headers, "content-encoding");

    if let Some(remove) = mods.and_then(|m| m.remove_headers.as_ref()) {
        for name in remove {
            remove_ci(&mut headers, name);
        }
    }
    if let Some(set) = mods.and_then(|m| m.set_headers.as_ref()) {
        for (name, value) in set {
            if client_owned(name) {
                continue;
            }
            remove_ci(&mut headers, name);
            headers.insert(name.clone(), value.clone());
        }
    }

    let body = match mods.map(|m| &m.body) {
        Some(Some(body)) => body.clone(),
        // Modifications without `body` leave the captured body alone.
        Some(None) | None => stored.request_post_data,
    };

    Ok(RequestSpec {
        url,
        method,
        headers,
        body,
    })
}

/// A `§` marker typed into a page URL is captured percent-encoded (`%c2%a7`,
/// UTF-8), so it never survives into stored traffic and the fuzz tools reported
/// "marker § not found". Decode it back to a literal `§` in the fields it can
/// appear in. Case-insensitive like the TypeScript's `/%c2%a7/gi`: only the hex
/// letters c and a vary, so four spellings cover it.
pub fn restore_marker(spec: RequestSpec) -> RequestSpec {
    RequestSpec {
        url: restore_in(&spec.url),
        method: spec.method,
        headers: spec
            .headers
            .iter()
            .map(|(name, value)| (name.clone(), restore_in(value)))
            .collect(),
        body: spec.body.as_deref().map(restore_in),
    }
}

/// Parse a `modifications` JSON object into [`Mods`] (the safe repeater subset),
/// as the `repeater_send` / `burst_send` tools accept it.
pub fn parse_mods(value: &Value) -> Option<Mods> {
    let object = value.as_object()?;
    let set_headers = object
        .get("setHeaders")
        .and_then(Value::as_object)
        .map(|map| {
            map.iter()
                .filter_map(|(name, value)| Some((name.clone(), value.as_str()?.to_owned())))
                .collect::<Headers>()
        });
    let remove_headers = object
        .get("removeHeaders")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect::<Vec<_>>()
        });
    // `body`: a string sets it, explicit null clears it, absent leaves it.
    let body = match object.get("body") {
        Some(Value::String(s)) => Some(Some(s.clone())),
        Some(Value::Null) => Some(None),
        _ => None,
    };
    Some(Mods {
        url: object.get("url").and_then(Value::as_str).map(str::to_owned),
        method: object
            .get("method")
            .and_then(Value::as_str)
            .map(str::to_owned),
        set_headers,
        remove_headers,
        body,
    })
}

fn restore_in(s: &str) -> String {
    let mut out = s.to_owned();
    for pat in ["%c2%a7", "%C2%a7", "%c2%A7", "%C2%A7"] {
        if out.contains(pat) {
            out = out.replace(pat, "§");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rever_core::traffic::RequestPatch;
    use serde_json::json;

    fn headers(pairs: &[(&str, &str)]) -> Headers {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn store_with(
        id: &str,
        url: &str,
        method: &str,
        req_headers: Option<Headers>,
        post_data: Option<String>,
    ) -> TrafficStore {
        let mut store = TrafficStore::default();
        store.upsert(
            RequestPatch {
                request_id: id.to_owned(),
                url: Some(url.to_owned()),
                method: Some(method.to_owned()),
                request_headers: req_headers,
                request_post_data: post_data,
                ..RequestPatch::default()
            },
            1_700_000_000_000,
        );
        store
    }

    #[test]
    fn a_request_whose_body_was_left_out_is_not_sent_without_it() {
        let mut store = TrafficStore::default();
        let upload = |id: &str, bytes: usize| StoredRequest {
            request_id: id.to_owned(),
            url: "https://a.test/upload".to_owned(),
            method: "POST".to_owned(),
            request_post_data: Some("x".repeat(bytes)),
            ..StoredRequest::default()
        };
        let whole = rever_core::traffic::MAX_IMPORTED_BODY_BYTES;
        store.import_requests(vec![upload("har:a:0", whole), upload("har:a:1", 1)]);
        assert!(build_request_spec(&store, Some("har:a:0"), None).is_ok());
        let error = build_request_spec(&store, Some("har:a:1"), None).unwrap_err();
        assert!(error.contains("har:a:1 was not kept whole"), "{error}");
        // Changes of other parts do not bring the body back, a body of the caller does.
        let mut mods = Mods {
            method: Some("PUT".to_owned()),
            ..Mods::default()
        };
        assert!(build_request_spec(&store, Some("har:a:1"), Some(&mods)).is_err());
        for body in [Some("y".to_owned()), None] {
            mods.body = Some(body.clone());
            let spec = build_request_spec(&store, Some("har:a:1"), Some(&mods)).unwrap();
            assert_eq!(spec.body, body);
        }
    }

    #[test]
    fn builds_spec_from_captured_request_dropping_only_client_owned_headers() {
        let store = store_with(
            "r1",
            "https://api.example.com/v1/x",
            "post",
            Some(headers(&[
                ("Host", "api.example.com"),
                ("Content-Length", "7"),
                ("Cookie", "sid=abc"),
                ("Authorization", "Bearer t"),
                ("User-Agent", "firefox"),
            ])),
            Some("{\"a\":1}".to_owned()),
        );
        let spec = build_request_spec(&store, Some("r1"), None).unwrap();
        assert_eq!(spec.method, "POST");
        // Session-carrying headers kept; client-owned ones dropped.
        assert_eq!(
            spec.headers.get("Cookie").map(String::as_str),
            Some("sid=abc")
        );
        assert_eq!(
            spec.headers.get("User-Agent").map(String::as_str),
            Some("firefox")
        );
        assert!(!spec.headers.contains_key("Host"));
        assert!(!spec.headers.contains_key("Content-Length"));
        assert_eq!(spec.body.as_deref(), Some("{\"a\":1}"));
    }

    #[test]
    fn a_captured_content_encoding_is_dropped_and_a_given_one_kept() {
        let store = store_with(
            "r1",
            "https://api.example.com/v1/x",
            "POST",
            Some(headers(&[
                ("Content-Encoding", "gzip"),
                ("Content-Type", "application/json"),
            ])),
            Some("\u{1f}\u{fffd}".to_owned()),
        );
        let spec = |mods: Value| build_request_spec(&store, Some("r1"), parse_mods(&mods).as_ref());
        assert_eq!(
            spec(json!({ "body": "{}" })).unwrap().headers,
            headers(&[("Content-Type", "application/json")])
        );
        let given = json!({ "body": "{}", "setHeaders": { "content-encoding": "br" } });
        assert_eq!(
            spec(given).unwrap().headers,
            headers(&[
                ("Content-Type", "application/json"),
                ("content-encoding", "br")
            ])
        );
    }

    #[test]
    fn replay_spec_keeps_session_headers_and_drops_client_owned_ones() {
        let typed = [
            ("Host", "captured.example"),
            ("content-length", "999"),
            ("Accept-Encoding", "identity"),
            ("Proxy-Authorization", "Basic x"),
            ("Cookie", "sid=abc"),
            ("Authorization", "Bearer t"),
            ("Origin", "https://app.example.com"),
            ("sec-fetch-mode", "cors"),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned()));
        let spec = replay_spec(
            "https://api.example.com/x".to_owned(),
            "post",
            typed,
            Some("{}".to_owned()),
        );
        let names: Vec<&str> = spec.headers.keys().map(String::as_str).collect();
        assert_eq!(
            (spec.method.as_str(), names, spec.body.as_deref()),
            (
                "POST",
                vec!["Cookie", "Authorization", "Origin", "sec-fetch-mode"],
                Some("{}")
            )
        );
    }

    #[test]
    fn replay_spec_without_method_is_get() {
        let spec = replay_spec("https://x.test/a".to_owned(), "", [], None);
        assert_eq!(spec.method, "GET");
    }

    #[test]
    fn unknown_request_id_is_error() {
        let store = TrafficStore::default();
        assert!(build_request_spec(&store, Some("nope"), None).is_err());
    }

    #[test]
    fn missing_both_request_id_and_url_is_error() {
        let store = TrafficStore::default();
        assert!(build_request_spec(&store, None, None).is_err());
    }

    #[test]
    fn mods_without_body_keep_the_captured_body_and_null_clears_it() {
        let mut store = TrafficStore::default();
        store.upsert(
            RequestPatch {
                request_id: "r1".to_owned(),
                url: Some("https://x.test/a".to_owned()),
                method: Some("POST".to_owned()),
                request_post_data: Some("a=1".to_owned()),
                ..RequestPatch::default()
            },
            1,
        );
        let kept = parse_mods(&serde_json::json!({ "method": "PUT" }));
        let spec = build_request_spec(&store, Some("r1"), kept.as_ref()).unwrap();
        assert_eq!(spec.body.as_deref(), Some("a=1"));
        let cleared = parse_mods(&serde_json::json!({ "body": null }));
        let spec = build_request_spec(&store, Some("r1"), cleared.as_ref()).unwrap();
        assert_eq!(spec.body, None);
    }

    #[test]
    fn mods_url_alone_gives_empty_get_request() {
        let store = TrafficStore::default();
        let mods = Mods {
            url: Some("https://x.test/a".to_owned()),
            ..Mods::default()
        };
        let spec = build_request_spec(&store, None, Some(&mods)).unwrap();
        assert_eq!(spec.method, "GET");
        assert_eq!(spec.url, "https://x.test/a");
        assert!(spec.headers.is_empty());
        assert_eq!(spec.body, None);
    }

    #[test]
    fn mods_replace_and_remove_headers_case_insensitively() {
        let store = store_with(
            "r1",
            "https://x.test/a",
            "GET",
            Some(headers(&[("X-Token", "old"), ("X-Drop", "1")])),
            None,
        );
        let mods = Mods {
            set_headers: Some(headers(&[("x-token", "new")])),
            remove_headers: Some(vec!["X-DROP".to_owned()]),
            body: Some(Some("payload".to_owned())),
            ..Mods::default()
        };
        let spec = build_request_spec(&store, Some("r1"), Some(&mods)).unwrap();
        assert_eq!(spec.headers.get("x-token").map(String::as_str), Some("new"));
        assert!(!spec.headers.contains_key("X-Token"));
        assert!(!spec.headers.contains_key("X-Drop"));
        assert_eq!(spec.body.as_deref(), Some("payload"));
    }

    #[test]
    fn restores_encoded_marker_c2a7_to_literal_marker() {
        let spec = RequestSpec {
            url: "https://x.test/a?q=%c2%a7".to_owned(),
            method: "GET".to_owned(),
            headers: headers(&[("X-Mark", "%C2%A7")]),
            body: Some("b=%c2%A7".to_owned()),
        };
        let restored = restore_marker(spec);
        assert_eq!(restored.url, "https://x.test/a?q=§");
        assert_eq!(
            restored.headers.get("X-Mark").map(String::as_str),
            Some("§")
        );
        assert_eq!(restored.body.as_deref(), Some("b=§"));
    }
}
