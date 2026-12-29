//! Which captured requests are calls of a site's API. The request and its answer decide,
//! never the name in the address.

use std::borrow::Cow;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::traffic::{Headers, StoredRequest};

/// What kind of call a captured request is. Two kinds seen at one address are one
/// endpoint, and the later variant names it.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "camelCase")]
pub enum CallKind {
    /// Sent by a script of the page.
    #[default]
    Call,
    /// A form that posts: its answer is a page load.
    Form,
    /// A file the page's address bar would save or show instead of a page.
    Download,
    /// Server-sent events.
    EventStream,
    WebSocket,
}

impl CallKind {
    pub fn is_call(&self) -> bool {
        *self == Self::Call
    }

    /// The locale key of its name.
    pub fn text_key(self) -> &'static str {
        match self {
            Self::Call => "callKind.call",
            Self::Form => "callKind.form",
            Self::Download => "callKind.download",
            Self::EventStream => "callKind.eventStream",
            Self::WebSocket => "panel.websocket",
        }
    }

    /// The short word a list shows before the address: the method, or what the call is
    /// when its method says nothing.
    pub fn verb(self, method: &str) -> &str {
        match self {
            Self::WebSocket => "WS",
            Self::EventStream => "SSE",
            _ => method,
        }
    }

    /// Whether it stays open, so that it may never have a status or an end.
    pub fn is_open_ended(self) -> bool {
        matches!(self, Self::EventStream | Self::WebSocket)
    }
}

impl fmt::Display for CallKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Call => "call",
            Self::Form => "form post",
            Self::Download => "download",
            Self::EventStream => "event stream",
            Self::WebSocket => "WebSocket",
        })
    }
}

/// The kind of call `row` is, or `None` for a page, a part of a page and anything else
/// that is no API. A JSONP script is decided where its answer is read
/// (`rever_api_export::capture::is_api_call`).
pub fn call_kind(row: &StoredRequest) -> Option<CallKind> {
    let asked = |name| header(row.request_headers.as_ref(), name);
    let get = row.method.is_empty() || row.method.eq_ignore_ascii_case("GET");
    let streams =
        is_event_stream(row.mime_type.as_deref()) || (get && is_event_stream(asked("accept")));
    let script = if streams {
        CallKind::EventStream
    } else {
        CallKind::Call
    };
    match row.resource_type.to_ascii_lowercase().as_str() {
        "websocket" => Some(CallKind::WebSocket),
        "eventsource" => Some(CallKind::EventStream),
        "xhr" | "fetch" => Some(script),
        "document" => navigation(row),
        // A HAR without resource types labels a stream, a binary fetch and a redirect so.
        "other" => match asked("sec-fetch-dest")
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("empty") => Some(script),
            Some("document" | "iframe" | "frame") => navigation(row),
            None if !get && posts_a_form(asked("content-type")) => Some(CallKind::Form),
            _ => (get && is_event_stream(row.mime_type.as_deref())).then_some(script),
        },
        _ => None,
    }
}

/// A request that loads a page is a call when it posts a form, and when its answer is a
/// file: sent as an attachment, or of a type that is neither a page nor a part of one.
fn navigation(row: &StoredRequest) -> Option<CallKind> {
    if !row.method.is_empty() && !row.method.eq_ignore_ascii_case("GET") {
        return Some(CallKind::Form);
    }
    let attached = header(row.response_headers.as_ref(), "content-disposition")
        .is_some_and(|value| essence(value).eq_ignore_ascii_case("attachment"));
    let answered = matches!(row.status, Some(200..=299));
    (answered && (attached || row.mime_type.as_deref().is_some_and(is_file)))
        .then_some(CallKind::Download)
}

/// Whether a media type is a file's: not a page, nor a style, a script, a picture, a
/// font or media, which a page is made of.
fn is_file(mime: &str) -> bool {
    let mime = essence(mime).to_ascii_lowercase();
    !mime.is_empty()
        && !["text/html", "application/xhtml+xml", "text/css"].contains(&mime.as_str())
        && !["image/", "audio/", "video/"]
            .iter()
            .any(|kind| mime.starts_with(kind))
        && !["javascript", "ecmascript", "font", "wasm"]
            .iter()
            .any(|kind| mime.contains(kind))
}

fn posts_a_form(content_type: Option<&str>) -> bool {
    content_type.map(essence).is_some_and(|kind| {
        kind.eq_ignore_ascii_case("application/x-www-form-urlencoded")
            || kind.eq_ignore_ascii_case("multipart/form-data")
    })
}

/// Whether a media type, with or without parameters, is that of server-sent events.
pub fn is_event_stream(media: Option<&str>) -> bool {
    media.is_some_and(|media| essence(media).eq_ignore_ascii_case("text/event-stream"))
}

/// A header value without its parameters.
fn essence(value: &str) -> &str {
    value.split(';').next().unwrap_or_default().trim()
}

fn header<'a>(headers: Option<&'a Headers>, name: &str) -> Option<&'a str> {
    headers?
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim())
}

/// `url` as the site's HTTP address: `ws` is `http` and `wss` is `https`, so a socket
/// belongs to the site it was opened from.
pub fn http_address(url: &str) -> Cow<'_, str> {
    let scheme = |from: &str| {
        url.split_at_checked(from.len())
            .filter(|(start, _)| start.eq_ignore_ascii_case(from))
            .map(|(_, rest)| rest)
    };
    match (scheme("ws://"), scheme("wss://")) {
        (Some(rest), _) => Cow::Owned(format!("http://{rest}")),
        (_, Some(rest)) => Cow::Owned(format!("https://{rest}")),
        _ => Cow::Borrowed(url),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Option<Headers> {
        Some(
            pairs
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
        )
    }

    /// An answered page load.
    fn page(method: &str, status: u16, mime: &str) -> StoredRequest {
        StoredRequest {
            method: method.to_owned(),
            resource_type: "Document".to_owned(),
            status: Some(status),
            mime_type: Some(mime.to_owned()),
            ..StoredRequest::default()
        }
    }

    #[test]
    fn a_form_post_is_a_call_whatever_it_answers() {
        for (status, mime) in [(200, "text/html"), (303, ""), (204, ""), (422, "text/html")] {
            assert_eq!(
                call_kind(&page("POST", status, mime)),
                Some(CallKind::Form),
                "{status} {mime}"
            );
        }
        // Sent, and no answer yet.
        let mut waiting = page("POST", 200, "");
        waiting.status = None;
        assert_eq!(call_kind(&waiting), Some(CallKind::Form));
    }

    #[test]
    fn a_page_and_its_parts_are_no_calls() {
        for mime in [
            "text/html",
            "TEXT/HTML; charset=utf-8",
            "application/xhtml+xml",
            "",
        ] {
            assert_eq!(call_kind(&page("GET", 200, mime)), None, "{mime}");
        }
        for (kind, mime) in [
            ("Stylesheet", "text/css"),
            ("Script", "text/javascript"),
            ("Image", "image/png"),
            ("Font", "font/woff2"),
            ("Media", "video/mp4"),
            ("Manifest", "application/json"),
            ("Other", "application/octet-stream"),
        ] {
            let part = StoredRequest {
                resource_type: kind.to_owned(),
                ..page("GET", 200, mime)
            };
            assert_eq!(call_kind(&part), None, "{kind}");
        }
        // A picture opened by its own address is no API either.
        for mime in [
            "image/png",
            "text/css",
            "application/javascript",
            "font/woff2",
        ] {
            assert_eq!(call_kind(&page("GET", 200, mime)), None, "{mime}");
        }
    }

    #[test]
    fn a_file_the_browser_saves_is_a_download() {
        for mime in [
            "text/csv",
            "application/pdf",
            "application/json",
            "application/zip",
        ] {
            assert_eq!(
                call_kind(&page("GET", 200, mime)),
                Some(CallKind::Download),
                "{mime}"
            );
        }
        // An attachment is a file whatever its type.
        for mime in ["text/html", "image/png", ""] {
            let file = StoredRequest {
                response_headers: headers(&[("Content-Disposition", "Attachment; filename=a")]),
                ..page("GET", 200, mime)
            };
            assert_eq!(call_kind(&file), Some(CallKind::Download), "{mime}");
        }
        // An error page of another type is no file, nor is a part shown in place.
        assert_eq!(call_kind(&page("GET", 404, "application/json")), None);
        let shown = StoredRequest {
            response_headers: headers(&[("content-disposition", "inline; filename=attachment")]),
            ..page("GET", 200, "image/png")
        };
        assert_eq!(call_kind(&shown), None);
    }

    #[test]
    fn a_stream_and_a_socket_are_calls_without_an_answer() {
        let open = |kind: &str, accept: &str| StoredRequest {
            method: "GET".to_owned(),
            resource_type: kind.to_owned(),
            request_headers: headers(&[("Accept", accept)]),
            ..StoredRequest::default()
        };
        assert_eq!(
            call_kind(&open("XHR", "text/event-stream")),
            Some(CallKind::EventStream)
        );
        assert_eq!(call_kind(&open("XHR", "*/*")), Some(CallKind::Call));
        assert_eq!(
            call_kind(&open("WebSocket", "*/*")),
            Some(CallKind::WebSocket)
        );
        assert!(CallKind::WebSocket.is_open_ended() && !CallKind::Form.is_open_ended());
    }

    #[test]
    fn a_har_without_types_tells_a_form_and_a_page_by_its_headers() {
        let other = |method: &str, sent: &[(&str, &str)], status, mime: &str| StoredRequest {
            resource_type: "Other".to_owned(),
            request_headers: headers(sent),
            ..page(method, status, mime)
        };
        let form = [("Content-Type", "application/x-www-form-urlencoded")];
        assert_eq!(
            call_kind(&other("POST", &form, 303, "")),
            Some(CallKind::Form)
        );
        let navigated = [("Sec-Fetch-Dest", "document")];
        assert_eq!(
            call_kind(&other("GET", &navigated, 200, "text/csv")),
            Some(CallKind::Download)
        );
        assert_eq!(call_kind(&other("GET", &navigated, 302, "")), None);
        assert_eq!(call_kind(&other("GET", &[], 200, "text/csv")), None);
        assert_eq!(call_kind(&other("POST", &[], 200, "text/plain")), None);
    }

    #[test]
    fn a_socket_address_reads_as_the_site_it_belongs_to() {
        assert_eq!(http_address("ws://a.test:81/x"), "http://a.test:81/x");
        assert_eq!(http_address("WSS://a.test/x?y"), "https://a.test/x?y");
        assert_eq!(http_address("https://a.test/ws://"), "https://a.test/ws://");
    }
}
