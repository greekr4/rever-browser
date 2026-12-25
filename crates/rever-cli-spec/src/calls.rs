//! Which captured requests a list of the site's API counts, and when. The Client shelf, the
//! exports, the API Map and `list_endpoints` ask here, so all count the same calls. A static
//! file that a script fetched is one too: the map has a switch for those, and the others
//! leave them out ([`crate::cli_spec::fetched_asset`]).

use std::borrow::Cow;

use rever_core::call_kind::{CallKind, call_kind};
use rever_core::traffic::StoredRequest;

use crate::cli_spec::jsonp_script;

/// Whether the captured request is a call of the site's API: one of a [`CallKind`], or a
/// JSONP script.
pub fn is_api_call(row: &StoredRequest) -> bool {
    call_kind(row).is_some()
        || (row.resource_type.eq_ignore_ascii_case("script")
            && row.url.contains('?')
            && url::Url::parse(&row.url).is_ok_and(|url| {
                // A base64 body is not read here: JSONP is text.
                let body = row
                    .response_body
                    .as_deref()
                    .filter(|_| row.response_body_base64 != Some(true));
                jsonp_script(&row.method, &url, row.mime_type.as_deref(), body)
            }))
}

/// Whether an API call is ready for a list: it was answered, or it is a stream or a
/// socket, which stays open and may never have a status. The question a browser asks before
/// a call to another origin (`OPTIONS`) is no call of the page.
pub fn is_listed_call(row: &StoredRequest) -> bool {
    is_api_call(row)
        && !row.method.eq_ignore_ascii_case("OPTIONS")
        && (row.status.is_some() || call_kind(row).is_some_and(CallKind::is_open_ended))
}

/// The request body as the compiler gets it. It reads no field from a part of a body. Of a
/// file it only notes that there was one, and of an upload the name before each part, so of
/// those it gets what the capture has: that is seldom all of a large file.
pub fn body_to_compile(row: &StoredRequest) -> Option<String> {
    let file = || {
        let mut headers = row.request_headers.iter().flatten();
        let content_type = headers.find(|(name, _)| name.eq_ignore_ascii_case("content-type"));
        let media = content_type.map(|(_, value)| value.trim_start().to_ascii_lowercase());
        media.is_some_and(|media| FILES.iter().any(|file| media.starts_with(file)))
    };
    row.whole_request_text()
        .or_else(|| row.request_text().filter(|_| file()))
        .map(Cow::into_owned)
}

/// How the media type of a file or of an upload begins.
const FILES: [&str; 5] = [
    "multipart/",
    "application/octet-stream",
    "audio/",
    "image/",
    "video/",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_call_is_listed_once_it_is_answered_and_a_question_of_the_browser_never() {
        let row = |method: &str, kind: &str, status: Option<u16>| StoredRequest {
            method: method.to_owned(),
            resource_type: kind.to_owned(),
            status,
            ..StoredRequest::default()
        };
        for (row, listed) in [
            (row("GET", "XHR", Some(200)), true),
            (row("POST", "Fetch", None), false),
            (row("GET", "WebSocket", None), true),
            (row("GET", "EventSource", None), true),
            (row("OPTIONS", "Fetch", Some(204)), false),
            (row("GET", "Image", Some(200)), false),
        ] {
            assert_eq!(is_listed_call(&row), listed, "{row:?}");
        }
    }
}
