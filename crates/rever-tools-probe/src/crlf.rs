//! Inject CRLF payloads at the `§`
//! marker and report whether an injected header or script survived into the
//! response (header injection / log forgery / open-redirect chains).

use std::sync::{LazyLock, PoisonError};
use std::time::Duration;

use percent_encoding::percent_decode_str;
use regex::Regex;
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef};
use rever_tools_api::utils::{ToolResult, err, ok};
use rever_tools_http::{RequestSpec, SendOutcome, build_request_spec, restore_marker, send};
use serde_json::{Value, json};

use crate::args::{strings, text, validate};
use crate::common::{has_marker, is_json, json_string_text, mark_param, random_number};
use crate::{pretty, schema};

/// The default CRLF payload set, verbatim from crlf.ts.
const CRLF_PAYLOADS: &[&str] = &[
    "\r\nX-Injected: 1",
    "%0d%0aX-Injected:%201",
    "%0d%0aSet-Cookie:%20injected=1",
    "\r\n\r\n<script>alert(1)</script>",
    // unicode CR/LF bypass
    "%E5%98%8A%E5%98%8DX-Injected: 1",
    "%0aSet-Cookie:%20pwn=1",
];

const SEND_TIMEOUT: Duration = Duration::from_secs(15);
/// The payloads that a result names because their hit cannot be proven.
const CANDIDATES: usize = 5;

/// The part of a script that is another one in each request ([`Sent`]), and what stands around
/// the number there: raw and in percent codes.
const SAYS: [(&str, &str, &str); 2] = [
    ("alert(1)", "alert(", ")"),
    ("alert%281%29", "alert%28", "%29"),
];

/// The value 1 of a header that a payload plants (`X-Injected: 1`, `Set-Cookie: a=1`), raw or in
/// percent codes. It is another one in each request too.
static ONE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)((?:[\r\n]|%(?:25)*0[ad]|%E5%98%8[ad])[a-z0-9-]+(?::|%3a)(?:%20|\+|[ \t])*",
        r"(?:[a-z0-9_.-]+(?:=|%3d))?)1($|[^0-9a-z])",
    ))
    .expect("built-in pattern compiles")
});

/// A payload as one request sends it.
struct Sent {
    text: String,
    /// What no other request has: the answer can hold what another check sent, a list that others
    /// write into at the same time or a header that a proxy keeps.
    number: String,
    /// The start of the script of the payload, with that number. Its end can be missing in an
    /// answer: the site said before how long its own body is.
    script: String,
}

impl Sent {
    fn new(payload: &str) -> Self {
        let number = random_number().to_string();
        let mut text = payload.to_owned();
        for (says, before, behind) in SAYS {
            text = text.replace(says, &format!("{before}{number}{behind}"));
        }
        // Twice: what ends the value of one header can begin the next one.
        for _ in 0..2 {
            let with = format!("${{1}}{number}${{2}}");
            text = ONE.replace_all(&text, with).into_owned();
        }
        Self {
            text,
            script: format!("<script>alert({number})"),
            number,
        }
    }

    /// The headers that it plants, a name in lower case and a value each: the lines behind its
    /// line breaks. U+560A and U+560D end in the bytes of a line break, and some servers write
    /// only those.
    fn headers(&self) -> Vec<(String, String)> {
        let mut text = self.text.clone();
        // A value can go through more than one decoder on its way.
        for _ in 0..3 {
            text = percent_decode_str(&text).decode_utf8_lossy().into_owned();
        }
        let lines = text.split(['\r', '\n', '\u{560a}', '\u{560d}']).skip(1);
        let headers = lines.filter_map(|line| line.split_once(':'));
        headers
            .map(|(name, value)| {
                // Behind a `;` stands how long a cookie lasts and where.
                let value = value.split(';').next().unwrap_or_default();
                let value = value.trim_start_matches(['+', ' ', '\t']).trim_end();
                (name.trim().to_ascii_lowercase(), value.to_owned())
            })
            .filter(|(name, value)| !name.is_empty() && !value.is_empty())
            .collect()
    }
}

/// What an answer says of a payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Shown {
    Nothing,
    /// It looks like a split header, and nobody can say that it is of this request.
    Candidate(&'static str),
    Proof,
}

/// Why a header without a number is no proof.
const NO_NUMBER: &str = "the header of this payload came back, but its value has no number of this request, so the site or another request can have written it";
/// Why a script is none when the text goes to no header.
const NO_HEADER: &str = "the script of this request begins the body, but no header of the answer has the text of the same payload without its line breaks, so the site can have written it there";
/// Why a script without a control is none.
const NO_CONTROL: &str = "the script of this request begins the body, but the same payload without its line breaks got no answer to compare";

/// Replace every `§` marker in the url, header values, and body with `payload`. A JSON
/// body takes it escaped: a raw line break there is a body no server reads.
fn substitute(base: &RequestSpec, payload: &str) -> RequestSpec {
    RequestSpec {
        url: base.url.replace('§', payload),
        method: base.method.clone(),
        headers: base
            .headers
            .iter()
            .map(|(name, value)| (name.clone(), value.replace('§', payload)))
            .collect(),
        body: base.body.as_deref().map(|body| {
            if is_json(base) {
                body.replace('§', &json_string_text(payload))
            } else {
                body.replace('§', payload)
            }
        }),
        binary_body: base.binary_body.clone(),
    }
}

/// Whether a header that `sent` plants is among `headers`, those of the answer with their names in
/// lower case. It is one when its name and the start of its value are the planted ones: a site can
/// have a header of that name by itself, or a cookie that repeats the text inside of its value.
/// What stood behind the text in the header of the site is now the end of the planted one.
fn header_shown(headers: &[(String, String)], sent: &Sent) -> Shown {
    let mut shown = Shown::Nothing;
    for (name, value) in sent.headers() {
        let own = headers.iter().filter(|(known, _)| *known == name);
        let mut behind = own.filter_map(|(_, got)| got.trim_start().strip_prefix(value.as_str()));
        let found = if value.contains(&sent.number) {
            behind.next().map(|_| Shown::Proof)
        } else if ["set-cookie", "x-injected"].contains(&name.as_str()) {
            let whole = |rest: &str| !rest.starts_with(|c: char| c.is_alphanumeric());
            behind
                .find(|rest| whole(rest))
                .map(|_| Shown::Candidate(NO_NUMBER))
        } else {
            None
        };
        shown = shown.max(found.unwrap_or(Shown::Nothing));
    }
    shown
}

/// Whether a payload carries a CR or an LF, raw or percent-encoded.
fn has_crlf(payload: &str) -> bool {
    payload.contains(['\r', '\n'])
        || ["%0d", "%0a", "%0D", "%0A"]
            .iter()
            .any(|encoded| payload.contains(encoded))
}

/// Whether `body` begins with the script of the payload that was `sent`, and with what the
/// payload has before that script: behind its first empty line, or behind its last line break
/// when it has none. The headers end at the empty line, so what stands behind it is the start of
/// the body. In a page or a list that shows the text something of the site stands before it, and
/// the line breaks in a text that is said back.
fn begins_body(sent: &Sent, body: &str) -> bool {
    static EMPTY_LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\n\r?\n").expect("valid"));
    let text = percent_decode_str(&sent.text).decode_utf8_lossy();
    let Some((before, _)) = text.split_once(&sent.script) else {
        return false;
    };
    let own = match EMPTY_LINE.find(before) {
        Some(end) => &before[end.end()..],
        None => before.rsplit(['\r', '\n']).next().unwrap_or_default(),
    };
    body.split_once(&sent.script)
        .is_some_and(|(before, _)| before == own)
}

/// What the script at the start of the body of `out` says, by the answer to the `plain` payload,
/// the same one without its line breaks. An app that echoes the value shows that one too, and
/// that is a reflection and no CRLF injection. Where the headers were split the text goes to a
/// header, so the `plain` one stands in it whole. An answer of another kind, or none, says
/// nothing.
fn script_shown(out: &SendOutcome, control: &SendOutcome, plain: &Sent) -> Shown {
    let in_header = |(_, value): &(String, String)| value.contains(&plain.number);
    if control.body.contains(&plain.script) {
        Shown::Nothing
    } else if control.error.is_some() || control.status != out.status {
        Shown::Candidate(NO_CONTROL)
    } else if !control.headers.iter().any(in_header) {
        Shown::Candidate(NO_HEADER)
    } else {
        Shown::Proof
    }
}

/// The payload with every CR and LF taken out, raw or percent-encoded.
fn without_crlf(payload: &str) -> String {
    let mut out = payload.replace(['\r', '\n'], "");
    for encoded in ["%0d", "%0a", "%0D", "%0A"] {
        out = out.replace(encoded, "");
    }
    out
}

pub struct CrlfTest;

impl Tool for CrlfTest {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "crlf_test",
            "Inject CRLF payloads into a request URL/body/header (marker `§`) and report whether injected headers appear in the response (header injection / log forgery / open redirect chains).",
            schema(
                json!({
                    "requestId": { "type": "string", "description": "Base requestId with § marker, or with the parameter named by `param`" },
                    "param": {
                        "type": "string",
                        "description": "Mark this query parameter or form field yourself; then the request needs no staged § marker"
                    },
                    "payloads": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Override default CRLF payloads (max 500). The value 1 of a header (`X-Injected: 1`, `Set-Cookie: a=1`) and `alert(1)` become a number of their own in each request; a hit without one is only a candidate"
                    }
                }),
                &["requestId"],
            ),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            if let Err(refusal) = validate(&self.def(), &args) {
                return refusal;
            }
            let request_id = text(&args, "requestId").unwrap_or_default().to_owned();

            // Lock the store only long enough to build the spec; the sends below
            // must not hold it.
            let mut base = {
                let store = ctx.traffic.lock().unwrap_or_else(PoisonError::into_inner);
                match build_request_spec(&store, Some(&request_id), None) {
                    Ok(spec) => restore_marker(spec),
                    Err(error) => return err(error),
                }
            };
            if let Some(param) = text(&args, "param")
                && !mark_param(&mut base.url, &mut base.body, param)
            {
                return err(format!(
                    "param {param} is neither a query parameter nor a form field of the request"
                ));
            }
            if !has_marker(&base) {
                return err(
                    "marker § not found in request: pass param (the query parameter or form field to test) or stage a request with a § marker first",
                );
            }

            let list = strings(&args, "payloads")
                .filter(|list| !list.is_empty())
                .unwrap_or_else(|| CRLF_PAYLOADS.iter().map(|p| (*p).to_owned()).collect());
            // zod's `.max(500)`: don't fan out past the cap.
            let list: Vec<String> = list.into_iter().take(500).collect();

            let mut results = Vec::with_capacity(list.len());
            let (mut vulnerable, mut candidates) = (false, Vec::new());
            for payload in &list {
                let sent = Sent::new(payload);
                let out = send(&substitute(&base, &sent.text), SEND_TIMEOUT).await;
                let header = header_shown(&out.headers, &sent);
                let mut shown = header;
                // The control that tells a reflection from an injection goes out
                // only once the script showed up.
                if has_crlf(payload) && begins_body(&sent, &out.body) {
                    let plain = Sent::new(&without_crlf(payload));
                    let control = send(&substitute(&base, &plain.text), SEND_TIMEOUT).await;
                    shown = shown.max(script_shown(&out, &control, &plain));
                }
                vulnerable |= shown == Shown::Proof;
                if let Shown::Candidate(why) = shown {
                    candidates.push(json!({
                        "tag": "crlf",
                        "severity": "low",
                        "category": "vuln",
                        "status": "candidate",
                        "title": "A split header that cannot be proven",
                        "detail": why,
                        "payload": sent.text,
                    }));
                }
                let headers: serde_json::Map<String, Value> = out
                    .headers
                    .iter()
                    .map(|(name, value)| (name.clone(), json!(value)))
                    .collect();
                results.push(json!({
                    "payload": sent.text,
                    "status": out.status,
                    "injectedHeaderPresent": header != Shown::Nothing,
                    "responseHeaders": headers,
                    "bodyHasScript": out.body.contains(&sent.script),
                    "injected": shown == Shown::Proof,
                }));
            }

            let mut said = json!({ "vulnerable": vulnerable });
            // A proof says more than they do.
            if !vulnerable && !candidates.is_empty() {
                candidates.truncate(CANDIDATES);
                said["findings"] = json!(candidates);
            }
            said["results"] = json!(results);
            ok(pretty(&said))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rever_core::traffic::Headers;

    /// The fourth default payload without its line breaks.
    const PLAIN: &str = "<script>alert(1)</script>";

    fn spec(url: &str, headers: &[(&str, &str)], body: Option<&str>) -> RequestSpec {
        RequestSpec {
            url: url.to_owned(),
            method: "GET".to_owned(),
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect::<Headers>(),
            body: body.map(str::to_owned),
            binary_body: None,
        }
    }

    #[test]
    fn finds_marker_anywhere_in_url_header_or_body() {
        assert!(has_marker(&spec("https://x.test/a?q=§", &[], None)));
        assert!(has_marker(&spec("https://x.test/a", &[("X-H", "§")], None)));
        assert!(has_marker(&spec("https://x.test/a", &[], Some("b=§"))));
        assert!(!has_marker(&spec(
            "https://x.test/a",
            &[("X-H", "v")],
            Some("b=1")
        )));
    }

    #[test]
    fn substitution_replaces_markers_in_all_fields_with_payload() {
        let base = spec("https://x.test/a?q=§", &[("X-H", "pre§post")], Some("b=§"));
        let out = substitute(&base, "\r\nX-Injected: 1");
        assert_eq!(out.url, "https://x.test/a?q=\r\nX-Injected: 1");
        assert_eq!(
            out.headers.get("X-H").map(String::as_str),
            Some("pre\r\nX-Injected: 1post")
        );
        assert_eq!(out.body.as_deref(), Some("b=\r\nX-Injected: 1"));
        // A field without a marker is untouched.
        assert_eq!(out.method, "GET");
    }

    fn headers(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    /// A payload with the number 7, as if a request had it.
    fn sent(payload: &str) -> Sent {
        let Sent {
            text,
            number,
            script,
        } = Sent::new(payload);
        let seven = |text: String| text.replace(&number, "7");
        Sent {
            text: seven(text),
            script: seven(script),
            number: "7".to_owned(),
        }
    }

    #[test]
    fn a_planted_header_counts_by_its_name_and_the_start_of_its_value() {
        const NONE: Shown = Shown::Nothing;
        const OPEN: Shown = Shown::Candidate(NO_NUMBER);
        for (payload, name, value, shown) in [
            (CRLF_PAYLOADS[0], "x-injected", "7", Shown::Proof),
            // The rest of the header of the site comes behind it.
            (CRLF_PAYLOADS[1], "x-injected", "7?from=app", Shown::Proof),
            (CRLF_PAYLOADS[4], "x-injected", "7", Shown::Proof),
            (
                CRLF_PAYLOADS[2],
                "set-cookie",
                "injected=7; Path=/",
                Shown::Proof,
            ),
            (CRLF_PAYLOADS[5], "set-cookie", "pwn=7", Shown::Proof),
            ("\r\nX-Own: 1", "x-own", "7", Shown::Proof),
            // Of the site, or of another request.
            (CRLF_PAYLOADS[0], "x-injected", "1", NONE),
            (CRLF_PAYLOADS[0], "x-injected", "for X-Injected: 7", NONE),
            (CRLF_PAYLOADS[0], "x-other", "7", NONE),
            (CRLF_PAYLOADS[2], "x-injected", "7", NONE),
            (CRLF_PAYLOADS[2], "set-cookie", "last=injected=7", NONE),
            (CRLF_PAYLOADS[2], "set-cookie", "pwn=7", NONE),
            (CRLF_PAYLOADS[5], "set-cookie", "pwn=1", NONE),
            // A caller's own, without a place for the number.
            ("%0aX-Injected: on", "x-injected", "on", OPEN),
            ("%0aX-Injected: on", "x-injected", "once", NONE),
            (
                "%0aSet-Cookie: sid=evil",
                "set-cookie",
                "sid=evil; Path=/",
                OPEN,
            ),
            ("%0aSet-Cookie: sid=evil", "set-cookie", "a=sid=evil", NONE),
            (
                "%0aContent-Type: text/html",
                "content-type",
                "text/html",
                NONE,
            ),
        ] {
            let said = header_shown(&headers(&[(name, value)]), &sent(payload));
            assert_eq!(said, shown, "{payload:?} {name}: {value}");
        }
    }

    #[test]
    fn a_script_is_a_proof_when_the_text_goes_to_a_header_and_not_to_the_body() {
        let answer = |status: u16, header: &str, body: &str, error: Option<&str>| SendOutcome {
            status,
            headers: headers(&[("x-note", header)]),
            body: body.to_owned(),
            elapsed_ms: 1,
            error: error.map(str::to_owned),
            ..SendOutcome::default()
        };
        let plain = sent(PLAIN);
        let text = plain.text.as_str();
        let out = answer(200, "", text, None);
        for (control, shown) in [
            (answer(200, text, "<p>Saved</p>", None), Shown::Proof),
            (answer(200, text, text, None), Shown::Nothing),
            // The text goes to no header, and what another check sent stands in the body now.
            (answer(200, "", "tea", None), Shown::Candidate(NO_HEADER)),
            // It was refused, or no answer came: nobody knows what the site shows.
            (
                answer(503, text, "busy", None),
                Shown::Candidate(NO_CONTROL),
            ),
            (
                answer(200, text, "", Some("cut")),
                Shown::Candidate(NO_CONTROL),
            ),
        ] {
            let said = script_shown(&out, &control, &plain);
            assert_eq!(said, shown, "{} {}", control.status, control.body);
        }
    }

    #[test]
    fn a_split_header_puts_the_script_at_the_start_of_the_body() {
        for (payload, body, begins) in [
            (
                CRLF_PAYLOADS[3],
                "<script>alert(7)</script>\r\nX-Rest: y",
                true,
            ),
            // The site said before that its body has 25 bytes.
            (CRLF_PAYLOADS[3], "<script>alert(7)</script", true),
            // The site says the text back, or writes it into something of its own.
            (CRLF_PAYLOADS[3], "\r\n\r\n<script>alert(7)</script>", false),
            (
                CRLF_PAYLOADS[3],
                r#"["\r\n<script>alert(7)</script>"]"#,
                false,
            ),
            (
                CRLF_PAYLOADS[3],
                "<p>\r\n\r\n<script>alert(7)</script></p>",
                false,
            ),
            (CRLF_PAYLOADS[3], "<script>alert(1)</script>", false),
            // A payload of somebody's own, in the spelling of an address.
            (
                "%0d%0aX: y%0D%0A%0D%0A%3Ch1%3EHi%3C/h1%3E%3Cscript%3Ealert(1)%3C/script%3E",
                "<h1>Hi</h1><script>alert(7)</script>",
                true,
            ),
            ("%0d%0a%0d%0a<h1>Hi</h1>", "<h1>Hi</h1>", false),
            // Its body has lines of its own, behind an empty line of any kind.
            (
                "\r\n\r\n<p>\r\n<script>alert(1)</script>",
                "<p>\r\n<script>alert(7)</script>",
                true,
            ),
            (
                "\r\n\n<p>\n\n<script>alert(1)</script>",
                "<p>\n\n<script>alert(7)</script>",
                true,
            ),
            (
                "%0a%0d%0a<p>%0a<script>alert(1)</script>",
                "<p>\n<script>alert(7)</script>",
                true,
            ),
            (
                "\n\n<p>\n<script>alert(1)</script>",
                "<script>alert(7)</script>",
                false,
            ),
            // Without an empty line the text behind the last break is what counts.
            (
                "\r\nX: y\r\n<b><script>alert(1)</script>",
                "<b><script>alert(7)</script>",
                true,
            ),
        ] {
            assert_eq!(
                begins_body(&sent(payload), body),
                begins,
                "{payload:?} {body:?}"
            );
        }
    }

    #[test]
    fn each_request_has_a_number_of_its_own() {
        for payload in CRLF_PAYLOADS {
            let (one, other) = (Sent::new(payload), Sent::new(payload));
            assert!(one.text.contains(&one.number) && other.text.contains(&other.number));
            assert!(one.number != other.number && !other.text.contains(&one.number));
        }
        // Only the value of a header is one.
        for payload in [
            "\r\nLocation: http://a.test:1/",
            "\r\nX-Injected: 10",
            "a: 1",
            "=1",
        ] {
            assert_eq!(Sent::new(payload).text, payload);
        }
        assert_eq!(
            sent("%0aX-A%3A%201%0aSet-Cookie:+b%3D1;").text,
            "%0aX-A%3A%207%0aSet-Cookie:+b%3D7;"
        );
    }

    #[test]
    fn the_control_payload_is_the_one_sent_without_its_line_breaks() {
        assert_eq!(without_crlf(CRLF_PAYLOADS[3]), PLAIN);
        assert_eq!(without_crlf("%0d%0aX-Injected:%201"), "X-Injected:%201");
        assert!(has_crlf(CRLF_PAYLOADS[1]));
        assert!(!has_crlf(PLAIN));
    }

    #[test]
    fn default_payload_set_matches_crlf_ts() {
        assert_eq!(CRLF_PAYLOADS.len(), 6);
        assert_eq!(CRLF_PAYLOADS[0], "\r\nX-Injected: 1");
        assert_eq!(CRLF_PAYLOADS[3], "\r\n\r\n<script>alert(1)</script>");
    }
}
