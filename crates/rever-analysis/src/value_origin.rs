//! Where a value that a request sent comes from: the answer, the cookie, the page file or
//! the redirect that held it before a page first sent it. The report of an API scan asks
//! for the credentials of a site, the tool `value_origin` for one field of one request.
//!
//! Nothing is sent and nothing is kept. Each body is searched up to [`BODY_SEARCHED`] bytes
//! and all of them up to [`TOTAL_SEARCHED`].

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::LazyLock;

use percent_encoding::percent_decode_str;
use regex::{Regex, RegexBuilder};
use rever_cli_spec::field_name::key_segment;
use rever_core::endpoint_path::{id_ending, is_area};
use rever_core::traffic::{StoredRequest, is_static_request, skips_body};
use serde_json::Value;
use url::Url;

use crate::endpoints::{endpoint_key, endpoint_parts, site_of};
use crate::operation::operation_of;

/// Bytes of one body searched for a value. A longer body is searched up to here only.
pub const BODY_SEARCHED: usize = 2 * 1024 * 1024;
/// Bytes of all bodies searched, so that a search ends soon.
pub const TOTAL_SEARCHED: usize = 16 * 1024 * 1024;
/// Bytes of a value searched for. A longer value is not searched.
pub const VALUE_MAX: usize = 8 * 1024;
/// Bytes of all values searched at once, so the pattern stays small.
const PATTERN_MAX: usize = 64 * 1024;
/// Bytes of the compiled pattern: 8 KB of signs or of Korean in every spelling fit in.
const COMPILED_MAX: usize = 64 * 1024 * 1024;

/// `text` cut to at most `max` bytes, at a character boundary.
pub fn cut(text: &str, max: usize) -> &str {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// The values of one search.
pub struct Values<'t> {
    /// Longest first.
    texts: Vec<&'t str>,
    known: HashSet<&'t str>,
    pattern: Option<Regex>,
    /// See [`Values::whole`].
    whole: bool,
}

impl<'t> Values<'t> {
    /// `values` as they are, also inside a longer word: only for long ones.
    pub fn new(values: impl IntoIterator<Item = &'t str>) -> Self {
        Self::matching(values, false)
    }

    /// `values` as whole words, also as JSON, HTML or an address writes them.
    pub fn whole(values: impl IntoIterator<Item = &'t str>) -> Self {
        Self::matching(values, true)
    }

    fn matching(values: impl IntoIterator<Item = &'t str>, whole: bool) -> Self {
        // Shortest first into the pattern's room, then longest first so a value inside
        // another is not found in its place.
        let mut texts: Vec<&str> = values
            .into_iter()
            .filter(|value| value.len() <= VALUE_MAX)
            .collect();
        texts.sort_by(|a, b| a.len().cmp(&b.len()).then(a.cmp(b)));
        texts.dedup();
        let mut room = PATTERN_MAX;
        texts.retain(|text| {
            let fits = text.len() <= room;
            if fits {
                room -= text.len();
            }
            fits
        });
        texts.reverse();
        let pattern = if texts.is_empty() {
            None
        } else {
            // A group for each says which one it was.
            let spelled = |text: &&str| format!("({})", spellings(text));
            let alternatives: Vec<String> = if whole {
                texts.iter().map(spelled).collect()
            } else {
                texts.iter().map(|text| regex::escape(text)).collect()
            };
            let mut pattern = RegexBuilder::new(&alternatives.join("|"));
            pattern.size_limit(COMPILED_MAX).build().ok()
        };
        if pattern.is_none() {
            texts.clear();
        }
        Self {
            known: texts.iter().copied().collect(),
            texts,
            pattern,
            whole,
        }
    }

    /// Whether the header `name` says nothing of a value: `content-length: 4821` is a number
    /// that an id has by chance, and every answer has its `content-type`.
    fn skips(&self, name: &str) -> bool {
        self.whole && (is_usual_header(name) || name.eq_ignore_ascii_case("content-type"))
    }

    /// Whether `value` is looked for: it is not when it is too long or did not fit.
    pub fn has(&self, value: &str) -> bool {
        self.known.contains(value)
    }

    /// Whether `text` can hold one of the values: the quick look before all others.
    fn maybe_in(&self, text: &str) -> bool {
        self.pattern.as_ref().is_some_and(|one| one.is_match(text))
    }

    /// Each value in a body and the byte it starts at.
    fn in_body<'s>(&'s self, body: &'s str) -> Box<dyn Iterator<Item = (&'t str, usize)> + 's> {
        let Some(pattern) = &self.pattern else {
            return Box::new(std::iter::empty());
        };
        if !self.whole {
            return Box::new(pattern.find_iter(body).filter_map(move |hit| {
                let text = self.known.get(hit.as_str())?;
                Some((*text, hit.start()))
            }));
        }
        Box::new(pattern.captures_iter(body).filter_map(move |found| {
            let mut groups = found.iter().skip(1).enumerate();
            let (at, hit) = groups.find_map(|(at, group)| Some((at, group?)))?;
            let text = self.texts[at];
            stands_alone(body, hit.range(), text).then_some((text, hit.start()))
        }))
    }

    /// Each value in an address or a header, one inside another too.
    fn in_line(&self, line: &str) -> Vec<&'t str> {
        if self.whole {
            return self.in_body(line).map(|(text, _)| text).collect();
        }
        let texts = self.texts.iter().copied();
        texts.filter(|text| line.contains(text)).collect()
    }
}

/// Whether `name` is a header that every request has.
pub fn is_usual_header(name: &str) -> bool {
    const USUAL: [&str; 14] = [
        "accept",
        "accept-encoding",
        "accept-language",
        "age",
        "cache-control",
        "connection",
        "content-length",
        "date",
        "etag",
        "keep-alive",
        "pragma",
        "transfer-encoding",
        "user-agent",
        "vary",
    ];
    let name = name.to_ascii_lowercase();
    USUAL.contains(&name.as_str()) || name.starts_with("sec-")
}

/// The pattern of `value` in the ways a text writes it: `/` is `\/`, `\x2f` or `\u002f` in
/// JSON and in a script, `%2F` in an address and `&#47;` in HTML. A letter or a digit is
/// written as it is.
fn spellings(value: &str) -> String {
    let mut pattern = String::new();
    for c in value.chars() {
        let plain = regex::escape(c.encode_utf8(&mut [0; 4]));
        if c.is_ascii_alphanumeric() {
            pattern.push_str(&plain);
            continue;
        }
        let mut bytes = [0; 4];
        let bytes = c.encode_utf8(&mut bytes).bytes();
        let percent: String = bytes.map(|byte| format!("%{byte:02x}")).collect();
        let mut units = [0; 2];
        let units = c.encode_utf16(&mut units).iter();
        let escaped: String = units.map(|unit| format!(r"\\u{unit:04x}")).collect();
        let code = u32::from(c);
        let short = if c.is_ascii() {
            format!(r"|\\x{code:02x}")
        } else {
            String::new()
        };
        let named = match c {
            '&' => "|&amp;",
            '<' => "|&lt;",
            '>' => "|&gt;",
            '"' => r#"|&quot;|\\""#,
            '\'' => r"|&apos;|\\'",
            '/' => r"|\\/",
            '\\' => r"|\\\\",
            ' ' => r"|\+",
            _ => "",
        };
        pattern.push_str(&format!(
            "(?:{plain}|(?i:{percent}|{escaped}{short}|&#x0*{code:x};|&#0*{code};){named})"
        ));
    }
    pattern
}

/// Whether what `text` has at `range` is `value` and no part of a longer word or number. A
/// value without a digit is a word itself, and one between two spaces is part of a sentence.
fn stands_alone(text: &str, range: std::ops::Range<usize>, value: &str) -> bool {
    let word = !value.bytes().any(|b| b.is_ascii_digit());
    let joins = |next: Option<char>| {
        next.is_some_and(|c| {
            c.is_alphanumeric() || matches!(c, '_' | '-') || (word && c.is_whitespace())
        })
    };
    let (before, after) = (&text[..range.start], &text[range.end..]);
    (ends_escaped(before.as_bytes()) || !joins(before.chars().next_back()))
        && !joins(after.chars().next())
        && !(value.bytes().all(|b| b.is_ascii_digit()) && in_decimal(before, after))
}

/// Whether the digits between `before` and `after` are a part of `3.4821`, `.4821` or
/// `4821.50`. In `order.4821` and `4821.json` they are not, and a comma parts two numbers of
/// a list.
fn in_decimal(before: &str, after: &str) -> bool {
    let named = |c: char| c.is_alphabetic() || matches!(c, '_' | '.');
    let point = before.strip_suffix('.');
    let next = after.strip_prefix('.').and_then(|rest| rest.chars().next());
    point.is_some_and(|start| !start.ends_with(named)) || next.is_some_and(|c| c.is_ascii_digit())
}

/// Whether `text` ends in `%3D`, `\x3d`, `\u003d` or `\n`, whose last letter is part of no
/// word.
fn ends_escaped(text: &[u8]) -> bool {
    let after = |mark: &[u8], digits: usize| {
        let at = text.len().saturating_sub(digits);
        text[..at].ends_with(mark) && text[at..].iter().all(u8::is_ascii_hexdigit)
    };
    after(b"%", 2)
        || after(b"\\x", 2)
        || after(b"\\u", 4)
        || matches!(text, [.., b'\\', b'n' | b'r' | b't'])
}

/// The oldest of `rows` (newest first) that sent each value: in its address, a header or
/// its body. The bodies take from `budget`.
pub fn first_uses<'a, 't>(
    values: &Values<'t>,
    rows: &[&'a StoredRequest],
    budget: &mut usize,
) -> HashMap<&'t str, &'a StoredRequest> {
    let mut first: HashMap<&str, &StoredRequest> = HashMap::new();
    for &row in rows.iter().rev() {
        let headers = row.request_headers.iter().flatten();
        let headers = headers.filter(|(name, _)| !values.skips(name));
        let lines = std::iter::once(&row.url).chain(headers.map(|(_, value)| value));
        for text in lines.flat_map(|line| values.in_line(line)) {
            first.entry(text).or_insert(row);
        }
        if values.pattern.is_some()
            && *budget > 0
            && let Some(body) = row.request_text()
        {
            let body = cut(&body, BODY_SEARCHED.min(*budget));
            *budget -= body.len();
            for (text, _) in values.in_body(body) {
                first.entry(text).or_insert(row);
            }
        }
    }
    first
}

/// How a row held a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum How {
    Json,
    /// The body of an answer that is no JSON.
    Body,
    Header(String),
    SetCookie(String),
    /// The HTML of a page or a script it loaded.
    Page,
}

/// Tell `found` of each value that an answer or a page file among `rows` holds, and at which
/// byte of a body. The bodies are searched in the order of `rows` and take from `budget`.
pub fn holders<'a, 't>(
    values: &Values<'t>,
    rows: impl IntoIterator<Item = &'a StoredRequest>,
    budget: &mut usize,
    mut found: impl FnMut(&'t str, &'a StoredRequest, How, usize),
) {
    for row in rows {
        for (name, value) in row.response_headers.iter().flatten() {
            if name.eq_ignore_ascii_case("set-cookie") {
                for (cookie, value) in set_cookies(value) {
                    // A cookie can hold more than one value: `{"id":48213}`.
                    let texts = if values.whole {
                        values.in_line(value)
                    } else {
                        values.known.get(value).copied().into_iter().collect()
                    };
                    for text in texts {
                        found(text, row, How::SetCookie(cookie.to_owned()), 0);
                    }
                }
            } else if !values.skips(name) {
                for text in values.in_line(value) {
                    found(text, row, How::Header(name.to_ascii_lowercase()), 0);
                }
            }
        }
        if values.pattern.is_none() || *budget == 0 {
            continue;
        }
        let Some(body) = answer_text(row) else {
            continue;
        };
        let body = cut(body, BODY_SEARCHED.min(*budget));
        *budget -= body.len();
        let json = |mime: &String| mime.to_ascii_lowercase().contains("json");
        let how = if matches!(row.resource_type.as_str(), "Document" | "Script") {
            How::Page
        } else if row.mime_type.as_ref().is_some_and(json) {
            How::Json
        } else {
            How::Body
        };
        for (text, at) in values.in_body(body) {
            found(text, row, how.clone(), at);
        }
    }
}

/// The name and the value of each cookie that a `Set-Cookie` header sets, one on a line.
pub fn set_cookies(header: &str) -> impl Iterator<Item = (&str, &str)> {
    header.lines().filter_map(|line| {
        let pair = line.split(';').next().unwrap_or_default();
        let (cookie, value) = pair.split_once('=')?;
        Some((cookie.trim(), value.trim()))
    })
}

/// The body of an answer, when it is text.
fn answer_text(row: &StoredRequest) -> Option<&str> {
    row.response_body
        .as_deref()
        .filter(|_| row.response_body_base64 != Some(true))
}

/// Whether `row` was answered with a body that the capture never had: a cache or a service
/// worker gave it to the page. A 304 says that the cache did.
fn was_never_kept(row: &StoredRequest) -> bool {
    let kept = row.response_body.as_deref();
    let left_out = matches!(row.resource_type.as_str(), "Image" | "Media" | "Font")
        || row.mime_type.as_deref().is_some_and(skips_body);
    let gone = match row.status {
        Some(304) => kept.is_none_or(str::is_empty),
        Some(200..=203 | 206..=299 | 400..) => kept.is_none(),
        _ => false,
    };
    gone && !left_out && !matches!(row.method.as_str(), "HEAD" | "OPTIONS")
}

/// Whether the answer `row` was there before the call `first` went out.
pub fn came_before(row: &StoredRequest, first: &StoredRequest) -> bool {
    row.request_id != first.request_id
        && row
            .completed_at
            .is_some_and(|done| done <= first.started_at)
}

/// `text` of an address or a cookie without its percent encoding.
pub fn decoded(text: &str) -> String {
    percent_decode_str(text).decode_utf8_lossy().into_owned()
}

// ── One field of one request ────────────────────────────────────────────────

/// Calls of the same endpoint whose values are looked for too, the newest ones.
const CALLS: usize = 50;
/// Distinct values looked for at once.
const VALUES: usize = 20;
/// The shortest value that a request of another site and another tab has not by chance.
const LEAST_ELSEWHERE: usize = 8;
/// Places kept for one value. An answer can have `enabled` in thousands.
const PLACES: usize = 100;

/// The part of a request that has a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// A segment of the path. Its name is its number, from 1.
    Path,
    Query,
    Header,
    Cookie,
    /// A field of a form.
    Form,
    /// The JSON body, which has no name.
    Body,
}

/// Where a request has a value: `query:page`, or a JSON pointer into the body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spot {
    pub part: Part,
    pub name: String,
    /// The JSON pointer into the body, or into a field that has JSON for a value.
    pub pointer: String,
}

impl Spot {
    fn new(part: Part, name: impl Into<String>) -> Self {
        Self {
            part,
            name: name.into(),
            pointer: String::new(),
        }
    }

    /// Whether `wanted` is its short name: that of the header or the field, or the last key
    /// of its pointer.
    fn is_called(&self, wanted: &str) -> bool {
        match (self.part, self.pointer.rsplit_once('/')) {
            (_, Some((_, key))) => key.replace("~1", "/").replace("~0", "~") == wanted,
            (Part::Path, None) => false,
            (Part::Header, None) => self.name.eq_ignore_ascii_case(wanted),
            _ => self.name == wanted,
        }
    }
}

/// What to ask for when the short name is there twice.
impl fmt::Display for Spot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let part = match self.part {
            Part::Path => "path",
            Part::Query => "query",
            Part::Header => "header",
            Part::Cookie => "cookie",
            Part::Form => "form",
            Part::Body => return f.write_str(&self.pointer),
        };
        write!(f, "{part}:{}{}", self.name, self.pointer)
    }
}

/// Every value that `row` sent, with where it stands.
pub fn fields(row: &StoredRequest) -> Vec<(Spot, String)> {
    let mut out = Vec::new();
    let mut push = |part: Part, name: &str, value: &str| {
        let spot = Spot::new(part, name);
        // GraphQL by GET has its variables as JSON in the address.
        let json = matches!(part, Part::Query | Part::Form).then(|| json_of(value));
        match json.flatten() {
            Some(json) => scalars(&spot, &json, &mut out),
            None => out.push((spot, value.to_owned())),
        }
    };
    if let Ok(url) = Url::parse(&row.url) {
        for (at, segment) in url.path().split('/').enumerate() {
            // The id of `7001.json` is 7001.
            let ending = id_ending(segment).map_or(0, str::len);
            let segment = &segment[..segment.len() - ending];
            if !segment.is_empty() {
                push(Part::Path, &at.to_string(), &decoded(segment));
            }
        }
        for (name, value) in url.query_pairs() {
            push(Part::Query, &name, &value);
        }
    }
    for (name, value) in row.request_headers.iter().flatten() {
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "cookie" => {
                for (name, value) in value.split(';').filter_map(|pair| pair.split_once('=')) {
                    push(Part::Cookie, name.trim(), &decoded(value.trim()));
                }
            }
            // The value behind the scheme: `Bearer abc`.
            name @ ("authorization" | "proxy-authorization") => {
                let token = value
                    .split_once(' ')
                    .map_or(value, |(_, token)| token.trim());
                push(Part::Header, name, token);
            }
            name => push(Part::Header, name, value),
        }
    }
    let text = row
        .request_text()
        .filter(|body| body.len() <= BODY_SEARCHED);
    let Some(body) = text else {
        return out;
    };
    if let Some(json) = json_of(&body) {
        scalars(&Spot::new(Part::Body, ""), &json, &mut out);
    } else if body.starts_with("--") {
        for (name, value) in upload_values(&body) {
            push(Part::Form, name, value);
        }
    } else if body.contains('=') && !body.trim().contains(char::is_whitespace) {
        for (name, value) in url::form_urlencoded::parse(body.trim().as_bytes()) {
            push(Part::Form, &name, &value);
        }
    }
    out
}

/// What `row` sent at `spot`.
pub fn value_at(row: &StoredRequest, spot: &Spot) -> Option<String> {
    let sent = fields(row).into_iter().find(|(at, _)| at == spot);
    sent.map(|(_, value)| value)
}

/// The JSON object or list that `text` is.
fn json_of(text: &str) -> Option<Value> {
    let text = text.trim();
    let json = text.starts_with(['{', '[']);
    json.then(|| serde_json::from_str(text).ok()).flatten()
}

/// The name and the text of each part of a multipart form that is no file.
pub(crate) fn upload_values(body: &str) -> impl Iterator<Item = (&str, &str)> {
    static NAME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?im)^content-disposition:[^\r\n]*;\s*name="([^"\r\n]+)"\s*$"#)
            .expect("constant pattern")
    });
    let boundary = body.lines().next().unwrap_or_default();
    body.split(boundary).filter_map(|part| {
        let (head, text) = part.split_once("\r\n\r\n")?;
        let name = NAME.captures(head)?.get(1)?.as_str();
        Some((name, text.strip_suffix("\r\n").unwrap_or(text)))
    })
}

/// A step from a JSON value to one inside it.
#[derive(Clone, Copy)]
enum Step<'v> {
    Index(usize),
    Key(&'v str),
}

/// Show `visit` each value in `value`, itself too, and the steps to it.
fn walk<'v>(
    value: &'v Value,
    steps: &mut Vec<Step<'v>>,
    visit: &mut impl FnMut(&[Step<'v>], &'v Value),
) {
    visit(steps, value);
    let mut into = |step, child| {
        steps.push(step);
        walk(child, steps, visit);
        steps.pop();
    };
    match value {
        Value::Array(items) => {
            for (at, item) in items.iter().enumerate() {
                into(Step::Index(at), item);
            }
        }
        Value::Object(map) => {
            for (key, child) in map {
                into(Step::Key(key), child);
            }
        }
        _ => {}
    }
}

/// The JSON pointer of `steps`, with `*` for each one that `any` stands for.
fn pointer(steps: &[Step], any: impl Fn(&Step) -> bool) -> String {
    let name = |step: &Step| match step {
        step if any(step) => "/*".to_owned(),
        Step::Index(at) => format!("/{at}"),
        Step::Key(key) => format!("/{}", key.replace('~', "~0").replace('/', "~1")),
    };
    steps.iter().map(name).collect()
}

/// The text of a string or a number.
fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(_) | Value::Null => Some(value.to_string()),
        Value::Array(_) | Value::Object(_) => None,
    }
}

/// Add each value in `json`, the JSON that stands at `spot`.
fn scalars(spot: &Spot, json: &Value, out: &mut Vec<(Spot, String)>) {
    walk(json, &mut Vec::new(), &mut |steps, value| {
        if let Some(text) = scalar(value) {
            let pointer = pointer(steps, |_| false);
            out.push((
                Spot {
                    pointer,
                    ..spot.clone()
                },
                text,
            ));
        }
    });
}

/// The value of `row` that `wanted` names: a [`Spot`] as it is written, a short name
/// (`accountId`), or `id0` for the first id in the path, as an export calls it. The error
/// has the spots the name could mean, also when all have the same value: that they have is
/// the business of nobody who may not see them. It is empty when there is none.
pub fn find_field(row: &StoredRequest, wanted: &str) -> Result<(Spot, String), Vec<Spot>> {
    let mut all = fields(row);
    if let Some(at) = all.iter().position(|(spot, _)| spot.to_string() == wanted) {
        return Ok(all.swap_remove(at));
    }
    let (mut named, others): (Vec<_>, Vec<_>) = all
        .into_iter()
        .partition(|(spot, _)| spot.is_called(wanted));
    if named.is_empty() {
        let number = wanted.strip_prefix("id").and_then(|n| n.parse().ok());
        let mut ids = others.into_iter().filter(|(spot, value)| {
            let at = spot.name.parse().unwrap_or(0);
            spot.part == Part::Path && id_ending(value).is_some() && !is_area(at, value)
        });
        return number.and_then(|n| ids.nth(n)).ok_or_else(Vec::new);
    }
    if named.len() > 1 {
        return Err(named.into_iter().map(|(spot, _)| spot).collect());
    }
    Ok(named.swap_remove(0))
}

/// Whether `value` is so short or so usual that answers hold it by chance: under 4
/// characters, a word of up to 5 letters (`true`, `desc`), a round number, a year or a date,
/// a language (`en-US`).
pub fn too_common(value: &str) -> bool {
    static USUAL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^(?:(?i:[a-z]{0,5}|undefined|[a-z]{2,3}[-_][a-z]{2,4})|[0-9]0+|(?:19|20)[0-9]{2}(?:-[0-9]{2}){0,2})$",
        )
        .expect("constant pattern")
    });
    value.chars().count() < 4 || USUAL.is_match(value)
}

/// The place in an answer that has the value.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Place {
    /// A JSON pointer. `*` stands for a key that is data and no name, such as an id.
    Json(String),
    /// The value is a key of the object at this pointer.
    Key(String),
    Header(String),
    SetCookie(String),
    /// In a page, a script or another text, both from 1.
    Line {
        line: usize,
        column: usize,
    },
}

/// A place in an answer that had the value before the request went out.
#[derive(Clone, Debug)]
pub struct Held<'a> {
    pub row: &'a StoredRequest,
    pub place: Place,
    /// The endpoint, and the place without the number of a list item: what two answers to
    /// the same call share.
    kind: (String, Place),
    /// Whether it was there before any request sent the value. A later one can repeat what
    /// the page sent.
    first: bool,
    /// Whether the value is a part of a longer text there: the id in a link.
    pub inside: bool,
}

/// The place that handed the value out, and in how many calls it did.
#[derive(Clone, Debug)]
pub struct Source<'a> {
    pub held: Held<'a>,
    /// The calls whose value came from the same place of the same endpoint, and how many
    /// different values these had.
    pub calls: usize,
    pub values: usize,
}

/// What is known of the origin of a value.
#[derive(Clone, Debug)]
pub struct Origin<'a> {
    pub source: Option<Source<'a>>,
    /// The other places that had the value before the request, the earliest first.
    pub others: Vec<Held<'a>>,
    /// The calls of the same endpoint that were looked at, this one too, and how many
    /// different values they sent.
    pub calls: usize,
    pub values: usize,
    /// Each of three or more calls sent another value and no answer had one of them before:
    /// the page makes it, or somebody types it.
    pub made_by_page: bool,
    /// The request before this one that sent the value first.
    pub sent_first: Option<&'a StoredRequest>,
}

/// The rows worth a closer look, and how much was looked through.
pub struct Looked<'a> {
    /// Each row that sent or holds one of the values.
    pub rows: Vec<&'a StoredRequest>,
    /// How many of `rows`, from the first, lie inside of [`TOTAL_SEARCHED`]. Which row is the
    /// last one there depends on the sizes of all requests and on none of the values.
    pub inside: usize,
    /// The requests before the one asked about.
    pub earlier: usize,
    /// Those of them whose answer was not searched to its end: it was cut, dropped from
    /// memory or never kept, it is binary and no picture, or it lies past the limits of a
    /// search.
    pub not_whole: usize,
}

/// The question where one value of a request comes from.
pub struct Asked<'a> {
    request: &'a StoredRequest,
    value: String,
    /// The calls of the same endpoint with what they sent in the same spot, this one first.
    calls: Vec<(&'a StoredRequest, String)>,
}

impl<'a> Asked<'a> {
    /// Ask for the `value` that `request` has at `spot`. Other calls among `rows` (newest
    /// first) say how often the pair holds: `sent` reads what one of them has there, `None`
    /// to leave it out.
    pub fn new(
        rows: &[&'a StoredRequest],
        request: &'a StoredRequest,
        spot: &Spot,
        value: String,
        sent: impl Fn(&StoredRequest) -> Option<String>,
    ) -> Self {
        let mut calls = vec![(request, value.clone())];
        let mut values = HashSet::from([value.clone()]);
        let mut room = VALUE_MAX;
        let (endpoint, operation) = (endpoint_without(request, spot), operation_of(request));
        let others = rows.iter().filter(|row| {
            row.request_id != request.request_id
                && endpoint.is_some()
                && endpoint_without(row, spot) == endpoint
                && operation_of(row) == operation
        });
        for &row in others.take(CALLS - 1) {
            let sent = sent(row).filter(|one| !too_common(one) && one.len() <= VALUE_MAX);
            let Some(sent) = sent else {
                continue;
            };
            if !values.contains(&sent) {
                if values.len() == VALUES || sent.len() > room {
                    continue;
                }
                room -= sent.len();
                values.insert(sent.clone());
            }
            calls.push((row, sent));
        }
        Self {
            request,
            value,
            calls,
        }
    }

    fn values(&self) -> Values<'_> {
        Values::whole(self.calls.iter().map(|(_, value)| value.as_str()))
    }

    /// Whether `row` went out before the request asked about.
    fn is_earlier(&self, row: &StoredRequest) -> bool {
        row.request_id != self.request.request_id && row.started_at <= self.request.started_at
    }

    /// Whether `row` is of the same tab or the same site.
    fn is_near(&self, row: &StoredRequest) -> bool {
        (row.tab_id.is_some() && row.tab_id == self.request.tab_id)
            || site_of(&row.url).is_some_and(|site| Some(site) == site_of(&self.request.url))
    }

    /// Whether `row` has `value` and not only the same digits.
    fn is_same(&self, row: &StoredRequest, value: &str) -> bool {
        self.is_near(row) || value.chars().count() >= LEAST_ELSEWHERE
    }

    /// Find the rows of `rows` that sent or hold one of the values. `None` when the value
    /// is too long to look for.
    pub fn look(&self, rows: &[&'a StoredRequest]) -> Option<Looked<'a>> {
        let values = self.values();
        if !values.has(&self.value) {
            return None;
        }
        let mut budget = TOTAL_SEARCHED;
        let mut looked = Looked {
            rows: Vec::new(),
            inside: 0,
            earlier: 0,
            not_whole: 0,
        };
        // An inline script is a row of its own, and its page has it too.
        let own = rows
            .iter()
            .filter(|row| !row.url.contains("#inline-script-"));
        let mut order: Vec<&StoredRequest> = own.copied().collect();
        // What counts most comes first, for the search can end before the last one.
        order.sort_by_cached_key(|row| {
            let file = matches!(row.resource_type.as_str(), "Document" | "Script");
            (
                !self.is_earlier(row),
                !self.is_near(row),
                file,
                row.started_at,
            )
        });
        for row in order {
            let headers = [&row.request_headers, &row.response_headers];
            let headers = headers.into_iter().flatten().flatten();
            let lines = std::iter::once(&row.url).chain(headers.map(|(_, value)| value));
            let mut found = lines.clone().any(|line| values.maybe_in(line));
            let inside = budget > 0;
            budget = budget.saturating_sub(lines.map(String::len).sum());
            let (sent, answer) = (row.request_text(), answer_text(row));
            let binary = row.response_body_base64 == Some(true) && !is_static_request(row);
            let mut whole = inside
                && row.response_body_truncated != Some(true)
                && !binary
                && !was_never_kept(row);
            for (body, answers) in [(sent.as_deref(), false), (answer, true)] {
                let body = body.unwrap_or_default();
                let part = cut(body, BODY_SEARCHED.min(budget));
                let full = part.len() == cut(body, BODY_SEARCHED).len();
                budget = if full { budget - part.len() } else { 0 };
                whole &= !answers || part.len() == body.len();
                found = found || values.maybe_in(part);
            }
            if self.is_earlier(row) {
                looked.earlier += 1;
                looked.not_whole += usize::from(!whole);
            }
            if found {
                looked.rows.push(row);
                looked.inside += usize::from(inside);
            }
        }
        Some(looked)
    }

    /// Say where the value comes from, by the `rows` of [`Asked::look`].
    pub fn trace<'s>(&'s self, rows: &[&'a StoredRequest]) -> Origin<'a> {
        let values = self.values();
        let mut newest_first = rows.to_vec();
        newest_first.sort_by_key(|row| Reverse(row.started_at));
        // The question a browser asks before a call to another origin is no call.
        let mut sent = newest_first.clone();
        sent.retain(|row| row.method != "OPTIONS");
        let mut first = first_uses(&values, &sent, &mut { TOTAL_SEARCHED });
        let elsewhere = first
            .iter()
            .filter(|(value, row)| !self.is_same(row, value));
        let elsewhere: Vec<&str> = elsewhere.map(|(value, _)| *value).collect();
        if !elsewhere.is_empty() {
            first.retain(|value, _| !elsewhere.contains(value));
            sent.retain(|row| self.is_near(row));
            let again = Values::whole(elsewhere.iter().copied());
            first.extend(first_uses(&again, &sent, &mut { TOTAL_SEARCHED }));
        }
        for &(row, ref value) in &self.calls {
            let known = first.entry(value).or_insert(row);
            if row.started_at < known.started_at {
                *known = row;
            }
        }
        let mut held: HashMap<&str, Vec<Held>> = HashMap::new();
        // The answers with one of the values in their body, and its first byte.
        let mut bodies: Vec<(&StoredRequest, Vec<(&str, usize)>)> = Vec::new();
        let mut keep = |value: &'s str, row: &'a StoredRequest, place, general, inside| {
            let first = first
                .get(value)
                .is_some_and(|sent| handed_out_before(row, sent));
            let known = held.entry(value).or_default();
            let kind = (endpoint_key(row).unwrap_or_default(), general);
            if known.len() < PLACES
                && self.is_same(row, value)
                && !known
                    .iter()
                    .any(|one| one.kind == kind && one.first >= first)
            {
                known.push(Held {
                    row,
                    place,
                    kind,
                    first,
                    inside,
                });
            }
        };
        let oldest_first = newest_first.iter().rev().copied();
        holders(
            &values,
            oldest_first,
            &mut { TOTAL_SEARCHED },
            |value, row, how, at| {
                let (place, inside) = match how {
                    How::SetCookie(name) => {
                        let set = set_cookies(header(row, "set-cookie").unwrap_or_default());
                        let mut same = set.filter(|(cookie, _)| *cookie == name);
                        let whole = same.any(|(_, text)| text == value || decoded(text) == value);
                        (Place::SetCookie(name), !whole)
                    }
                    How::Header(name) => {
                        let whole = header(row, &name).is_some_and(|text| text.trim() == value);
                        (Place::Header(name), !whole)
                    }
                    How::Json | How::Body | How::Page => {
                        match bodies
                            .last_mut()
                            .filter(|(last, _)| last.request_id == row.request_id)
                        {
                            Some((_, hits)) if hits.iter().any(|(known, _)| *known == value) => {}
                            Some((_, hits)) => hits.push((value, at)),
                            None => bodies.push((row, vec![(value, at)])),
                        }
                        return;
                    }
                };
                keep(value, row, place.clone(), place, inside);
            },
        );
        for (row, hits) in bodies {
            let body = cut(answer_text(row).unwrap_or_default(), BODY_SEARCHED);
            let Some(json) = json_of(body) else {
                for (value, at) in hits {
                    let general = Place::Line { line: 0, column: 0 };
                    keep(value, row, line_at(body, at), general, false);
                }
                continue;
            };
            walk(&json, &mut Vec::new(), &mut |steps, node| {
                let data = |step: &Step| match step {
                    Step::Key(key) => key_segment(key) != *key || values.maybe_in(key),
                    Step::Index(_) => false,
                };
                let place = || pointer(steps, data);
                let general =
                    || pointer(steps, |step| matches!(step, Step::Index(_)) || data(step));
                match node {
                    Value::String(text) => {
                        for (value, _) in values.in_body(text) {
                            let (place, general) = (Place::Json(place()), Place::Json(general()));
                            keep(value, row, place, general, text != value);
                        }
                    }
                    Value::Number(number) => {
                        if let Some(&value) = values.known.get(number.to_string().as_str()) {
                            let (place, general) = (Place::Json(place()), Place::Json(general()));
                            keep(value, row, place, general, false);
                        }
                    }
                    Value::Object(map) => {
                        let keys = map.keys().filter_map(|key| values.known.get(key.as_str()));
                        for &value in keys {
                            let (place, general) = (Place::Key(place()), Place::Key(general()));
                            keep(value, row, place, general, false);
                        }
                    }
                    _ => {}
                }
            });
        }
        self.origin(&held, first.get(self.value.as_str()).copied())
    }

    /// Pick the source from the places that `held` the values.
    fn origin(
        &self,
        held: &HashMap<&str, Vec<Held<'a>>>,
        sent_first: Option<&'a StoredRequest>,
    ) -> Origin<'a> {
        let of = |value: &str| held.get(value).into_iter().flatten();
        let issued = |value: &str, kind: &(String, Place)| {
            of(value).any(|one| one.first && one.kind == *kind)
        };
        let distinct = |calls: &[&(&StoredRequest, String)]| {
            let values: HashSet<&str> = calls.iter().map(|(_, value)| value.as_str()).collect();
            values.len()
        };
        let all: Vec<_> = self.calls.iter().collect();
        let source = of(&self.value).filter(|one| one.first).map(|one| {
            let mut calls = all.clone();
            calls.retain(|(_, value)| issued(value, &one.kind));
            Source {
                held: one.clone(),
                calls: calls.len(),
                values: distinct(&calls),
            }
        });
        // The place that held most of the values, then the nearest, an answer before a page
        // file, and the earliest.
        let source = source.min_by_key(|source| {
            let row = source.held.row;
            let file = matches!(row.resource_type.as_str(), "Document" | "Script");
            let far = !self.is_near(row);
            (
                Reverse(source.values),
                Reverse(source.calls),
                far,
                file,
                row.started_at,
            )
        });
        let before = |one: &&Held| handed_out_before(one.row, self.request);
        let mut others: Vec<Held> = of(&self.value).filter(before).cloned().collect();
        let mut kinds: HashSet<_> = source.iter().map(|one| one.held.kind.clone()).collect();
        others.sort_by_key(|one| (!one.first, one.row.started_at));
        others.retain(|one| kinds.insert(one.kind.clone()));
        let none_issued = || all.iter().all(|(_, value)| !of(value).any(|one| one.first));
        Origin {
            made_by_page: all.len() > 2 && distinct(&all) == all.len() && none_issued(),
            sent_first: sent_first.filter(|row| self.is_earlier(row)),
            calls: all.len(),
            values: distinct(&all),
            source,
            others,
        }
    }
}

/// The method and the address of `row` without its ids and without what stands at `spot`:
/// what the calls of one endpoint share.
fn endpoint_without(row: &StoredRequest, spot: &Spot) -> Option<String> {
    let (origin, path) = endpoint_parts(row)?;
    let at = (spot.part == Part::Path)
        .then(|| spot.name.parse().ok())
        .flatten();
    let parts = path.split('/').enumerate();
    let parts = parts.map(|(number, part)| if Some(number) == at { ":id" } else { part });
    let path = parts.collect::<Vec<_>>().join("/");
    Some(format!("{} {origin}{path}", row.method))
}

/// The value of the response header `name`, which is lower case.
fn header<'r>(row: &'r StoredRequest, name: &str) -> Option<&'r str> {
    let mut headers = row.response_headers.iter().flatten();
    let found = headers.find(|(known, _)| known.eq_ignore_ascii_case(name));
    found.map(|(_, value)| value.as_str())
}

/// Whether a page could take a value from the answer `row` before the call `sent` went out.
/// It goes where a redirect leads as soon as the headers are there, and the scripts of a page
/// run while the rest of it is still on its way.
fn handed_out_before(row: &StoredRequest, sent: &StoredRequest) -> bool {
    let early = matches!(row.status, Some(300..400)) || row.resource_type == "Document";
    came_before(row, sent)
        || (early && row.request_id != sent.request_id && row.started_at <= sent.started_at)
}

/// The line and the column of the byte `at` of `text`.
fn line_at(text: &str, at: usize) -> Place {
    let before = &text[..at];
    let start = before.rfind('\n').map_or(0, |end| end + 1);
    Place::Line {
        line: before.matches('\n').count() + 1,
        column: before[start..].chars().count() + 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SITE: &str = "https://shop.test";

    /// A call that was answered with JSON 5 ms after it started.
    fn call(id: &str, at: u64, path: &str, answer: &str) -> StoredRequest {
        StoredRequest {
            request_id: id.into(),
            started_at: at,
            completed_at: Some(at + 5),
            tab_id: Some(1),
            url: format!("{SITE}{path}"),
            method: "GET".into(),
            resource_type: "Fetch".into(),
            status: Some(200),
            mime_type: Some("application/json".into()),
            response_body: Some(answer.into()),
            ..StoredRequest::default()
        }
    }

    fn page(id: &str, at: u64, path: &str, html: &str) -> StoredRequest {
        StoredRequest {
            resource_type: "Document".into(),
            mime_type: Some("text/html".into()),
            ..call(id, at, path, html)
        }
    }

    fn posting(mut row: StoredRequest, body: &str) -> StoredRequest {
        row.method = "POST".into();
        row.request_post_data = Some(body.into());
        row
    }

    fn sending(mut row: StoredRequest, name: &str, value: &str) -> StoredRequest {
        let headers = row.request_headers.get_or_insert_default();
        headers.insert(name.into(), value.into());
        row
    }

    fn setting(mut row: StoredRequest, name: &str, value: &str) -> StoredRequest {
        let headers = row.response_headers.get_or_insert_default();
        headers.insert(name.into(), value.into());
        row
    }

    fn asked<'a>(rows: &'a [StoredRequest], id: &str, field: &str) -> Origin<'a> {
        let mut newest: Vec<&StoredRequest> = rows.iter().collect();
        newest.sort_by_key(|row| Reverse(row.started_at));
        let request = rows.iter().find(|row| row.request_id == id).unwrap();
        let (spot, value) = find_field(request, field).unwrap();
        let asked = Asked::new(&newest, request, &spot, value, |row| value_at(row, &spot));
        asked.trace(&asked.look(&newest).unwrap().rows)
    }

    /// The request and the place of the source, and in how many calls it was the source.
    fn source(origin: &Origin) -> Option<(String, Place, usize)> {
        let source = origin.source.as_ref()?;
        let held = &source.held;
        Some((
            held.row.request_id.clone(),
            held.place.clone(),
            source.calls,
        ))
    }

    fn json(pointer: &str) -> Place {
        Place::Json(pointer.into())
    }

    #[test]
    fn an_id_of_a_list_is_found_with_how_often_the_pair_holds() {
        let list = r#"{"items":[{"id":48211},{"id":48212},{"id":48213}]}"#;
        let rows = [
            call("list", 10, "/api/search", list),
            call("a", 20, "/api/detail?itemId=48211", "{}"),
            call("b", 30, "/api/detail?itemId=48213", "{}"),
            call("c", 40, "/api/detail?itemId=48213", "{}"),
            // This one was no item of the list.
            call("d", 50, "/api/detail?itemId=99999", "{}"),
        ];
        let origin = asked(&rows, "c", "itemId");
        assert_eq!(
            source(&origin),
            Some(("list".into(), json("/items/2/id"), 3))
        );
        assert_eq!(origin.source.unwrap().values, 2);
        assert_eq!((origin.calls, origin.values), (4, 3));
        assert!(origin.others.is_empty() && !origin.made_by_page);
    }

    #[test]
    fn of_two_answers_with_the_id_the_first_is_the_source_and_the_other_is_named() {
        let rows = [
            call("me", 10, "/api/me", r#"{"account":{"id":"acct-48213"}}"#),
            call("profile", 20, "/api/profile", r#"{"id":"acct-48213"}"#),
            call(
                "orders",
                30,
                "/api/orders?account=acct-48213",
                r#"{"id":"acct-48213"}"#,
            ),
        ];
        let origin = asked(&rows, "orders", "account");
        assert_eq!(source(&origin), Some(("me".into(), json("/account/id"), 1)));
        let others: Vec<_> = origin
            .others
            .iter()
            .map(|one| &one.row.request_id)
            .collect();
        assert_eq!(others, ["profile"]);
    }

    #[test]
    fn the_place_that_held_the_other_values_too_wins_over_an_earlier_one() {
        let list = r#"{"items":[{"id":"sku-7001"},{"id":"sku-7002"}]}"#;
        let rows = [
            call("config", 10, "/api/config", r#"{"featured":"sku-7002"}"#),
            call("list", 20, "/api/items", list),
            call("a", 30, "/api/stock?sku=sku-7001", "{}"),
            call("b", 40, "/api/stock?sku=sku-7002", "{}"),
        ];
        let origin = asked(&rows, "b", "sku");
        assert_eq!(
            source(&origin),
            Some(("list".into(), json("/items/1/id"), 2))
        );
        assert_eq!(origin.others[0].row.request_id, "config");
    }

    #[test]
    fn a_token_in_the_html_of_the_page_has_its_line() {
        let html = "<html>\n<meta name=\"csrf\" content=\"q1/Zx+9w&#x3D;&#x3D;\">\n</html>";
        // The script of a page runs before the page is there to its end.
        let mut rows = [
            page("page", 10, "/cart", html),
            sending(
                call("add", 12, "/api/cart", "{}"),
                "X-CSRF-Token",
                "q1/Zx+9w==",
            ),
            page("inline", 11, "/cart#inline-script-1-L2", "t='q1/Zx+9w=='"),
        ];
        rows[2].resource_type = "Script".into();
        let origin = asked(&rows, "add", "x-csrf-token");
        let line = Place::Line {
            line: 2,
            column: 28,
        };
        assert_eq!(source(&origin), Some(("page".into(), line, 1)));
        // The row of the inline script is the page once more.
        assert!(origin.others.is_empty(), "{:?}", origin.others);
    }

    #[test]
    fn a_cookie_is_found_as_a_cookie_and_as_a_header_made_of_it() {
        let set = "theme=dark; Path=/\nXSRF=ab%2Fcd81%3D%3D; Path=/";
        let rows = [
            setting(call("login", 10, "/login", "{}"), "Set-Cookie", set),
            sending(
                sending(
                    call("me", 20, "/api/me", "{}"),
                    "Cookie",
                    "theme=dark; XSRF=ab%2Fcd81%3D%3D",
                ),
                "X-XSRF",
                "ab/cd81==",
            ),
        ];
        let from = Some(("login".into(), Place::SetCookie("XSRF".into()), 1));
        assert_eq!(source(&asked(&rows, "me", "cookie:XSRF")), from);
        assert_eq!(source(&asked(&rows, "me", "header:x-xsrf")), from);
    }

    #[test]
    fn a_code_is_found_in_the_address_of_a_redirect() {
        let to = "https://shop.test/go?next=%2Fcb%3Fcode%3DzQ81kd02%26state%3D1";
        let mut away = setting(page("away", 10, "/authorize", ""), "location", to);
        away.status = Some(302);
        // The next hop goes out before the first was read to its end.
        away.completed_at = Some(30);
        let rows = [
            away,
            page("back", 12, "/cb?code=zQ81kd02&state=1", "<html></html>"),
            posting(
                call("token", 40, "/api/token", "{}"),
                "code=zQ81kd02&grant=x",
            ),
        ];
        let origin = asked(&rows, "token", "code");
        assert_eq!(
            source(&origin),
            Some(("away".into(), Place::Header("location".into()), 1))
        );
        assert!(origin.source.unwrap().held.inside);
    }

    #[test]
    fn a_value_that_is_new_in_each_call_is_made_by_the_page() {
        let signed = |id, at, sig: &str| {
            let row = call(id, at, "/api/feed", r#"{"id":1}"#);
            sending(row, "x-signature", sig)
        };
        let rows = [
            signed("a", 10, "f3a9c1d2"),
            signed("b", 20, "07be55aa"),
            signed("c", 30, "9d10cc42"),
        ];
        let origin = asked(&rows, "b", "x-signature");
        assert!(origin.source.is_none() && origin.made_by_page);
        assert_eq!((origin.calls, origin.values), (3, 3));
        // Two can be two ids out of a store, and the same value in each is made once.
        assert!(!asked(&rows[..2], "b", "x-signature").made_by_page);
        let rows = [signed("a", 10, "f3a9c1d2"), signed("b", 20, "f3a9c1d2")];
        assert!(!asked(&rows, "b", "x-signature").made_by_page);
    }

    #[test]
    fn an_answer_that_repeats_what_was_sent_is_not_the_source() {
        let rows = [
            call(
                "suggest",
                10,
                "/api/suggest?q=trail+boots",
                r#"{"q":"trail boots"}"#,
            ),
            call("search", 20, "/api/search?q=trail+boots", "{}"),
        ];
        let origin = asked(&rows, "search", "q");
        assert!(origin.source.is_none());
        assert_eq!(origin.sent_first.unwrap().request_id, "suggest");
        assert_eq!(origin.others[0].place, json("/q"));
    }

    #[test]
    fn an_answer_that_came_after_the_call_started_is_no_source() {
        let mut late = call("late", 10, "/api/me", r#"{"id":"acct-48213"}"#);
        late.completed_at = Some(21);
        let rows = [
            late,
            call("orders", 20, "/api/orders?account=acct-48213", "{}"),
        ];
        let origin = asked(&rows, "orders", "account");
        assert!(origin.source.is_none() && origin.others.is_empty());
    }

    #[test]
    fn short_and_usual_values_are_too_common() {
        for value in [
            "",
            "1",
            "42",
            "en",
            "true",
            "null",
            "desc",
            "undefined",
            "en-US",
            "ko_KR",
            "1000",
            "2026",
            "2026-12",
            "2026-12-28",
        ] {
            assert!(too_common(value), "{value}");
        }
        for value in [
            "4821",
            "bitcoin",
            "sku-7",
            "a1b2",
            "2026-12-28T10:00",
            "KIT-1",
            "u-81",
        ] {
            assert!(!too_common(value), "{value}");
        }
    }

    #[test]
    fn a_part_of_a_longer_word_is_another_value() {
        for (text, value, held) in [
            (r#"id="48213""#, "48213", true),
            ("/item/48213/x", "48213", true),
            ("%2F48213&", "48213", true),
            (r"\x3d48213", "48213", true),
            (r"id:\n48213", "48213", true),
            ("148213", "48213", false),
            ("48213-7", "48213", false),
            ("x_48213", "48213", false),
            // A part of a decimal number is no id, and the name of a file has one.
            (r#"<path d="M3.4821 12"/>"#, "4821", false),
            ("x=.4821;", "4821", false),
            ("<b>4821.50</b>", "4821", false),
            ("/orders/4821.json", "4821", true),
            ("/files/order.4821.pdf", "4821", true),
            ("The order is 4821.", "4821", true),
            ("[4820,4821,4822]", "4821", true),
            // A word counts as a value and not as a part of a sentence.
            (r#"<option value="bitcoin">"#, "bitcoin", true),
            ("buy bitcoin now", "bitcoin", false),
            ("New York", "New York", true),
        ] {
            let found = Values::whole([value]).in_line(text) == [value];
            assert_eq!(found, held, "{value} in {text}");
        }
    }

    #[test]
    fn a_value_is_found_in_every_way_a_text_writes_it() {
        let value = "a/b&c=\"d\" é9";
        for text in [
            "a/b&c=\"d\" é9",
            r#"a\/b\u0026c\u003D\"d\" \u00e99"#,
            r#"a\x2Fb\x26c\x3D\x22d\x22 é9"#,
            "a%2Fb%26c%3d%22d%22+%C3%A99",
            "a&#47;b&amp;c&#x3D;&quot;d&#34; &#xE9;9",
        ] {
            assert_eq!(Values::whole([value]).in_line(text), [value], "{text}");
        }
    }

    #[test]
    fn a_field_is_named_short_or_by_its_spot() {
        let body = r#"{"user":{"id":"u-81"},"team":{"id":"t-92"},"ids":["x-1"],"n":4821}"#;
        let row = posting(
            call("r", 10, "/orders/7001/items/7002?page=3&n=4821", "{}"),
            body,
        );
        let row = sending(row, "Authorization", "Bearer tok.en");
        let found = |field| find_field(&row, field).map(|(spot, value)| (spot.to_string(), value));
        for (field, spot, value) in [
            ("page", "query:page", "3"),
            ("AUTHORIZATION", "header:authorization", "tok.en"),
            ("/user/id", "/user/id", "u-81"),
            ("/ids/0", "/ids/0", "x-1"),
            ("id0", "path:2", "7001"),
            ("id1", "path:4", "7002"),
            ("path:3", "path:3", "items"),
            ("query:n", "query:n", "4821"),
        ] {
            assert_eq!(found(field), Ok((spot.into(), value.into())), "{field}");
        }
        let spots = |field| -> Vec<String> {
            let spots = find_field(&row, field).unwrap_err();
            spots.iter().map(Spot::to_string).collect()
        };
        assert_eq!(spots("id"), ["/user/id", "/team/id"]);
        // The same value twice is no answer either.
        assert_eq!(spots("n"), ["query:n", "/n"]);
        assert!(spots("nothing").is_empty());
    }

    #[test]
    fn a_field_can_stand_in_a_form_an_upload_or_json_in_the_address() {
        let form = posting(call("f", 10, "/x", ""), "token=a%2Fb1&note=c+d");
        let upload = "--Q\r\nContent-Disposition: form-data; name=\"token\"\r\n\r\na/b1\r\n--Q\r\n\
                      Content-Disposition: form-data; name=\"doc\"; filename=\"t.txt\"\r\n\r\nz\r\n--Q--\r\n";
        let upload = posting(call("u", 10, "/x", ""), upload);
        for row in [form, upload] {
            let (spot, value) = find_field(&row, "token").unwrap();
            assert_eq!(
                (spot.to_string().as_str(), value.as_str()),
                ("form:token", "a/b1")
            );
            assert!(find_field(&row, "doc").is_err());
        }
        let graphql = call(
            "g",
            10,
            "/graphql?variables=%7B%22userId%22%3A%2248213%22%7D",
            "",
        );
        let (spot, value) = find_field(&graphql, "userId").unwrap();
        assert_eq!(
            (spot.to_string().as_str(), value.as_str()),
            ("query:variables/userId", "48213")
        );
    }

    #[test]
    fn a_name_in_the_path_is_traced_by_its_number() {
        let list = r#"[{"slug":"bitcoin"},{"slug":"ethereum"}]"#;
        let rows = [
            call("list", 10, "/api/coins", list),
            call("a", 20, "/api/coins/bitcoin", "{}"),
            call("b", 30, "/api/coins/ethereum", "{}"),
        ];
        let origin = asked(&rows, "b", "path:3");
        assert_eq!(source(&origin), Some(("list".into(), json("/1/slug"), 2)));
    }

    #[test]
    fn a_pointer_never_holds_the_value() {
        let by_id = r#"{"byId":{"acct-48213":{"ref":"acct-48213"}}}"#;
        let rows = [
            call("map", 10, "/api/map", by_id),
            call("one", 20, "/api/one?id=acct-48213", "{}"),
        ];
        let origin = asked(&rows, "one", "id");
        let mut places = vec![origin.source.unwrap().held.place];
        places.extend(origin.others.into_iter().map(|one| one.place));
        places.sort_by_key(|place| format!("{place:?}"));
        assert_eq!(places, [json("/byId/*/ref"), Place::Key("/byId".into())]);
    }

    #[test]
    fn an_id_inside_a_link_is_a_part_of_it() {
        let rows = [
            call(
                "list",
                10,
                "/api/list",
                r#"{"next":"https:\/\/shop.test\/list?cursor=k9f2"}"#,
            ),
            call("more", 20, "/api/list?cursor=k9f2", "{}"),
        ];
        let held = asked(&rows, "more", "cursor").source.unwrap().held;
        assert_eq!((held.place, held.inside), (json("/next"), true));
    }

    #[test]
    fn a_short_value_of_another_site_and_tab_is_no_source() {
        let elsewhere = |value: &str| {
            let mut other = call("other", 10, "/", &format!(r#"{{"id":"{value}"}}"#));
            other.url = "https://news.example/api".into();
            other.tab_id = Some(2);
            let rows = [
                other,
                call("one", 20, &format!("/api/one?id={value}"), "{}"),
            ];
            asked(&rows, "one", "id").source.is_some()
        };
        assert!(!elsewhere("48213"));
        assert!(elsewhere("k9f2-48213"));
    }

    #[test]
    fn another_operation_at_the_same_address_is_another_call() {
        let graphql = |id, at, name: &str, user: &str| {
            let body = format!(r#"{{"operationName":"{name}","variables":{{"user":"{user}"}}}}"#);
            posting(call(id, at, "/graphql", "{}"), &body)
        };
        let rows = [
            graphql("a", 10, "GetUser", "user-81"),
            graphql("b", 20, "GetUser", "user-82"),
            graphql("c", 30, "Follow", "user-83"),
        ];
        assert_eq!(asked(&rows, "b", "user").calls, 2);
    }

    #[test]
    fn a_search_says_what_it_did_not_read_to_the_end() {
        let long = format!(
            r#"{{"pad":"{}","id":"acct-48213"}}"#,
            "x".repeat(BODY_SEARCHED)
        );
        let mut dropped = call("dropped", 11, "/api/b", "");
        dropped.response_body = None;
        dropped.response_body_truncated = Some(true);
        let rows = [
            call("long", 10, "/api/a", &long),
            dropped,
            call("one", 20, "/api/one?id=acct-48213", "{}"),
            call("later", 30, "/api/c", &long),
        ];
        let newest: Vec<&StoredRequest> = rows.iter().rev().collect();
        let (spot, value) = find_field(&rows[2], "id").unwrap();
        let asked = Asked::new(&newest, &rows[2], &spot, value, |_| None);
        let looked = asked.look(&newest).unwrap();
        assert_eq!((looked.earlier, looked.not_whole), (2, 2));
        assert!(asked.trace(&looked.rows).source.is_none());
        let asked = Asked::new(&newest, &rows[2], &spot, "a1".repeat(VALUE_MAX), |_| None);
        assert!(asked.look(&newest).is_none());
    }

    #[test]
    fn an_answer_that_was_never_kept_was_not_searched() {
        let answered = |status: Option<u16>, kind: &str, body: Option<&str>| {
            let mut row = call("me", 10, "/api/me", "");
            row.status = status;
            row.resource_type = kind.into();
            row.response_body = body.map(str::to_owned);
            row.mime_type = None;
            row
        };
        let png = StoredRequest {
            mime_type: Some("image/png".into()),
            ..answered(Some(200), "Fetch", None)
        };
        let preflight = StoredRequest {
            method: "OPTIONS".into(),
            ..answered(Some(200), "Fetch", None)
        };
        for (me, not_whole) in [
            (answered(Some(200), "Fetch", None), 1),
            (answered(Some(200), "Script", None), 1),
            (answered(Some(304), "Fetch", Some("")), 1),
            // These had none, and pictures are never kept.
            (answered(Some(200), "Fetch", Some("")), 0),
            (answered(Some(204), "Fetch", None), 0),
            (answered(Some(302), "Document", None), 0),
            (answered(None, "Fetch", None), 0),
            (answered(Some(200), "Image", None), 0),
            (png, 0),
            (preflight, 0),
        ] {
            let rows = [me, call("one", 20, "/api/one?id=48213", "{}")];
            let newest: Vec<&StoredRequest> = rows.iter().rev().collect();
            let (spot, value) = find_field(&rows[1], "id").unwrap();
            let asked = Asked::new(&newest, &rows[1], &spot, value, |_| None);
            let looked = asked.look(&newest).unwrap();
            assert_eq!(
                (looked.earlier, looked.not_whole),
                (1, not_whole),
                "{:?}",
                rows[0]
            );
        }
    }

    #[test]
    fn a_number_that_a_header_or_another_site_has_by_chance_changes_nothing() {
        let sized = |id, at, path| {
            let row = sending(call(id, at, path, "{}"), "content-length", "48213");
            setting(row, "Content-Length", "48213")
        };
        let mut elsewhere = call("news", 11, "/", "{}");
        elsewhere.url = "https://news.example/a/48213".into();
        elsewhere.tab_id = Some(2);
        let rows = [
            sized("sized", 10, "/api/a"),
            elsewhere,
            call("list", 20, "/api/list", r#"[{"id":48213}]"#),
            call("one", 30, "/api/one?id=48213", "{}"),
        ];
        let origin = asked(&rows, "one", "id");
        assert_eq!(source(&origin), Some(("list".into(), json("/0/id"), 1)));
        assert!(origin.others.is_empty(), "{:?}", origin.others);
    }

    #[test]
    fn a_decimal_number_is_not_where_an_id_comes_from() {
        let mut page = call(
            "page",
            5,
            "/orders",
            r#"<path d="M3.4821 12"/><b>4821.50</b>"#,
        );
        page.mime_type = Some("text/html".into());
        page.resource_type = "Document".into();
        let rows = [
            page,
            call("map", 10, "/api/geo?lat=37.4821", "{}"),
            call("list", 20, "/api/list", r#"[{"id":4821}]"#),
            call("one", 30, "/api/orders/4821", "{}"),
        ];
        let origin = asked(&rows, "one", "path:3");
        assert_eq!(source(&origin), Some(("list".into(), json("/0/id"), 1)));
        assert!(origin.others.is_empty(), "{:?}", origin.others);
        assert!(origin.sent_first.is_none());
    }

    #[test]
    fn an_id_in_a_cookie_with_more_values_is_a_part_of_it() {
        let set = "user=%7B%22id%22%3A48213%7D; Path=/";
        let rows = [
            setting(call("login", 10, "/login", "{}"), "set-cookie", set),
            call("one", 20, "/api/one?id=48213", "{}"),
        ];
        let held = asked(&rows, "one", "id").source.unwrap().held;
        assert_eq!(
            (held.place, held.inside),
            (Place::SetCookie("user".into()), true)
        );
    }

    #[test]
    fn the_first_id_of_a_path_is_the_one_an_export_means() {
        let row = call("r", 10, "/m1/orders/7001.json", "{}");
        let (spot, value) = find_field(&row, "id0").unwrap();
        assert_eq!(
            (spot.to_string().as_str(), value.as_str()),
            ("path:3", "7001")
        );
    }

    #[test]
    fn long_texts_of_other_calls_do_not_stop_the_search() {
        let text = |n: usize| format!("{n}{}", "\u{d55c}\u{ae00} \u{bb38}\u{c7a5}".repeat(150));
        let save = |n: usize| {
            let body = serde_json::json!({ "text": text(n) }).to_string();
            posting(
                call(&format!("s{n}"), 10 + n as u64, "/api/save", "{}"),
                &body,
            )
        };
        let mut rows: Vec<StoredRequest> = (0..12).map(save).collect();
        let draft = serde_json::json!({ "draft": text(11) }).to_string();
        rows.push(call("draft", 1, "/api/draft", &draft));
        let origin = asked(&rows, "s11", "text");
        assert_eq!(source(&origin), Some(("draft".into(), json("/draft"), 1)));
        let long = call(
            "long",
            90,
            &format!("/x?q={}", "%2B".repeat(VALUE_MAX / 4)),
            "{}",
        );
        rows.push(long);
        assert!(asked(&rows, "long", "q").source.is_none());
    }

    #[test]
    fn a_word_in_hundreds_of_places_is_counted_up_to_a_limit() {
        let letters = || 'a'..='z';
        let keys = letters().flat_map(|a| letters().map(move |b| format!("{a}{b}")));
        let many: Vec<String> = keys.map(|key| format!(r#""{key}":"enabled""#)).collect();
        let rows = [
            call(
                "settings",
                10,
                "/api/settings",
                &format!("{{{}}}", many.join(",")),
            ),
            call("one", 20, "/api/one?state=enabled", "{}"),
        ];
        assert_eq!(asked(&rows, "one", "state").others.len(), PLACES - 1);
    }

    #[test]
    fn a_binary_answer_counts_as_not_searched_and_a_picture_does_not() {
        let binary = |id, kind: &str| StoredRequest {
            resource_type: kind.into(),
            response_body_base64: Some(true),
            ..call(id, 10, "/x", "AAEC")
        };
        let rows = [
            binary("protobuf", "Fetch"),
            binary("picture", "Image"),
            call("one", 20, "/api/one?id=48213", "{}"),
        ];
        let newest: Vec<&StoredRequest> = rows.iter().rev().collect();
        let (spot, value) = find_field(&rows[2], "id").unwrap();
        let looked = Asked::new(&newest, &rows[2], &spot, value, |_| None).look(&newest);
        assert_eq!(looked.unwrap().not_whole, 1);
    }
}
