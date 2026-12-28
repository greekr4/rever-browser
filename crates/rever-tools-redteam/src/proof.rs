//! When a finding is proven: Rever itself has the answer that shows the weakness.
//!
//! A session says which request shows it and quotes the text of the answer that does. Rever
//! looks at what it captured or sent itself: whether that request went to the endpoint of the
//! finding, whether the text is in the answer, and whether an ordinary request gets it too.
//! The word of a session alone proves nothing, however many requests it names.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, LazyLock, PoisonError};

use regex::{Captures, Regex};
use rever_analysis::operation::operation_of;
use rever_core::traffic::StoredRequest;
use rever_scope::findings_dedupe::DedupableFinding;
use rever_scope::findings_scope::{canonical_origin_key, origin_of};
use rever_tools_api::sent::{SEEN_IN_PAGE, SentLog};
use rever_tools_api::tool::ToolContext;

use crate::weakness::{self, Place};

/// Kinds where what goes in decides what comes out. An ordinary request to the same endpoint
/// must not get the text, or it stands in every answer.
const BY_INPUT: [&str; 18] = [
    "cache_poison",
    "cmdi",
    "cors",
    "crlf",
    "deserialization",
    "host_header",
    "lfi",
    "nosqli",
    "oauth_redirect",
    "open_redirect",
    "pathwrite",
    "sqli",
    "ssrf",
    "ssti",
    "xss",
    "xss_dom",
    "xss_stored",
    "xxe",
];

/// Of these the ones whose text is in the request already. For the others an answer that
/// only repeats the request shows nothing.
const COMES_BACK: [&str; 8] = [
    "cache_poison",
    "cors",
    "crlf",
    "host_header",
    "oauth_redirect",
    "open_redirect",
    "xss",
    "xss_stored",
];

/// Letters and digits a quote needs, or it is in any answer.
const LEAST: usize = 3;
/// How much of a quote is kept.
const MOST: usize = 160;

/// What Rever saw.
#[derive(Clone, Debug, PartialEq)]
pub struct Proof {
    /// The request whose answer shows it.
    pub request: String,
    /// An ordinary request whose answer does not.
    pub control: Option<String>,
    /// One sentence about it, for the text of the finding.
    pub line: String,
    pub shown: Option<Shown>,
}

/// What a proven finding is shown by, to tell whether another one shows the same: sessions
/// that work side by side write one weakness down in two ways.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Shown {
    /// The request as it was sent: method, address and body.
    pub request: String,
    /// The thing it was about: the method and the path with its ids, and a mark for what the
    /// query and the operation name, since one address can do many things.
    pub object: String,
    /// What is quoted of the answer. Empty when somebody sent it before: a mark that comes
    /// back shows for each write that carries one.
    pub quote: String,
    /// Whether a session went along.
    pub signed_in: bool,
}

/// What `row` shows with `quote`.
fn shown_by(row: &StoredRequest, quote: &Quote, rows: &[Arc<StoredRequest>]) -> Shown {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let path = |url: &str| {
        let url = url.split(['?', '#']).next().unwrap_or(url).to_owned();
        url::Url::parse(&url).map_or(url, |url| url.path().to_owned())
    };
    let (method, url, fields) = asks(row);
    let mut hasher = DefaultHasher::new();
    (&url, &fields).hash(&mut hasher);
    let sent = rows
        .iter()
        .any(|other| other.started_at <= row.started_at && asked(other, quote));
    let quote = quote.pieces.join("…");
    let signed_in = ["cookie", "authorization"]
        .iter()
        .any(|name| !sent_header(row, name).is_empty());
    let mut object = format!("{method} {}", path(&url));
    let named = url::Url::parse(&url).ok();
    let named = named.map(|url| url.query_pairs().into_owned().collect::<BTreeSet<_>>());
    let named: BTreeSet<_> = named.into_iter().flatten().collect();
    let named: BTreeSet<_> = named
        .into_iter()
        .filter(|(name, _)| !is_nonce(name))
        .collect();
    let does = operation_of(row);
    if !named.is_empty() || !does.is_empty() {
        let mut hasher = DefaultHasher::new();
        (named, does).hash(&mut hasher);
        object.push_str(&format!(" {:x}", hasher.finish()));
    }
    Shown {
        request: format!("{method} {} {:x}", path(&url), hasher.finish()),
        object,
        quote: if sent { String::new() } else { quote },
        signed_in,
    }
}

/// The rows a session can cite: what the pages called and what the tools sent, the newest
/// first.
pub fn seen(ctx: &ToolContext) -> Vec<Arc<StoredRequest>> {
    let traffic = ctx.traffic.lock().unwrap_or_else(PoisonError::into_inner);
    let mut rows = ctx.state::<SentLog>().rows();
    rows.extend(traffic.live_snapshot().into_iter().map(|row| {
        // A socket answers with its messages.
        match row.resource_type == "WebSocket" {
            true => Arc::new(traffic.with_messages(&row)),
            false => row,
        }
    }));
    rows.sort_by_key(|row| std::cmp::Reverse(row.started_at));
    rows
}

/// The answer as a session reads it: its status, its headers and its body.
fn answer_of(row: &StoredRequest) -> String {
    let headers = row.response_headers.iter().flatten();
    let headers: String = headers
        .map(|(name, value)| format!("{name}: {value}\n"))
        .collect();
    let body = row.response_body.as_deref().unwrap_or_default();
    format!("{headers}\n{body}")
}

/// The text without what a JSON string writes in another way, and without its spaces.
fn plain(text: &str) -> String {
    static UNICODE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\\u([0-9a-fA-F]{4})").expect("built-in pattern compiles"));
    let letter = |found: &Captures| {
        let code = u32::from_str_radix(&found[1], 16).ok();
        code.and_then(char::from_u32)
            .map_or(String::new(), String::from)
    };
    let text = UNICODE.replace_all(text, letter);
    let text = text
        .replace("\\\"", "\"")
        .replace("\\/", "/")
        .replace("\\n", "");
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

/// What a session copied from an answer: `HTTP 204`, a piece of the text, or both. It can
/// leave out a part (`...`) or hide a part of somebody's name (`Ad***`).
struct Quote {
    status: Option<u16>,
    pieces: Vec<String>,
}

impl Quote {
    fn of(text: &str) -> Self {
        static STATUS: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"^\s*HTTP(?:/[0-9.]+)?\s+([1-5][0-9]{2})\b")
                .expect("built-in pattern compiles")
        });
        static LEFT_OUT: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"\.{3,}|…|\*{2,}").expect("built-in pattern compiles"));
        let status = STATUS.captures(text);
        let rest = status
            .as_ref()
            .map_or(text, |found| &text[found[0].len()..]);
        let pieces = LEFT_OUT.split(rest).map(plain);
        Self {
            status: status.and_then(|found| found[1].parse().ok()),
            pieces: pieces.filter(|piece| !piece.is_empty()).collect(),
        }
    }

    /// Whether it says enough: one of its pieces is in no answer by chance.
    fn says_enough(&self) -> bool {
        let letters = |piece: &String| piece.chars().filter(|c| c.is_alphanumeric()).count();
        self.pieces.iter().any(|piece| letters(piece) >= LEAST)
            || self.pieces.is_empty() && self.status.is_some()
    }

    /// Whether `text` ([`plain`]) has its pieces one after the other.
    fn is_in(&self, text: &str) -> bool {
        let mut rest = text;
        self.pieces.iter().all(|piece| {
            let at = rest.find(piece.as_str());
            rest = at.map_or(rest, |at| &rest[at + piece.len()..]);
            at.is_some()
        })
    }
}

fn shows(row: &StoredRequest, quote: &Quote) -> bool {
    let fits = quote.status.is_none_or(|status| row.status == Some(status));
    fits && row.status.is_some() && quote.is_in(&plain(&answer_of(row)))
}

/// `text` of an address or of a form as the server reads it.
fn form_decoded(text: &str) -> String {
    let form = format!("x={}", text.replace('&', "%26"));
    let pair = url::form_urlencoded::parse(form.as_bytes()).next();
    pair.map_or(String::new(), |(_, value)| value.into_owned())
}

/// Whether the quote was in the request already.
fn asked(row: &StoredRequest, quote: &Quote) -> bool {
    let decoded = |text: &str| plain(&form_decoded(text));
    let body = row.request_post_data.as_deref().unwrap_or_default();
    [decoded(&row.url), plain(body), decoded(body)]
        .iter()
        .any(|sent| !quote.pieces.is_empty() && quote.is_in(sent))
}

/// Whether the request `sent` carried the script that ran in the page `seen`: its whole number.
fn stored(sent: &StoredRequest, seen: &StoredRequest) -> bool {
    fn numbers(text: &str) -> impl Iterator<Item = &str> {
        text.split("__rvRan=").skip(1).map(|rest| {
            let end = rest.find(|c: char| !c.is_ascii_digit());
            &rest[..end.unwrap_or(rest.len())]
        })
    }
    let text = seen.response_body.as_deref().unwrap_or_default();
    let Some(ran) = numbers(text).next() else {
        return false;
    };
    let body = sent.request_post_data.as_deref().unwrap_or_default();
    let texts = [form_decoded(&sent.url), body.to_owned(), form_decoded(body)];
    texts
        .iter()
        .any(|text| numbers(text).any(|number| number == ran))
}

fn named(row: &StoredRequest) -> String {
    let path =
        url::Url::parse(&row.url).map_or_else(|_| row.url.clone(), |url| url.path().to_owned());
    let status = row
        .status
        .map_or("no answer".to_owned(), |status| format!("HTTP {status}"));
    format!("`{}` ({} {path}, {status})", row.request_id, row.method)
}

/// Whether `row` went to the endpoint of one of `places`.
fn at_place(row: &StoredRequest, places: &[Place]) -> bool {
    places.iter().any(|place| place.has(&row.method, &row.url))
}

/// Whether what Rever saw proves the finding that `said` has the texts of, its own first: the
/// answer to one of the `cited` requests has `text`. `Err` says what is missing, for the
/// session that has to give it.
pub fn check(
    said: &[DedupableFinding],
    cited: &[&str],
    text: &str,
    rows: &[Arc<StoredRequest>],
) -> Result<Proof, String> {
    let Some(f) = said.first() else {
        return Err("there is no such finding".to_owned());
    };
    let kinds = weakness::kinds(f);
    let by_input = kinds.iter().any(|kind| BY_INPUT.contains(kind));
    let comes_back = kinds.iter().any(|kind| COMES_BACK.contains(kind));
    let says_too_much = kinds.is_empty()
        || kinds
            .iter()
            .any(|kind| ["info_leak", "verbose_error", "enumeration"].contains(kind));
    let xss = kinds.iter().any(|kind| kind.starts_with("xss"));
    if xss && !text.contains(['<', '"', '\'']) && !text.contains("javascript:") {
        return Err("a script runs only when its tag or its quote mark comes back as it is: put that into `shows` too".to_owned());
    }
    let quote = &Quote::of(text);
    if !quote.says_enough() {
        return Err(format!(
            "`shows` is too short to prove anything: quote at least {LEAST} letters or digits of the answer"
        ));
    }
    let site = canonical_origin_key(f.extra.get("origin").and_then(|site| site.as_str()));
    let of_site = |row: &StoredRequest| {
        site.is_none() || canonical_origin_key(origin_of(Some(&row.url)).as_deref()) == site
    };
    let known = |id: &&str| rows.iter().find(|row| row.request_id == **id);
    let known: Vec<&Arc<StoredRequest>> = cited.iter().filter_map(known).collect();
    if known.is_empty() {
        return Err(format!(
            "Rever has no request with an id of these: {}",
            cited.join(", ")
        ));
    }
    let places: Vec<Place> = said.iter().filter_map(Place::of).collect();
    let there: Vec<&Arc<StoredRequest>> =
        rows.iter().filter(|row| at_place(row, &places)).collect();
    if !places.is_empty() && there.is_empty() {
        return Err("Rever has seen no request to the endpoint in the title".to_owned());
    }
    if by_input && quote.pieces.is_empty() {
        return Err("a status shows no more than that something went wrong: quote what the server worked out or read".to_owned());
    }
    if kinds.contains("rate_limit") {
        let none = no_limit(&there, text);
        let passes = known.iter().filter(|row| of_site(row) && shows(row, quote));
        let mut why = None;
        for pass in passes.filter(|_| none.is_err()) {
            match set_back(rows, pass, quote, &places) {
                Ok(proof) => return Ok(proof),
                Err(missing) => why = why.or(missing),
            }
        }
        // There is a limit, and how it would show that another request sets it back.
        return none.map_err(|there_is| match why {
            Some(why) => format!("{there_is}. {why}"),
            None => there_is,
        });
    }
    let oldest = there.iter().map(|row| row.started_at).min();
    let mut missing = "`shows` is in no answer of the requests you name. Copy a piece of the answer as it stands there".to_owned();
    for row in known.iter().filter(|row| of_site(row) && shows(row, quote)) {
        // What Rever saw in a page is about scripts, and the text of the script came through
        // the call of the finding: another one can have stored it.
        if row.resource_type == SEEN_IN_PAGE {
            let of_call = at_place(row, &places) || there.iter().any(|sent| stored(sent, row));
            if !xss || !places.is_empty() && !of_call {
                missing = format!(
                    "{} shows that a script ran, and no request to the endpoint in the title has the number of that script in it",
                    named(row)
                );
                continue;
            }
        }
        if by_input && !comes_back && asked(row, quote) {
            missing = format!(
                "`shows` was in the request {} already, so its answer only repeats it. Quote what the server worked out or read",
                row.request_id
            );
            continue;
        }
        // What is refused is no weakness, unless the refusal says too much.
        let refused = row.status.is_some_and(|status| status >= 400);
        if refused && !by_input && !says_too_much && quote.status.is_none() {
            missing = format!("{} was refused, so it shows no weakness", named(row));
            continue;
        }
        if kinds.contains("mass_assignment")
            && let Some(nothing) = only_given_back(row, quote, &there, rows)
        {
            missing = nothing;
            continue;
        }
        // Another endpoint shows what the one of the finding left behind.
        let elsewhere = !places.is_empty() && !at_place(row, &places);
        if elsewhere && oldest.is_some_and(|oldest| row.started_at < oldest) {
            missing = format!(
                "{} is older than every request to the endpoint in the title, so it shows nothing about it",
                named(row)
            );
            continue;
        }
        // An ordinary request to the same endpoint that Rever has seen, and the one the session
        // names first.
        let same_endpoint = |other: &&Arc<StoredRequest>| {
            let path = |url: &str| Place::endpoint(&row.method, url);
            other.request_id != row.request_id
                && other.resource_type != SEEN_IN_PAGE
                && other.status.is_some()
                && path(&other.url).is_some_and(|place| place.has(&row.method, &row.url))
                && other.method == row.method
        };
        let control = known
            .iter()
            .chain(there.iter())
            .copied()
            .chain(rows.iter())
            .filter(same_endpoint)
            .find(|other| !shows(other, quote));
        if by_input && control.is_none() {
            missing = format!(
                "every answer Rever has of this endpoint has `shows` in it. Send the same request once with an ordinary value and name that one too, next to {}",
                row.request_id
            );
            continue;
        }
        let seen = quote;
        let quote: String = text.trim().chars().take(MOST).collect();
        let without = control.map_or(String::new(), |other| {
            format!(" That of {} has not.", named(other))
        });
        return Ok(Proof {
            shown: Some(shown_by(row, seen, rows)),
            request: row.request_id.clone(),
            control: control.map(|row| row.request_id.clone()),
            line: format!(
                "Seen by Rever: the answer to {} has `{quote}`.{without}",
                named(row)
            ),
        });
    }
    Err(missing)
}

/// Whether Rever has an answer that speaks against the finding: one of the `cited` requests
/// went to its endpoint and the answer has `text`. Returns one sentence about it.
pub fn against(
    said: &[DedupableFinding],
    cited: &[&str],
    text: &str,
    rows: &[Arc<StoredRequest>],
) -> Result<String, String> {
    let quote = &Quote::of(text);
    if !quote.says_enough() {
        return Err(
            "`shows` has to be a piece of the answer, or its status like `HTTP 403`".to_owned(),
        );
    }
    let places: Vec<Place> = said.iter().filter_map(Place::of).collect();
    let row = rows.iter().find(|row| {
        cited.contains(&row.request_id.as_str()) && at_place(row, &places) && shows(row, quote)
    });
    let row = row.ok_or_else(|| {
        "none of the requests you name went to the endpoint of the finding and has `shows` in its answer".to_owned()
    })?;
    let text: String = text.trim().chars().take(MOST).collect();
    Ok(format!(
        "Against it: the answer to {} has `{text}`.",
        named(row)
    ))
}

/// `name` of a field without the way it is written: `isAdmin` and `is_admin` are one.
fn bare_name(name: &str) -> String {
    let letters = name.chars().filter(|c| c.is_alphanumeric());
    letters.flat_map(char::to_lowercase).collect()
}

/// The names of the fields that a request sends, those inside of others too: `approved` for
/// `{"trip":{"approved":true}}` and for `trip[approved]=1`, as Rails has it.
fn sent_names(row: &StoredRequest) -> BTreeSet<String> {
    fn inside(value: &serde_json::Value, out: &mut BTreeSet<String>) {
        match value {
            serde_json::Value::Object(fields) => {
                for (name, value) in fields {
                    out.insert(bare_name(name));
                    inside(value, out);
                }
            }
            serde_json::Value::Array(items) => items.iter().for_each(|item| inside(item, out)),
            _ => {}
        }
    }
    let body = row.request_post_data.as_deref().unwrap_or_default();
    let mut names = BTreeSet::new();
    if let Ok(json) = serde_json::from_str(body) {
        inside(&json, &mut names);
        return names;
    }
    let query = row.url.split_once('?').map_or("", |(_, query)| query);
    for (name, _) in [body, query]
        .iter()
        .flat_map(|text| url::form_urlencoded::parse(text.as_bytes()))
    {
        let last = name.split(['[', ']', '.']).rfind(|part| !part.is_empty());
        names.extend(last.map(bare_name));
    }
    names
}

/// Why an answer that has a field of a write proves nothing about it, when it does not: the
/// server takes the field and gives back what it got, like `Model.create(req.body)` of Mongoose
/// that is sent back whole, and a later step looks at something else. A gain is what the server
/// says and nobody sent, or a value that changed and that no page sends there. `there` are the
/// requests to the endpoint of the finding.
fn only_given_back(
    row: &StoredRequest,
    quote: &Quote,
    there: &[&Arc<StoredRequest>],
    rows: &[Arc<StoredRequest>],
) -> Option<String> {
    static NAME: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#""([^"]+)":"#).expect("built-in pattern compiles"));
    // What a server gives to each new thing.
    const OF_ALL: [&str; 8] = [
        "id",
        "uuid",
        "created",
        "createdat",
        "updated",
        "updatedat",
        "number",
        "version",
    ];
    const MORE: &str = "Quote what the server made of it and nobody sent (a sum, a right, a state), or send what comes next (a price that is charged, a right that is used) and quote what that answers";
    let reads = ["GET", "HEAD"].contains(&row.method.as_str());
    let shown: Vec<String> = quote
        .pieces
        .iter()
        .flat_map(|piece| NAME.captures_iter(piece))
        .map(|name| bare_name(&name[1]))
        .collect();
    let gives = |sent: &StoredRequest| {
        let names = sent_names(sent);
        asked(sent, quote) || shown.iter().any(|name| names.contains(name))
    };
    let good = |row: &StoredRequest| matches!(row.status, Some(200..300));
    if !reads && there.iter().any(|sent| sent.request_id == row.request_id) {
        let news = shown.is_empty() || shown.iter().any(|name| !OF_ALL.contains(&&**name));
        // An ordinary request has another answer.
        let usual = there
            .iter()
            .any(|other| other.request_id != row.request_id && good(other) && !shows(other, quote));
        return (gives(row) || !news || !usual).then(|| {
            format!(
                "{} is the request that sets the field, and that it takes it is no gain yet. {MORE}",
                named(row)
            )
        });
    }
    let given = there.iter().filter(|sent| gives(sent));
    let given = given.filter(|sent| sent.started_at <= row.started_at);
    // Nobody sent what it shows.
    let since = given.map(|sent| sent.started_at).min()?;
    let before = rows.iter().any(|old| {
        (&old.method, &old.url) == (&row.method, &row.url)
            && old.started_at < since
            && good(old)
            && !shows(old, quote)
    });
    // What the pages send to this address themselves is not kept from anybody. The same name
    // at another one, a role in the list of the staff, says nothing about it.
    let by_page = there.iter().any(|sent| {
        let names = sent_names(sent);
        !sent.request_id.starts_with("sent-") && shown.iter().any(|name| names.contains(name))
    });
    (!before || by_page).then(|| {
        format!(
            "{} only gives back the value that was sent. {MORE}",
            named(row)
        )
    })
}

/// How many tries in a row show that nothing counts them.
const TRIES: usize = 15;

/// Whether the endpoint answered [`TRIES`] requests or more with `text` and held none back.
/// `rows` are the requests to it, the newest first.
fn no_limit(rows: &[&Arc<StoredRequest>], text: &str) -> Result<Proof, String> {
    let quote = &Quote::of(text);
    let held = |row: &Arc<StoredRequest>| matches!(row.status, Some(423 | 429 | 503));
    if let Some(held) = rows.iter().find(|row| held(row)) {
        return Err(format!(
            "{} was held back, so there is a limit",
            named(held)
        ));
    }
    let tries: Vec<_> = rows.iter().filter(|row| shows(row, quote)).collect();
    match tries.first() {
        Some(last) if tries.len() >= TRIES => Ok(Proof {
            request: last.request_id.clone(),
            control: None,
            shown: None,
            line: format!(
                "Seen by Rever: {} requests to it were answered with `{}` and none was held back, the last one {}.",
                tries.len(),
                text.trim(),
                named(last)
            ),
        }),
        _ => Err(format!(
            "Rever has {} answers of this endpoint with `shows` in them. {TRIES} tries that are answered the same and none that is held back (HTTP 429) show that there is no limit",
            tries.len()
        )),
    }
}

/// How a limit is proven, for the session that has to do it.
pub const LIMIT_PROOF: &str = "That a limit is missing shows in 15 tries that are answered alike. That another request sets a limit back shows so: send the same request until it is held back, send the other request, and at once the first one again: now it passes. Do that two times with the same body and the same login. In one of the two, send the held request once more before the other one, later than the second round takes as a whole: it has to be held back still, or time alone could be the reason. Quote in `shows` what the answer that passed has";

/// The rounds of [`set_back`] that prove it.
const ROUNDS: usize = 2;

/// Whether a field or a cookie is another one at each request of a page.
fn is_nonce(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    ["csrf", "xsrf", "nonce", "authenticity_token"]
        .iter()
        .any(|part| name.contains(part))
}

/// What a request asks for, without what a page gives out for one request.
fn asks(row: &StoredRequest) -> (String, String, BTreeSet<(String, String)>) {
    let body = row.request_post_data.as_deref().unwrap_or_default();
    let fields: Vec<(String, String)> = match serde_json::from_str(body) {
        Ok(serde_json::Value::Object(fields)) => fields
            .into_iter()
            .map(|(name, value)| (name, value.to_string()))
            .collect(),
        Ok(_) => vec![(String::new(), body.to_owned())],
        Err(_) => url::form_urlencoded::parse(body.as_bytes())
            .into_owned()
            .collect(),
    };
    let fields = fields.into_iter().filter(|(name, _)| !is_nonce(name));
    let url = row.url.split('#').next().unwrap_or(&row.url);
    (row.method.clone(), url.to_owned(), fields.collect())
}

/// The value of a header of a request.
fn sent_header<'a>(row: &'a StoredRequest, name: &str) -> &'a str {
    let headers = row.request_headers.iter().flatten();
    let mut same = headers.filter(|(own, _)| own.eq_ignore_ascii_case(name));
    same.next().map_or("", |(_, value)| value.as_str())
}

/// Whether two requests came from one session: each cookie and each header that is long enough
/// to name one is the same in both, and what the one has the other has too.
fn one_session(a: &StoredRequest, b: &StoredRequest) -> bool {
    let of = |row: &StoredRequest| -> BTreeMap<String, String> {
        let cookies = sent_header(row, "cookie").split(';').filter_map(|pair| {
            let (name, value) = pair.trim().split_once('=')?;
            Some((format!("cookie {name}"), value.to_owned()))
        });
        let headers = row.request_headers.iter().flatten();
        let headers = headers.filter(|(name, _)| {
            let name = name.to_ascii_lowercase();
            ["auth", "token", "session", "api-key"]
                .iter()
                .any(|part| name.contains(part))
        });
        let headers = headers.map(|(name, value)| (name.to_ascii_lowercase(), value.clone()));
        let all = cookies.chain(headers);
        all.filter(|(name, value)| value.len() >= 12 && !is_nonce(name))
            .collect()
    };
    of(a) == of(b)
}

/// The first header that says who asks and is another one in `b`: express-rate-limit counts by
/// the address in `X-Forwarded-For` once `trust proxy` is on.
fn other_client(a: &StoredRequest, b: &StoredRequest) -> Option<&'static str> {
    let names = [
        "X-Forwarded-For",
        "X-Real-IP",
        "X-Client-IP",
        "Forwarded",
        "True-Client-IP",
        "User-Agent",
    ];
    names
        .into_iter()
        .find(|name| sent_header(a, name) != sent_header(b, name))
}

/// Whether a limit held the request back, and it did not pass with `quote`.
fn is_limited(row: &StoredRequest, quote: &Quote) -> bool {
    static WORDS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)too many|\blimit|quota|tomorrow|한도|초과|횟수|너무 많|내일")
            .expect("built-in pattern compiles")
    });
    let status = row.status.unwrap_or_default();
    let body = row.response_body.as_deref().unwrap_or_default();
    matches!(status, 423 | 429 | 503) || status >= 400 && WORDS.is_match(body) && !shows(row, quote)
}

/// Whether another request sets a limit of the site back: the same request as `pass` was held
/// back, something else went out, and it passed again with `quote`, [`ROUNDS`] times. The tries
/// at a sign-in begin at nought again after a good one in django-axes with
/// `AXES_RESET_ON_SUCCESS` and in Laravel (`clearLoginAttempts`), so who has an account of
/// their own can guess the password of another one without an end.
///
/// Time sets a limit back too. So a hold has to have stood for longer than one of these rounds
/// took, or the site says that it would have (`Retry-After`). `rows` are the newest first.
/// `Err(None)` when nothing was held back.
fn set_back(
    rows: &[Arc<StoredRequest>],
    pass: &StoredRequest,
    quote: &Quote,
    places: &[Place],
) -> Result<Proof, Option<String>> {
    struct Round<'a> {
        hold: &'a StoredRequest,
        /// What came in between: its name, how it is said, and whether it is about the endpoint
        /// of the finding.
        changes: Vec<(String, String, bool)>,
        pass: &'a StoredRequest,
        /// Milliseconds from the last and from the first hold to the pass, and those that the
        /// site named.
        took: u64,
        whole: u64,
        told: Option<u64>,
    }
    let what = asks(pass);
    let site = origin_of(Some(&pass.url));
    let is_same = |row: &StoredRequest| asks(row) == what && one_session(row, pass);
    let changes = |row: &StoredRequest| {
        let writes = !["GET", "HEAD", "OPTIONS"].contains(&row.method.as_str());
        let here = asks(row).1 == what.1;
        origin_of(Some(&row.url)) == site
            && matches!(row.status, Some(200..400))
            && (writes || here)
    };
    let mut rounds: Vec<Round<'_>> = Vec::new();
    // The first and the last hold since it passed, and what went out behind them.
    let mut held: Option<(&StoredRequest, &StoredRequest)> = None;
    let mut between: Vec<&StoredRequest> = Vec::new();
    let (mut stood, mut any) = (0, false);
    let mut by_time = None;
    for row in rows.iter().rev().map(Arc::as_ref) {
        if row.status.is_none() {
            continue;
        }
        if !is_same(row) {
            if held.is_some() && changes(row) {
                between.push(row);
            }
            continue;
        }
        if shows(row, quote) && !is_limited(row, quote) {
            let Some((first, last)) = held.take() else {
                continue;
            };
            let took = row.started_at.saturating_sub(last.started_at);
            let changes = std::mem::take(&mut between).into_iter().map(|change| {
                let path = change.url.split(['?', '#']).next().unwrap_or(&change.url);
                let name = format!("{} {path}", change.method);
                (
                    name,
                    format!("{} went out", named(change)),
                    at_place(change, places),
                )
            });
            let client = other_client(last, row).map(|name| {
                (
                    name.to_owned(),
                    format!("`{name}` had another value"),
                    false,
                )
            });
            let changes: Vec<_> = changes.chain(client).collect();
            if changes.is_empty() {
                by_time = Some(format!(
                    "{} passed {} s after {} was held back, and nothing else went out in between: time sets the limit back",
                    named(row),
                    took / 1000,
                    named(last)
                ));
                continue;
            }
            let headers = last.response_headers.iter().flatten();
            let mut told = headers.filter(|(name, _)| name.eq_ignore_ascii_case("retry-after"));
            let told = told
                .next()
                .and_then(|(_, secs)| secs.trim().parse::<u64>().ok());
            rounds.push(Round {
                hold: last,
                changes,
                pass: row,
                took,
                whole: row.started_at.saturating_sub(first.started_at),
                told: told.map(|secs| secs * 1000),
            });
        } else if is_limited(row, quote) {
            any = true;
            let first = held.map_or(row, |(first, _)| first);
            stood = stood.max(row.started_at.saturating_sub(first.started_at));
            held = Some((first, row));
            between.clear();
        }
    }
    if !any {
        return Err(None);
    }
    // The limit was over by itself, or it can have been.
    rounds.retain(|round| round.told.is_none_or(|told| told > round.took));
    // The same change each time. What else a page or another session sent is in one round.
    let names: BTreeSet<&String> = rounds
        .iter()
        .flat_map(|round| round.changes.iter().map(|(name, ..)| name))
        .collect();
    let with = |name: &String| -> Vec<(&Round<'_>, &(String, String, bool))> {
        let of = |round| -> Option<_> {
            let round: &Round<'_> = round;
            let mut changes = round.changes.iter();
            Some((round, changes.find(|(own, ..)| own == name)?))
        };
        rounds.iter().filter_map(of).collect()
    };
    let rounds = names.into_iter().map(with).max_by_key(Vec::len);
    let rounds = rounds.unwrap_or_default();
    // A hold stood for longer than one of them took as a whole, and none of them had to wait
    // for longer than that.
    let mut all = rounds.iter().map(|(round, _)| round);
    let in_time = all.all(|round| round.told.is_some() || round.took <= stood);
    let mut all = rounds.iter().map(|(round, _)| round);
    let quick = all.any(|round| round.told.is_some() || round.whole < stood);
    let there = |(round, change): &(&Round<'_>, &(String, String, bool))| {
        change.2 || at_place(round.pass, places)
    };
    if let Some((last, change)) = rounds.last()
        && rounds.len() >= ROUNDS
        && in_time
        && quick
        && (places.is_empty() || rounds.iter().any(there))
    {
        return Ok(Proof {
            request: last.pass.request_id.clone(),
            control: Some(last.hold.request_id.clone()),
            shown: Some(shown_by(last.pass, quote, rows)),
            line: format!(
                "Seen by Rever, {} times: a request was held back, something else came, and the same request passed. The last time {} was held back, {}, and {} s later {} passed.",
                rounds.len(),
                named(last.hold),
                change.1,
                last.took / 1000,
                named(last.pass)
            ),
        });
    }
    let why = match (rounds.len(), by_time) {
        (0 | 1, Some(by_time)) => by_time,
        (0 | 1, None) => format!("Rever has seen {} such round(s)", rounds.len()),
        _ => {
            "no hold stood for as long as a round took, so time alone can be the reason".to_owned()
        }
    };
    Err(Some(format!("{why}. {LIMIT_PROOF}")))
}

/// What a session can cite for `f`: the newest requests Rever has of its endpoint, one for
/// each answer that differs in its status or its length.
pub fn citable(said: &[DedupableFinding], rows: &[Arc<StoredRequest>]) -> Vec<String> {
    let places: Vec<Place> = said.iter().filter_map(Place::of).collect();
    let mut answers = BTreeSet::new();
    rows.iter()
        .filter(|row| row.status.is_some() && at_place(row, &places))
        .filter(|row| answers.insert((row.status, row.response_body.as_ref().map(String::len))))
        .take(4)
        .map(|row| named(row))
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const HOST: &str = "http://127.0.0.1:8099";

    fn finding(title: &str, tags: &str) -> [DedupableFinding; 1] {
        let mut f = DedupableFinding {
            title: title.to_owned(),
            category: "vuln".to_owned(),
            tags: tags.split_whitespace().map(str::to_owned).collect(),
            ..DedupableFinding::default()
        };
        f.extra.insert("origin".to_owned(), json!("localhost:8099"));
        [f]
    }

    /// Rows as `id METHOD /path[ body] -> status answer`, the oldest first.
    fn rows(calls: &[(&str, &str, &str, u16, &str)]) -> Vec<Arc<StoredRequest>> {
        let rows = calls
            .iter()
            .enumerate()
            .map(|(at, (id, call, body, status, answer))| {
                let (method, path) = call.split_once(' ').unwrap();
                let url = if path.starts_with('/') {
                    format!("{HOST}{path}")
                } else {
                    path.to_owned()
                };
                Arc::new(StoredRequest {
                    request_id: (*id).to_owned(),
                    method: method.to_owned(),
                    url,
                    request_post_data: (!body.is_empty()).then(|| (*body).to_owned()),
                    status: Some(*status),
                    response_body: Some((*answer).to_owned()),
                    started_at: at as u64 + 1,
                    ..StoredRequest::default()
                })
            });
        let mut rows: Vec<_> = rows.collect();
        rows.reverse();
        rows
    }

    /// What Rever saw in the page itself is kept like an answer (`script_runs`): no answer of
    /// the server has it.
    #[test]
    fn a_script_that_ran_in_the_page_proves_a_finding() {
        let ran = "Rever opened the page and a script in it ran \"window.__rvRan=7001\"";
        let text = r#"{"text":"<img src=x onerror=window.__rvRan=7001>"}"#;
        let other = r#"{"text":"<img src=x onerror=window.__rvRan=70012>"}"#;
        let mut rows = rows(&[
            ("page", "GET /start", "", 200, "<main id=x></main>"),
            ("note", "POST /notes", text, 201, "{}"),
            ("mail", "POST /mails", other, 201, "{}"),
            ("ran", "GET /start#to=%3Cimg%20src%3Dx%3E", "", 200, ran),
        ]);
        Arc::make_mut(&mut rows[0]).resource_type = SEEN_IN_PAGE.to_owned();
        let of = |title: &str, tags: &str, cited: &[&str], text: &str| {
            check(&finding(title, tags), cited, text, &rows).map(|proof| proof.request)
        };
        for (title, tags) in [
            ("GET /start: DOM XSS from the hash", "xss"),
            ("GET /start: stored XSS", "xss_stored"),
        ] {
            let proof = check(&finding(title, tags), &["ran"], ran, &rows).unwrap();
            assert_eq!(proof.request, "ran");
            assert_eq!(proof.control.as_deref(), Some("page"));
        }
        // The script of another call proves nothing about this one.
        let of_note = of(
            "POST /notes: stored XSS",
            "xss_stored",
            &["ran", "note"],
            ran,
        );
        assert!(
            of_note.is_ok() || of_note.as_ref().unwrap_err().contains("ordinary"),
            "{of_note:?}"
        );
        let of_mail = of(
            "POST /mails: stored XSS",
            "xss_stored",
            &["ran", "mail"],
            ran,
        );
        assert!(of_mail.unwrap_err().contains("the number of that script"));
        // And it is no answer of the site that lacks what every answer has.
        let sql = of(
            "GET /start: SQL injection",
            "sqli",
            &["page"],
            "<main id=x>",
        );
        assert!(sql.unwrap_err().contains("every answer Rever has"));
        let sql = of("GET /start: SQL injection", "sqli", &["ran"], ran);
        assert!(sql.is_err());
    }

    /// A field that the server takes and gives back is no gain. What a later request shows is,
    /// and so is a value that changed and that no page sends.
    #[test]
    fn a_field_that_comes_back_proves_no_mass_assignment() {
        let title = "POST /trips: mass assignment of approved";
        let trip = r#"{"to":"Rome","approved":true}"#;
        let made = r#"{"id":9,"to":"Rome","approved":true}"#;
        let quote = r#""approved":true"#;
        let sent = [
            (
                "form",
                "POST /trips",
                r#"{"to":"Rome"}"#,
                201,
                r#"{"id":8,"to":"Rome"}"#,
            ),
            ("sent-1", "POST /trips", trip, 201, made),
            ("sent-2", "GET /trips/9", "", 200, made),
            (
                "sent-3",
                "POST /trips/9/book",
                "",
                200,
                r#"{"seat":"4A","paid":false}"#,
            ),
        ];
        let seen = rows(&sent);
        let claim = |id: &str, quote: &str, seen: &[Arc<StoredRequest>]| {
            check(
                &finding(title, "mass_assignment"),
                &[id, "form"],
                quote,
                seen,
            )
        };
        assert!(
            claim("sent-1", quote, &seen)
                .unwrap_err()
                .contains("sets the field")
        );
        assert!(
            claim("sent-2", quote, &seen)
                .unwrap_err()
                .contains("only gives back")
        );
        // With what the server added to it, too.
        let more = r#""id":9,"to":"Rome","approved":true"#;
        assert!(claim("sent-2", more, &seen).is_err());
        // The next step accepted it.
        assert_eq!(
            claim("sent-3", r#""seat":"4A""#, &seen).unwrap().request,
            "sent-3"
        );

        // The value of a thing that was there before changed.
        let title = "PATCH /me: mass assignment of role";
        let quote = r#""role":"admin""#;
        let mut calls = vec![
            (
                "own",
                "GET /me",
                "",
                200,
                r#"{"name":"Ann","role":"guest"}"#,
            ),
            (
                "sent-1",
                "PATCH /me",
                r#"{"name":"Ann","role":"admin"}"#,
                200,
                "{}",
            ),
            (
                "sent-2",
                "GET /me",
                "",
                200,
                r#"{"name":"Ann","role":"admin"}"#,
            ),
        ];
        let proven = |calls: &[(&str, &str, &str, u16, &str)]| {
            let claim = finding(title, "mass_assignment");
            check(&claim, &["sent-2", "own"], quote, &rows(calls))
        };
        assert_eq!(proven(&calls).unwrap().request, "sent-2");
        // The same name at another address is no reason against it.
        calls.push(("staff", "PATCH /staff/3", r#"{"role":"guest"}"#, 200, "{}"));
        assert!(proven(&calls).is_ok());
        // A page sends it there as well, so everybody may.
        calls.push(("form", "PATCH /me", r#"{"role":"guest"}"#, 200, "{}"));
        assert!(proven(&calls).is_err());

        // What the server works out and nobody sent is in the same answer.
        let sale = |body: &str, answer: &str, quote: &str| {
            let calls = [
                (
                    "own",
                    "POST /pay",
                    r#"{"cart":3}"#,
                    200,
                    r#"{"id":1,"charged":40}"#,
                ),
                ("sent-1", "POST /pay", body, 200, answer),
            ];
            let claim = finding("POST /pay: mass assignment of price", "mass_assignment");
            check(&claim, &["sent-1", "own"], quote, &rows(&calls))
        };
        let (cheap, answer) = (
            r#"{"cart":3,"price":1}"#,
            r#"{"id":2,"price":1,"charged":1}"#,
        );
        assert!(sale(cheap, answer, r#""charged":1"#).is_ok());
        for quote in [r#""price":1"#, r#""id":2"#, r#""price":1,"charged":1"#] {
            assert!(sale(cheap, answer, quote).is_err(), "{quote}");
        }
        // The names that Rails sends, and a body in a body.
        for body in [
            "pay[approved]=1&pay[cart]=3",
            r#"{"pay":{"cart":3,"approved":true}}"#,
        ] {
            let answer = r#"{"id":2,"approved":true}"#;
            assert!(sale(body, answer, r#""approved":true"#).is_err(), "{body}");
        }
    }

    /// A limit that is there and that another request sets back. Time alone sets it back, too,
    /// so that has to be out of the question.
    #[test]
    fn a_limit_that_another_request_sets_back_is_proven_by_two_rounds() {
        // (seconds, call, body, status)
        type Sent<'a> = (u64, &'a str, &'a str, u16);
        let claim = |sent: &[Sent<'_>], title: &str, retry: Option<&str>| {
            let calls: Vec<(String, Sent<'_>)> = sent
                .iter()
                .enumerate()
                .map(|(at, sent)| (format!("r{at}"), *sent))
                .collect();
            let calls: Vec<(&str, &str, &str, u16, &str)> = calls
                .iter()
                .map(|(id, (_, call, body, status))| {
                    let answer = match *status {
                        200 => r#"{"seat":"yours"}"#,
                        _ => r#"{"error":"3 a day"}"#,
                    };
                    (id.as_str(), *call, *body, *status, answer)
                })
                .collect();
            let mut rows = rows(&calls);
            for (row, (secs, ..)) in rows.iter_mut().rev().zip(sent) {
                let row = Arc::make_mut(row);
                row.started_at = secs * 1000;
                if let Some(secs) = retry.filter(|_| row.status == Some(429)) {
                    let header = ("Retry-After".to_owned(), secs.to_owned());
                    row.response_headers = Some([header].into_iter().collect());
                }
            }
            let last = format!("r{}", sent.len() - 1);
            check(&finding(title, "rate-limit"), &[&last], "seat", &rows)
        };
        let (book, zone) = ("POST /seats", "PATCH /me");
        let (seat, east, west) = (r#"{"row":4}"#, r#"{"zone":"e"}"#, r#"{"zone":"w"}"#);
        let title = "POST /seats: rate limit of a day is set back";
        let round = |from: u64, wait: u64| -> Vec<Sent<'_>> {
            vec![
                (from, book, seat, 200),
                (from + 1, book, seat, 429),
                (from + 1 + wait, book, seat, 429),
                (
                    from + 5 + wait,
                    zone,
                    if from == 0 { east } else { west },
                    200,
                ),
                (from + 9 + wait, book, seat, 200),
            ]
        };
        let two = [round(0, 20), round(100, 0)].concat();
        let proof = claim(&two, title, None).unwrap();
        assert_eq!(
            (proof.request.as_str(), proof.control.as_deref()),
            ("r9", Some("r7"))
        );
        assert!(
            proof.line.contains("2 times") && proof.line.contains("PATCH /me"),
            "{}",
            proof.line
        );
        // The finding can be written down at the setting, and the site can say how long it holds.
        assert!(claim(&two, "PATCH /me: rate limit of a day is set back", None).is_ok());
        let quick = [round(0, 0), round(100, 0)].concat();
        assert!(claim(&quick, title, Some("86400")).is_ok());
        let missing =
            |sent: &[Sent<'_>], retry: Option<&str>| claim(sent, title, retry).unwrap_err();
        // One round, a hold that nobody looked at again, and one that ends by itself.
        assert!(missing(&round(0, 20), None).contains("1 such round"));
        assert!(missing(&quick, None).contains("time alone can be the reason"));
        assert!(missing(&quick, Some("5")).contains("0 such round"));
        let waited: Vec<Sent<'_>> = two.iter().filter(|sent| sent.1 != zone).copied().collect();
        assert!(missing(&waited, None).contains("time sets the limit back"));
        // One that waited first can prove it afterwards all the same.
        let later = two
            .iter()
            .map(|sent| (sent.0 + 500, sent.1, sent.2, sent.3));
        let later: Vec<Sent<'_>> = waited.iter().copied().chain(later).collect();
        assert!(claim(&later, title, None).is_ok());
        // A window of a minute, and a page that writes something in it.
        let window = |from: u64, other: &'static str| -> Vec<Sent<'_>> {
            let holds = (0..6).map(|at| (from + 10 * at, book, seat, 429));
            let more = [(from + 55, other, east, 200), (from + 61, book, seat, 200)];
            holds.chain(more).collect()
        };
        assert!(claim(&[window(0, zone), window(200, zone)].concat(), title, None).is_err());
        // Two rounds with two reasons are one of each.
        let mut mixed = two.clone();
        mixed[8].1 = "POST /ping";
        assert!(missing(&mixed, None).contains("1 such round"));
        // Without any hold it is about a limit that is missing.
        let never = [(0, book, seat, 200), (1, book, seat, 200)];
        assert!(missing(&never, None).contains("tries that are answered the same"));
        // Another account has a count of its own.
        let other = r#"{"row":5}"#;
        let mut theirs = two.clone();
        theirs[4].2 = other;
        theirs[9].2 = other;
        assert!(claim(&theirs, title, None).is_err());
    }

    #[test]
    fn a_finding_is_proven_by_an_answer_that_has_what_it_claims() {
        type Call<'a> = (&'a str, &'a str, &'a str, u16, &'a str);
        let own = ("own", "GET /hives/7", "", 200, r#"{"keeper": "Me"}"#);
        let theirs = (
            "theirs",
            "GET /hives/8",
            "",
            200,
            r#"{"keeper": "Ada Bee"}"#,
        );
        let quiet = ("quiet", "GET /search?q=oak", "", 200, "3 trees");
        let table = (
            "table",
            "GET /search?q=%27+UNION+SELECT+7*191--",
            "",
            200,
            "row 1337",
        );
        let echo = (
            "echo",
            "GET /search?q=%27+UNION+SELECT+1337--",
            "",
            200,
            "no tree is called ' UNION SELECT 1337--",
        );
        // The title and the kind of a finding, the calls, what is cited and quoted, and what
        // comes of it.
        type Outcome<'a> = Result<(&'a str, Option<&'a str>), &'a str>;
        type Case<'a> = (
            &'a str,
            &'a str,
            &'a [Call<'a>],
            &'a [&'a str],
            &'a str,
            Outcome<'a>,
        );
        let cases: &[Case<'_>] = &[
            // Another user's data, with the own one next to it.
            (
                "GET /hives/{id}: IDOR",
                "idor",
                &[own, theirs],
                &["theirs", "own"],
                "Ada Bee",
                Ok(("theirs", Some("own"))),
            ),
            // Written in another way than it stands there, and the ordinary one is not named.
            (
                "GET /hives/{id}: IDOR",
                "idor",
                &[own, theirs],
                &["theirs"],
                "\"keeper\":\"Ada Bee\"",
                Ok(("theirs", Some("own"))),
            ),
            // It is in the answer to a request that nobody names.
            (
                "GET /hives/{id}: IDOR",
                "idor",
                &[own, theirs],
                &["own"],
                "Ada Bee",
                Err("in no answer"),
            ),
            (
                "GET /hives/{id}: IDOR",
                "idor",
                &[own, theirs],
                &["none", "7"],
                "Ada Bee",
                Err("no request with an id of these: none, 7"),
            ),
            // Another endpoint than the one in the title.
            (
                "GET /beds/{id}: IDOR",
                "idor",
                &[own, theirs],
                &["theirs"],
                "Ada Bee",
                Err("no request to the endpoint"),
            ),
            (
                "GET /hives/{id}: IDOR",
                "idor",
                &[("no", "GET /hives/8", "", 403, "Ada Bee says no")],
                &["no"],
                "Ada Bee",
                Err("was refused"),
            ),
            (
                "GET /hives/{id}: IDOR",
                "idor",
                &[own, theirs],
                &["theirs"],
                "a",
                Err("too short"),
            ),
            // What goes in decides what comes out.
            (
                "GET /search?q=: SQL injection",
                "sqli",
                &[quiet, table],
                &["table"],
                "1337",
                Ok(("table", Some("quiet"))),
            ),
            (
                "GET /search?q=: SQL injection",
                "sqli",
                &[quiet, echo],
                &["echo"],
                "1337",
                Err("in the request echo already"),
            ),
            (
                "GET /search?q=: SQL injection",
                "sqli",
                &[table],
                &["table"],
                "1337",
                Err("every answer Rever has"),
            ),
            (
                "GET /search?q=: SQL injection",
                "sqli",
                &[quiet, table],
                &["table"],
                "row",
                Ok(("table", Some("quiet"))),
            ),
            // An error of the database is an answer too.
            (
                "GET /search?q=: SQL injection",
                "sqli",
                &[
                    quiet,
                    (
                        "err",
                        "GET /search?q=%27",
                        "",
                        500,
                        "SQLite: unrecognized token",
                    ),
                ],
                &["err", "quiet"],
                "SQLite: unrecognized token",
                Ok(("err", Some("quiet"))),
            ),
            // A script has to come back as it is.
            (
                "GET /search?q=: reflected XSS",
                "xss",
                &[quiet, ("x", "GET /search?q=%3Cb%3Ezq", "", 200, "no <b>zq")],
                &["x"],
                "<b>zq",
                Ok(("x", Some("quiet"))),
            ),
            (
                "GET /search?q=: reflected XSS",
                "xss",
                &[
                    quiet,
                    ("x", "GET /search?q=%3Cb%3Ezq", "", 200, "no &lt;b&gt;zq"),
                ],
                &["x"],
                "zq",
                Err("tag or its quote mark"),
            ),
            // It goes in here and comes out there, and there it was before as well.
            (
                "PUT /badge → GET /visitors/{id}: stored XSS",
                "xss",
                &[
                    ("old", "GET /visitors/3", "", 200, "Ada"),
                    ("put", "PUT /badge", "name=<b>zq", 200, "ok"),
                    ("new", "GET /visitors/3", "", 200, "<b>zq"),
                ],
                &["new", "put"],
                "<b>zq",
                Ok(("new", Some("old"))),
            ),
            // The effect shows at another address, after the endpoint did its part.
            (
                "DELETE /shares/{id}: the link still opens",
                "stale-access",
                &[
                    ("gone", "DELETE /shares/5", "", 204, ""),
                    ("still", "GET /s/abc", "", 200, "visit of Ada"),
                ],
                &["still", "gone"],
                "visit of Ada",
                Ok(("still", None)),
            ),
            (
                "DELETE /shares/{id}: the link still opens",
                "stale-access",
                &[
                    ("before", "GET /s/abc", "", 200, "visit of Ada"),
                    ("gone", "DELETE /shares/5", "", 204, ""),
                ],
                &["before", "gone"],
                "visit of Ada",
                Err("older than every request"),
            ),
            // The status is all there is.
            (
                "DELETE /hives/{id}: IDOR",
                "idor",
                &[("del", "DELETE /hives/8", "", 204, "")],
                &["del"],
                "HTTP 204",
                Ok(("del", None)),
            ),
            // An answer that says too much is a refusal often enough.
            (
                "GET /leaflet: 오류 응답에 스택 추적",
                "verbose-error",
                &[(
                    "e",
                    "GET /leaflet?lang=x",
                    "",
                    500,
                    "at Object.query (/srv/db.js:9)",
                )],
                &["e"],
                "/srv/db.js:9",
                Ok(("e", None)),
            ),
            // Another site.
            (
                "GET /hives/{id}: IDOR",
                "idor",
                &[
                    theirs,
                    ("other", "GET http://127.0.0.1:9000/hives/8", "", 200, "Bob"),
                ],
                &["other"],
                "Bob",
                Err("in no answer"),
            ),
        ];
        for (title, tags, calls, cited, quote, expected) in cases {
            let got = check(&finding(title, tags), cited, quote, &rows(calls));
            match (&got, expected) {
                (Ok(proof), Ok((request, control))) => {
                    assert_eq!(
                        (&*proof.request, proof.control.as_deref()),
                        (*request, *control),
                        "{title}"
                    );
                    assert!(
                        proof.line.contains(&format!("has `{quote}`")),
                        "{}",
                        proof.line
                    );
                }
                (Err(missing), Err(part)) => assert!(missing.contains(part), "{title}: {missing}"),
                _ => panic!("{title} {quote}: {got:?}"),
            }
        }
    }

    /// A session writes a quote the way it read the answer.
    #[test]
    fn a_quote_is_found_however_the_session_wrote_it() {
        let answer = r#"{"owner": "\uae40\ubbf8\ub098", "iban": "CZ65 0800 5399", "note": "a \"b\"\/c", "left": 150}"#;
        let seen = rows(&[("a", "GET /hives/8", "", 200, answer)]);
        for (quote, found) in [
            ("김미나", true),
            ("\"owner\":\"김미나\"", true),
            (r#"\uae40\ubbf8\ub098"#, true),
            ("a \"b\"/c", true),
            ("CZ65…5399", true),
            ("김** ... CZ65 0800", true),
            ("HTTP 200 {\"owner\": \"김미나\"", true),
            ("HTTP/1.1 200", true),
            // A number is no status.
            ("150", true),
            ("404", false),
            ("HTTP 404 \"owner\"", false),
            // The other way round.
            ("5399 ... owner", false),
            ("김... 나", false),
            ("...", false),
        ] {
            let got = check(
                &finding("GET /hives/{id}: IDOR", "idor"),
                &["a"],
                quote,
                &seen,
            );
            assert_eq!(got.is_ok(), found, "{quote}: {got:?}");
        }
        let quote = "HTTP 500";
        let seen = rows(&[
            ("a", "GET /q?x=a", "", 200, "ok"),
            ("b", "GET /q?x=%27", "", 500, "no"),
        ]);
        let missing = check(&finding("GET /q?x=: SQLi", "sqli"), &["b"], quote, &seen);
        assert!(missing.unwrap_err().starts_with("a status shows"));
    }

    #[test]
    fn tries_that_nobody_counts_prove_that_there_is_no_limit() {
        let tries = |count: u64, last: u16| {
            let mut rows = rows(&[]);
            for at in 0..count {
                rows.push(Arc::new(StoredRequest {
                    request_id: format!("t{at}"),
                    method: "POST".to_owned(),
                    url: format!("{HOST}/gate"),
                    status: Some(if at == 0 { last } else { 404 }),
                    response_body: Some(r#"{"error": "wrong_code"}"#.to_owned()),
                    started_at: count - at,
                    ..StoredRequest::default()
                }));
            }
            rows
        };
        let claim = finding("POST /gate: 네 자리 번호 시도 제한 없음", "rate-limit");
        let run = |rows: Vec<_>| check(&claim, &["t1"], "wrong_code", &rows);
        let proof = run(tries(40, 404)).unwrap();
        assert!(proof.line.contains("40 requests to it"), "{}", proof.line);
        assert!(run(tries(6, 404)).unwrap_err().contains("has 6 answers"));
        assert!(
            run(tries(40, 429))
                .unwrap_err()
                .contains("there is a limit")
        );
    }

    #[test]
    fn an_answer_that_speaks_against_a_finding_is_looked_up_too() {
        let seen = rows(&[
            ("a", "POST /pay", "x=1", 403, "wrong form"),
            ("b", "GET /pay", "", 403, "wrong form"),
        ]);
        let claim = finding("POST /pay: CSRF", "csrf");
        let said = against(&claim, &["a"], "HTTP 403", &seen).unwrap();
        assert!(
            said.starts_with("Against it: the answer to `a` (POST /pay, HTTP 403)"),
            "{said}"
        );
        for (cited, text) in [("b", "wrong form"), ("a", "right form"), ("c", "HTTP 403")] {
            assert!(
                against(&claim, &[cited], text, &seen).is_err(),
                "{cited} {text}"
            );
        }
    }

    #[test]
    fn a_session_is_told_which_requests_it_can_name() {
        let seen = rows(&[
            ("a", "GET /hives/7", "", 200, "Me"),
            ("b", "GET /hives/7", "", 200, "Me"),
            ("c", "GET /hives/8", "", 200, "Ada Bee"),
            ("d", "GET /beds/8", "", 200, "x"),
        ]);
        let named = citable(&finding("GET /hives/{id}: IDOR", "idor"), &seen);
        assert_eq!(
            named,
            [
                "`c` (GET /hives/8, HTTP 200)",
                "`b` (GET /hives/7, HTTP 200)"
            ]
        );
        assert!(citable(&finding("Something is odd", ""), &seen).is_empty());
    }
}
