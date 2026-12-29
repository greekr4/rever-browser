//! What the explore workers of one API scan share: the pages they visit, the
//! elements they press and the endpoints a press set off. Two workers that open
//! the same document or press the same button learn it here instead of doing the
//! work twice.
//!
//! It also keeps which controls each page showed ([`ExploreLedger::saw`]), so that
//! [`ExploreLedger::open_leads`] can name what nobody used: a form that was never sent
//! and a control that was never pressed.
//!
//! The ledger holds keys and small records only and every table is capped, so its size
//! has a bound however large the site is. The caller shares one ledger
//! between workers behind a lock; each claim checks and records in one call, so
//! two workers asking at the same moment cannot both win.
//!
//! It lives in this crate because the browser tools claim before they act, and
//! the app crate that runs the scan already depends on this one.

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::time::{Duration, Instant};

use rever_analysis::endpoint_template::{fold_item_codes, template_path};
use rever_analysis::operation::operation;
use rever_core::endpoint_path::endpoint_path;
use rever_scope::fence::{is_loopback_host, is_read, takes_many_operations};
use serde_json::Value;
use url::{Url, form_urlencoded};

use crate::browser::{judged, never_pressed};
use crate::languages::{Tongue, tongue_in};
use crate::no_way_back;

/// Pages one ledger knows at most. A page past it is refused, not tracked.
pub const PAGE_CAP: usize = 500;
/// Actions recorded per page at most. One worker takes 12, so this is reached only
/// when a page is explored more than five times.
pub const ACTIONS_PER_PAGE: usize = 64;
/// Bytes of an element label kept in an action key.
pub const LABEL_BYTES: usize = 80;
/// Endpoint keys kept per action.
pub const ENDPOINTS_PER_ACTION: usize = 8;
/// How long a claimed action without a result holds off other workers. A worker cut
/// off between its claim and its result leaves such a claim behind.
pub const CLAIM_TIMEOUT: Duration = Duration::from_secs(30);

/// Controls remembered per page at most.
const CONTROLS_PER_PAGE: usize = 150;
/// Characters of a label kept for a lead: its role and as much of the name as a snapshot
/// prints (80).
const SHOWN_CHARS: usize = 100;
/// Controls in one lead at most: as many as a second look may try without a result.
pub const CONTROLS_PER_LEAD: usize = 6;
/// Controls a page opens with, from which on they say what kind of page it is.
const TELLING_CONTROLS: usize = 3;
/// A list has this many controls or more ([`ExploreLedger::repeats`]). [`ALIKE`] of them
/// that called the same stand for the others, and so do [`SILENT`] that called nothing.
const LIST: usize = 8;
/// The same for the items of a list that did nothing, and the items it has at least.
const IDLE_ITEMS: usize = 3;
const ITEMS: usize = 3;
const ALIKE: usize = 2;
const SILENT: usize = 6;
/// Forms that look the same which a presser fills in at most ([`ExploreLedger::unsent`]).
const FILLS: usize = 3;
/// Choices that one press shows of which are pressed at most.
const CHOICES: usize = 2;
/// Presses that lead to a control at most ([`ExploreLedger::way`]).
const WAY: usize = 5;
/// Codes of answers that are kept.
const CODES: usize = 30;
/// Menus inside of the screen of another one, at most.
const DEEP: usize = 3;
/// What tells the control of a screen from that of the same name on another screen at the same
/// address: a sign behind the name, one for each screen. No letter and no digit, so it says
/// nothing where the words of a name are read.
const SIGNS: std::ops::RangeInclusive<char> = '\u{2801}'..='\u{28ff}';
/// Sentences of one page that are kept.
const SENTENCES: usize = 4;
/// See [`ExploreLedger::gives_up_gesture`].
const GESTURE_PAGES: usize = 8;
const WORK: usize = 20;
/// A control on this many pages is part of the site's menu: one press anywhere is enough.
const MENU_PAGES: usize = 3;

/// A worker, named by the scan tab it drives.
pub type Worker = usize;

/// What makes two addresses the same page: scheme, host and port, the path with its
/// id-like segments folded (`/product/12` and `/product/13` are one page) and its
/// trailing slash dropped, the sorted names of the query (values dropped) and a hash
/// route (`#/orders` or `#!/cart`), folded the same way. A plain anchor (`#archive`)
/// and an empty route (`#/`) are dropped. `None` for anything but an http(s) URL.
///
/// Query values are dropped on purpose: they carry ids, search terms and tokens, so
/// keeping them would let one paged list fill [`PAGE_CAP`] and put secrets in the
/// scan log. Screens that differ only by a query value are explored once, but for one that
/// names the screen: `index.php?page=orders` ([`names_a_screen`]).
pub fn page_key(url: &str) -> Option<String> {
    let parsed = Url::parse(url).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?;
    let port = parsed.port_or_known_default()?;
    let query = query_names(parsed.query_pairs());
    let route = match parsed.fragment() {
        Some(route) if route.starts_with('/') => hash_route("#", route),
        Some(route) => route
            .strip_prefix('!')
            .map_or_else(String::new, |route| hash_route("#!", route)),
        None => String::new(),
    };
    Some(format!(
        "{}://{host}:{port}{}{query}{route}",
        parsed.scheme(),
        path_shape(parsed.path())
    ))
}

/// `path` with its trailing slash dropped and its id-like segments folded.
fn path_shape(path: &str) -> String {
    let path = path.trim_end_matches('/');
    let path = template_path(if path.is_empty() { "/" } else { path });
    // `/print/1234-567` and `/print/1234-568` are one page.
    fold_item_codes(&path).unwrap_or(path)
}

/// Whether the parameter `name` of an address says with a word which screen it shows, as sites do
/// that have one program for all of them: `page=orders`, `menuNo=200100`.
fn names_a_screen(name: &str, value: &str) -> bool {
    const NAMES: [&str; 17] = [
        "act",
        "action",
        "cmd",
        "controller",
        "do",
        "menucd",
        "menuid",
        "menuno",
        "mod",
        "module",
        "op",
        "page",
        "pageid",
        "pg",
        "route",
        "screen",
        "task",
    ];
    let name = name.to_ascii_lowercase().replace(['_', '-'], "");
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '/' | '.');
    let word = value.starts_with(|c: char| c.is_ascii_alphabetic());
    let number = name.starts_with("menu") && value.bytes().all(|b| b.is_ascii_digit());
    NAMES.contains(&name.as_str())
        && (2..=40).contains(&value.len())
        && value.chars().all(plain)
        && (word || number)
}

/// `?a&b`: the sorted names of a query, each once. Empty without a name.
fn query_names<'a>(pairs: impl Iterator<Item = (Cow<'a, str>, Cow<'a, str>)>) -> String {
    let mut names: Vec<String> = pairs
        .map(|(name, value)| match names_a_screen(&name, &value) {
            true => format!("{name}={value}"),
            false => name.into_owned(),
        })
        .collect();
    names.sort();
    names.dedup();
    if names.is_empty() {
        String::new()
    } else {
        format!("?{}", names.join("&"))
    }
}

/// A hash route after its `mark` (`#` or `#!`), shaped like a path and its query.
/// Empty for the root route, which is the page itself.
fn hash_route(mark: &str, route: &str) -> String {
    let (path, query) = route.split_once('?').unwrap_or((route, ""));
    let path = path_shape(path);
    let query = query_names(form_urlencoded::parse(query.as_bytes()));
    if path == "/" && query.is_empty() {
        return String::new();
    }
    format!("{mark}{path}{query}")
}

/// The key of pressing `label` (an element's role and accessible name, as
/// `ui_crawl::parse_actionable` gives it) on the page `page` ([`page_key`]). A label
/// longer than [`LABEL_BYTES`] is cut there and a hash of the whole label keeps two
/// that differ only after the cut apart.
pub fn action_key(page: &str, label: &str) -> String {
    format!("{page} {}", label_key(label))
}

/// The label part of [`action_key`].
fn label_key(label: &str) -> Cow<'_, str> {
    let kept = cut_to(label, LABEL_BYTES);
    if kept.len() == label.len() {
        return Cow::Borrowed(label);
    }
    let mut hasher = DefaultHasher::new();
    label.hash(&mut hasher);
    Cow::Owned(format!("{kept}~{:08x}", hasher.finish() as u32))
}

/// `METHOD origin/templated-path`: the key the API map counts an endpoint under
/// (`rever_analysis::endpoints::endpoint_key`). `None` for an unparsable URL.
pub fn endpoint_key(method: &str, url: &str) -> Option<String> {
    let parsed = Url::parse(url).ok()?;
    Some(format!(
        "{} {}{}",
        method.to_ascii_uppercase(),
        parsed.origin().ascii_serialization(),
        endpoint_path(parsed.path())
    ))
}

/// `text` cut to at most `max` bytes, on a character boundary.
fn cut_to(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// The first [`SHOWN_CHARS`] of `label`.
fn shown_part(label: &str) -> &str {
    let end = label.char_indices().nth(SHOWN_CHARS);
    end.map_or(label, |(at, _)| &label[..at])
}

/// Where a page is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageState {
    /// Known (a link pointed at it) and nobody has taken it yet.
    Waiting,
    Exploring(Worker),
    Done(Worker),
}

/// The answer to [`ExploreLedger::claim_page`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageClaim {
    Won,
    /// Another worker has it or had it.
    Taken(PageState),
    /// The ledger is at [`PAGE_CAP`]: the page is not tracked.
    Full,
}

/// How a press ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Pressed,
    /// The write fence held the request it set off.
    Held,
    Failed,
}

/// The answer to [`ExploreLedger::claim_action`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActionClaim {
    Won,
    /// Another worker claimed it and has no result yet.
    Pressing {
        by: Worker,
    },
    /// Another worker pressed it: what came of it.
    Done {
        by: Worker,
        outcome: Outcome,
        endpoints: Vec<String>,
    },
    /// The page is at [`ACTIONS_PER_PAGE`] or the ledger holds actions for
    /// [`PAGE_CAP`] pages already: go ahead, nothing is recorded.
    Untracked,
}

#[derive(Debug)]
struct Action {
    worker: Worker,
    at: Instant,
    outcome: Option<Outcome>,
    endpoints: Vec<String>,
}

/// A control a snapshot showed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Control {
    /// Its role and accessible name, as a press names it.
    pub label: String,
    /// The form or dialog it stands in: the line of the snapshot that opens it, and
    /// what the line says.
    pub form: Option<(usize, String)>,
    /// A field that shows its value and takes none.
    pub read_only: bool,
    /// A link that opens no page: a press of it does something.
    pub acts: bool,
    /// The page says itself that a press of it only opens or closes a part of the page: a tab, a
    /// menu, a dialog, or the next page of a list.
    pub opens: bool,
    /// It stands in a part of the page that says it cannot be undone ([`crate::no_way_back`]).
    pub for_good: bool,
    /// What it shares with the others of its list: the lines around it and its role, and in
    /// a row or an item its place there instead of the names.
    pub kin: String,
}

/// Where a page keeps a control it showed, for [`ExploreLedger::used`].
pub type Place = usize;

/// A call that a press set off.
#[derive(Clone, Debug, Default)]
pub struct Called {
    pub method: String,
    pub url: String,
    /// `None` when nobody saw it: the scan held the call back before it had one.
    pub body: Option<String>,
    /// The server refused it: a value was wrong.
    pub refused: bool,
    /// The answer had nothing in it.
    pub nothing: bool,
}

/// Bytes of a typed value from which on it tells the call of its form, also inside of a
/// longer one.
const TELLING: usize = 4;

impl Called {
    /// The address, and what the call does there when it takes many operations.
    pub fn endpoint(&self) -> Option<String> {
        let key = endpoint_key(&self.method, &self.url)?;
        let does = operation(&self.url, self.body.as_deref());
        Some(match does.is_empty() {
            true => key,
            false => format!("{key} {does}"),
        })
    }

    /// Whether the call is a write whose body nobody saw.
    fn is_unseen(&self) -> bool {
        let reads = ["GET", "HEAD", "OPTIONS"];
        self.body.is_none() && !reads.iter().any(|it| self.method.eq_ignore_ascii_case(it))
    }

    /// Whether it changed something, for all the scan knows.
    fn went(&self) -> bool {
        !is_read(&self.method) && !self.refused
    }

    /// The values the call sends, in its query and in its body.
    fn values(&self) -> Vec<String> {
        fn leaves(value: &Value, out: &mut Vec<String>) {
            match value {
                Value::Object(fields) => fields.values().for_each(|value| leaves(value, out)),
                Value::Array(items) => items.iter().for_each(|value| leaves(value, out)),
                Value::String(text) => out.push(text.clone()),
                Value::Number(number) => out.push(number.to_string()),
                Value::Bool(_) | Value::Null => {}
            }
        }
        let mut out: Vec<String> = Vec::new();
        if let Ok(url) = Url::parse(&self.url) {
            out.extend(url.query_pairs().map(|(_, value)| value.into_owned()));
        }
        let body = self.body.as_deref().unwrap_or_default();
        match serde_json::from_str::<Value>(body) {
            Ok(body) => leaves(&body, &mut out),
            Err(_) => {
                let pairs = form_urlencoded::parse(body.as_bytes());
                out.extend(pairs.map(|(_, value)| value.into_owned()));
                // Each part of a multipart body has its value on lines of its own.
                out.extend(body.lines().map(|line| line.trim().to_owned()));
            }
        }
        out.retain(|value| !value.is_empty());
        out
    }

    /// Whether the call carries one of the values `typed` into a form.
    fn carries(&self, typed: &[&str]) -> bool {
        self.values().iter().any(|sent| {
            typed
                .iter()
                .any(|value| sent == value || value.len() >= TELLING && sent.contains(value))
        })
    }
}

/// What the ledger knows of a control on one page.
#[derive(Debug)]
struct Shown {
    /// Its label as the snapshot printed it, up to [`SHOWN_CHARS`].
    label: String,
    /// [`label_shape`] of the label.
    shape: String,
    /// Its form's place in [`Screen::forms`].
    form: Option<usize>,
    /// The press on the same page that came before the control first showed.
    after: Option<String>,
    /// A worker pressed it or filled it in.
    used: bool,
    /// See [`Control::read_only`].
    read_only: bool,
    /// See [`Control::acts`].
    acts: bool,
    /// See [`Control::opens`]. False when one of several with its name does not say so.
    opens: bool,
    /// See [`Control::for_good`].
    for_good: bool,
    /// The native question that its press brought up was answered with no, since it said so.
    declined: bool,
    /// See [`Control::kin`].
    kin: String,
    /// An agent had it on screen first, and no presser.
    by_agent: bool,
    /// What a worker typed into it or picked in it, up to [`SHOWN_CHARS`].
    typed: String,
    /// What a worker did with it called the server.
    called: bool,
    /// A press of it took the form around it off the page.
    gone: bool,
    /// The endpoints it called, [`ENDPOINTS_PER_ACTION`] at most.
    calls: BTreeSet<String>,
    /// How many calls its presses made, each one counted.
    made: usize,
    /// What its name says about the language of the site.
    tongue: Tongue,
    /// The entry of the menu whose screen showed it first ([`ExploreLedger::on_screen`]).
    screen: Option<String>,
}

impl Shown {
    /// The shape of the press after which it showed. Empty for one the page opens with.
    fn opener(&self) -> String {
        self.after.as_deref().map(label_shape).unwrap_or_default()
    }

    /// Whether a press of it can send the form around it ([`can_send`]).
    fn can_send(&self) -> bool {
        self.acts || can_send(&self.label)
    }

    /// Whether a second look presses it ([`is_pressable`]).
    fn is_pressable(&self) -> bool {
        self.acts || is_pressable(&self.label)
    }
}

/// A form or a dialog of a page.
#[derive(Debug)]
struct Form {
    /// The [`label_shape`] of its line.
    says: String,
    given: Given,
    /// A call carried what was typed into it, or may have.
    carried: bool,
    /// A presser filled it in ([`ExploreLedger::unsent`]).
    tried: bool,
    /// Only a call that says nothing of the form came with it: a page can call the server by
    /// itself every few seconds.
    doubt: bool,
    /// The server knew nothing of what a presser sent with it. See
    /// [`ExploreLedger::reopen_lookups`].
    unknown: bool,
    /// It was open again for that.
    reopened: bool,
}

/// A form nobody sent, for a presser to fill in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Unsent {
    /// The labels of its fields.
    pub fields: Vec<String>,
    /// Its boxes to tick and its lists.
    pub choices: Vec<String>,
    /// What can send it, the most likely one first. None for a field that calls the server
    /// while somebody types, or for the Enter key.
    pub senders: Vec<String>,
    /// The press after which it showed.
    pub after: Option<String>,
    /// Its place on the page, `None` for fields without a form around them.
    pub form: Option<usize>,
    /// What those are known by.
    pub group: String,
}

impl Form {
    /// A worker came this far with it. Before it was given out that was an explorer.
    fn reached(&mut self, step: Given) {
        if self.given >= Given::Out {
            self.given = self.given.max(step);
        }
    }
}

/// How far a form came as a lead.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Given {
    No,
    /// The scan keeps it back ([`Fate::HeldBack`]).
    Held,
    Out,
    /// Its agent had it on screen.
    Shown,
    FilledIn,
    /// The session of its agent failed, whatever it did before.
    Failed,
}

/// The fields of one page that are filled in together.
struct Fields<'a> {
    /// Their form. `None` for fields without one around them.
    form: Option<usize>,
    /// Their group ([`Screen::groups`]). Empty for those of a form.
    group: String,
    fields: Vec<&'a Shown>,
    /// The controls beside them that can send them.
    ways: Vec<&'a Shown>,
    sent: bool,
    /// The key of a form that stands on every page, like a sign up in the footer: one
    /// agent on any page is enough.
    site_wide: Option<String>,
}

/// The controls of one page, in the order they first showed.
#[derive(Debug, Default)]
struct Screen {
    /// An address that opens the page.
    url: String,
    shown: Vec<Shown>,
    forms: Vec<Form>,
    /// Pairs of forms that one snapshot showed side by side: they are never one form.
    apart: HashSet<(usize, usize)>,
    /// The fields without a form around them that a presser filled in, by their group
    /// ([`Self::groups`]), and whether a call carried what it typed.
    loose: HashMap<String, bool>,
    /// Those of them with a call that says nothing of what was typed (see [`Form::doubt`]).
    doubts: HashSet<String>,
    /// The entries of menus whose screens have a control with the name of another one ([`SIGNS`]).
    named: Vec<String>,
    /// The screen that the worker has who looks at the page now.
    on: Option<String>,
}

/// What came of the forms that look the same on several pages ([`Screen::look`]) and
/// were given out or sent.
#[derive(Default)]
struct Twins<'a> {
    /// What the controls of each one that was sent called.
    calls: Vec<BTreeSet<&'a str>>,
    /// Those an agent had on screen and did not send. One it filled nothing in counts
    /// twice: it holds nothing to send.
    unsent: usize,
    /// Those no agent came to, or whose agent failed.
    missed: usize,
}

impl Twins<'_> {
    /// Whether they are one form: they were sent and called the same, or none could be
    /// sent. `None` while too few of them were tried to say it.
    fn are_one(&self) -> Option<bool> {
        let same = match self.calls.split_first() {
            None => self.unsent >= 2,
            Some((first, others)) => {
                let alike = !first.is_empty() && others.iter().all(|calls| calls == first);
                !others.is_empty() && alike && self.unsent == 0
            }
        };
        let tried = self.calls.len() + self.unsent + self.missed;
        (same || tried >= 2).then_some(same)
    }
}

impl Screen {
    /// The place in [`Self::forms`] of each form a snapshot shows, by its line. A form the
    /// page showed before is known by its fields: it is the one with most of them among
    /// those whose line says the same. Rows of a list, each a form with the same fields,
    /// are one form. A step of a form in steps shares no field with the step before, so it
    /// is a form of its own. A long form is seen in parts, so a snapshot can tell that two
    /// forms kept apart so far are one.
    fn place_forms(&mut self, controls: &[Control]) -> HashMap<usize, usize> {
        // What each line says, and the fields below it.
        let mut lines: BTreeMap<usize, (String, BTreeSet<String>)> = BTreeMap::new();
        for control in controls {
            let Some((line, says)) = &control.form else {
                continue;
            };
            let (_, fields) = lines
                .entry(*line)
                .or_insert_with(|| (label_shape(says), BTreeSet::new()));
            if is_field(&control.label) {
                fields.insert(label_shape(&control.label));
            }
        }
        let mut given: Vec<(usize, &(String, BTreeSet<String>))> = Vec::new();
        let mut places = HashMap::new();
        for (line, form) in &lines {
            let same = given.iter().find(|(_, other)| *other == form);
            let place = match same {
                Some((place, _)) => *place,
                None => {
                    let known = (0..self.forms.len())
                        .filter(|place| given.iter().all(|(at, _)| at != place))
                        .filter_map(|place| Some((self.likeness(place, form)?, Reverse(place))))
                        .max();
                    let place = match known {
                        Some((_, Reverse(place))) => place,
                        None => {
                            self.forms.push(Form {
                                says: form.0.clone(),
                                given: Given::No,
                                carried: false,
                                tried: false,
                                doubt: false,
                                unknown: false,
                                reopened: false,
                            });
                            self.forms.len() - 1
                        }
                    };
                    given.push((place, form));
                    place
                }
            };
            self.forms[place].reached(Given::Shown);
            places.insert(*line, place);
        }
        for (at, (one, _)) in given.iter().enumerate() {
            let others = given[at + 1..].iter();
            self.apart
                .extend(others.map(|(other, _)| pair(*one, *other)));
        }
        for (place, form) in given {
            for part in 0..self.forms.len() {
                let shares = |(shared, _): (usize, _)| shared > 0;
                if part != place
                    && !self.apart.contains(&pair(part, place))
                    && self.likeness(part, form).is_some_and(shares)
                {
                    self.merge(part, place);
                }
            }
        }
        places
    }

    /// How much the form at `place` is like the one a snapshot shows: the fields they
    /// share, and the fewer others it has the better. `None` when it is another one.
    fn likeness(
        &self,
        place: usize,
        (says, fields): &(String, BTreeSet<String>),
    ) -> Option<(usize, Reverse<usize>)> {
        if self.forms[place].says != *says {
            return None;
        }
        let own: HashSet<&str> = self
            .shown
            .iter()
            .filter(|s| s.form == Some(place) && is_field(&s.label))
            .map(|s| s.shape.as_str())
            .collect();
        let shared = own.iter().filter(|shape| fields.contains(**shape)).count();
        let others = own.len() - shared;
        (shared > 0 || (fields.is_empty() && others == 0)).then_some((shared, Reverse(others)))
    }

    /// The form at `part` is a part of the one at `into`.
    fn merge(&mut self, part: usize, into: usize) {
        let own = |place: usize| if place == part { into } else { place };
        for shown in &mut self.shown {
            shown.form = shown.form.map(own);
        }
        self.forms[into].given = self.forms[into].given.max(self.forms[part].given);
        self.forms[into].carried |= self.forms[part].carried;
        self.apart = self
            .apart
            .iter()
            .map(|(a, b)| pair(own(*a), own(*b)))
            .collect();
    }

    /// The place of the control `label` in `form`, new or known. `None` once the page has
    /// [`CONTROLS_PER_PAGE`].
    fn place(&mut self, label: &str, form: Option<usize>, after: Option<&str>) -> Option<Place> {
        let shape = label_shape(label);
        let known = self
            .shown
            .iter()
            .position(|s| s.form == form && s.shape == shape);
        if known.is_some() || self.shown.len() >= CONTROLS_PER_PAGE {
            return known;
        }
        let screen = self.on.clone();
        self.shown.push(Shown {
            label: shown_part(label).to_owned(),
            shape,
            form,
            after: after.map(|label| shown_part(label).to_owned()),
            used: false,
            read_only: false,
            acts: false,
            opens: false,
            for_good: false,
            declined: false,
            kin: String::new(),
            by_agent: false,
            typed: String::new(),
            called: false,
            gone: false,
            calls: BTreeSet::new(),
            made: 0,
            tongue: tongue_of(label),
            screen,
        });
        Some(self.shown.len() - 1)
    }

    /// Whether a press of `shown` changes the language of the site.
    fn changes_language(&self, shown: &Shown) -> bool {
        shown
            .tongue
            .with(self.shown.iter().map(|shown| shown.tongue))
    }

    /// What the line of `form` says. Empty for the page itself.
    fn says(&self, form: Option<usize>) -> &str {
        form.map_or("", |form| &self.forms[form].says)
    }

    /// The fields of the page, form by form. `everywhere` tells a field that stands on
    /// every page, by what its form says and its shape.
    fn fillable(&self, everywhere: impl Fn(&str, &str) -> bool) -> Vec<Fields<'_>> {
        let mut met = HashSet::new();
        let groups = self.groups();
        let places = self.shown.iter().zip(&groups);
        let places: Vec<(Option<usize>, &str)> =
            places.map(|(s, group)| (s.form, group.as_str())).collect();
        places
            .iter()
            .filter(|place| met.insert(**place))
            .filter_map(|(form, group)| {
                let form = *form;
                let says = self.says(form);
                let inside = self.shown.iter().zip(&places);
                let inside = inside.filter(|(_, at)| **at == (form, *group));
                let inside: Vec<&Shown> = inside.map(|(s, _)| s).collect();
                let mut shapes = HashSet::new();
                let mut fields: Vec<&Shown> = inside
                    .iter()
                    .copied()
                    .filter(|s| is_field(&s.label) && !s.read_only && shapes.insert(&s.shape))
                    .collect();
                let first = fields.first()?;
                let site_wide = fields
                    .iter()
                    .all(|s| everywhere(says, &s.shape))
                    .then(|| format!("form {says} {}", first.shape));
                let ways: Vec<&Shown> = inside.into_iter().filter(|s| s.can_send()).collect();
                let sent = if let Some(form) = form {
                    self.forms[form].carried
                        || ways
                            .iter()
                            .any(|s| s.gone && (s.called || self.leads_on(s)))
                } else {
                    // Nothing says which control sends fields without a form around them.
                    if site_wide.is_none() {
                        fields.retain(|s| !everywhere(says, &s.shape));
                    }
                    let used = || fields.iter().any(|s| s.used);
                    self.loose.get(*group).copied().unwrap_or_else(used)
                };
                Some(Fields {
                    form,
                    group: (*group).to_owned(),
                    fields,
                    ways,
                    sent,
                    site_wide,
                })
            })
            .collect()
    }

    /// Which controls without a form around them belong together, for each of them: those that
    /// one press shows, and of these a field with what comes behind it until the next field
    /// that follows a button. Empty for a control of a form.
    fn groups(&self) -> Vec<String> {
        // By the press: the number of the group, and whether it has a field and a button
        // behind that.
        let mut runs: HashMap<String, (usize, bool, bool)> = HashMap::new();
        let group = |s: &Shown| {
            if s.form.is_some() {
                return String::new();
            }
            let opener = s.opener();
            let (number, field, button) = runs.entry(opener.clone()).or_default();
            if is_field(&s.label) {
                if *button {
                    (*number, *button) = (*number + 1, false);
                }
                *field = true;
            } else if s.can_send() && *field {
                *button = true;
            }
            format!("{opener}\n{number}")
        };
        self.shown.iter().map(group).collect()
    }

    /// The controls of `form` that can send it, the most likely one first. The buttons of a
    /// list, one that closes and one that deletes do not. Beside fields without a form
    /// around them it is the next one behind them.
    fn senders<'a>(&'a self, form: Option<usize>, ways: &[&'a Shown]) -> Vec<&'a Shown> {
        let of_list = |one: &Shown| {
            let kin = self.shown.iter().filter(|s| s.kin == one.kin);
            is_of_item(&one.kin) && kin.count() > 2
        };
        let sends = |s: &&&Shown| {
            // What is no button for the browser can be one for people: `generic "Save"`.
            let role = role_of(&s.label);
            let named = role != "menuitem" && names_a_sending(&s.label);
            let button = role == "button" || s.acts || named;
            button && !only_closes(&s.label) && !takes_away(&s.label) && !of_list(s)
        };
        let mut found: Vec<&Shown> = ways.iter().filter(sends).copied().collect();
        if form.is_none() {
            let groups = self.groups();
            let at = |one: &Shown| self.shown.iter().position(|s| std::ptr::eq(s, one));
            let group = ways.first().and_then(|way| at(way)).map(|at| &groups[at]);
            let mut fields = (0..self.shown.len()).rev();
            let last =
                fields.find(|at| is_field(&self.shown[*at].label) && Some(&groups[*at]) == group);
            // One that did something while the fields were empty is a button of its own. A call
            // that the page made by itself says nothing of it.
            let doubt = group.is_some_and(|group| self.doubts.contains(group));
            let alone = |s: &Shown| s.called && !doubt || s.gone || self.uncovered(s);
            let behind = |s: &&Shown| {
                let at = at(s).unwrap_or(0);
                let near = last.is_some_and(|last| at > last && at < last + 4);
                near && (names_a_sending(&s.label) || !alone(s))
            };
            found.retain(behind);
        } else {
            // The last button of a form mostly sends it.
            found.reverse();
        }
        found.sort_by_key(|s| !names_a_sending(&s.label));
        found
    }

    /// Whether nothing sends the `fields` of `form`: one narrows the choices below it, or each
    /// calls the server by itself while somebody types or when it is left.
    fn is_lone(&self, form: Option<usize>, fields: &[&Shown], ways: &[&Shown]) -> bool {
        !fields.iter().any(|field| names_a_password(&field.label))
            && self.senders(form, ways).is_empty()
    }

    /// Whether a presser filled in the fields of `form`, or of the `group` without one.
    fn was_tried(&self, form: Option<usize>, group: &str) -> bool {
        match form {
            Some(form) => self.forms[form].tried,
            None => self.loose.contains_key(group),
        }
    }

    /// What each form of the page called that was sent and looks like `look`.
    fn sent_like(&self, look: &str) -> Vec<BTreeSet<&str>> {
        let forms = self
            .fillable(|_, _| false)
            .into_iter()
            .filter(|form| form.sent);
        let like = forms.filter(|form| {
            let senders = self.senders(form.form, &form.ways);
            self.look_of(form.form, &form.fields, &senders) == look
        });
        like.map(|form| calls_of(&form.ways)).collect()
    }

    /// How the fields of `form` and what sends them look, to find them again on another page.
    fn look_of(&self, form: Option<usize>, fields: &[&Shown], senders: &[&Shown]) -> String {
        let look = form.and_then(|form| self.look(form));
        look.unwrap_or_else(|| {
            let opener = fields.first().map(|field| field.opener());
            let shapes = fields.iter().chain(senders).map(|s| s.shape.clone());
            let shapes: Vec<String> = opener.into_iter().chain(shapes).collect();
            shapes.join("\n")
        })
    }

    /// What was typed into the fields of `form`.
    fn typed(&self, form: usize) -> Vec<&str> {
        let inside = self.shown.iter().filter(|s| s.form == Some(form));
        let typed = inside.map(|s| s.typed.as_str());
        typed.filter(|value| !value.is_empty()).collect()
    }

    /// Whether a press in `form` brought the control at `place` up, like the keys of a keypad.
    fn brought_up(&self, form: usize, place: Place) -> bool {
        let Some(press) = self.shown[place].after.as_deref().map(label_shape) else {
            return false;
        };
        let mut inside = self.shown.iter().filter(|s| s.form == Some(form));
        inside.any(|s| s.used && s.shape == press)
    }

    /// Whether the form around the control at `place` is gone from the page when a snapshot
    /// shows the controls at `now` after a press of it. It is only covered by a window, and
    /// by what the press brought up when that has nothing to fill in: a keypad, a question.
    fn is_gone(&self, place: Place, now: &[Place]) -> bool {
        let Some(form) = self.shown[place].form else {
            return false;
        };
        let now: Vec<&Shown> = now.iter().map(|at| &self.shown[*at]).collect();
        let says = &self.forms[form].says;
        let covers = |other: &Shown| {
            let other = self.says(other.form);
            other != says && (other.starts_with("dialog") || other.starts_with("alertdialog"))
        };
        let press = Some(self.shown[place].shape.clone());
        let new = |s: &&&Shown| s.after.as_deref().map(label_shape) == press;
        let asks =
            now.iter().any(|s| new(&s)) && !now.iter().filter(new).any(|s| is_field(&s.label));
        !now.iter().any(|s| s.form == Some(form) || covers(s)) && !asks
    }

    /// How `form` looks, to find it again on another page: its line, the press that brings
    /// it up and the controls that came with it. `None` for a form without a name that
    /// stands in the page as it opens: only its page tells it from another one.
    fn look(&self, form: usize) -> Option<String> {
        let says = self.says(Some(form));
        let inside = self.shown.iter().filter(|s| s.form == Some(form));
        let after = |s: &Shown| s.after.as_deref().map(label_shape);
        let opens = after(inside.clone().next()?);
        if opens.is_none() && !says.contains('"') {
            return None;
        }
        let with_it = inside.filter(|s| after(s) == opens);
        let controls: BTreeSet<&str> = with_it.map(|s| s.shape.as_str()).collect();
        let controls = Vec::from_iter(controls).join("\n");
        Some(format!("{says}\n{}\n{controls}", opens.unwrap_or_default()))
    }

    /// Whether a press of the control led to the next step of its form. A sentence with a button
    /// that closes it, or a link back, is none.
    fn leads_on(&self, control: &Shown) -> bool {
        let next = |s: &&Shown| {
            let ok = matches!(
                name_of(&s.label).as_str(),
                "ok" | "got it" | "\u{d655}\u{c778}"
            );
            s.after.is_some()
                && s.opener() == control.shape
                && role_of(&s.label) != "link"
                && !ok
                && !only_closes(&s.label)
        };
        control.used && self.shown.iter().any(|s| next(&s))
    }

    /// The entries of the menus of the page, each for a screen at the same address: controls side
    /// by side of which two or more showed such a screen, or those of a menu that nobody chose.
    fn entries(&self) -> HashSet<Place> {
        const ROLES: [&str; 6] = [
            "button",
            "clickable",
            "generic",
            "link",
            "menuitem",
            "treeitem",
        ];
        // Those that stand side by side, with the press that showed them and what is around them.
        let mut groups: Vec<((String, &str), Vec<Place>)> = Vec::new();
        let mut apart = true;
        for (at, shown) in self.shown.iter().enumerate() {
            let role = role_of(&shown.label);
            let entry = ROLES.contains(&role)
                && (role != "link" || shown.acts)
                && shown.form.is_none()
                && !only_closes(&shown.label)
                && !takes_back(&shown.label);
            if entry {
                let of = (shown.opener(), shown.kin.as_str());
                match groups.last_mut().filter(|(last, _)| !apart && *last == of) {
                    Some((_, group)) => group.push(at),
                    None => groups.push((of, vec![at])),
                }
            }
            apart = !entry;
        }
        let opened: HashSet<&String> = self.shown.iter().flat_map(|s| &s.screen).collect();
        let is_menu = |((opener, kin), group): &((String, &str), Vec<Place>)| {
            let shown = || group.iter().map(|at| &self.shown[*at]);
            let screens = shown().filter(|s| opened.contains(&&s.label)).count();
            let chooses = |s: &Shown| matches!(role_of(&s.label), "link" | "menuitem" | "treeitem");
            let waits = !opener.is_empty() && shown().all(|s| !s.used && chooses(s));
            group.len() > 2 && (screens > 1 || waits && !is_of_item(kin))
        };
        let menus = groups.into_iter().filter(is_menu);
        menus.flat_map(|(_, group)| group).collect()
    }

    /// The screen `of` a menu entry and those around it, whose menus lead there.
    fn above<'a>(&'a self, of: Option<&'a String>) -> Vec<&'a String> {
        let mut all = Vec::new();
        let mut next = of;
        while let Some(screen) = next.filter(|screen| !all.contains(screen)) {
            all.push(screen);
            let shape = label_shape(screen);
            let entry = self.shown.iter().find(|s| s.shape == shape);
            next = entry.and_then(|entry| entry.screen.as_ref());
        }
        all
    }

    /// The one of the `entries` that brings up the screen with the control at `place`, the
    /// nearest one. An entry stands for its own screen.
    fn screen_at(&self, entries: &HashSet<Place>, mut place: Place) -> Option<Place> {
        for _ in 0..2 * WAY {
            if entries.contains(&place) {
                return Some(place);
            }
            let opener = self.shown[place].after.as_deref().map(label_shape)?;
            place = self.shown.iter().position(|s| s.shape == opener)?;
        }
        None
    }

    /// Whether a press of the control showed others, like the next step of a form.
    fn uncovered(&self, control: &Shown) -> bool {
        let after = |s: &Shown| s.after.as_deref().map(label_shape);
        control.used
            && self
                .shown
                .iter()
                .any(|s| after(s).as_ref() == Some(&control.shape))
    }
}

/// What the controls `ways` of a form called. Empty when an address among it takes many
/// operations and no word says which one that was.
fn calls_of<'a>(ways: &[&'a Shown]) -> BTreeSet<&'a str> {
    let calls = ways.iter().flat_map(|way| &way.calls).map(String::as_str);
    let tells = |call: &str| {
        let mut parts = call.splitn(3, ' ');
        let url = parts.nth(1).unwrap_or(call);
        parts.next().is_some() || !takes_many_operations(url)
    };
    if calls.clone().all(tells) {
        calls.collect()
    } else {
        BTreeSet::new()
    }
}

/// The two forms in one order.
fn pair(a: usize, b: usize) -> (usize, usize) {
    (a.min(b), a.max(b))
}

/// Something the workers saw on a page and did not use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lead {
    /// An address that opens the page.
    pub url: String,
    pub kind: LeadKind,
    /// What the line that opens the form says. Empty for controls, and for fields without
    /// a form around them.
    pub form: String,
    /// The labels of the form's fields, or of the controls nobody pressed.
    pub controls: Vec<String>,
    /// The press after which the first of them showed. `None` when the page shows it
    /// as it opens.
    pub after: Option<String>,
}

/// What the workers know of a page, or of one of the screens that it shows at its own address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Look {
    /// The entry of a menu that brings the screen up. `None` for the page as it opens.
    pub entry: Option<String>,
    /// Nobody chose that entry.
    pub closed: bool,
    /// What it shows, the entry too.
    pub labels: Vec<String>,
    /// How many controls are left that nobody pressed, and forms that nobody sent.
    pub left: usize,
    pub forms: usize,
    /// Those of the controls that begin something by their name are the first to look at.
    pub open: Vec<String>,
    /// How many of its controls somebody used.
    pub used: usize,
    /// The controls that did nothing when they were pressed: something can be missing before.
    pub silent: Vec<String>,
    /// The calls that came from it.
    pub calls: Vec<String>,
}

/// Why nobody pressed a control ([`ExploreLedger::not_pressed`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Unpressed {
    /// Its name says that it sends, pays, signs out or changes the user's own site
    /// ([`never_pressed`]).
    Never,
    /// It showed after a press of something that deletes, so it answers the question before.
    Question,
    /// Others of its list did the same ([`ExploreLedger::repeats`]).
    Repeats,
    /// The page says around it that it cannot be undone ([`crate::no_way_back`]).
    ForGood,
    /// It did not show again.
    Left,
    /// It is on the user's own site and nothing says that it only opens something, so it was
    /// left to an agent, which did not press it.
    Judged,
    /// It is a form that was not sent ([`ExploreLedger::not_sent`]): a call nobody saw can
    /// stand behind it.
    Unsent,
}

/// What the scan did with a lead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fate {
    /// An agent was sent for it.
    HandedOut,
    /// It says the same as another one, or the page limit left no room for it.
    HeldBack,
    /// The session of its agent failed.
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeadKind {
    /// A form nobody sent.
    Form,
    /// Controls nobody pressed.
    Controls,
}

/// The shared record of one exploring scan. See the module comment.
#[derive(Debug, Default)]
pub struct ExploreLedger {
    pages: HashMap<String, PageState>,
    actions: HashMap<String, Action>,
    /// Actions recorded per page key.
    per_page: HashMap<String, usize>,
    /// For a label pressed with a result: the first page it was pressed on. Bounded
    /// by the actions, so by their caps.
    pressed_on: HashMap<String, String>,
    /// The pages any worker recorded a press on.
    worked: HashSet<String>,
    /// What each page showed, by page key.
    screens: HashMap<String, Screen>,
    /// The page keys in the order they were first seen.
    screen_order: Vec<String>,
    /// The leads given out, by key: each goes out once. A form keeps it on itself.
    opened: HashSet<String>,
    /// The keys whose agent failed once.
    failed: HashSet<String>,
    /// How many forms of each look a presser filled in.
    filled: HashMap<String, usize>,
    /// The one who looks at a page now is a presser.
    presser_looks: bool,
    /// The controls that were used, by the first and by the last word of their names
    /// ([`ends_of`]).
    named: HashMap<String, Vec<(String, Place)>>,
    /// See [`crate::explore_share::ExploreShare::lifts_sends`].
    lifts_sends: bool,
    /// See [`Self::first_controls`].
    keeps_what_there_is: bool,
    /// What the page said when a presser filled a form in and nothing was called, by the page and
    /// the first field of the form.
    said: HashMap<(String, String), String>,
    /// The sentences of each page that name a gesture: hold a card to see more.
    tells: HashMap<String, Vec<String>>,
    /// The codes that answers of the site had, each with the name of its field, the newest last.
    codes: Vec<(String, String)>,
    /// The pages where each kind of gesture was tried, and whether one brought anything.
    gestures: HashMap<String, (HashSet<String>, bool)>,
}

impl ExploreLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pages the ledger knows.
    pub fn pages(&self) -> usize {
        self.pages.len()
    }

    /// Where the page `key` is, when the ledger knows it.
    pub fn page(&self, key: &str) -> Option<PageState> {
        self.pages.get(key).copied()
    }

    /// Learn of the page `key` without taking it. False when it was known already or
    /// the ledger is full.
    pub fn add_page(&mut self, key: &str) -> bool {
        if self.pages.contains_key(key) || self.pages.len() >= PAGE_CAP {
            return false;
        }
        self.pages.insert(key.to_owned(), PageState::Waiting);
        true
    }

    /// Take the page `key` for `worker`. A worker may always come back to its own page.
    pub fn claim_page(&mut self, key: &str, worker: Worker) -> PageClaim {
        match self.pages.get(key).copied() {
            None if self.pages.len() >= PAGE_CAP => PageClaim::Full,
            None | Some(PageState::Waiting) => {
                self.pages
                    .insert(key.to_owned(), PageState::Exploring(worker));
                PageClaim::Won
            }
            Some(PageState::Exploring(by) | PageState::Done(by)) if by == worker => PageClaim::Won,
            Some(state) => PageClaim::Taken(state),
        }
    }

    /// The worker on the page `key` is done with it.
    pub fn finish_page(&mut self, key: &str, worker: Worker) {
        if let Some(state) = self.pages.get_mut(key)
            && *state == PageState::Exploring(worker)
        {
            *state = PageState::Done(worker);
        }
    }

    /// The worker ended. Each page it still holds goes to done when any worker
    /// recorded a press there and back to waiting when nobody did, so another
    /// worker explores it. Returns the pages that wait again.
    pub fn release_pages(&mut self, worker: Worker) -> Vec<String> {
        let mut waiting = Vec::new();
        for (key, state) in &mut self.pages {
            if *state != PageState::Exploring(worker) {
                continue;
            }
            if self.worked.contains(key) {
                *state = PageState::Done(worker);
            } else {
                *state = PageState::Waiting;
                waiting.push(key.clone());
            }
        }
        waiting
    }

    /// The tab of `worker` is gone before the work on the page `key` was done, and the page gets
    /// another one: whoever works there next has another number and goes on with it. A page that
    /// somebody else had stays theirs.
    pub fn reopen_page(&mut self, key: &str, worker: Worker) {
        if let Some(state) = self.pages.get_mut(key)
            && *state == PageState::Done(worker)
        {
            *state = PageState::Waiting;
        }
    }

    /// Claim pressing `label` on the page `page` ([`page_key`]) for `worker` at `now`.
    /// The worker that holds a claim wins it again. A claim with no result for
    /// [`CLAIM_TIMEOUT`] goes to whoever asks next.
    pub fn claim_action(
        &mut self,
        page: &str,
        label: &str,
        worker: Worker,
        now: Instant,
    ) -> ActionClaim {
        let key = action_key(page, label);
        if let Some(action) = self.actions.get_mut(&key) {
            if action.worker == worker {
                return ActionClaim::Won;
            }
            return match action.outcome {
                Some(outcome) => ActionClaim::Done {
                    by: action.worker,
                    outcome,
                    endpoints: action.endpoints.clone(),
                },
                None if now.saturating_duration_since(action.at) < CLAIM_TIMEOUT => {
                    ActionClaim::Pressing { by: action.worker }
                }
                None => {
                    action.worker = worker;
                    action.at = now;
                    ActionClaim::Won
                }
            };
        }
        // Actions are kept for as many pages as the ledger holds, no more.
        if !self.per_page.contains_key(page) && self.per_page.len() >= PAGE_CAP {
            return ActionClaim::Untracked;
        }
        let count = self.per_page.entry(page.to_owned()).or_default();
        if *count >= ACTIONS_PER_PAGE {
            return ActionClaim::Untracked;
        }
        *count += 1;
        self.actions.insert(
            key,
            Action {
                worker,
                at: now,
                outcome: None,
                endpoints: Vec::new(),
            },
        );
        ActionClaim::Won
    }

    /// [`Self::claim_action`] for a worker that comes back to a page others explored: a
    /// press they made does not hold it off, and its own takes the place of theirs. One
    /// that is still going does.
    pub fn retake_action(
        &mut self,
        page: &str,
        label: &str,
        worker: Worker,
        now: Instant,
    ) -> ActionClaim {
        if let Some(action) = self.actions.get_mut(&action_key(page, label))
            && action.outcome.is_some()
        {
            (action.worker, action.at, action.outcome) = (worker, now, None);
            return ActionClaim::Won;
        }
        self.claim_action(page, label, worker, now)
    }

    /// A worker's snapshot of the page `page`, opened with `url`, showed `controls`.
    /// `after` is the worker's last press on the page. Returns the place of each control,
    /// for [`Self::used`].
    pub fn saw(
        &mut self,
        page: &str,
        url: &str,
        controls: &[Control],
        after: Option<&str>,
    ) -> Vec<Option<Place>> {
        if !self.screens.contains_key(page) {
            if self.screens.len() >= PAGE_CAP {
                return vec![None; controls.len()];
            }
            self.screen_order.push(page.to_owned());
        }
        let screen = self.screens.entry(page.to_owned()).or_default();
        if screen.url.is_empty() {
            screen.url = url.to_owned();
        }
        let forms = screen.place_forms(controls);
        let before = screen.shown.len();
        let places: Vec<Option<Place>> = controls
            .iter()
            .map(|control| {
                let line = control.form.as_ref().map(|(line, _)| line);
                let form = line.and_then(|line| forms.get(line).copied());
                let place = screen.place(&control.label, form, after);
                if let Some(place) = place {
                    screen.shown[place].read_only = control.read_only;
                    screen.shown[place].acts = control.acts;
                    // The lists of two screens are two.
                    let of = screen.shown[place].screen.as_deref().map(label_shape);
                    let kin = of.map(|of| format!("{of}>{}", control.kin));
                    screen.shown[place].kin = kin.unwrap_or_else(|| control.kin.clone());
                    screen.shown[place].opens = true;
                    screen.shown[place].for_good = control.for_good;
                }
                place
            })
            .collect();
        for (place, control) in places.iter().zip(controls) {
            if let Some(place) = place {
                screen.shown[*place].opens &= control.opens;
            }
        }
        let by_agent = !self.presser_looks;
        for shown in &mut screen.shown[before..] {
            shown.by_agent = by_agent;
        }
        places
    }

    /// A worker typed `text` into the field at `place` of the page `page`, or picked it.
    pub fn typed(&mut self, page: &str, place: Place, text: &str) {
        let screen = self.screens.get_mut(page);
        if let Some(shown) = screen.and_then(|screen| screen.shown.get_mut(place)) {
            shown.typed = shown_part(text.trim()).to_owned();
        }
    }

    /// A worker pressed the control at `place` of the page `page` or filled it in. That set
    /// off `calls`, or the scan `held` back what it called. `now`: the controls the page
    /// shows after it, `None` when it left the page.
    pub fn used(
        &mut self,
        page: &str,
        place: Place,
        held: bool,
        calls: &[Called],
        now: Option<&[Place]>,
    ) {
        let endpoints: Vec<String> = calls.iter().filter_map(Called::endpoint).collect();
        if let Some(screen) = self.screens.get_mut(page)
            && place < screen.shown.len()
        {
            let gone = now.is_none_or(|now| screen.is_gone(place, now));
            // A field calls the server while it is filled in, to check or to suggest.
            let sends = screen.shown[place].can_send();
            for form in (0..screen.forms.len()).filter(|_| sends) {
                let of_form = screen.shown[place].form == Some(form);
                if !of_form && !screen.brought_up(form, place) {
                    continue;
                }
                let mut typed = screen.typed(form);
                let nothing_typed = typed.is_empty();
                // A count stands in many calls, so it tells nothing beside a longer value.
                if !of_form || typed.iter().any(|value| value.len() >= TELLING) {
                    typed.retain(|value| value.len() >= TELLING);
                }
                // Without a typed value any content can be the form's.
                let may =
                    |call: &Called| call.is_unseen() || nothing_typed && !call.values().is_empty();
                let sure = calls.iter().any(|call| call.carries(&typed)) || of_form && held;
                let carried = sure || of_form && calls.iter().any(may);
                // The presser filled in all of it and pressed what sends it.
                let went = screen.forms[form].tried && of_form && calls.iter().any(Called::went);
                let sent = carried || went;
                // An agent sends a form with a number it made up as well.
                if of_form && (screen.forms[form].tried || sure) && !calls.is_empty() {
                    let own = calls.iter().any(|call| call.carries(&typed));
                    let mut answers = calls.iter().filter(|call| !own || call.carries(&typed));
                    screen.forms[form].unknown = answers.all(|call| call.refused || call.nothing);
                }
                let before = screen.forms[form].carried;
                screen.forms[form].doubt = match before {
                    true => screen.forms[form].doubt && !sure,
                    false => sent && !sure,
                };
                screen.forms[form].carried |= sent;
            }
            let groups = screen.groups();
            let group = groups[place].clone();
            if sends && screen.shown[place].form.is_none() && screen.loose.contains_key(&group) {
                let beside = screen.shown.iter().zip(&groups);
                let beside = beside.filter(|(_, own)| **own == group);
                let typed = beside.map(|(s, _)| s.typed.as_str());
                let typed: Vec<&str> = typed.filter(|value| value.len() >= TELLING).collect();
                let sure = held || calls.iter().any(|call| call.carries(&typed));
                if sure {
                    screen.doubts.remove(&group);
                } else if calls.iter().any(Called::went) {
                    screen.doubts.insert(group.clone());
                }
                if sure || calls.iter().any(Called::went) {
                    screen.loose.insert(group, true);
                }
            }
            let shown = &mut screen.shown[place];
            shown.gone |= gone;
            if !shown.used {
                for end in ends_of(&shown.shape) {
                    let named = self.named.entry(end).or_default();
                    named.push((page.to_owned(), place));
                }
            }
            shown.used = true;
            shown.called |= held || !endpoints.is_empty();
            let left = ENDPOINTS_PER_ACTION.saturating_sub(shown.calls.len());
            shown.calls.extend(endpoints.iter().take(left).cloned());
            shown.made += endpoints.len();
            if let Some(form) = shown.form {
                let filled_in = is_field(&shown.label);
                screen.forms[form].reached(if filled_in {
                    Given::FilledIn
                } else {
                    Given::Shown
                });
            }
        }
    }

    /// What the workers saw and did not use, each given out once in a scan: first the
    /// forms nobody sent, then the controls nobody pressed, [`CONTROLS_PER_LEAD`] of a
    /// page in one lead. `own_site`: the scan sends forms to the user's own site.
    ///
    /// A form is sent when a call carried what was typed into it, or when a press in it
    /// called the server or showed the next step and the form is gone. A press that did
    /// neither ended at a wrong value, closed the form or asked for more, like the keypad
    /// for a code.
    ///
    /// Left out: links with an address (the scan follows it), a control no worker may press
    /// ([`never_pressed`]) and a form that only such a one sends, a field that takes no value,
    /// a sign in form, on the
    /// user's own site also one that sets a password, and a control of the site's menu
    /// ([`MENU_PAGES`]) that was pressed on any page. A form on every page is given out
    /// once, unless two that were sent called nothing in common. Of forms that
    /// look the same on some pages one is given out at a time, until what came of it says
    /// whether they are one ([`Twins::are_one`]).
    pub fn open_leads(&mut self, own_site: bool) -> Vec<Lead> {
        self.open_leads_of(None, true, own_site)
    }

    /// The controls of [`Self::open_leads`] alone, of one page ([`page_key`]) or of all: they
    /// are pressed before anybody is sent for a form. On the user's own site only those that
    /// open something ([`Control::opens`]): what nobody can judge is for an agent there.
    pub fn open_controls(&mut self, page: Option<&str>, own_site: bool) -> Vec<Lead> {
        self.open_leads_of(page, false, own_site)
    }

    /// [`Self::open_controls`] of the page `page` for the first walk through it. What takes
    /// something back ([`takes_back`]) stays open until all pages were walked through: another
    /// page can need it.
    pub fn first_controls(&mut self, page: &str, own_site: bool) -> Vec<Lead> {
        self.keeps_what_there_is = true;
        let leads = self.open_leads_of(Some(page), false, own_site);
        self.keeps_what_there_is = false;
        leads
    }

    fn open_leads_of(&mut self, only: Option<&str>, with_forms: bool, own_site: bool) -> Vec<Lead> {
        let lifts = self.lifts_sends;
        let keeps = self.keeps_what_there_is;
        let mut pages_with: HashMap<&str, usize> = HashMap::new();
        let mut pages_with_field: HashMap<(&str, &str), usize> = HashMap::new();
        // What each control called on the pages where somebody used it.
        let mut used_anywhere: HashMap<&str, Vec<&BTreeSet<String>>> = HashMap::new();
        for screen in self.screens.values() {
            let shapes: HashSet<&str> = screen.shown.iter().map(|s| s.shape.as_str()).collect();
            for shape in shapes {
                *pages_with.entry(shape).or_default() += 1;
            }
            let fields = screen.shown.iter().filter(|s| is_field(&s.label));
            let fields: HashSet<(&str, &str)> = fields
                .map(|s| (screen.says(s.form), s.shape.as_str()))
                .collect();
            for field in fields {
                *pages_with_field.entry(field).or_default() += 1;
            }
            for shown in screen.shown.iter().filter(|s| s.used) {
                let calls = used_anywhere.entry(&shown.shape).or_default();
                calls.push(&shown.calls);
            }
        }
        let is_menu = |shape: &str| pages_with.get(shape).is_some_and(|n| *n >= MENU_PAGES);
        // Forms of a few pages can have the same fields and still save different things.
        let pages = self.screens.len();
        let everywhere = |says: &str, shape: &str| {
            let on = pages_with_field.get(&(says, shape));
            on.is_some_and(|n| *n >= MENU_PAGES && 2 * n >= pages)
        };
        // What the forms that were sent called, for each that stands on every page.
        let mut sent_anywhere: HashMap<String, Vec<BTreeSet<&str>>> = HashMap::new();
        let mut twins: HashMap<String, Twins<'_>> = HashMap::new();
        for screen in self.screens.values() {
            for form in screen.fillable(everywhere) {
                let calls = calls_of(&form.ways);
                if let Some(key) = form.site_wide {
                    if form.sent {
                        sent_anywhere.entry(key).or_default().push(calls);
                    }
                    continue;
                }
                let Some((place, look)) = form.form.and_then(|at| Some((at, screen.look(at)?)))
                else {
                    continue;
                };
                let twins = twins.entry(look).or_default();
                match screen.forms[place].given {
                    _ if form.sent => twins.calls.push(calls),
                    Given::No | Given::Held => {}
                    Given::Out | Given::Failed => twins.missed += 1,
                    Given::Shown => twins.unsent += 2,
                    Given::FilledIn => twins.unsent += 1,
                }
            }
        }

        let mut opened: HashSet<String> = HashSet::new();
        let mut opened_forms: Vec<(String, usize)> = Vec::new();
        let mut tried: HashSet<String> = HashSet::new();
        let (mut forms, mut controls) = (Vec::new(), Vec::new());
        for page in &self.screen_order {
            let Some(screen) = self.screens.get(page) else {
                continue;
            };
            if only.is_some_and(|only| only != page) {
                continue;
            }
            let never = |label: &str| never_pressed(&judged(&screen.url, label, lifts), own_site);
            // The forms whose controls are not the second look's.
            let mut kept_apart: HashSet<usize> = HashSet::new();
            let mut narrows: HashSet<(Option<usize>, String)> = HashSet::new();
            for Fields {
                form,
                group,
                fields,
                ways,
                sent,
                site_wide,
            } in screen.fillable(everywhere)
            {
                // A form with a name and a password at most signs in. One with two passwords
                // sets one, which no yes to forms on the user's own site is about.
                let passwords = fields.iter().filter(|s| names_a_password(&s.label)).count();
                let signs_in = passwords > 0 && fields.len() <= 2 || own_site && passwords > 1;
                // A Close beside them does not send it.
                let mut sends = ways.iter().filter(|s| !only_closes(&s.label)).peekable();
                let refused = sends.peek().is_some() && sends.all(|s| never(&s.label));
                // The last step before something that cannot be undone is nobody's.
                if fields.iter().chain(&ways).any(|s| s.for_good) {
                    kept_apart.extend(form);
                    continue;
                }
                let site_wide = site_wide.filter(|key| {
                    let sent = sent_anywhere.get(key).into_iter().flatten();
                    let mut known = sent.filter(|calls| !calls.is_empty());
                    let first = known.next();
                    first.is_none_or(|first| known.all(|calls| !calls.is_disjoint(first)))
                });
                let sent = match &site_wide {
                    Some(key) => sent_anywhere.contains_key(key),
                    None => sent,
                };
                if sent && !signs_in && !refused {
                    continue;
                }
                if screen.is_lone(form, &fields, &ways) {
                    // A presser typed into it, here or on other pages. Its choices are left,
                    // and no agent's work.
                    let look = screen.look_of(form, &fields, &[]);
                    let known = self.filled.get(&look).is_some_and(|times| *times >= FILLS);
                    // In a box that a press opened they narrow or change what that press is
                    // about.
                    let of_box = fields.len() == 1 && fields[0].after.is_some();
                    if known || of_box || screen.was_tried(form, &group) {
                        narrows.insert((form, fields[0].opener()));
                        continue;
                    }
                }
                kept_apart.extend(form);
                if signs_in || refused || !with_forms {
                    continue;
                }
                let says = screen.says(form).to_owned();
                match (site_wide, form) {
                    (_, Some(form)) if screen.forms[form].given != Given::No => continue,
                    (None, Some(form)) => {
                        if let Some(look) = screen.look(form) {
                            // A presser sent one that looks the same: what this one calls is
                            // known, and a presser had it too if it could.
                            let sent = twins.get(&look).is_some_and(|twins| {
                                let first = twins.calls.iter().find(|calls| !calls.is_empty());
                                first.is_some_and(|first| twins.calls.iter().all(|it| it == first))
                            });
                            if sent && self.filled.contains_key(&look) {
                                continue;
                            }
                            let are_one = twins.get(&look).and_then(Twins::are_one);
                            // The next round knows what came of the one before it.
                            if are_one.unwrap_or_else(|| !tried.insert(look)) {
                                continue;
                            }
                        }
                        opened_forms.push((page.clone(), form));
                    }
                    (site_wide, form) => {
                        let own = format!("fields {page} {group}");
                        if form.is_none() && self.opened.contains(&own)
                            || site_wide.is_some_and(|key| {
                                self.opened.contains(&key) || !opened.insert(key)
                            })
                        {
                            continue;
                        }
                        match form {
                            Some(form) => opened_forms.push((page.clone(), form)),
                            None => {
                                opened.insert(own);
                            }
                        }
                    }
                }
                forms.push(Lead {
                    url: screen.url.clone(),
                    kind: LeadKind::Form,
                    form: says,
                    controls: fields.iter().map(|s| s.label.clone()).collect(),
                    after: fields.first().and_then(|first| first.after.clone()),
                });
            }
            let used = screen.shown.iter().filter(|s| s.used);
            let used: HashSet<&str> = used.map(|s| s.shape.as_str()).collect();
            let mut left: Vec<&Shown> = Vec::new();
            // The choices that one press showed: a list, a field that narrows them.
            let mut choices: HashMap<String, usize> = HashMap::new();
            // No walk says on the user's own site that the items of a list do the same.
            let mut items: HashMap<&str, usize> = HashMap::new();
            for shown in &screen.shown {
                let (label, shape) = (&shown.label, shown.shape.as_str());
                // `Export` stands on every page and does another thing on each. In the frame of
                // the site it is one, and so is one that did the same on two pages. No agent is
                // worth it: the walk goes through each page.
                let used_before = used_anywhere.get(shape).map_or(&[][..], Vec::as_slice);
                let same = |calls: &&BTreeSet<String>| *calls == used_before[0];
                let one = used_before.len() >= ALIKE && used_before.iter().all(same);
                let menu = is_menu(shape) && (with_forms || in_frame(&shown.kin) || one);
                let choice = match role_of(label) {
                    "option" => shown.after.is_some(),
                    "menuitemradio" | "menuitemcheckbox" => {
                        narrows.contains(&(shown.form, shown.opener()))
                    }
                    _ => false,
                };
                // One choice does what the others do.
                let wanted = if choice {
                    let before = choices.entry(shown.opener()).or_default();
                    *before += 1;
                    *before <= CHOICES
                } else {
                    shown.is_pressable()
                };
                let apart = shown.form.is_some_and(|form| kept_apart.contains(&form));
                // The cross in a row takes that row out, and any other one closes something.
                let back = takes_back(label) || is_cross(label) && is_of_item(&shown.kin);
                if !wanted
                    || shown.for_good
                    || keeps && back
                    || never(label)
                    || own_site && !with_forms && !shown.opens
                    || screen.changes_language(shown)
                    || apart && !choice
                    || used.contains(shape)
                    || menu && !used_before.is_empty()
                {
                    continue;
                }
                let own = format!("control {page} {shape}");
                let once = menu.then(|| format!("control {shape}"));
                if self.opened.contains(&own)
                    || once.is_some_and(|key| self.opened.contains(&key) || !opened.insert(key))
                {
                    continue;
                }
                if own_site && with_forms && is_of_item(&shown.kin) {
                    let before = items.entry(&shown.kin).or_default();
                    *before += 1;
                    if *before > CHOICES {
                        continue;
                    }
                }
                if opened.insert(own) {
                    left.push(shown);
                }
            }
            // What one press uncovers is tried together.
            left.sort_by(|a, b| a.after.cmp(&b.after));
            controls.extend(
                left.chunk_by(|a, b| a.after == b.after)
                    .flat_map(|same| same.chunks(CONTROLS_PER_LEAD))
                    .map(|part| Lead {
                        url: screen.url.clone(),
                        kind: LeadKind::Controls,
                        form: String::new(),
                        controls: part.iter().map(|s| s.label.clone()).collect(),
                        after: part[0].after.clone(),
                    }),
            );
        }
        self.opened.extend(opened);
        for (page, form) in opened_forms {
            if let Some(screen) = self.screens.get_mut(&page) {
                screen.forms[form].given = Given::Out;
            }
        }
        forms.append(&mut controls);
        forms
    }

    /// The forms of the page `page` that nobody sent and no presser had yet. Each goes out here
    /// once, and [`FILLS`] of those that look the same. Not those that sign in, that no worker
    /// may send, or that an agent has. One that reaches people is sent only on a practice site
    /// that takes it. On the user's own site there is none: what stands in a form is theirs.
    pub fn unsent(&mut self, page: &str, own_site: bool) -> Vec<Unsent> {
        let mut out = Vec::new();
        if own_site {
            return out;
        }
        let Some(screen) = self.screens.get(page) else {
            return out;
        };
        let lifts = self.lifts_sends;
        let may_reach = lifts && is_loopback_host(&screen.url);
        let reaches_people = |label: &str| !may_reach && reaches_people(label);
        let never = |label: &str| never_pressed(&judged(&screen.url, label, lifts), own_site);
        for Fields {
            form,
            group,
            fields,
            ways,
            sent,
            ..
        } in screen.fillable(|_, _| false)
        {
            let with_agent = form.is_some_and(|form| screen.forms[form].given != Given::No);
            if sent
                || screen.was_tried(form, &group)
                || with_agent
                || fields.iter().chain(&ways).any(|s| s.for_good)
                || fields.iter().any(|s| names_a_password(&s.label))
                || reaches_people(screen.says(form))
                || !may_reach && fields.iter().any(|s| is_for_people(&s.label))
            {
                continue;
            }
            let senders = screen.senders(form, &ways);
            let may = |s: &&&Shown| !never(&s.label) && !reaches_people(&s.label);
            let allowed: Vec<String> = senders
                .iter()
                .filter(may)
                .map(|s| s.label.clone())
                .collect();
            // Beside a button that nobody may press, no other one is tried.
            // One that only deletes sends itself: its field is there to confirm that.
            let deletes = senders.is_empty() && ways.iter().any(|s| takes_away(&s.label));
            if allowed.len() < senders.len() || deletes {
                continue;
            }
            let look = screen.look_of(form, &fields, &senders);
            // On each page the same fields can save something else.
            let differ = |look: &str| {
                let sent = self
                    .screens
                    .values()
                    .flat_map(|screen| screen.sent_like(look));
                sent.collect::<HashSet<_>>().len() > 1
            };
            let known = self.filled.get(&look).is_some_and(|times| *times >= FILLS);
            if known && !differ(&look) {
                continue;
            }
            let filled = self.filled.entry(look).or_default();
            *filled += 1;
            let sets = |s: &&Shown| {
                let sets = matches!(role_of(&s.label), "checkbox" | "combobox" | "radio");
                sets && form.is_some() && s.form == form
            };
            let choices = screen.shown.iter().filter(sets);
            out.push(Unsent {
                fields: fields.iter().map(|s| s.label.clone()).collect(),
                choices: choices.map(|s| s.label.clone()).collect(),
                senders: allowed,
                after: fields.first().and_then(|first| first.after.clone()),
                form,
                group,
            });
        }
        if let Some(screen) = self.screens.get_mut(page) {
            for unsent in &out {
                match unsent.form {
                    Some(form) => screen.forms[form].tried = true,
                    None => {
                        screen.loose.insert(unsent.group.clone(), false);
                    }
                }
            }
        }
        out
    }

    /// The forms that were not sent, each look once, by the page that shows them: its fields
    /// and the button that sends it. Not those that sign in or have nothing to send them.
    pub fn not_sent(&self) -> Vec<(String, String, Unpressed)> {
        let mut told: HashSet<String> = HashSet::new();
        let mut sent: HashSet<String> = HashSet::new();
        let mut out = Vec::new();
        for screen in self
            .screen_order
            .iter()
            .filter_map(|page| self.screens.get(page))
        {
            for form in screen.fillable(|_, _| false) {
                let senders = screen.senders(form.form, &form.ways);
                let look = screen.look_of(form.form, &form.fields, &senders);
                if form.sent {
                    sent.insert(look);
                    continue;
                }
                let password = form.fields.iter().any(|s| names_a_password(&s.label));
                let Some(sender) = senders.first().filter(|_| !password) else {
                    continue;
                };
                if told.insert(look.clone()) {
                    let fields = form.fields.iter().take(CONTROLS_PER_LEAD);
                    let fields: Vec<&str> = fields.map(|s| s.label.as_str()).collect();
                    let name = format!("{} > {}", fields.join(" + "), sender.label);
                    out.push((look, screen.url.clone(), name));
                }
            }
        }
        out.retain(|(look, ..)| !sent.contains(look));
        out.into_iter()
            .map(|(_, page, name)| (page, name, Unpressed::Unsent))
            .collect()
    }

    /// Whether `form` of the page `page` was sent by now.
    pub fn is_sent(&self, page: &str, form: &Unsent) -> bool {
        self.screens.get(page).is_some_and(|screen| {
            let mut forms = screen.fillable(|_, _| false).into_iter();
            forms.any(|fields| {
                (fields.form, &fields.group) == (form.form, &form.group) && fields.sent
            })
        })
    }

    /// Whether a press of `label` on the page `page` only repeats what others of its list did,
    /// one of [`LIST`] or more: [`ALIKE`] of them called the same, or [`SILENT`] called
    /// nothing and showed nothing. The buttons of a toolbar are no such list: one that calls
    /// something else can stand beside three that load the same, so [`SILENT`] of them have to
    /// do the same and none another thing. The items of a list can have a list of their own on
    /// each page ([`Self::did_for_others`]).
    pub fn repeats(&self, page: &str, label: &str) -> bool {
        let Some(screen) = self.screens.get(page) else {
            return false;
        };
        let shape = label_shape(label);
        let Some(one) = screen.shown.iter().find(|shown| shown.shape == shape) else {
            return false;
        };
        if self.did_for_others(one) {
            return true;
        }
        // The first two of a name did the same, so the others do it too.
        if one.shape.ends_with('\'') {
            let base = uncounted(&one.shape);
            let twins = screen
                .shown
                .iter()
                .filter(|s| s.used && uncounted(&s.shape) == base);
            let twins: Vec<&Shown> = twins.collect();
            let same = |s: &&Shown| s.calls == twins[0].calls && !screen.uncovered(s);
            if twins.len() >= ALIKE && twins.iter().all(same) {
                return true;
            }
        }
        if one.kin.is_empty() {
            return false;
        }
        // Drawings without a name in one row of buttons: two that did nothing are enough.
        let drawn = |s: &&Shown| s.label.contains("\"(") && s.kin == one.kin;
        if drawn(&one) {
            let used = screen.shown.iter().filter(|s| drawn(s) && s.used);
            let used: Vec<&Shown> = used.collect();
            let idle = |s: &&Shown| s.calls.is_empty() && !s.called && !screen.uncovered(s);
            if used.len() >= CHOICES && used.iter().all(idle) {
                return true;
            }
        }
        let of_item = is_of_item(&one.kin);
        // Outside of a list only what stands side by side is one: names in a column, and not the
        // buttons above them.
        let beside = |s: &&Shown| s.kin == one.kin && (of_item || s.after == one.after);
        let at = screen.shown.iter().position(|s| std::ptr::eq(s, one));
        let (before, behind) = screen.shown.split_at(at.unwrap_or(0));
        let list: Vec<&Shown> = match of_item {
            true => screen.shown.iter().filter(beside).collect(),
            false => {
                let before = before.iter().rev().take_while(beside);
                before.chain(behind.iter().take_while(beside)).collect()
            }
        };
        // No toolbar is that long. The buttons of two kinds in one column, `Ash more` and `Ash
        // less`, are told apart by a word.
        let column = !of_item && list.len() >= 2 * LIST;
        let own = ends_of(&one.shape);
        let named = list.iter().copied();
        let named = named.filter(|s| ends_of(&s.shape).iter().any(|end| own.contains(end)));
        let named: Vec<&Shown> = named.filter(|_| column).collect();
        let list = if named.len() >= LIST { named } else { list };
        let pressed: Vec<&Shown> = list.iter().copied().filter(|shown| shown.used).collect();
        let calls = |shown: &&&Shown| shown.called || !shown.calls.is_empty();
        let like = |one: &Shown| {
            let same = pressed.iter().filter(|shown| shown.calls == one.calls);
            if one.calls.is_empty() {
                0
            } else {
                same.count()
            }
        };
        let most = pressed.iter().map(|one| like(one)).max().unwrap_or(0);
        let silent = pressed.iter().filter(|shown| !screen.uncovered(shown));
        // Many buttons side by side can each do another thing that looks the same from here: a
        // call to one address with another body. The items of a list do one thing.
        let (enough, idle, long) = match of_item {
            true => (ALIKE, IDLE_ITEMS, ITEMS),
            false if column => (IDLE_ITEMS, IDLE_ITEMS, LIST),
            false => (SILENT, SILENT, LIST),
        };
        let alike = most >= enough && (of_item || most == pressed.len());
        list.len() >= long
            && (alike || silent.count() >= idle && !pressed.iter().any(|shown| calls(&shown)))
    }

    /// Whether the control `label` of the page `page` stands in the items of a list and brought up
    /// no form or dialog: it can have put its item into something.
    pub fn takes_an_item(&self, page: &str, label: &str) -> bool {
        let shape = label_shape(label);
        let shown = self
            .screens
            .get(page)
            .map_or(&[][..], |screen| &screen.shown);
        let own = shown.iter().find(|shown| shown.shape == shape);
        let of_it = |shown: &&Shown| shown.after.is_some() && shown.opener() == shape;
        own.is_some_and(|own| is_of_item(&own.kin))
            && !shown.iter().filter(of_it).any(|shown| shown.form.is_some())
    }

    /// The controls that stand where `label` does in the other items of its list on the page `page`,
    /// under names of their own: the box to tick `Elm` beside `Ash`.
    pub fn in_its_place(&self, page: &str, label: &str) -> Vec<String> {
        let shape = label_shape(label);
        let shown = self
            .screens
            .get(page)
            .map_or(&[][..], |screen| &screen.shown);
        let Some(one) = shown.iter().find(|shown| shown.shape == shape) else {
            return Vec::new();
        };
        let role = role_of(label);
        let like = |other: &&Shown| {
            other.kin == one.kin && other.shape != one.shape && role_of(&other.label) == role
        };
        let like = shown.iter().filter(like).filter(|_| is_of_item(&one.kin));
        like.take(CONTROLS_PER_LEAD)
            .map(|s| s.label.clone())
            .collect()
    }

    /// A native question that says it cannot be undone came after a press of `label` on the page
    /// `page`, and the answer was no.
    pub fn declined(&mut self, page: &str, label: &str) {
        let shape = label_shape(label);
        let shown = self.screens.get_mut(page).map(|screen| &mut screen.shown);
        for shown in shown
            .into_iter()
            .flatten()
            .filter(|shown| shown.shape == shape)
        {
            shown.declined = true;
        }
    }

    /// The controls at `places` of the page `page` stand in a layer that says it cannot be undone.
    /// When it came up after a press of `label`, that one is left alone: nobody confirms it.
    pub(crate) fn led_to_the_end(&mut self, page: &str, label: &str, places: &[Place]) {
        let shape = label_shape(label);
        let screen = self.screens.get(page);
        let mut shown = places.iter().filter_map(|at| screen?.shown.get(*at));
        if shown.any(|s| s.opener() == shape) {
            self.declined(page, label);
        }
    }

    /// Whether each control `label` of the page `page` only opens something
    /// ([`Control::opens`]).
    pub fn opens(&self, page: &str, label: &str) -> bool {
        let shape = label_shape(label);
        let shown = self
            .screens
            .get(page)
            .into_iter()
            .flat_map(|screen| &screen.shown);
        let mut same = shown.filter(|shown| shown.shape == shape).peekable();
        same.peek().is_some() && same.all(|shown| shown.opens)
    }

    /// Whether the control `label` of the page `page` is one of three or more that one press
    /// showed side by side, of which others were pressed and did the same: a choice in a menu.
    /// The boxes of a start screen open one screen each.
    pub fn is_choice(&self, page: &str, label: &str) -> bool {
        let shape = label_shape(label);
        let shown = self
            .screens
            .get(page)
            .map_or(&[][..], |screen| &screen.shown);
        let Some(one) = shown.iter().find(|shown| shown.shape == shape) else {
            return false;
        };
        let beside = |other: &&Shown| other.after == one.after && other.kin == one.kin;
        let beside: Vec<&Shown> = shown.iter().filter(beside).collect();
        let used: Vec<&&Shown> = beside.iter().filter(|shown| shown.used).collect();
        let leads = |shown: &&&Shown| {
            let screen = self.screens.get(page);
            screen.is_some_and(|screen| screen.leads_on(shown))
        };
        let alike = used.iter().all(|shown| shown.calls == used[0].calls);
        one.after.is_some()
            && beside.len() > 2
            && used.len() >= CHOICES
            && alike
            && !used.iter().any(leads)
    }

    /// Whether the control `label` of the page `page` is one choice of a group of which another was
    /// used: a radio, or one of three or more buttons side by side of which two others called the
    /// same.
    pub fn is_other_choice(&self, page: &str, label: &str) -> bool {
        let shape = label_shape(label);
        let screen = self.screens.get(page);
        let shown = screen.map_or(&[][..], |screen| &screen.shown);
        let Some(one) = shown.iter().find(|shown| shown.shape == shape) else {
            return false;
        };
        let role = role_of(&one.label);
        let beside = |other: &&Shown| {
            other.kin == one.kin && other.form == one.form && role_of(&other.label) == role
        };
        let beside: Vec<&Shown> = shown.iter().filter(beside).collect();
        let mut used = beside.iter().filter(|shown| shown.used);
        match role {
            "radio" | "option" | "menuitemradio" => used.next().is_some(),
            // Two that did the same say what the others do.
            "button" if beside.len() > 2 => {
                let used: Vec<&&Shown> = used.collect();
                let alike = used.iter().all(|other| other.calls == used[0].calls);
                used.len() > 1 && alike && !used[0].calls.is_empty()
            }
            _ => false,
        }
    }

    /// Whether the control `label` of the page `page` is an entry of a menu that nobody chose: one
    /// of three or more that one press showed side by side, each for a screen of its own.
    pub fn is_menu_entry(&self, page: &str, label: &str) -> bool {
        let shape = label_shape(label);
        let shown = self
            .screens
            .get(page)
            .map_or(&[][..], |screen| &screen.shown);
        let Some(one) = shown.iter().find(|shown| shown.shape == shape) else {
            return false;
        };
        let beside = |other: &&Shown| other.after == one.after && other.kin == one.kin;
        let entries = matches!(
            role_of(label),
            "button" | "clickable" | "generic" | "link" | "menuitem" | "treeitem"
        );
        entries
            && one.after.is_some()
            && !one.used
            && !is_of_item(&one.kin)
            && shown.iter().filter(beside).count() > 2
            && !self.is_choice(page, label)
    }

    /// The first two buttons that somebody pressed on the page `page`, when nothing there called
    /// anything. They can do it once something is in the basket.
    pub fn first_buttons(&self, page: &str) -> Vec<String> {
        let shown = self.screens.get(page).into_iter().flat_map(|s| &s.shown);
        if self.called(page) > 0 {
            return Vec::new();
        }
        let first = shown.filter(|s| {
            let button = matches!(role_of(&s.label), "button" | "clickable");
            let ends = only_closes(&s.label) || takes_back(&s.label) || s.for_good || s.declined;
            s.used && button && s.after.is_none() && s.form.is_none() && !ends
        });
        first.take(CHOICES).map(|s| s.label.clone()).collect()
    }

    /// Whether the control `label` of the page `page` stands in the items of a list.
    pub fn is_row(&self, page: &str, label: &str) -> bool {
        let shape = label_shape(label);
        let shown = self
            .screens
            .get(page)
            .map_or(&[][..], |screen| &screen.shown);
        let own = shown.iter().find(|shown| shown.shape == shape);
        own.is_some_and(|own| is_of_item(&own.kin))
    }

    /// The `forms` that [`Self::unsent`] gave out for the page `page` are open again: nobody
    /// came to them.
    pub fn give_back(&mut self, page: &str, forms: &[Unsent]) {
        let Some(screen) = self.screens.get_mut(page) else {
            return;
        };
        for unsent in forms {
            match unsent.form {
                Some(form) => {
                    if let Some(form) = screen.forms.get_mut(form) {
                        form.tried = false;
                    }
                }
                None => screen
                    .loose
                    .retain(|group, sent| *sent || *group != unsent.group),
            }
        }
    }

    /// How many addresses the control `label` of the page `page` called, and with how many calls.
    pub fn calls_of(&self, page: &str, label: &str) -> (usize, usize) {
        let shape = label_shape(label);
        let shown = self
            .screens
            .get(page)
            .into_iter()
            .flat_map(|screen| &screen.shown);
        let of_label = shown.filter(|shown| shown.shape == shape);
        of_label.fold((0, 0), |(calls, made), shown| {
            (calls + shown.calls.len(), made + shown.made)
        })
    }

    /// How many controls the page `page` showed so far.
    pub fn known_on(&self, page: &str) -> usize {
        self.screens
            .get(page)
            .map_or(0, |screen| screen.shown.len())
    }

    /// How many addresses the controls of the page `page` called.
    pub fn called(&self, page: &str) -> usize {
        let shown = self
            .screens
            .get(page)
            .into_iter()
            .flat_map(|screen| &screen.shown);
        let calls: HashSet<&String> = shown.flat_map(|shown| &shown.calls).collect();
        calls.len()
    }

    /// Whether controls with the name of `one`, but for that of their item, all called the same
    /// on any page: `Save: Blue chair` in one list and `Save: Red lamp` in the next.
    fn did_for_others(&self, one: &Shown) -> bool {
        let in_item = is_of_item(&one.kin);
        let is_like = |other: &&Shown| {
            other.shape != one.shape
                && other.screen == one.screen
                && is_of_item(&other.kin) == in_item
                && same_but_item(&other.shape, &one.shape)
        };
        let [first, last] = ends_of(&one.shape);
        // What stands before the name says what a control does. What stands behind it can be
        // one thing that several controls do something with: `Edit order`, `Print order`.
        let enough = if in_item { ALIKE } else { SILENT };
        [(first, enough), (last, SILENT)]
            .iter()
            .any(|(end, enough)| {
                let used = self.named.get(end).into_iter().flatten();
                let used = used.filter_map(|(page, at)| self.screens.get(page)?.shown.get(*at));
                let used: Vec<&Shown> = used.filter(is_like).collect();
                let names: HashSet<&str> = used.iter().map(|other| other.shape.as_str()).collect();
                let same = |other: &&Shown| !other.calls.is_empty() && other.calls == used[0].calls;
                if names.len() < *enough || !used.iter().all(same) {
                    return false;
                }
                let all = self.screens.values().flat_map(|screen| &screen.shown);
                let mut names: HashSet<&str> = HashSet::new();
                let mut like =
                    all.filter(|other| ends_of(&other.shape).contains(end) && is_like(other));
                like.any(|other| names.insert(&other.shape) && names.len() + 1 >= LIST)
            })
    }

    /// Whether the pages `a` and `b` open with the same controls, but for what their items are
    /// called ([`same_but_item`]): as many of each role, and most of the names in common.
    /// False for pages with hardly any.
    pub fn same_kind(&self, a: &str, b: &str) -> bool {
        let opens_with = |page: &str| -> Vec<&Shown> {
            let shown = self.screens.get(page).into_iter().flat_map(|s| &s.shown);
            let own = shown.filter(|shown| shown.after.is_none());
            own.filter(|shown| role_of(&shown.label) != "link" || shown.acts)
                .collect()
        };
        let (a, b) = (opens_with(a), opens_with(b));
        let roles = |shown: &[&Shown]| {
            let mut roles: BTreeMap<String, usize> = BTreeMap::new();
            for shown in shown {
                *roles.entry(role_of(&shown.label).to_owned()).or_default() += 1;
            }
            roles
        };
        let has = |shown: &&&Shown| b.iter().any(|b| same_but_item(&shown.label, &b.label));
        a.len() >= TELLING_CONTROLS
            && roles(&a) == roles(&b)
            && 2 * a.iter().filter(has).count() > a.len()
    }

    /// The controls that nobody pressed in the whole scan, by the page that shows them, each
    /// name once. The controls of a form that was not sent are not among them, but for those
    /// no worker may press.
    pub fn not_pressed(&self, own_site: bool) -> Vec<(String, String, Unpressed)> {
        let screens = || self.screens.values().flat_map(|screen| &screen.shown);
        let used: HashSet<&str> = screens()
            .filter(|shown| shown.used)
            .map(|shown| shown.shape.as_str())
            .collect();
        let mut told: HashSet<&str> = HashSet::new();
        let mut out = Vec::new();
        for page in &self.screen_order {
            let Some(screen) = self.screens.get(page) else {
                continue;
            };
            for shown in &screen.shown {
                let shape = shown.shape.as_str();
                let name = judged(&screen.url, &shown.label, self.lifts_sends);
                let why = if shown.for_good || shown.declined {
                    Unpressed::ForGood
                } else if never_pressed(&name, own_site) {
                    Unpressed::Never
                } else if shown.after.as_deref().is_some_and(takes_away) {
                    Unpressed::Question
                } else if own_site && !shown.opens {
                    Unpressed::Judged
                } else if self.repeats(page, &shown.label) || screen.changes_language(shown) {
                    Unpressed::Repeats
                } else {
                    Unpressed::Left
                };
                let of_form = shown.form.is_some() && why != Unpressed::Never;
                // The button in the layer can have the name of the one that brought it up.
                let left = match shown.for_good {
                    true => !shown.used,
                    false => !used.contains(shape) || shown.declined,
                };
                // What only closes such a layer was not left alone.
                let closes = shown.for_good && no_way_back::leaves(&shown.label, "");
                let of_form = of_form && !shown.for_good;
                if shown.is_pressable() && !of_form && left && !closes && told.insert(shape) {
                    out.push((screen.url.clone(), shown.label.clone(), why));
                }
            }
        }
        out
    }

    /// The scan is one of a practice site
    /// ([`crate::explore_share::ExploreShare::lifts_sends`]).
    pub fn lift_sends(&mut self, lifts: bool) {
        self.lifts_sends = lifts;
    }

    pub fn lifts_sends(&self) -> bool {
        self.lifts_sends
    }

    /// A presser filled in `form` of the page `page`, nothing was called, and the page said `text`.
    /// It is open for an agent then, whatever call of the page came at the same time.
    pub fn note_said(&mut self, page: &str, form: &Unsent, text: &str) {
        if let Some(screen) = self.screens.get_mut(page) {
            match form.form.and_then(|at| screen.forms.get_mut(at)) {
                Some(form) if form.doubt => (form.carried, form.doubt) = (false, false),
                Some(_) => {}
                None if screen.doubts.contains(&form.group) => {
                    screen.loose.insert(form.group.clone(), false);
                }
                None => {}
            }
        }
        if let Some(first) = form.fields.first().filter(|_| !text.is_empty()) {
            let form = (page.to_owned(), label_shape(first));
            self.said.insert(form, text.to_owned());
        }
    }

    /// A press of `label` on the page `page` called nothing, and the page said `text`. Takes those
    /// that say what is missing: ten points to give, a choice to make.
    pub fn note_missing(&mut self, page: &str, label: &str, text: &str) -> bool {
        let of_page = self.said.keys().filter(|(of, _)| of == page).count();
        if !says_what_is_missing(text) || of_page >= SENTENCES {
            return false;
        }
        let control = (page.to_owned(), label_shape(label));
        self.said.insert(control, text.to_owned());
        true
    }

    /// The page `page` names a gesture in the sentences `said`.
    pub fn tells(&mut self, page: &str, said: Vec<String>) {
        self.tells.insert(page.to_owned(), said);
    }

    /// What the page `page` says about a gesture.
    pub fn told_by(&self, page: &str) -> &[String] {
        self.tells.get(page).map_or(&[], Vec::as_slice)
    }

    /// Keep the codes in the answer `body`: the number of a booking that the scan made.
    pub fn note_codes(&mut self, body: &str) {
        fn codes(name: &str, value: &Value, out: &mut Vec<(String, String)>) {
            match value {
                Value::Object(fields) => {
                    fields
                        .iter()
                        .for_each(|(name, value)| codes(name, value, out));
                }
                Value::Array(items) => {
                    items
                        .iter()
                        .take(5)
                        .for_each(|value| codes(name, value, out));
                }
                Value::String(text)
                    if is_a_code(text) || is_a_proof(name, text) || numbers(name, text) =>
                {
                    out.push((name.to_owned(), text.clone()));
                }
                Value::Number(number) => {
                    let text = number.to_string();
                    if is_a_proof(name, &text) || numbers(name, &text) {
                        out.push((name.to_owned(), text));
                    }
                }
                _ => {}
            }
        }
        if body.len() > SHOWN_CHARS * 1000 {
            return;
        }
        if let Ok(value) = serde_json::from_str::<Value>(body) {
            codes("", &value, &mut self.codes);
        }
        let more = self.codes.len().saturating_sub(CODES);
        self.codes.drain(..more);
    }

    /// The newest code that an answer had for a text field like `label`: with a word of its name,
    /// or any one when the field asks for a code or the number of something.
    pub fn known_value(&self, label: &str) -> Option<String> {
        // Code and number in Korean.
        const ASKS: [&str; 13] = [
            "booking",
            "code",
            "id",
            "no",
            "number",
            "order",
            "receipt",
            "reference",
            "reservation",
            "ticket",
            "tracking",
            "\u{cf54}\u{b4dc}",
            "\u{bc88}\u{d638}",
        ];
        if role_of(label) != "textbox" || names_a_password(label) || has_word(label, &COUNTS) {
            return None;
        }
        let name = name_of(label);
        let own = name_words(&name);
        let asks = has_word(&name, &ASKS);
        let shares = |of: &str| !name_words(of).is_disjoint(&own);
        // Digits alone can be the state of an answer as well, so they come last.
        let newest = |shaped: bool, fits: &dyn Fn(&str) -> bool| {
            let mut codes = self.codes.iter().rev();
            codes.find(|(name, code)| is_a_code(code) == shaped && fits(name))
        };
        newest(true, &shares)
            .or_else(|| newest(false, &shares))
            .or_else(|| newest(true, &|_| asks))
            .map(|(_, code)| code.clone())
    }

    /// The pages with a form for looking something up that a presser sent before the site had given
    /// a code for it, and has one now: the order tracking of WooCommerce asks for the number that
    /// its checkout gives. The forms are open again, each once.
    pub fn reopen_lookups(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        for page in self.screen_order.clone() {
            let Some(screen) = self.screens.get(&page) else {
                continue;
            };
            let known = |at: usize| {
                let of_form = screen.shown.iter().filter(|s| s.form == Some(at));
                let mut fields = of_form.filter(|s| is_field(&s.label));
                fields.any(|field| self.known_value(&field.label).is_some())
            };
            let again: Vec<usize> = (0..screen.forms.len())
                .filter(|at| screen.forms[*at].unknown && !screen.forms[*at].reopened)
                .filter(|at| known(*at))
                .collect();
            if again.is_empty() {
                continue;
            }
            out.push(screen.url.clone());
            if let Some(screen) = self.screens.get_mut(&page) {
                for at in again {
                    let form = &mut screen.forms[at];
                    (form.tried, form.carried, form.unknown) = (false, false, false);
                    form.reopened = true;
                }
            }
        }
        out
    }

    /// What the page `page` said about the form that begins with the field `first`, or about the
    /// control `first`.
    pub fn said(&self, page: &str, first: &str) -> Option<&str> {
        let form = (page.to_owned(), label_shape(first));
        self.said.get(&form).map(String::as_str)
    }

    /// A gesture `label` was tried on the page `page`, and something came of it or not.
    pub fn tried_gesture(&mut self, page: &str, label: &str, came: bool) {
        let kind = role_of(label).to_owned();
        let (pages, any) = self.gestures.entry(kind).or_default();
        pages.insert(page.to_owned());
        *any |= came;
    }

    /// Whether a gesture like `label` is of no use on the page `page`: it brought nothing on
    /// [`GESTURE_PAGES`] others. Most sites have none of a kind, and each costs time on all pages.
    /// A page with many controls is one where people work: it is tried there.
    pub fn gives_up_gesture(&self, page: &str, label: &str) -> bool {
        let shown = self
            .screens
            .get(page)
            .map_or(0, |screen| screen.shown.len());
        if shown >= WORK {
            return false;
        }
        let tried = self.gestures.get(role_of(label));
        tried.is_some_and(|(pages, any)| {
            !any && pages.len() >= GESTURE_PAGES && !pages.contains(page)
        })
    }

    /// Whether the next look at a page ([`Self::saw`]) is a presser's.
    pub fn looks(&mut self, presser: bool) {
        self.presser_looks = presser;
    }

    /// Whether an agent had the control `label` of the page `page` on screen before any
    /// presser: it left the control, and no other agent is sent for it.
    pub fn left_by_agent(&self, page: &str, label: &str) -> bool {
        let shape = label_shape(label);
        let shown = self.screens.get(page).into_iter().flat_map(|s| &s.shown);
        let mut same = shown.filter(|shown| shown.shape == shape).peekable();
        same.peek().is_some() && same.all(|shown| shown.by_agent)
    }

    /// The control that changes the language of the site, on the first page that shows one, or
    /// the lists that do. Nobody is sent for them before the end of the scan ([`Self::open_leads`]
    /// leaves them out): every page would show its controls once more under other names. `None`
    /// when somebody pressed one. `main`: the language the pages have.
    pub fn languages(&self, main: &str) -> Option<Lead> {
        let screens = || {
            self.screen_order
                .iter()
                .filter_map(|page| self.screens.get(page))
        };
        let on = |screen: &Screen| -> Vec<usize> {
            let shown = screen.shown.iter().enumerate();
            let changes = shown.filter(|(_, s)| screen.changes_language(s));
            changes.map(|(at, _)| at).collect()
        };
        if screens().any(|screen| on(screen).iter().any(|at| screen.shown[*at].used)) {
            return None;
        }
        screens().find_map(|screen| {
            let shown = on(screen).into_iter().map(|at| &screen.shown[at]);
            let opens = |shown: &&Shown| shown.is_pressable() || role_of(&shown.label) == "option";
            let shown = shown
                .filter(opens)
                .filter(|shown| !shown.tongue.is_of(main));
            let (lists, named): (Vec<&Shown>, Vec<&Shown>) =
                shown.partition(|shown| shown.tongue == Tongue::All);
            let first = named.first().or(lists.first())?;
            let same = |shown: &&&Shown| shown.after == first.after;
            let controls = match named.is_empty() {
                true => lists.iter().filter(same).take(CHOICES).collect(),
                false => vec![first],
            };
            Some(Lead {
                url: screen.url.clone(),
                kind: LeadKind::Controls,
                form: String::new(),
                controls: controls.iter().map(|shown| shown.label.clone()).collect(),
                after: first.after.clone(),
            })
        })
    }

    /// The places of `controls` that the page `page` showed before. For a page that speaks another
    /// language for a moment ([`Self::saw`] takes the others for new).
    pub fn known(&self, page: &str, controls: &[Control]) -> Vec<Option<Place>> {
        let shown = self
            .screens
            .get(page)
            .map_or(&[][..], |screen| &screen.shown);
        let place = |control: &Control| {
            let shape = label_shape(&control.label);
            shown.iter().position(|shown| shown.shape == shape)
        };
        controls.iter().map(place).collect()
    }

    /// Whether the control `label` of the page `page` was pressed on another page, in the same
    /// place there: in the same dialog or bar, after the same press.
    pub fn used_elsewhere(&self, page: &str, label: &str) -> bool {
        let shape = label_shape(label);
        let place = |shown: &Shown| (shown.kin.clone(), shown.opener());
        let own = self.screens.get(page).into_iter().flat_map(|s| &s.shown);
        let own: HashSet<_> = own.filter(|s| s.shape == shape).map(place).collect();
        let others = self.screens.iter().filter(|(other, _)| *other != page);
        let mut others = others.flat_map(|(_, screen)| &screen.shown);
        others.any(|s| s.used && s.shape == shape && own.contains(&place(s)))
    }

    /// [`Self::labels`] without the controls that somebody used.
    pub fn labels_left(&self) -> Vec<(String, Vec<String>)> {
        let screens = self.screen_order.iter();
        let screens = screens.filter_map(|page| self.screens.get(page));
        let left = screens.map(|screen| {
            let shown = screen.shown.iter().filter(|shown| !shown.used);
            let labels = shown.map(|shown| shown.label.clone());
            (screen.url.clone(), labels.collect())
        });
        left.collect()
    }

    /// Each page with the labels of what it showed.
    pub fn labels(&self) -> Vec<(String, Vec<String>)> {
        let screens = self.screen_order.iter();
        let screens = screens.filter_map(|page| self.screens.get(page));
        screens
            .map(|screen| {
                let labels = screen.shown.iter().map(|shown| shown.label.clone());
                (screen.url.clone(), labels.collect())
            })
            .collect()
    }

    /// The worker who looks at the page `page` from here on has the screen of the menu entry
    /// `screen` there. What shows for the first time belongs to it.
    pub fn on_screen(&mut self, page: &str, screen: Option<&String>) {
        if let Some(on) = self.screens.get_mut(page) {
            on.on = screen.cloned();
        }
    }

    /// The names of the controls side by side with `label` on the page `page`, when that can be the
    /// entry of a menu: one of three or more that send nothing and stand in no list of data, and
    /// not in the third menu inside of another.
    pub(crate) fn menu_of(&self, page: &str, label: &str) -> Option<HashSet<String>> {
        let screen = self.screens.get(page)?;
        let shape = label_shape(label);
        let one = screen.shown.iter().find(|s| s.shape == shape)?;
        let role = role_of(label);
        let chooses = matches!(role, "menuitem" | "treeitem") || in_frame(&one.kin);
        let button =
            matches!(role, "button" | "clickable" | "generic") || role == "link" && one.acts;
        let entry = (chooses || button && !is_of_item(&one.kin))
            && one.form.is_none()
            && !only_closes(label)
            && !takes_back(label)
            && !names_a_sending(label)
            && screen.above(one.screen.as_ref()).len() < DEEP;
        let beside = |s: &&Shown| {
            role_of(&s.label) == role
                && s.kin == one.kin
                && s.after == one.after
                && s.form.is_none()
        };
        // Side by side, without anything else between them.
        let at = screen.shown.iter().position(|s| s.shape == shape)?;
        let before = screen.shown[..at].iter().rev().take_while(beside);
        let beside = before.chain(screen.shown[at..].iter().take_while(beside));
        let plain = |s: &Shown| label_shape(without_count(&s.label));
        let beside: HashSet<String> = beside.map(plain).collect();
        (entry && beside.len() > 2).then_some(beside)
    }

    /// The name of the control `label` on the screen that the worker of the page `page` has
    /// ([`Self::on_screen`]). On two screens at one address the buttons `New` are two, so the
    /// second one gets a sign ([`SIGNS`]). `whole`: a press draws all of the page anew, so what
    /// stood there from the start is the same.
    pub(crate) fn name_on(&mut self, page: &str, label: &str, whole: bool) -> String {
        let plain = label.to_owned();
        let Some(screen) = self.screens.get_mut(page) else {
            return plain;
        };
        let Some(on) = screen.on.clone() else {
            return plain;
        };
        let shape = label_shape(label);
        let Some(first) = screen.shown.iter().find(|s| s.shape == shape) else {
            return plain;
        };
        let own = match &first.screen {
            Some(of) => screen.above(Some(&on)).contains(&of),
            None => whole,
        };
        if own {
            return plain;
        }
        let at = screen.named.iter().position(|named| *named == on);
        let at = at.unwrap_or_else(|| {
            screen.named.push(on);
            screen.named.len() - 1
        });
        match SIGNS.clone().nth(at) {
            Some(sign) => format!("{label} {sign}"),
            None => plain,
        }
    }

    /// The entry of a menu that brings up the screen with the control `label` of the page `page`,
    /// or `label` itself when it is one. `None` for what stands outside of such a screen.
    pub fn screen_of(&self, page: &str, label: &str) -> Option<String> {
        let shape = label_shape(label);
        let screen = self.screens.get(page)?;
        let place = screen.shown.iter().position(|s| s.shape == shape)?;
        let entry = screen.screen_at(&screen.entries(), place)?;
        Some(screen.shown[entry].label.clone())
    }

    /// The page `page` as it opens, and behind it each screen that a menu of it shows at the same
    /// address. Without the entries that no worker may press.
    pub fn screens_of(&self, page: &str) -> Vec<Look> {
        let Some(screen) = self.screens.get(page) else {
            return Vec::new();
        };
        let never =
            |label: &str| never_pressed(&judged(&screen.url, label, self.lifts_sends), false);
        let entries = screen.entries();
        let places = 0..screen.shown.len();
        let on: Vec<Option<Place>> = places
            .clone()
            .map(|at| screen.screen_at(&entries, at))
            .collect();
        let used = screen.shown.iter().filter(|s| s.used);
        let used: HashSet<&str> = used.map(|s| s.shape.as_str()).collect();
        // The forms, by the place of their first field.
        let forms = screen.fillable(|_, _| false);
        let forms: Vec<Place> = forms
            .iter()
            .filter(|form| !form.sent && !form.fields.iter().any(|s| names_a_password(&s.label)))
            .filter(|form| !screen.senders(form.form, &form.ways).is_empty())
            .filter_map(|form| {
                let first = form.fields.first()?;
                screen.shown.iter().position(|s| std::ptr::eq(s, *first))
            })
            .collect();
        let look = |entry: Option<Place>| {
            let here: Vec<&Shown> = places
                .clone()
                .filter(|at| on[*at] == entry)
                .map(|at| &screen.shown[at])
                .collect();
            let open = |s: &&&Shown| {
                s.is_pressable()
                    && s.form.is_none()
                    && !used.contains(s.shape.as_str())
                    && !s.for_good
                    && !never(&s.label)
                    && !self.repeats(page, &s.label)
            };
            let silent = |s: &&&Shown| {
                s.used
                    && (s.acts || matches!(role_of(&s.label), "button" | "clickable"))
                    && s.calls.is_empty()
                    && !s.called
                    && s.made == 0
                    && !s.declined
                    && !s.for_good
                    && !only_closes(&s.label)
                    && !takes_back(&s.label)
                    && !screen.uncovered(s)
            };
            let calls: BTreeSet<&String> = here.iter().flat_map(|s| &s.calls).collect();
            let forms = forms.iter().filter(|at| on[**at] == entry).count();
            let open: Vec<String> = here.iter().filter(open).map(|s| s.label.clone()).collect();
            let label = entry.map(|at| screen.shown[at].label.clone());
            Look {
                closed: entry.is_some_and(|at| !screen.shown[at].used),
                left: open.len() + forms,
                forms,
                open,
                used: here.iter().filter(|s| s.used).count(),
                silent: here
                    .iter()
                    .filter(silent)
                    .map(|s| s.label.clone())
                    .collect(),
                calls: calls.into_iter().cloned().collect(),
                labels: here.iter().map(|s| s.label.clone()).collect(),
                entry: label,
            }
        };
        // One that only shows more entries is no screen.
        let leads = |at: &Place| {
            let shape = &screen.shown[*at].shape;
            let mut behind = places
                .clone()
                .filter(|at| screen.shown[*at].opener() == *shape)
                .peekable();
            behind.peek().is_none() || !behind.all(|at| entries.contains(&at))
        };
        let mut all: Vec<Place> = entries.iter().copied().collect();
        all.sort_unstable();
        let all = all.into_iter().filter(leads);
        let all = all.filter(|at| !never(&screen.shown[*at].label));
        std::iter::once(None)
            .chain(all.map(Some))
            .map(look)
            .collect()
    }

    /// The press after which the control `label` of the page `page` showed. `None` for one the
    /// page opens with.
    pub fn opener(&self, page: &str, label: &str) -> Option<String> {
        let shape = label_shape(label);
        let mut shown = self.screens.get(page)?.shown.iter();
        shown.find(|shown| shown.shape == shape)?.after.clone()
    }

    /// The presses that bring up what the page `page` showed after a press of `label`, the
    /// first one first and `label` last.
    pub fn way(&self, page: &str, label: &str) -> Vec<String> {
        let mut way = vec![label.to_owned()];
        let Some(screen) = self.screens.get(page) else {
            return way;
        };
        while let Some(last) = way.last().filter(|_| way.len() < WAY) {
            let shape = label_shape(last);
            let shown = screen.shown.iter().find(|shown| shown.shape == shape);
            let Some(before) = shown.and_then(|shown| shown.after.clone()) else {
                break;
            };
            if way
                .iter()
                .any(|step| label_shape(step) == label_shape(&before))
            {
                break;
            }
            way.push(before);
        }
        way.reverse();
        way
    }

    /// The scan did `fate` with `lead`. When its agent failed, what the lead stood for on
    /// other pages too is open there again, and what the agent did says nothing about its
    /// form.
    pub fn lead_went(&mut self, lead: &Lead, fate: Fate) {
        let shapes: Vec<String> = lead.controls.iter().map(|it| label_shape(it)).collect();
        let is_form = lead.kind == LeadKind::Form;
        if fate == Fate::Failed {
            let said = |shape| match is_form {
                true => format!("form {} {shape}", lead.form),
                false => format!("control {shape}"),
            };
            // Once more, or a site that went down would be asked page by page.
            for key in shapes.iter().map(said) {
                if self.failed.insert(key.clone()) {
                    self.opened.remove(&key);
                }
            }
        }
        if !is_form {
            return;
        }
        let screen = page_key(&lead.url).and_then(|page| self.screens.get_mut(&page));
        let Some(screen) = screen else { return };
        for (at, form) in screen.forms.iter_mut().enumerate() {
            let has = |s: &Shown| s.form == Some(at) && shapes.contains(&s.shape);
            if form.given == Given::No || form.says != lead.form || !screen.shown.iter().any(has) {
                continue;
            }
            form.given = match fate {
                Fate::HandedOut => Given::Out,
                Fate::HeldBack => Given::Held,
                Fate::Failed => Given::Failed,
            };
        }
    }

    /// Give back a claim that came to nothing (the element was gone), so another
    /// worker may press it. Only the worker holding a claim without a result can.
    pub fn release_action(&mut self, page: &str, label: &str, worker: Worker) {
        let key = action_key(page, label);
        let held = self
            .actions
            .get(&key)
            .is_some_and(|action| action.worker == worker && action.outcome.is_none());
        if !held {
            return;
        }
        self.actions.remove(&key);
        if let Some(count) = self.per_page.get_mut(page) {
            *count = count.saturating_sub(1);
        }
    }

    /// Record how `worker`'s press of `label` ended and the endpoints it set off,
    /// at most [`ENDPOINTS_PER_ACTION`] of them, each once. Only the worker holding
    /// the claim can.
    pub fn record_action(
        &mut self,
        page: &str,
        label: &str,
        worker: Worker,
        outcome: Outcome,
        endpoints: &[String],
    ) {
        let Some(action) = self.actions.get_mut(&action_key(page, label)) else {
            return;
        };
        if action.worker != worker {
            return;
        }
        action.outcome = Some(outcome);
        action.endpoints.clear();
        for endpoint in endpoints {
            if action.endpoints.len() >= ENDPOINTS_PER_ACTION {
                break;
            }
            if !action.endpoints.contains(endpoint) {
                action.endpoints.push(endpoint.clone());
            }
        }
        self.worked.insert(page.to_owned());
        if outcome == Outcome::Pressed && !action.endpoints.is_empty() {
            self.pressed_on
                .entry(label_key(label).into_owned())
                .or_insert_with(|| page.to_owned());
        }
    }

    /// What other workers did with `label`, as a note for the snapshot line `worker`
    /// sees it on: a press on this page by another worker (done or still going), or
    /// else a press of the same label on another page. `None` when there is nothing
    /// to tell.
    pub fn mark(&self, page: &str, label: &str, worker: Worker, now: Instant) -> Option<String> {
        if let Some(action) = self.actions.get(&action_key(page, label)) {
            if action.worker == worker {
                return None;
            }
            return match action.outcome {
                Some(outcome) => Some(format!(
                    "(worker {} pressed: {})",
                    action.worker,
                    result_of(outcome, &action.endpoints)
                )),
                None if now.saturating_duration_since(action.at) < CLAIM_TIMEOUT => {
                    Some(format!("(worker {} pressing)", action.worker))
                }
                None => None,
            };
        }
        let other = self.pressed_on.get(label_key(label).as_ref())?;
        let action = self.actions.get(&action_key(other, label))?;
        Some(format!(
            "(pressed on {}: {})",
            path_of(other),
            result_of(Outcome::Pressed, &action.endpoints)
        ))
    }
}

/// How well the control `shown` of a snapshot fits the `label` a lead names: it is the same,
/// or its numbers or its count differ. `None` for another control.
pub(crate) fn fits(shown: &str, label: &str) -> Option<bool> {
    (label_shape(shown) == label_shape(label)).then(|| shown_part(shown) == shown_part(label))
}

/// Whether two labels are the same but for what the item of their page is called:
/// `button "Buy EUR"` and `button "Buy JPY"`. One more word than the role is the same.
pub fn same_but_item(a: &str, b: &str) -> bool {
    let (a, b) = (label_shape(a), label_shape(b));
    let words = |label: &str| -> Vec<String> {
        let words = label.split([' ', '"']).filter(|word| !word.is_empty());
        words.map(str::to_owned).collect()
    };
    let (one, other) = (words(&a), words(&b));
    let start = one.iter().zip(&other).take_while(|(a, b)| a == b).count();
    let rest = one[start..].iter().rev().zip(other[start..].iter().rev());
    let end = rest.take_while(|(a, b)| a == b).count();
    let longer = start + end < one.len() && start + end < other.len();
    a == b || start > 0 && start + end > 1 && longer
}

/// The role of a control with the first word of its name, and with the last one. Those that
/// differ in the name of their item share one of them.
fn ends_of(shape: &str) -> [String; 2] {
    let role = role_of(shape);
    let name = shape.get(role.len()..).unwrap_or_default();
    let mut words = name.split([' ', '"']).filter(|word| !word.is_empty());
    let first = words.next().unwrap_or_default();
    let last = words.next_back().unwrap_or(first);
    [format!("{role} {first} *"), format!("{role} * {last}")]
}

/// What the control `label` has to do with the language of its site.
pub(crate) fn tongue_of(label: &str) -> Tongue {
    let role = role_of(label);
    let list = matches!(role, "combobox" | "listbox");
    let chooses = matches!(
        role,
        "button"
            | "clickable"
            | "link"
            | "menuitem"
            | "menuitemcheckbox"
            | "menuitemradio"
            | "option"
            | "radio"
            | "switch"
            | "tab"
    );
    let name = label.get(role.len()..).unwrap_or_default().trim();
    let name = name
        .strip_prefix('"')
        .and_then(|name| name.rsplit_once('"'));
    match name {
        Some((name, _)) if list || chooses => tongue_in(name, list),
        _ => Tongue::Nothing,
    }
}

/// The role a label starts with: `button` of `button "Save"`.
pub fn role_of(label: &str) -> &str {
    label.split(' ').next().unwrap_or(label)
}

/// A field a form is filled in with. A search box is no form: it is pressed.
pub(crate) fn is_field(label: &str) -> bool {
    matches!(
        role_of(label),
        "textbox" | "spinbutton" | "Date" | "DateTime" | "InputTime"
    )
}

/// Whether a press of the control can send the form around it. A control that sets a value
/// cannot, and a link mostly leads away: a form sent by one goes out once more.
fn can_send(label: &str) -> bool {
    !is_field(label)
        && !matches!(
            role_of(label),
            "checkbox"
                | "combobox"
                | "link"
                | "listbox"
                | "menuitemcheckbox"
                | "menuitemradio"
                | "option"
                | "radio"
                | "scroller"
                | "slider"
                | "switch"
        )
}

/// Whether the button `label` closes or empties a form, by its name alone: `button "Close"`.
fn only_closes(label: &str) -> bool {
    const CLOSES: [&str; 14] = [
        "back",
        "cancel",
        "clear",
        "close",
        "dismiss",
        "reset",
        "x",
        "\u{d7}",
        "\u{2715}",
        // Close, cancel, clear, reset and back in Korean.
        "\u{b2eb}\u{ae30}",
        "\u{cde8}\u{c18c}",
        "\u{c9c0}\u{c6b0}\u{ae30}",
        "\u{cd08}\u{ae30}\u{d654}",
        "\u{b4a4}\u{b85c}",
    ];
    const WHAT: [&str; 11] = [
        "the",
        "this",
        "window",
        "dialog",
        "modal",
        "popup",
        "form",
        "menu",
        // Window, popup and this in Korean.
        "\u{cc3d}",
        "\u{d31d}\u{c5c5}",
        "\u{c774}",
    ];
    let label = label_shape(without_count(label));
    let name = label.split_once(' ').map_or("", |(_, name)| name);
    let name = name.trim_matches(['"', ' ']).to_lowercase();
    let mut words = name
        .split(' ')
        .filter(|word| !WHAT.contains(word))
        .peekable();
    words.peek().is_some() && words.all(|word| CLOSES.contains(&word))
}

/// Whether a second look presses the control. A link's address is in the scan's queue.
fn is_pressable(label: &str) -> bool {
    !is_field(label) && !matches!(role_of(label), "link" | "option" | "scroller")
}

/// Whether the control `label` is a cross.
pub fn is_cross(label: &str) -> bool {
    let name = name_of(label);
    matches!(name.as_str(), "x" | "\u{d7}" | "\u{2715}" | "\u{2716}")
}

/// `label` without what tells it from others of the same name: `#2` in a list, `'` outside of one
/// and the sign of its screen ([`SIGNS`]).
pub fn without_count(label: &str) -> &str {
    let label = uncounted(label);
    label
        .trim_end_matches(|c: char| SIGNS.contains(&c))
        .trim_end()
}

/// `label` without its number among those of the same name on the same screen.
pub fn uncounted(label: &str) -> &str {
    let label = label.trim_end_matches('\'').trim_end();
    match label.rsplit_once(" #") {
        Some((label, count)) if count.bytes().all(|b| b.is_ascii_digit()) => label,
        _ => label,
    }
}

/// `label` for somebody who reads it: `button "Edit" #2` for the second one of its name.
pub fn numbered(label: &str) -> Cow<'_, str> {
    let (signed, plain) = (uncounted(label), without_count(label));
    if plain.len() < signed.len() {
        let plain = format!("{plain}{}", &label[signed.len()..]);
        return numbered(&plain).into_owned().into();
    }
    let bare = label.trim_end_matches('\'');
    match label.len() - bare.len() {
        0 => label.into(),
        more => format!("{} #{}", bare.trim_end(), more + 1).into(),
    }
}

/// The name in `label` in small letters: `clear all` of `button "Clear all" #2`.
fn name_of(label: &str) -> String {
    let label = without_count(label);
    let name = label.split_once(' ').map_or("", |(_, name)| name);
    let name = name.split("\" #").next().unwrap_or(name);
    name.trim_matches('"').to_lowercase()
}

/// Whether the control `label` takes something back by its name: it deletes, empties a basket or
/// takes a choice out of it. Not `Undo`, which is gone after a moment.
pub fn takes_back(label: &str) -> bool {
    const NAMES: [&str; 12] = [
        "-", "\u{2212}", "clear", "decrease", "deselect", "discard", "empty", "less", "minus",
        "reset", "unselect", "withdraw",
    ];
    // Clear, empty, reset and take out in Korean.
    const KOREAN: [&str; 4] = [
        "\u{c9c0}\u{c6b0}\u{ae30}",
        "\u{be44}\u{c6b0}\u{ae30}",
        "\u{cd08}\u{ae30}\u{d654}",
        "\u{be7c}\u{ae30}",
    ];
    let name = name_of(label);
    let first = name.split(' ').next().unwrap_or_default();
    takes_away(label)
        || NAMES.contains(&first)
        || name.starts_with("take out")
        || KOREAN.iter().any(|word| name.contains(word))
}

/// Whether the control `label` deletes something by its name.
pub fn takes_away(label: &str) -> bool {
    // Delete, remove and leave in Korean.
    const NAMES: [&str; 5] = [
        "delete",
        "remove",
        "\u{c0ad}\u{c81c}",
        "\u{c81c}\u{ac70}",
        "\u{d0c8}\u{d1f4}",
    ];
    let label = label.to_lowercase();
    NAMES.iter().any(|name| label.contains(name))
}

/// Whether `kin` ([`Control::kin`]) is that of a control in the frame around all pages of a site:
/// its head, its foot, its navigation, or a notice over it.
fn in_frame(kin: &str) -> bool {
    const FRAME: [&str; 6] = [
        "alertdialog",
        "banner",
        "contentinfo",
        "dialog",
        "menubar",
        "navigation",
    ];
    kin.split('>').any(|part| FRAME.contains(&role_of(part)))
}

/// Whether `kin` ([`Control::kin`]) is that of a control in a row or an item of a list: it ends
/// with the place there.
pub(crate) fn is_of_item(kin: &str) -> bool {
    let place = kin.rsplit_once('#').map(|(_, place)| place);
    place.is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether `text` is a code that a site gives for something it made: `ABC-1234`, `QX20471`.
fn is_a_code(text: &str) -> bool {
    let plain = |c: char| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-';
    let digits = text.bytes().filter(u8::is_ascii_digit).count();
    (5..=24).contains(&text.len())
        && text.chars().all(plain)
        && text.starts_with(|c: char| c.is_ascii_uppercase())
        && digits > 1
}

/// Words of a number that counts, and of codes that no answer gives. Phone, amount, quantity and
/// post in Korean.
const COUNTS: [&str; 18] = [
    "amount",
    "area",
    "card",
    "count",
    "country",
    "mobile",
    "of",
    "phone",
    "postal",
    "price",
    "qty",
    "quantity",
    "total",
    "zip",
    "\u{c804}\u{d654}",
    "\u{ae08}\u{c561}",
    "\u{c218}\u{b7c9}",
    "\u{c6b0}\u{d3b8}",
];

/// The words of `text`, which can be the name of a field: `order` and `number` of `orderNumber`.
fn name_words(text: &str) -> HashSet<String> {
    let mut spaced = String::new();
    for c in text.chars() {
        if c.is_uppercase() {
            spaced.push(' ');
        }
        spaced.extend(c.to_lowercase());
    }
    let words = spaced.split(|c: char| !c.is_alphanumeric());
    let words = words.filter(|word| word.len() > 1);
    words.map(str::to_owned).collect()
}

/// Whether `text`, which an answer has as `name`, is the number of an order or the like in digits:
/// `{"orderNumber": 48213}` and `{"order_no": "20310501-0000123"}`, as Cafe24 writes it. Not
/// `{"orderDate": "2031-05-01"}`.
fn numbers(name: &str, text: &str) -> bool {
    const NAMES: [&str; 9] = [
        "booking",
        "no",
        "number",
        "order",
        "receipt",
        "reference",
        "reservation",
        "ticket",
        "tracking",
    ];
    let words = name_words(name);
    let named = |of: &[&str]| of.iter().any(|word| words.contains(*word));
    let digits = text.bytes().filter(u8::is_ascii_digit).count();
    let parts: Vec<usize> = text.split('-').map(str::len).collect();
    let plain = text.bytes().all(|b| b.is_ascii_digit() || b == b'-');
    plain
        && text.starts_with(|c: char| c.is_ascii_digit())
        && (4..=24).contains(&digits)
        && parts != [4, 2, 2]
        && named(&NAMES)
        && !named(&COUNTS)
        && !named(&["at", "date", "time"])
}

/// Whether `text`, which an answer has as `name`, is the number of a message that proves who
/// somebody is, as a practice site gives it back: `{"code": "482913"}`. Not `{"code": "2000"}`.
fn is_a_proof(name: &str, text: &str) -> bool {
    let name = name.to_lowercase();
    ["code", "otp", "pin"]
        .iter()
        .any(|word| name.ends_with(word))
        && (4..=8).contains(&text.len())
        && text.bytes().all(|b| b.is_ascii_digit())
        && !text.ends_with("00")
}

/// Whether `text` says what somebody has to do before something works.
fn says_what_is_missing(text: &str) -> bool {
    const WORDS: [&str; 17] = [
        "choose",
        "enter",
        "fill",
        "first",
        "invalid",
        "least",
        "left",
        "missing",
        "must",
        "need",
        "needs",
        "pick",
        "please",
        "remaining",
        "required",
        "select",
        "short",
    ];
    // First, choose, enter, needed, remains, at least and below in Korean.
    const KOREAN: [&str; 7] = [
        "\u{ba3c}\u{c800}",
        "\u{c120}\u{d0dd}",
        "\u{c785}\u{b825}",
        "\u{d544}\u{c694}",
        "\u{b0a8}",
        "\u{c774}\u{c0c1}",
        "\u{bbf8}\u{b9cc}",
    ];
    let text = text.to_lowercase();
    let mut words = text.split(|c: char| !c.is_alphanumeric());
    words.any(|word| WORDS.contains(&word)) || KOREAN.iter().any(|word| text.contains(word))
}

/// Whether the field `label` is for a text that somebody else reads: a form can say so with
/// nothing but its fields.
fn is_for_people(label: &str) -> bool {
    const NAMES: [&str; 13] = [
        "comment",
        "feedback",
        "inquiry",
        "message",
        "question",
        "reply",
        "review",
        // Message, inquiry, comment, reply, review and question in Korean.
        "\u{ba54}\u{c2dc}\u{c9c0}",
        "\u{bb38}\u{c758}",
        "\u{b313}\u{ae00}",
        "\u{b2f5}\u{ae00}",
        "\u{d6c4}\u{ae30}",
        "\u{c9c8}\u{bb38}",
    ];
    has_word(label, &NAMES)
}

/// Whether the button `label` says that it sends a form.
fn names_a_sending(label: &str) -> bool {
    const NAMES: [&str; 23] = [
        "add",
        "apply",
        "book",
        "confirm",
        "continue",
        "create",
        "next",
        "ok",
        "register",
        "request",
        "reserve",
        "save",
        "search",
        "submit",
        "update",
        // Save, register, add, confirm, next, apply, done and request in Korean.
        "\u{c800}\u{c7a5}",
        "\u{b4f1}\u{b85d}",
        "\u{cd94}\u{ac00}",
        "\u{d655}\u{c778}",
        "\u{b2e4}\u{c74c}",
        "\u{c801}\u{c6a9}",
        "\u{c644}\u{b8cc}",
        "\u{c2e0}\u{ccad}",
    ];
    has_word(label, &NAMES)
}

/// Whether what `label` says goes to a person: a message, a mail, an invitation. An agent
/// decides on those.
fn reaches_people(label: &str) -> bool {
    const NAMES: [&str; 19] = [
        "chat",
        "comment",
        "contact",
        "email",
        "invite",
        "mail",
        "message",
        "notify",
        "post",
        "publish",
        "reply",
        "send",
        "share",
        // Message, mail, inquiry, comment, reply and invitation in Korean.
        "\u{ba54}\u{c2dc}\u{c9c0}",
        "\u{ba54}\u{c77c}",
        "\u{bb38}\u{c758}",
        "\u{b313}\u{ae00}",
        "\u{b2f5}\u{ae00}",
        "\u{cd08}\u{b300}",
    ];
    has_word(label, &NAMES)
}

/// Whether one of the words of `label` is in `names`. A word in Korean has endings.
fn has_word(label: &str, names: &[&str]) -> bool {
    let label = label.to_lowercase();
    let mut words = label.split(|c: char| !c.is_alphanumeric());
    words.any(|word| {
        names
            .iter()
            .any(|name| word == *name || !name.is_ascii() && word.contains(name))
    })
}

fn names_a_password(label: &str) -> bool {
    let label = label.to_lowercase();
    ["password", "passcode", "\u{be44}\u{bc00}\u{bc88}\u{d638}"]
        .iter()
        .any(|word| label.contains(word))
}

/// `label` with each number in it as one `#` and without the count of a repeated label
/// (`button "Edit" #2`): the rows of a list that differ in no more are one control.
/// Read from the first [`SHOWN_CHARS`].
pub(crate) fn label_shape(label: &str) -> String {
    let label = shown_part(label);
    let mut out = String::with_capacity(label.len());
    for c in label.chars() {
        if !c.is_ascii_digit() {
            out.push(c);
        } else if !out.ends_with('#') {
            out.push('#');
        }
    }
    if out.ends_with(" #") {
        out.truncate(out.len() - 2);
    }
    out
}

/// What the tool says instead of acting on `label` when `claim` went to another
/// worker. `None` when the caller may go ahead.
pub fn refusal(claim: &ActionClaim, label: &str) -> Option<String> {
    match claim {
        ActionClaim::Won | ActionClaim::Untracked => None,
        ActionClaim::Pressing { by } => Some(format!(
            "Skipped: worker {by} is pressing {label} on this page. Pick another element."
        )),
        ActionClaim::Done {
            by,
            outcome,
            endpoints,
        } => Some(format!(
            "Skipped: worker {by} already pressed {label} on this page ({}). Pick another element.",
            result_of(*outcome, endpoints)
        )),
    }
}

/// How a press ended, in a few words: the endpoints it called, without their origin.
fn result_of(outcome: Outcome, endpoints: &[String]) -> String {
    match outcome {
        Outcome::Held => "held by the fence".to_owned(),
        Outcome::Failed => "failed".to_owned(),
        Outcome::Pressed if endpoints.is_empty() => "no API call".to_owned(),
        Outcome::Pressed => endpoints
            .iter()
            .map(|endpoint| match endpoint.split_once(' ') {
                Some((method, url)) => format!("{method} {}", path_of(url)),
                None => endpoint.clone(),
            })
            .collect::<Vec<_>>()
            .join("; "),
    }
}

/// `http://h:80/a?b#/c` without its scheme, host and port: `/a?b#/c`.
fn path_of(key: &str) -> &str {
    let rest = key.split_once("://").map_or(key, |(_, rest)| rest);
    rest.find('/').map_or("/", |at| &rest[at..])
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: &str = "http://127.0.0.1:8120/";

    fn home() -> String {
        page_key(HOME).unwrap()
    }

    fn endpoints(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("GET http://h/api/{i}")).collect()
    }

    #[test]
    fn labels_differ_in_the_item_of_their_page_only() {
        for (a, b, same) in [
            ("button \"Buy EUR\"", "button \"Buy Swiss franc\"", true),
            (
                "button \"Chart of EUR today\"",
                "button \"Chart of JPY today\"",
                true,
            ),
            ("button \"Save\"", "button \"Save\"", true),
            ("button \"Save 2\"", "button \"Save 11\"", true),
            ("button \"EUR\"", "button \"JPY\"", false),
            ("button \"Buy EUR\"", "link \"Buy JPY\"", false),
            ("button \"Buy\"", "button \"Buy EUR\"", false),
            ("button \"Add user\"", "button \"Remove user\"", true),
        ] {
            assert_eq!(same_but_item(a, b), same, "{a} {b}");
        }
    }

    #[test]
    fn page_key_drops_a_plain_anchor() {
        assert_eq!(page_key("http://127.0.0.1:8120/#archive"), page_key(HOME));
    }

    #[test]
    fn page_key_keeps_hash_routes_apart() {
        let routes = ["http://h/#/orders", "http://h/#!/cart", "http://h/"].map(page_key);
        assert_eq!(
            routes,
            [
                Some("http://h:80/#/orders".to_owned()),
                Some("http://h:80/#!/cart".to_owned()),
                Some("http://h:80/".to_owned()),
            ]
        );
    }

    #[test]
    fn page_key_folds_ids_in_a_hash_route() {
        assert_eq!(
            page_key("http://h/#/orders/12"),
            page_key("http://h/#/orders/13")
        );
    }

    #[test]
    fn page_key_folds_ids_and_query_values() {
        assert_eq!(
            page_key("https://shop.test/product/12?b=2&a=1"),
            Some("https://shop.test:443/product/:id?a&b".to_owned())
        );
        assert_eq!(
            page_key("https://shop.test/product/13?a=9&b=1&a=3"),
            page_key("https://shop.test/product/12?b=2&a=1")
        );
    }

    #[test]
    fn page_key_treats_an_empty_hash_route_as_no_route() {
        let home = page_key("http://h/");
        assert_eq!(
            ["http://h/#/", "http://h/#!/", "http://h/#!"].map(page_key),
            [home.clone(), home.clone(), home]
        );
    }

    #[test]
    fn page_key_drops_a_trailing_slash() {
        assert_eq!(
            [page_key("http://h/orders/"), page_key("http://h/#/orders/")],
            [page_key("http://h/orders"), page_key("http://h/#/orders")]
        );
    }

    #[test]
    fn page_key_keeps_only_query_names_in_a_hash_route() {
        assert_eq!(
            page_key("http://h/#/orders?status=open&b=1"),
            Some("http://h:80/#/orders?b&status".to_owned())
        );
    }

    #[test]
    fn page_key_writes_the_default_port() {
        assert_eq!(page_key("http://h/"), page_key("http://h:80/"));
    }

    #[test]
    fn page_key_is_none_for_anything_but_http() {
        assert_eq!(
            ["about:blank", "file:///etc/hosts", "not a url"].map(page_key),
            [None, None, None]
        );
    }

    #[test]
    fn action_key_cuts_a_long_label_on_a_character_boundary() {
        let label = format!("button \"{}\"", "가".repeat(40));
        let key = action_key("p", &label);
        let (kept, _) = key.strip_prefix("p ").unwrap().rsplit_once('~').unwrap();
        assert!(
            kept.len() <= LABEL_BYTES && label.starts_with(kept),
            "{kept}"
        );
    }

    #[test]
    fn action_key_keeps_long_labels_that_differ_after_the_cut_apart() {
        let row = |end: &str| format!("link \"{}{end}\"", "x".repeat(LABEL_BYTES));
        assert_ne!(action_key("p", &row("1")), action_key("p", &row("2")));
    }

    #[test]
    fn endpoint_key_matches_the_api_map_key() {
        assert_eq!(
            endpoint_key("get", "http://127.0.0.1:8120/api/users/42?x=1"),
            Some("GET http://127.0.0.1:8120/api/users/:id".to_owned())
        );
    }

    #[test]
    fn a_waiting_page_goes_to_the_first_worker_that_claims_it() {
        let mut ledger = ExploreLedger::new();
        ledger.add_page(&home());
        assert_eq!(
            [ledger.claim_page(&home(), 1), ledger.claim_page(&home(), 2)],
            [PageClaim::Won, PageClaim::Taken(PageState::Exploring(1))]
        );
    }

    #[test]
    fn a_worker_may_return_to_its_own_page_after_finishing_it() {
        let mut ledger = ExploreLedger::new();
        ledger.claim_page(&home(), 1);
        ledger.finish_page(&home(), 1);
        assert_eq!(
            (ledger.claim_page(&home(), 1), ledger.page(&home())),
            (PageClaim::Won, Some(PageState::Done(1)))
        );
    }

    #[test]
    fn a_finished_page_is_taken_for_other_workers() {
        let mut ledger = ExploreLedger::new();
        ledger.claim_page(&home(), 1);
        ledger.finish_page(&home(), 1);
        assert_eq!(
            ledger.claim_page(&home(), 2),
            PageClaim::Taken(PageState::Done(1))
        );
    }

    #[test]
    fn the_ledger_refuses_pages_past_its_cap() {
        let mut ledger = ExploreLedger::new();
        for page in 0..PAGE_CAP + 100 {
            ledger.add_page(&format!("http://h:80/p{page}"));
        }
        assert_eq!(
            (ledger.pages(), ledger.claim_page("http://h:80/late", 1)),
            (PAGE_CAP, PageClaim::Full)
        );
    }

    #[test]
    fn adding_a_known_page_changes_nothing() {
        let mut ledger = ExploreLedger::new();
        ledger.claim_page(&home(), 1);
        assert_eq!(
            (ledger.add_page(&home()), ledger.page(&home())),
            (false, Some(PageState::Exploring(1)))
        );
    }

    #[test]
    fn a_second_claim_of_an_action_names_the_worker_pressing_it() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        let first = ledger.claim_action(&home(), "button \"Archive\"", 1, now);
        let second = ledger.claim_action(&home(), "button \"Archive\"", 2, now);
        assert_eq!(
            (first, second),
            (ActionClaim::Won, ActionClaim::Pressing { by: 1 })
        );
    }

    #[test]
    fn a_finished_action_hands_its_endpoints_to_the_next_worker() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        ledger.claim_action(&home(), "button \"Lookup\"", 1, now);
        ledger.record_action(
            &home(),
            "button \"Lookup\"",
            1,
            Outcome::Pressed,
            &endpoints(1),
        );
        assert_eq!(
            ledger.claim_action(&home(), "button \"Lookup\"", 2, now),
            ActionClaim::Done {
                by: 1,
                outcome: Outcome::Pressed,
                endpoints: endpoints(1),
            }
        );
    }

    #[test]
    fn a_page_another_worker_pressed_on_is_done_when_its_holder_ends() {
        let mut ledger = ExploreLedger::new();
        let page = "http://h:80/a";
        ledger.claim_page(page, 1);
        ledger.claim_action(page, "button \"Go\"", 2, Instant::now());
        ledger.record_action(page, "button \"Go\"", 2, Outcome::Pressed, &[]);
        assert_eq!(
            (ledger.release_pages(1), ledger.page(page)),
            (Vec::<String>::new(), Some(PageState::Done(1)))
        );
    }

    #[test]
    fn an_ended_worker_gives_back_pages_it_only_passed_through() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        let (passed, worked) = ("http://h:80/a".to_owned(), "http://h:80/b".to_owned());
        for page in [&home(), &passed, &worked] {
            ledger.claim_page(page, 1);
        }
        ledger.finish_page(&home(), 1);
        ledger.claim_page("http://h:80/c", 2);
        ledger.claim_action(&worked, "button \"Go\"", 1, now);
        ledger.record_action(&worked, "button \"Go\"", 1, Outcome::Pressed, &[]);
        let waiting = ledger.release_pages(1);
        assert_eq!(
            (
                waiting,
                [home().as_str(), &passed, &worked, "http://h:80/c"].map(|page| ledger.page(page))
            ),
            (
                vec![passed.clone()],
                [
                    Some(PageState::Done(1)),
                    Some(PageState::Waiting),
                    Some(PageState::Done(1)),
                    Some(PageState::Exploring(2)),
                ]
            )
        );
    }

    #[test]
    fn the_same_label_on_another_page_is_another_action() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        ledger.claim_action(&home(), "link \"Orders\"", 1, now);
        assert_eq!(
            ledger.claim_action("http://127.0.0.1:8120/cart", "link \"Orders\"", 2, now),
            ActionClaim::Won
        );
    }

    #[test]
    fn a_claim_without_a_result_goes_to_the_next_worker_after_the_timeout() {
        let mut ledger = ExploreLedger::new();
        let then = Instant::now();
        ledger.claim_action(&home(), "button \"Archive\"", 1, then);
        let later = then + CLAIM_TIMEOUT;
        assert_eq!(
            (
                ledger.claim_action(&home(), "button \"Archive\"", 2, later),
                ledger.claim_action(&home(), "button \"Archive\"", 1, later),
            ),
            (ActionClaim::Won, ActionClaim::Pressing { by: 2 })
        );
    }

    #[test]
    fn a_released_action_can_be_claimed_by_another_worker() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        ledger.claim_action(&home(), "button \"Archive\"", 1, now);
        ledger.release_action(&home(), "button \"Archive\"", 1);
        assert_eq!(
            ledger.claim_action(&home(), "button \"Archive\"", 2, now),
            ActionClaim::Won
        );
    }

    #[test]
    fn only_the_claiming_worker_can_release_or_record() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        ledger.claim_action(&home(), "button \"Archive\"", 1, now);
        ledger.release_action(&home(), "button \"Archive\"", 2);
        ledger.record_action(&home(), "button \"Archive\"", 2, Outcome::Failed, &[]);
        assert_eq!(
            ledger.claim_action(&home(), "button \"Archive\"", 3, now),
            ActionClaim::Pressing { by: 1 }
        );
    }

    #[test]
    fn actions_past_the_page_cap_are_untracked() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        for n in 0..ACTIONS_PER_PAGE {
            ledger.claim_action(&home(), &format!("button \"b{n}\""), 1, now);
        }
        assert_eq!(
            ledger.claim_action(&home(), "button \"one more\"", 1, now),
            ActionClaim::Untracked
        );
    }

    #[test]
    fn mark_names_the_worker_still_pressing() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        ledger.claim_action(&home(), "button \"Lookup\"", 1, now);
        assert_eq!(
            ledger.mark(&home(), "button \"Lookup\"", 2, now),
            Some("(worker 1 pressing)".to_owned())
        );
    }

    #[test]
    fn mark_lists_what_a_press_called_without_the_origin() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        let called = [
            "GET http://127.0.0.1:8120/api/lookup".to_owned(),
            "POST http://127.0.0.1:8120/api/basket/lines".to_owned(),
        ];
        ledger.claim_action(&home(), "button \"Lookup\"", 1, now);
        ledger.record_action(&home(), "button \"Lookup\"", 1, Outcome::Pressed, &called);
        assert_eq!(
            ledger.mark(&home(), "button \"Lookup\"", 2, now),
            Some("(worker 1 pressed: GET /api/lookup; POST /api/basket/lines)".to_owned())
        );
    }

    #[test]
    fn mark_says_when_a_press_called_nothing_or_was_held() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        for (label, outcome) in [
            ("button \"A\"", Outcome::Pressed),
            ("button \"B\"", Outcome::Held),
        ] {
            ledger.claim_action(&home(), label, 1, now);
            ledger.record_action(&home(), label, 1, outcome, &[]);
        }
        assert_eq!(
            [
                ledger.mark(&home(), "button \"A\"", 2, now),
                ledger.mark(&home(), "button \"B\"", 2, now),
            ],
            [
                Some("(worker 1 pressed: no API call)".to_owned()),
                Some("(worker 1 pressed: held by the fence)".to_owned()),
            ]
        );
    }

    #[test]
    fn mark_is_none_for_the_worker_own_press_and_an_unknown_label() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        ledger.claim_action(&home(), "button \"Lookup\"", 1, now);
        assert_eq!(
            [
                ledger.mark(&home(), "button \"Lookup\"", 1, now),
                ledger.mark(&home(), "button \"Other\"", 2, now),
            ],
            [None, None]
        );
    }

    #[test]
    fn mark_tells_of_the_same_label_pressed_on_another_page() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        ledger.claim_action(&home(), "link \"Orders\"", 1, now);
        ledger.record_action(
            &home(),
            "link \"Orders\"",
            1,
            Outcome::Pressed,
            &endpoints(1),
        );
        assert_eq!(
            ledger.mark("http://127.0.0.1:8120/cart", "link \"Orders\"", 2, now),
            Some("(pressed on /: GET /api/0)".to_owned())
        );
    }

    #[test]
    fn refusal_tells_the_worker_who_pressed_and_what_it_called() {
        let done = ActionClaim::Done {
            by: 1,
            outcome: Outcome::Pressed,
            endpoints: endpoints(1),
        };
        assert_eq!(
            [
                refusal(&done, "button \"Lookup\""),
                refusal(&ActionClaim::Pressing { by: 3 }, "button \"Lookup\""),
                refusal(&ActionClaim::Won, "button \"Lookup\""),
                refusal(&ActionClaim::Untracked, "button \"Lookup\""),
            ],
            [
                Some("Skipped: worker 1 already pressed button \"Lookup\" on this page (GET /api/0). Pick another element.".to_owned()),
                Some("Skipped: worker 3 is pressing button \"Lookup\" on this page. Pick another element.".to_owned()),
                None,
                None,
            ]
        );
    }

    #[test]
    fn actions_on_pages_past_the_page_cap_are_untracked() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        for n in 0..PAGE_CAP {
            ledger.claim_action(&format!("http://h:80/p{n}"), "button \"Go\"", 1, now);
        }
        assert_eq!(
            ledger.claim_action("http://h:80/one-more", "button \"Go\"", 1, now),
            ActionClaim::Untracked
        );
    }

    #[test]
    fn recorded_endpoints_are_kept_once_and_capped() {
        let mut ledger = ExploreLedger::new();
        let now = Instant::now();
        let mut seen = endpoints(ENDPOINTS_PER_ACTION + 4);
        seen.insert(1, seen[0].clone());
        ledger.claim_action(&home(), "button \"All\"", 1, now);
        ledger.record_action(&home(), "button \"All\"", 1, Outcome::Pressed, &seen);
        let ActionClaim::Done {
            endpoints: kept, ..
        } = ledger.claim_action(&home(), "button \"All\"", 2, now)
        else {
            panic!("the action has a result");
        };
        assert_eq!(kept, endpoints(ENDPOINTS_PER_ACTION));
    }
}
