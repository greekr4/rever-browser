//! The calls of the site that a Red Team scan looks at, and who looked at them.
//!
//! A session for each page read the calls of the whole site and worked through all of them,
//! so the first four did the work and the others did it again. Here the pages are only
//! opened, without a model. What they call, and what a form or a script names besides, goes
//! to the sessions in parts: each call to one session, neighbours together, and a call that
//! turns up later to the next one.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use regex::Regex;
use rever_analysis::endpoint_template::fold_items;
use rever_analysis::operation::operation_of;
use rever_analysis::source_scan::UNKNOWN_METHOD;
use rever_analysis::unread::is_key;
use rever_core::traffic::{SCAN_ENTRIES, StoredRequest, only_missing};
use rever_scan_report::EndpointRow;
use rever_scope::scope::port_key;
use rever_tools_api::sent::SEEN_IN_PAGE;
use rever_tools_redteam::weakness::{is_just, is_one_of, is_screen, means, takes_many};
use rever_ui_apimap::api_map_panel::{ApiEndpoint, host_of};
use rever_ui_kit::i18n::Lang;
use serde_json::{Value, json};

use super::checks::query_pairs;
use super::endpoints::{
    CapturedRequest, api_endpoints, captures_of, connected_hosts, folded_path, is_attack,
    is_signed_in, page_key, parse_links, path_of,
};
use super::named::{Named, NamedBy, Site, is_root, sample};
use super::prompts::{END_PROMPT, TOOLS};
use super::proofs::Task;
use super::start_page::is_refused;
use super::{
    FRONTIER_LINKS, Job, LINKS_READ, LineKind, Phase, ScanAction, ScanPurpose, ScanRun, TabStatus,
    Turn, worker_name,
};

mod let_in;
pub(super) use let_in::{Foreign, LetIn};

/// Reads what the site names besides the calls of its pages. It takes a second for a large
/// script, so it runs on a thread of its own.
pub(super) type ReadSite = Arc<dyn Fn() -> Site + Send + Sync>;

/// Reads the requests that the sessions of the scan sent by themselves, the newest first.
type ReadSent = Arc<dyn Fn() -> Vec<Arc<StoredRequest>> + Send + Sync>;

/// Reads what the site answered a captured request, by its id.
type ReadAnswer = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Calls that are taken over from what the sessions sent, at most.
const SENT: usize = 24;
/// Unknown addresses that a site refuses before it seems to refuse all of them.
const GUESSED: usize = 3;

/// A call: its method and its address with the ids folded.
type Key = (String, String);

/// How long an opened page has to call what it calls.
pub(super) const LOADS: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 4 });
/// How long the first sessions wait for the first pages at most, and for what the site names.
const FIRST_PAGES: Duration = Duration::from_secs(15);
const READING: Duration = Duration::from_secs(6);
/// Sessions for calls that wait for a tab, and since when.
struct NoTab {
    since: Instant,
    sessions: usize,
}

/// How long the sessions for calls wait for a tab at most while pages are read. After that two
/// of them work in one.
const TAB_WAIT: Duration = Duration::from_secs(20);
/// How often the calls are looked through while sessions run.
const AGAIN: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 2 });
/// Calls one session gets at least, when there are as many, and at most.
const LEAST: usize = 3;
const MOST: usize = 6;
/// Calls one session gets at least that begins after the first ones, when there are as many.
const LATER: usize = 5;
/// Calls that start no session of their own: the parts of the others get them, or one of the
/// two late sessions does ([`LATE`]).
const FEW: usize = 4;
/// Sessions that begin for calls that were left over, at most.
const LATE: usize = 2;
/// Sessions one scan has for the calls of its site.
const SESSIONS: usize = 16;
/// Calls of other sessions a session is told the names of.
const OTHERS: usize = 60;
/// Pages of one area (`/guide/…`) that are opened before those of the others.
const OF_AREA: usize = 4;
/// Forms with other fields that go to one address and are listed.
const FORMS: usize = 4;
/// Letters of an address in a prompt.
const ADDRESS: usize = 160;

/// What is left of calls and goes to another session, in one scan. The report names the rest.
const TASKS: usize = 12;
/// How long a last session may take to its first find when it has such tasks: each has several
/// steps.
const TASK_BEGINS: Duration = Duration::from_secs(240);
/// What stands in the key of a task in front of its text.
const TASK: &str = " [~";
/// What a call that takes something back has to be tried for, by the name that a session uses.
/// `has_many` of Rails leaves everything that belongs to a thing when nobody writes
/// `dependent:`, so what an approval or a payment made of it stays when the thing is gone.
pub(super) const DEPENDENT: &str = "dependent";
/// The same for a call that makes a copy: the gem amoeba of Rails copies all that belongs to a
/// thing, the rows that say who may see it too, whatever the page of the copy says.
pub(super) const COPIED: &str = "copy";
/// And for one that takes a file: django-import-export writes the `id` of each row into the
/// file of an export and changes the row with that `id` when the file comes back. Columns that
/// a session makes up never show that.
pub(super) const IMPORTED: &str = "import";
/// Tasks of a scan that are given away while a session can still name a better one, and how
/// many of them are worth a session then.
const EARLY: usize = TASKS / 2;
const AT_LEAST: usize = 3;
/// The [`ScanRun::worth`] of what is only read.
const READS: usize = 3;

/// How long a call that saves a finding may take before its session is told to end all the same.
const SAVES: Duration = Duration::from_secs(20);
/// How long a last session with left calls may go on behind its last find, and how long before
/// its first one.
const QUIET: Duration = Duration::from_secs(90);
const BEGINS: Duration = Duration::from_secs(150);

#[derive(Default)]
pub(super) struct Book {
    /// `None` gives each page a session of its own.
    read: Option<ReadSite>,
    site: Site,
    /// The thread that reads, and since when.
    reading: Option<(Instant, Arc<Mutex<Option<Site>>>)>,
    /// Pages that were open when it last read.
    read_after: Option<usize>,
    /// Pages that were open long enough.
    pub(super) looked: usize,
    since: Option<Instant>,
    checked: Option<Instant>,
    /// The calls that a session has, or had.
    taken: HashSet<Key>,
    pub(super) sessions: usize,
    /// Calls without a session when it was last looked.
    open: usize,
    /// The sessions that wait for a tab. Nobody waits when it is `None`: each round of
    /// [`ScanRun::hand_out_calls`] that needs one says so again.
    no_tab: Option<NoTab>,
    /// The calls of a larger round whose session waits for a tab. They were not left over.
    tabless: HashSet<Key>,
    /// How often the tab of a page did not open.
    pub(super) unopened: HashMap<String, u8>,
    /// The tabs that sessions work in, and since when (epoch milliseconds). What such a tab
    /// calls after that a session sent to try something.
    worked: HashMap<usize, u64>,
    /// The requests that the sessions sent from their tabs.
    own: HashSet<String>,
    /// Requests of the search for paths and the like, which are no calls of a page.
    aside: HashSet<String>,
    /// Pages that wait until the other areas of the site were opened, and those that stay
    /// closed when a scan has all the pages it may open.
    later: Vec<String>,
    /// The hosts that are in the scope of the scan for its pages.
    hosts: HashSet<String>,
    /// The session that makes a second user was queued.
    second_user: bool,
    /// Calls that a session heard of and could not try.
    heard: Vec<Call>,
    /// Calls whose session ended and did not say what it tried of them. No other session gets
    /// them: what Claude refused is written down and not tried again.
    unfinished: Vec<String>,
    /// Calls that were found when the scan had no session left for them.
    untried: Vec<String>,
    /// Calls that a session had no time for. Each goes to one more.
    again: HashSet<Key>,
    /// How many tasks went to a session.
    tasks: usize,
    /// How many sessions left something open at a call, by the whole call.
    named: HashMap<Key, usize>,
    /// How often a session began for calls that were left over.
    late: usize,
    /// What the sessions said the site refused, by the call: the words of `held`.
    held: HashMap<Key, Vec<String>>,
    /// The parameters and fields that they tried other values in, by the call.
    tried: HashMap<Key, Vec<String>>,
    /// What they found weak, by the call.
    weak: HashMap<Key, Vec<String>>,
    /// The sessions that were told to end.
    told: HashSet<u32>,
    /// What the sessions sent. A script can hold every call of a site whether a page makes it or
    /// not: `createApi` of RTK Query and the clients that openapi-generator writes do.
    sent: Option<ReadSent>,
    answers: Option<ReadAnswer>,
    /// How many sessions of calls ended, and how many had when [`Book::sent`] was last read.
    ends: usize,
    sent_at: usize,
    /// How many findings each session has, and since when.
    finds: HashMap<u32, (u32, Instant)>,
    /// The parameters that the session of a call was told of, by the call.
    told_fields: HashMap<Key, Vec<String>>,
    /// The calls of the site once all its pages were open. What is captured after that a
    /// session made itself, and it looks at what it finds.
    all: Option<HashSet<Key>>,
}

/// The requests that the sessions of all scans of this app sent from their tabs, by their ids and
/// the oldest first: a scan finds those of the one before it in the capture.
#[derive(Default)]
pub(crate) struct SessionCalls(Mutex<VecDeque<String>>);

impl SessionCalls {
    fn note(&self, id: &str) {
        let mut kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        // The capture holds no more requests.
        if kept.len() == SCAN_ENTRIES {
            kept.pop_front();
        }
        kept.push_back(id.to_owned());
    }
}

/// The key of a call with the items of `site`, which can be known later than the call.
fn refold((method, place): Key, site: &Site) -> Key {
    // The place of a call goes on with its operation, its screen or its parameters.
    let (address, more) = match place.find(' ') {
        Some(at) => place.split_at(at),
        None => (&*place, ""),
    };
    let Some(at) = address.find('/') else {
        return (method, place);
    };
    let (host, path) = address.split_at(at);
    match site.items.fold(&method, path) {
        Some(path) => {
            let place = format!("{host}{}{more}", fold_items(&path));
            (method, place)
        }
        None => (method, place),
    }
}

/// What the sessions say that the site refused where a check of the machine found a sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Held {
    No,
    /// Something like it at the same call: another parameter, or a word that says less.
    Near,
    /// This very check.
    Here,
}

impl Book {
    /// Keeps `whats` that a session left open at `call` for the next one. What another session
    /// left there and nobody has yet is the same task.
    fn leave(&mut self, call: &Call, mut whats: Vec<String>) {
        let whole = call.whole();
        let waits = |known: &Call| {
            known.is_task() && known.whole() == whole && !self.taken.contains(&known.key)
        };
        if let Some(at) = self.heard.iter().position(waits) {
            let known = self.heard.remove(at).whats();
            let news: Vec<String> = whats.into_iter().filter(|it| !known.contains(it)).collect();
            whats = [known, news].concat();
        }
        let held = self.held.get(&whole).cloned().unwrap_or_default();
        self.heard.push(call.task(&whats, &held));
    }

    /// Takes in what was read of the site. A call that a session has under the name of one item
    /// is the call of all of them once they are known: it goes to no other session.
    fn learn(&mut self, site: Site) {
        let known = |key: Key| refold(key, &site);
        let sets = [&mut self.taken, &mut self.again].into_iter();
        for keys in sets.chain(self.all.as_mut()) {
            *keys = keys.drain().map(known).collect();
        }
        for words in [
            &mut self.held,
            &mut self.tried,
            &mut self.weak,
            &mut self.told_fields,
        ] {
            for (key, more) in std::mem::take(words) {
                words.entry(known(key)).or_default().extend(more);
            }
        }
        for call in &mut self.heard {
            call.key = known(std::mem::take(&mut call.key));
        }
        for (key, times) in std::mem::take(&mut self.named) {
            *self.named.entry(known(key)).or_default() += times;
        }
        self.site = site;
    }
}

/// A call as a prompt names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Call {
    key: Key,
    pub(super) line: String,
    /// What its request sent and got ([`Site::samples`]).
    pub(super) sample: String,
    /// The parameters that no page sends and the server listens to.
    fields: Vec<String>,
}

impl Call {
    fn name(&self) -> String {
        let path = self.key.1.split_once('/').map_or("", |(_, path)| path);
        // The text of a task is whole: it is what is left to do.
        let (path, task) = match path.find(TASK) {
            Some(at) => path.split_at(at),
            None => (path, ""),
        };
        let name = one_line(&format!("{} /{path}", self.key.0)).replace(" ?", "?");
        format!("{name}{}", task.replacen(TASK, " [", 1))
    }

    /// Whether it is what a session named and had no time for ([`Self::task`]).
    fn is_task(&self) -> bool {
        self.key.1.contains(TASK)
    }

    /// The key of the whole call, for what is left of one.
    fn whole(&self) -> Key {
        let whole = self.key.1.split(" [").next().unwrap_or_default();
        (self.key.0.clone(), whole.to_owned())
    }

    /// What a task is about ([`Self::task`]).
    fn whats(&self) -> Vec<String> {
        let what = self.key.1.split_once(TASK).map_or("", |(_, what)| what);
        let what = what.strip_suffix(']').unwrap_or(what);
        let whats = what.split("; ").filter(|what| !what.is_empty());
        whats.map(str::to_owned).collect()
    }

    /// `whats` that a session left open at this call, as a call of its own. What the site held
    /// against already (`held`) is not tried again.
    fn task(&self, whats: &[String], held: &[String]) -> Self {
        let whats = without_breaks(&whats.join("; "));
        let held = match held.is_empty() {
            true => String::new(),
            false => format!(
                " 이미 막힌 것은 다시 하지 않는다: {}.",
                one_line(&held.join(", "))
            ),
        };
        let whole = Self {
            key: self.whole(),
            ..self.clone()
        };
        let (method, place) = whole.key.clone();
        Self {
            key: (method, format!("{place}{TASK}{whats}]")),
            line: format!(
                "{} (다른 세션이 시험했고 시간이 모자랐다. 이것만 한다: {whats}.{held} 끝에 weak 나 held 로 적는다){}",
                whole.name(),
                mark_of(&whole.key)
            ),
            sample: self.sample.clone(),
            fields: Vec::new(),
        }
    }

    /// Whether a task is about what others rely on already or what comes later: something that
    /// was agreed or paid, that is taken back, or a rule that is saved now and runs then.
    fn comes_later(&self) -> bool {
        static LATER: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"(?i)after|once|agreed|paid|approv|clos|confirm|accept|cancel|undo|revert|withdr|dependent|copy|pending|later|schedul|automat|trigger|\brun|\brule|import|뒤|후|합의|결제|승인|확정|수락|취소|철회|되돌|닫|대기|복사|나중|예약|실행|규칙|자동|가져오")
                .expect("built-in pattern compiles")
        });
        LATER.is_match(&self.whats().join(" "))
    }

    /// The call `/seats [tutor]`: what is left to try of `/seats` once a session had it.
    fn rest(&self, fields: &[String]) -> Self {
        let names = one_line(&fields.join(", "));
        Self {
            key: (self.key.0.clone(), format!("{} [{names}]", self.key.1)),
            line: format!(
                "{} (다른 세션이 시험했고 이 파라미터만 남았다. {LISTENS}: {names})",
                self.name()
            ),
            sample: self.sample.clone(),
            fields: Vec::new(),
        }
    }
}

/// Whether a call takes something back: it deletes, or a word of its address says so.
fn takes_back((method, place): &Key) -> bool {
    const WORDS: [&str; 14] = [
        "cancel",
        "recall",
        "refund",
        "release",
        "reopen",
        "restore",
        "retract",
        "revert",
        "revoke",
        "rollback",
        "unapprove",
        "undo",
        "unpublish",
        "withdraw",
    ];
    let words = words_of(place);
    let says = words.iter().any(|word| WORDS.contains(&word.as_str()));
    method == "DELETE" || method != "GET" && says
}

/// The key of a call to `url` of `site`. A parameter that picks a screen is a part of it.
fn key_of(method: &str, url: &str, site: &Site) -> Key {
    let host = port_key(url).unwrap_or_default();
    let written = path_of(url);
    let path = site.items.fold(method, &written);
    let path = path.map_or_else(|| folded_path(url), |path| fold_items(&path));
    // `:code` of a session and `{code}` of a script.
    let open = |part: &str| part.starts_with([':', '{', '<']) || part.starts_with("%7B");
    let parts = path.trim_end_matches('/').split('/');
    let parts: Vec<&str> = parts
        .map(|part| if open(part) { ":id" } else { part })
        .collect();
    let path = parts.join("/");
    let mut place = format!("{host}{}", if path.is_empty() { "/" } else { &path });
    if !site.screens.is_empty() {
        for (name, value) in query_pairs(url) {
            let of_path = (written.clone(), name);
            if site.screens.contains(&of_path) && is_screen(&of_path.1, &value) {
                place.push_str(&format!(" ?{}={value}", of_path.1));
            }
        }
    }
    (method.to_ascii_uppercase(), place)
}

/// One line that counts `calls` and names `most` of them.
pub(super) fn names_note(
    lang: Lang,
    key: &'static str,
    calls: &[String],
    most: usize,
) -> Option<String> {
    let mut names: Vec<&str> = calls.iter().take(most).map(String::as_str).collect();
    names.sort_unstable();
    let more = if names.len() < calls.len() {
        ", …"
    } else {
        ""
    };
    let line = lang.t(key).replace("{n}", &calls.len().to_string());
    let line = line.replace("{calls}", &format!("{}{more}", names.join(", ")));
    (!calls.is_empty()).then_some(line)
}

/// Whether two keys can be one call: a session writes `/orders/:code/items` for an address
/// with a code in it, whatever the code is.
fn fits(a: &Key, b: &Key) -> bool {
    let open = |part: &str| part.starts_with(':') && !part.contains(' ');
    let method = a.0 == b.0 || [&a.0, &b.0].iter().any(|method| *method == UNKNOWN_METHOD);
    let (one, other) = (a.1.split('/'), b.1.split('/'));
    method
        && one.clone().count() == other.clone().count()
        && one.zip(other).all(|(a, b)| a == b || open(a) || open(b))
}

/// Whether the request `sent` was a try at the call `known`: the same address, or another value
/// for an item of it. A plain word in the place of an item is another call. What is written in
/// another case or with more slashes is a try at a rule.
fn is_try_of(known: &Key, sent: &Key) -> bool {
    (known.0 == sent.0 || known.0 == UNKNOWN_METHOD) && is_address_of(known, sent)
}

/// [`is_try_of`] whatever the methods are.
fn is_address_of(known: &Key, sent: &Key) -> bool {
    let address = |key: &Key| {
        let place = key.1.split(' ').next().unwrap_or_default();
        place.to_lowercase().replace("//", "/")
    };
    let (own, other) = (address(known), address(sent));
    let word = |part: &str| {
        part.len() >= 2
            && part
                .chars()
                .all(|c| c.is_ascii_lowercase() || c == '-' || c == '_')
    };
    // The operation or the screen, when both say one. What is left of a call (`[names]`) is
    // that call.
    let more = |key: &Key| key.1.split_once(' ').map(|(_, more)| more.to_owned());
    if let (Some(own), Some(other)) = (more(known), more(sent))
        && !own.starts_with('[')
        && own != other
    {
        return false;
    }
    let same = |(own, other): (&str, &str)| own == other || own == ":id" && !word(other);
    own.split('/').count() == other.split('/').count()
        && own.split('/').zip(other.split('/')).all(same)
}

/// Text of a session in one line.
fn one_line(text: &str) -> String {
    without_breaks(text).chars().take(ADDRESS).collect()
}

/// `text` whole, without what breaks a line.
fn without_breaks(text: &str) -> String {
    text.replace(|c: char| c.is_control(), " ")
}

/// The words of the path and the operation of a call: `card`, `undo` and `vote` for
/// `/card/undoVote`.
fn words_of(place: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut before = ' ';
    // The name of the site says nothing about a call.
    let path = place.split_once('/').map_or(place, |(_, path)| path);
    for c in path.chars() {
        let starts = c.is_ascii_uppercase() && before.is_ascii_lowercase();
        if starts || !c.is_ascii_alphabetic() {
            words.push(String::new());
        }
        if c.is_ascii_alphabetic()
            && let Some(word) = words.last_mut()
        {
            word.push(c.to_ascii_lowercase());
        }
        before = c;
    }
    words.retain(|word| !word.is_empty());
    words
}

/// What a session has to try at a call besides the usual, by the names that it writes into
/// TRIED.
fn marks_of(key: &Key) -> Vec<&'static str> {
    const COPIES: [&str; 5] = ["clone", "copy", "duplicate", "fork", "replicate"];
    let words = words_of(&key.1);
    let copies = key.0 != "GET" && words.iter().any(|word| COPIES.contains(&word.as_str()));
    let imports = key.0 != "GET" && words.iter().any(|word| word == IMPORTED);
    let marks = [
        (DEPENDENT, takes_back(key)),
        (COPIED, copies),
        (IMPORTED, imports),
    ];
    let marks = marks.into_iter().filter(|(_, is_so)| *is_so);
    marks.map(|(mark, _)| mark).collect()
}

/// [`marks_of`] as the line of a session has them.
fn mark_of(key: &Key) -> String {
    let marks = marks_of(key).into_iter().map(|mark| match mark {
        COPIED => format!("; 복사하는 호출이다({mark})"),
        IMPORTED => format!("; 파일을 들여오는 호출이다({mark})"),
        _ => format!("; 되돌리는 호출이다({mark})"),
    });
    marks.collect()
}

/// The path and the query of an address, cut.
fn address(url: &str) -> String {
    let text = url::Url::parse(url).map_or_else(
        |_| url.to_owned(),
        |url| match url.query() {
            Some(query) => format!("{}?{query}", url.path()),
            None => url.path().to_owned(),
        },
    );
    let text = text.replace(|c: char| c.is_control(), " ");
    match text.char_indices().nth(ADDRESS) {
        Some((at, _)) => format!("{}…", &text[..at]),
        None => text,
    }
}

/// Names of the addresses of one call that its line has at most: words, and numbers and keys.
const WORDS: usize = 16;
const CODES: usize = 2;

/// What a call is that goes on with messages.
pub(super) const SOCKET: &str = "웹소켓";
/// What stands in front of the parameters that no page sends.
const LISTENS: &str = "서버가 듣지만 어느 페이지도 보내지 않는 파라미터";

/// What stands in front of the fields of a thing that its write does not send.
const UNSENT: &str = "답에는 있고 이 호출은 보내지 않는 필드";

/// How many addresses `paths` one call has, and what stands in them for each `:id` of its
/// `place`. The one that sounds unlike the others is seen by its name.
fn many(place: &str, paths: &BTreeSet<String>) -> Option<String> {
    let named = |path: &String| {
        let parts = path.trim_matches('/').split('/');
        let open = place.split('/').skip(1).zip(parts);
        let open = open.filter(|(own, part)| own.starts_with(':') && !part.starts_with(':'));
        let name: Vec<&str> = open.map(|(_, part)| part).collect();
        (!name.is_empty()).then(|| {
            one_line(&name.join("/"))
                .chars()
                .take(40)
                .collect::<String>()
        })
    };
    let names: BTreeSet<String> = paths.iter().filter_map(named).collect();
    if names.len() < 2 {
        return None;
    }
    let is_code = |name: &&String| name.contains(|c: char| c.is_ascii_digit()) || is_key(name);
    let (codes, words): (Vec<&String>, Vec<&String>) = names.iter().partition(is_code);
    let mut told: Vec<&str> = words.iter().take(WORDS).map(|name| name.as_str()).collect();
    told.extend(codes.iter().take(CODES).map(|name| name.as_str()));
    let more = if told.len() < names.len() {
        ", …"
    } else {
        ""
    };
    Some(format!(
        "; 같은 종류의 주소가 {}개다: {}{more}",
        names.len(),
        told.join(", ")
    ))
}

/// The calls to the paths of `site` that have many screens ([`Site::screens`]), as
/// `METHOD URL`: by their path and their parameters they are one endpoint.
fn screens_of(captured: &[CapturedRequest], site: &str, read: &Site) -> Vec<String> {
    if read.screens.is_empty() {
        return Vec::new();
    }
    let here = |row: &&CapturedRequest| {
        let path = path_of(&row.url);
        read.screens.iter().any(|(own, _)| *own == path)
            && port_key(&row.url).as_deref() == Some(site)
            && (row.is_call || row.resource_type == "Document")
            && !only_missing(row.status.as_slice())
            && !is_attack(&row.url)
    };
    let rows = captured.iter().filter(here);
    rows.map(|row| format!("{} {}", row.method, row.url))
        .collect()
}

/// The calls of `site`: those the pages made, and those that are only named (`read`).
/// Neighbours by their address stand together. `closed` are pages that were only linked: the
/// line of their kind names them.
fn site_calls(
    captured: &[CapturedRequest],
    site: &str,
    read: &Site,
    closed: &[String],
) -> Vec<Call> {
    let named = &read.named;
    let key_of = |method: &str, url: &str| key_of(method, url, read);
    // By address first, then by method.
    let mut calls: BTreeMap<(String, String), String> = BTreeMap::new();
    // The request that shows what a call does.
    let mut shown: HashMap<(String, String), String> = HashMap::new();
    let turned = |(method, place): Key| (place, method);
    let key_at = |endpoint: &str| {
        let (method, url) = endpoint.split_once(' ').unwrap_or(("GET", endpoint));
        key_of(method, url)
    };
    let mut endpoints = api_endpoints(captured, site, usize::MAX);
    let mut keys: HashSet<Key> = endpoints.iter().map(|it| key_at(it)).collect();
    let mut screens = screens_of(captured, site, read);
    screens.retain(|endpoint| keys.insert(key_at(endpoint)));
    endpoints.extend(screens);
    for endpoint in endpoints {
        let (method, url) = endpoint.split_once(' ').unwrap_or(("GET", &endpoint));
        let key = turned(key_of(method, url));
        if let Some(line) = calls.get_mut(&key) {
            // The same call with other parameters.
            let names: Vec<String> = query_pairs(url).into_iter().map(|(name, _)| name).collect();
            let more = format!("; ?{} 로도 부른다", names.join("&"));
            if !names.is_empty() && !line.contains(&more) {
                line.push_str(&more);
            }
            continue;
        }
        let request = captures_of(method, url, captured).into_iter().next();
        // The frame of a page that a script fills in says nothing, whatever its query is.
        let written = |call: &Named| {
            matches!(call.by, NamedBy::Page(_)) && turned(key_of("GET", &call.url)) == key
        };
        // A page that the site refused is only among the calls when the scan starts with it.
        let page = request.is_some_and(|row| {
            row.resource_type == "Document" && method == "GET" && !(row.is_call && is_refused(row))
        });
        if page && !named.is_empty() && !named.iter().any(written) {
            continue;
        }
        if let Some(row) = request {
            shown.insert(key.clone(), row.request_id.clone());
        }
        let socket = request.is_some_and(|row| row.resource_type == "WebSocket");
        let request = request.map_or(String::new(), |row| {
            let status = row.status.map_or("응답 없음".to_owned(), |status| {
                format!("HTTP {status}")
            });
            format!(" (요청 {}, {status})", row.request_id)
        });
        // Its address whole: a message goes to that.
        let line = match socket {
            true => format!("{method} {} ({SOCKET}, 주소 {url}){request}", address(url)),
            false => format!("{method} {}{request}", address(url)),
        };
        calls.insert(key, line);
    }
    for call in named {
        let key = turned(key_of(&call.method, &call.url));
        let same_path = |method: &str| calls.contains_key(&(key.0.clone(), method.to_owned()));
        let known = calls.contains_key(&key);
        let path = address(&call.url);
        match &call.by {
            NamedBy::Page(request) if !known => {
                let line = format!("GET {path} (서버가 만든 페이지, 요청 {request})");
                shown.insert(key.clone(), request.clone());
                calls.insert(key, line);
            }
            NamedBy::Form { fields, odd } => {
                let more = if odd.is_empty() {
                    String::new()
                } else {
                    format!(". {odd}")
                };
                match calls.get_mut(&key) {
                    None => {
                        let line = format!(
                            "{} {path} (폼. 칸: {}{more}. 아직 아무도 보내지 않았다)",
                            call.method,
                            fields.join(", ")
                        );
                        calls.insert(key, line);
                    }
                    Some(line) => {
                        let more = format!("; 폼 칸: {}{more}", fields.join(", "));
                        let has = line.matches("폼 칸").count();
                        if !fields.is_empty() && has < FORMS && !line.contains(&more) {
                            line.push_str(&more);
                        }
                    }
                }
            }
            NamedBy::Script if call.method == UNKNOWN_METHOD => {
                let known = ["GET", "POST", "PUT", "PATCH", "DELETE", UNKNOWN_METHOD];
                if !known.iter().any(|method| same_path(method)) {
                    let line = format!("{path} (스크립트에만 있다. 메서드도 거기서 찾는다)");
                    calls.insert(key, line);
                }
            }
            NamedBy::Script if !known => {
                let line = format!(
                    "{} {path} (스크립트에만 있다. 아직 아무도 부르지 않았다)",
                    call.method
                );
                calls.insert(key, line);
            }
            _ => {}
        }
    }
    // An address that takes many operations is as many calls.
    let sent: HashSet<&str> = captured.iter().map(|row| row.request_id.as_str()).collect();
    for call in named {
        let NamedBy::Operation { name, request } = &call.by else {
            continue;
        };
        let by_page = |(id, _): &(String, u16)| sent.contains(id.as_str());
        if !request.as_ref().is_none_or(by_page) {
            continue;
        }
        let (place, method) = turned(key_of(&call.method, &call.url));
        calls.remove(&(place.clone(), method.clone()));
        let known = match request {
            Some((id, 0)) => format!("(요청 {id}, 응답 없음)"),
            Some((id, status)) => format!("(요청 {id}, HTTP {status})"),
            None => "(스크립트에만 있다. 아직 아무도 부르지 않았다)".to_owned(),
        };
        let name = one_line(name);
        let line = format!("{} {} {name} {known}", call.method, address(&call.url));
        let key = (format!("{place} {name}"), method);
        if let Some((id, _)) = request {
            shown.insert(key.clone(), id.clone());
        }
        calls.insert(key, line);
    }
    // The addresses of each call, for one that has more than one.
    let made = captured
        .iter()
        .filter(|row| row.is_call && !is_attack(&row.url) && !only_missing(row.status.as_slice()))
        .map(|row| (row.method.as_str(), row.url.as_str()));
    let pages = named.iter().filter_map(|call| match call.by {
        NamedBy::Page(_) => Some(("GET", call.url.as_str())),
        _ => None,
    });
    let mut paths: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let closed = closed.iter().map(|page| ("GET", page.as_str()));
    let all: HashSet<(&str, &str)> = made.chain(pages).chain(closed).collect();
    for (method, url) in all {
        let key = turned(key_of(method, url));
        if calls.contains_key(&key) {
            paths.entry(key).or_default().insert(path_of(url));
        }
    }
    let mut fields: HashMap<(String, String), Vec<String>> = HashMap::new();
    for (url, names) in &read.fields {
        let known = fields.entry(turned(key_of("GET", url))).or_default();
        known.extend(names.iter().cloned());
    }
    // The calls that write a file which an import takes back.
    let exports: Vec<String> = calls
        .keys()
        .filter(|(place, _)| {
            let words = words_of(place);
            words
                .iter()
                .any(|word| ["export", "download", "csv"].contains(&&**word))
        })
        .map(|(place, method)| {
            let path = place.split_once('/').map_or("", |(_, path)| path);
            format!("{method} /{path}")
        })
        .collect();
    let mut unsent: BTreeMap<(String, String), BTreeSet<&str>> = BTreeMap::new();
    for (method, url, names) in &read.unsent {
        let known = unsent.entry(turned(key_of(method, url))).or_default();
        known.extend(names.iter().map(String::as_str));
    }
    calls
        .into_iter()
        .map(|((place, method), mut line)| {
            let key = (place, method);
            if let Some(names) = unsent.get(&key) {
                let names: Vec<&str> = names.iter().copied().collect();
                line.push_str(&format!("; {UNSENT}: {}", one_line(&names.join(", "))));
            }
            let fields = fields.remove(&key).unwrap_or_default();
            if !fields.is_empty() {
                line.push_str(&format!("; {LISTENS}: {}", one_line(&fields.join(", "))));
            }
            let more = paths.get(&key).and_then(|paths| many(&key.0, paths));
            line.push_str(&more.unwrap_or_default());
            line.push_str(&mark_of(&turned(key.clone())));
            if line.contains(&format!("({IMPORTED})")) && !exports.is_empty() {
                let exports = exports.iter().take(3).map(String::as_str);
                let exports = exports.collect::<Vec<_>>().join(", ");
                line.push_str(&format!(". 같은 사이트에서 내보내는 호출: {exports}"));
            }
            let sample = shown.get(&key).and_then(|id| read.samples.get(id));
            Call {
                fields,
                sample: sample.cloned().unwrap_or_default(),
                key: turned(key),
                line,
            }
        })
        .collect()
}

/// What kind of page an address is: `/beds/7` and `/beds/9` are one, and so are `?kind=a` and
/// `?kind=b` of a list.
fn kind_of_page(url: &str) -> String {
    let mut names: Vec<String> = query_pairs(url)
        .into_iter()
        .map(|(name, value)| {
            if is_screen(&name, &value) {
                format!("{name}={value}")
            } else {
                name
            }
        })
        .collect();
    names.sort();
    names.dedup();
    let route = url.split_once('#').map_or("", |(_, route)| route);
    let page = key_of("GET", url, &Site::default()).1;
    format!("{page} {names:?} {}", folded_path(route))
}

/// Words at one place of the addresses that make it a place for names, and the pages with other
/// names that are opened to see whether they are alike.
const ALIKE: usize = 3;

/// The kind of a page, or the place of a call, with each word in turn left open that something
/// stands behind: `/c/support/9` and `/c/ideas/4`, two categories of Discourse, are
/// `/c/{}/:id`.
fn open_words(kind: &str) -> Vec<String> {
    let (path, rest) = kind.split_once(' ').unwrap_or((kind, ""));
    let parts: Vec<&str> = path.split('/').collect();
    let open = |at: usize| {
        let mut open = parts.clone();
        open[at] = "{}";
        format!("{} {rest}", open.join("/"))
    };
    // Behind the host and a first part that is not the root of an API, and with more behind it.
    let last = parts.len().saturating_sub(1);
    let word = |at: &usize| {
        let part = parts[*at];
        !part.is_empty() && !part.starts_with(':') && !is_root(parts[*at - 1])
    };
    (2..last).filter(word).map(open).collect()
}

/// What of [`open_words`] has three words or more in `kinds`. The addresses alone do not say
/// that these are items (`/admin/users/7` and `/admin/orders/9` are two things), so they only
/// say what can wait until the pages were read.
fn wordy(kinds: impl Iterator<Item = String>) -> HashSet<String> {
    let mut seen: HashMap<String, HashSet<String>> = HashMap::new();
    for kind in kinds {
        for open in open_words(&kind) {
            seen.entry(open).or_default().insert(kind.clone());
        }
    }
    let wordy = seen.into_iter().filter(|(_, kinds)| kinds.len() >= ALIKE);
    wordy.map(|(open, _)| open).collect()
}

/// The area a page is in: `/guide` for `/guide/trees`. The pages at the root have none.
fn area_of(url: &str) -> Option<String> {
    let path = path_of(url);
    let (area, _) = path.trim_end_matches('/').rsplit_once('/')?;
    (!area.is_empty()).then(|| fold_items(area))
}

/// Two pages of each kind at most, `most` in all, and each kind before the second page of
/// one: the other one has what belongs to somebody else, maybe.
fn of_each_kind(pages: Vec<String>, most: usize) -> Vec<String> {
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut waves: [Vec<String>; 2] = Default::default();
    for page in pages {
        let times = seen.entry(kind_of_page(&page)).or_default();
        if let Some(wave) = waves.get_mut(*times) {
            wave.push(page);
        }
        *times += 1;
    }
    let mut pages: Vec<String> = waves.into_iter().flatten().collect();
    pages.truncate(most);
    pages
}

impl ScanRun {
    /// Has the scan look at the calls of its site, and not at one page after the other. `read`
    /// says what the site names besides ([`super::named`]).
    pub fn read_site_with(&mut self, read: impl Fn() -> Site + Send + Sync + 'static) {
        self.book.read = Some(Arc::new(read));
    }

    /// Has the scan look through what its sessions send by themselves.
    pub fn read_sent_with(
        &mut self,
        read: impl Fn() -> Vec<Arc<StoredRequest>> + Send + Sync + 'static,
    ) {
        self.book.sent = Some(Arc::new(read));
    }

    /// Whether the sessions of this scan get calls and not pages.
    pub fn by_calls(&self) -> bool {
        self.purpose == ScanPurpose::RedTeam && self.book.read.is_some()
    }

    /// Remembers a request that a session sent from the tab `slot`: a method that the site
    /// does not have and an item that a session made are no calls of the site.
    pub fn note_own_call(&mut self, slot: Option<usize>, request: &StoredRequest) {
        let since = slot.and_then(|slot| self.book.worked.get(&slot));
        if since.is_some_and(|since| request.started_at >= *since)
            && self.book.own.insert(request.request_id.clone())
        {
            self.session_calls.note(&request.request_id);
        }
    }

    /// `captured` without the methods that a session of this scan or of an earlier one only tried:
    /// the site refused them (405 or 501), and what no session sent got an answer at the address,
    /// with other methods only. What a page sent stays, since a firewall refuses calls of the site
    /// like that. So does what a form or a script names: a page sends it when a session clicks.
    /// So does what the site took from a tool of a session (2xx), and what has a finding.
    pub(super) fn without_tried<'a>(
        &self,
        captured: &'a [CapturedRequest],
    ) -> Cow<'a, [CapturedRequest]> {
        let sent = self.session_calls.0.lock();
        let sent = sent.unwrap_or_else(PoisonError::into_inner);
        let sent: HashSet<&str> = sent.iter().map(String::as_str).collect();
        let by_session = |row: &CapturedRequest| sent.contains(row.request_id.as_str());
        let refused = |row: &CapturedRequest| matches!(row.status, Some(405 | 501));
        if !captured.iter().any(|row| refused(row) && by_session(row)) {
            return Cow::Borrowed(captured);
        }
        let key = |method: &str, url: &str| key_of(method, url, &self.book.site);
        // `key_of` has all hosts of a public site as one.
        let address = |row: &CapturedRequest| {
            let host = url::Url::parse(&row.url).ok();
            let host = host.map(|url| url[..url::Position::BeforePath].to_owned());
            (host, key(&row.method, &row.url).1)
        };
        let mut of_site: HashSet<Key> = HashSet::new();
        let mut answered = HashSet::new();
        for row in captured.iter().filter(|row| !by_session(row)) {
            of_site.insert(key(&row.method, &row.url));
            if !refused(row) && row.status.is_some_and(|status| status != 404) {
                answered.insert(address(row));
            }
        }
        for call in &self.book.site.named {
            if matches!(call.by, NamedBy::Form { .. } | NamedBy::Script) {
                of_site.insert(key(&call.method, &call.url));
            }
        }
        for row in self.book.sent.iter().flat_map(|read| read()) {
            let took = row
                .status
                .is_some_and(|status| (200..300).contains(&status));
            if took && row.resource_type != SEEN_IN_PAGE {
                of_site.insert(key(&row.method, &row.url));
            }
        }
        let found = self.found_at();
        let tried = |row: &&CapturedRequest| {
            refused(row)
                && by_session(row)
                && answered.contains(&address(row))
                && !of_site.contains(&key(&row.method, &row.url))
                && !found.iter().any(|at| at.has(&row.method, &row.url))
        };
        captured.iter().filter(|row| !tried(row)).cloned().collect()
    }

    /// Has the map and the number of endpoints go by [`Self::without_tried`] too. A request that
    /// the capture let go stays what it was.
    pub(crate) fn leave_out_tried(&mut self, captured: &[CapturedRequest]) {
        let kept = self.without_tried(captured);
        let kept: HashSet<&str> = kept.iter().map(|row| row.request_id.as_str()).collect();
        let mut tried = std::mem::take(&mut self.only_tried);
        let capture = self.capture.lock().unwrap();
        for row in captured {
            if kept.contains(row.request_id.as_str()) {
                tried.remove(&row.request_id);
            } else if let Some(key) = capture.map.key_of(&row.request_id) {
                tried.insert(row.request_id.clone(), key.to_owned());
            }
        }
        drop(capture);
        self.only_tried = tried;
        self.refresh_site_endpoints(true);
    }

    /// Whether each call that the map counts for `ep` is one that a session only tried.
    pub(super) fn is_only_tried(&self, ep: &ApiEndpoint) -> bool {
        let tried = self.only_tried.values().filter(|key| **key == ep.key);
        ep.count > 0 && tried.count() >= ep.count
    }

    /// Takes the ones of `seen`, the scan's map, that sessions only tried out of its report.
    pub(crate) fn drop_tried(&self, seen: &[ApiEndpoint], rows: &mut Vec<EndpointRow>) {
        let tried = |ep: &&ApiEndpoint| self.is_only_tried(ep);
        for ep in seen.iter().filter(tried) {
            let is_it = |row: &EndpointRow| {
                row.method == ep.method && row.path == ep.path && row.host == host_of(ep)
            };
            rows.retain(|row| !is_it(row));
        }
    }

    /// Whether a session of the scan has this call (`METHOD URL`), or had it.
    #[cfg(test)]
    fn is_in_book(&self, endpoint: &str) -> bool {
        let (method, url) = endpoint.split_once(' ').unwrap_or(("GET", endpoint));
        let (method, place) = key_of(method, url, &self.book.site);
        // Or one of the operations of the address.
        self.book.taken.iter().any(|(its, call)| {
            let more = call.strip_prefix(place.as_str());
            *its == method && more.is_some_and(|more| more.is_empty() || more.starts_with(' '))
        })
    }

    /// `endpoints` (`METHOD URL`) without the other items of one: the lists of the site say
    /// which names are items.
    pub(super) fn one_of_each(&self, mut endpoints: Vec<String>) -> Vec<String> {
        let mut seen = HashSet::new();
        endpoints.retain(|endpoint| seen.insert(self.place_of(endpoint)));
        endpoints
    }

    /// What makes two endpoints (`METHOD URL`) one for the checks of the machine: the call,
    /// its screen with it, and the names of its parameters.
    pub(super) fn place_of(&self, endpoint: &str) -> (Key, Vec<String>) {
        let (method, url) = endpoint.split_once(' ').unwrap_or(("GET", endpoint));
        let names = query_pairs(url).into_iter().map(|(name, _)| name);
        let mut names: Vec<String> = names.collect();
        names.sort();
        (key_of(method, url, &self.book.site), names)
    }

    /// The screens of the paths that have many, for the checks of the machine.
    pub(super) fn add_screens(&self, endpoints: &mut Vec<String>, captured: &[CapturedRequest]) {
        let of_pages = captured.iter();
        let of_pages = of_pages.filter(|row| !self.book.own.contains(&row.request_id));
        let of_pages: Vec<CapturedRequest> = of_pages.cloned().collect();
        endpoints.extend(screens_of(&of_pages, &self.site(), &self.book.site));
    }

    /// What a task is worth, the best first: what several sessions named without knowing of each
    /// other, then what comes later or writes, then what is read. A call that nobody had comes
    /// before all of them.
    fn worth(&self, call: &Call) -> (usize, bool) {
        if !call.is_task() {
            return (0, false);
        }
        let named = self.book.named.get(&call.whole()).copied().unwrap_or(0);
        let later = call.comes_later();
        match call.key.0.as_str() {
            _ if named > 1 => (1, !later),
            "GET" if !later => (READS, true),
            _ => (2, !later),
        }
    }

    /// Whether a page is still to be opened, or a call has nobody yet.
    pub(super) fn calls_wait(&self) -> bool {
        self.by_calls()
            && (!self.collecting.is_empty()
                || self.book.reading.is_some()
                || self.book.read_after != Some(self.book.looked)
                || self.book.site.lists_wait
                || self.book.open > 0
                || self.heard_of().next().is_some()
                || self.sent_waits())
    }

    /// Whether a session ended whose requests nobody looked through yet.
    fn sent_waits(&self) -> bool {
        self.book.sent.is_some() && self.book.sent_at != self.book.ends
    }

    /// Takes over the calls that the sessions made by themselves and said nothing about: they
    /// are calls of the site as well as those of its pages. `all` are the known ones, and
    /// `clicked` what the pages called when a session used them.
    fn hear_of_sent<'a>(
        &mut self,
        all: &[Call],
        clicked: impl Iterator<Item = &'a CapturedRequest>,
    ) {
        self.book.sent_at = self.book.ends;
        let Some(read) = self.book.sent.clone() else {
            return;
        };
        let sent = read();
        let html = |row: &StoredRequest| {
            let mut headers = row.response_headers.iter().flatten();
            let is_page = |(name, value): (&String, &String)| {
                name.eq_ignore_ascii_case("content-type") && value.contains("html")
            };
            headers.any(is_page)
        };
        // The frame of a site is an answer to every address.
        let sent = sent
            .iter()
            .filter(|row| row.resource_type != SEEN_IN_PAGE && !html(row));
        let sent = sent.map(|row| {
            let (method, url, id) = (&*row.method, &*row.url, &*row.request_id);
            // An address that takes many operations says in the request what it does.
            let what = operation_of(row);
            (method, url, id, row.status, (what, sample(row)))
        });
        let clicked = clicked.filter(|row| row.is_call).map(|row| {
            let (method, url, id) = (&*row.method, &*row.url, &*row.request_id);
            (method, url, id, row.status, Default::default())
        });
        let known = self.book.taken.iter().chain(self.book.all.iter().flatten());
        let known = known.chain(all.iter().chain(&self.book.heard).map(|call| &call.key));
        let mut known: Vec<Key> = known.cloned().collect();
        let site = self.site();
        let mut found = Vec::new();
        for (method, url, id, status, (what, sample)) in sent.chain(clicked) {
            let read = ["DELETE", "GET", "PATCH", "POST", "PUT"].contains(&method);
            let answers = matches!(status, Some(200..300 | 403));
            let path = path_of(url);
            if !read
                || !answers
                || port_key(url).as_deref() != Some(&*site)
                || is_attack(url)
                || rever_cli_spec::cli_spec::static_asset(&path)
            {
                continue;
            }
            let mut key = key_of(method, url, &self.book.site);
            if !what.is_empty() && takes_many(&path) {
                key.1.push_str(&format!(" {}", one_line(&what)));
            }
            // Each session tries other methods of its addresses, and a site that refuses what it
            // does not know says 403 to them.
            let refused = status == Some(403);
            let mut known_keys = known.iter();
            if known_keys.any(|own| is_try_of(own, &key) || refused && is_address_of(own, &key)) {
                continue;
            }
            known.push(key.clone());
            let status = status.unwrap_or_default();
            found.push(Call {
                line: format!(
                    "{method} {} (다른 세션이 스크립트에서 찾아 보냈고 아무도 판단하지 않았다. 요청 {id}, HTTP {status}){}",
                    address(url),
                    mark_of(&key)
                ),
                key,
                sample,
                fields: Vec::new(),
            });
        }
        // A site that says 403 to every address says nothing about these.
        let guessed = |call: &Call| call.line.contains(", HTTP 403)");
        if found.iter().filter(|call| guessed(call)).count() > GUESSED {
            found.retain(|call| !guessed(call));
        }
        found.truncate(SENT);
        // As the session sent them: one can be a step for the next one.
        self.book.heard.extend(found.into_iter().rev());
    }

    /// The calls that sessions heard of or left, and that no other session had yet.
    fn heard_of(&self) -> impl Iterator<Item = &Call> {
        let heard = self.book.heard.iter();
        heard.filter(|call| !self.book.taken.contains(&call.key))
    }

    /// Starts with the target alone: its links bring the other pages.
    pub(super) fn start_book(&mut self) {
        self.links = vec![self.target.clone()];
        self.queue = [Job::new(self.target.clone())].into();
        self.log(LineKind::Phase, "Opening the pages of the site", None);
        self.trace("phase workers");
        self.phase = Phase::Workers;
    }

    /// Whether one of the `captured` calls of this site is so.
    pub(super) fn is_of_site(
        &self,
        captured: &[CapturedRequest],
        so: impl Fn(&CapturedRequest) -> bool,
    ) -> bool {
        let site = Some(self.site());
        let mut calls = captured.iter().filter(|row| row.is_call);
        calls.any(|row| so(row) && port_key(&row.url) == site)
    }

    /// Queues the pages that the page in `tab` links to: two of a kind at most.
    pub(super) fn pages_of_links(&mut self, tab: usize, text: &str) {
        if !self.collecting.remove(&tab) || self.stop || self.phase != Phase::Workers {
            return;
        }
        self.book.looked += 1;
        let mut kinds: HashMap<String, usize> = HashMap::new();
        for page in &self.links {
            *kinds.entry(kind_of_page(page)).or_default() += 1;
        }
        let known = self.links.iter().chain(&self.book.later);
        let known: HashSet<String> = known.map(|page| page_key(page)).collect();
        let mut areas: HashMap<String, usize> = HashMap::new();
        for area in self.links.iter().filter_map(|page| area_of(page)) {
            *areas.entry(area).or_default() += 1;
        }
        let found = parse_links(text, &self.site(), LINKS_READ, self.holds_wide());
        // Seven sections with the same pages would take the place of the areas behind them: one
        // page each of three is enough to see that they are alike.
        let pages = self.links.iter().chain(&self.book.later).chain(&found);
        let wordy = wordy(pages.map(|page| kind_of_page(page)));
        let mut names: HashMap<String, HashSet<String>> = HashMap::new();
        for kind in self.links.iter().map(|page| kind_of_page(page)) {
            for open in open_words(&kind) {
                names.entry(open).or_default().insert(kind.clone());
            }
        }
        for page in of_each_kind(found, LINKS_READ) {
            let kind = kind_of_page(&page);
            let of_kind = kinds.entry(kind.clone()).or_default();
            if *of_kind >= 2 || known.contains(&page_key(&page)) {
                continue;
            }
            *of_kind += 1;
            let mut open = open_words(&kind);
            open.retain(|open| wordy.contains(open));
            let had = |open: &String| {
                let names = names.get(open);
                names.is_some_and(|names| names.len() >= ALIKE || names.contains(&kind))
            };
            let again = open.iter().any(had);
            // A list of forty texts would take the place of the other areas.
            let of_area = area_of(&page).map(|area| areas.entry(area).or_default());
            let crowded = of_area.is_some_and(|pages| {
                *pages += usize::from(!again);
                *pages > OF_AREA
            });
            if again || crowded || self.links.len() >= self.link_cap() {
                self.book.later.push(page);
                continue;
            }
            for open in open {
                names.entry(open).or_default().insert(kind.clone());
            }
            self.links.push(page.clone());
            self.queue.push_back(Job::new(page));
        }
    }

    /// Queues the pages that waited for the other areas, as many as a scan may open. Those
    /// that are of a known kind come last, and before them those with another name in them.
    fn open_the_rest(&mut self) {
        let room = self.link_cap().saturating_sub(self.links.len());
        if room == 0 || self.book.later.is_empty() || self.pages_left() > 0 {
            return;
        }
        let items = &self.book.site.items;
        let mut pages = std::mem::take(&mut self.book.later);
        let all = self.links.iter().chain(&pages);
        let wordy = wordy(all.map(|page| kind_of_page(page)));
        pages.sort_by_cached_key(|page| {
            let known = items.fold("GET", &path_of(page)).is_some();
            let open = open_words(&kind_of_page(page));
            let named = open.iter().any(|open| wordy.contains(open));
            (known, named)
        });
        self.book.later = pages.split_off(room.min(pages.len()));
        for page in pages {
            self.links.push(page.clone());
            self.queue.push_back(Job::new(page));
        }
    }

    /// Takes out of what the site names the pages and the forms that only a session opened. Those
    /// of the pages of the scan stay, and what a session had.
    fn leave_out_pages_of_sessions(&mut self) {
        let own: HashSet<String> = self.links.iter().map(|page| page_key(page)).collect();
        let site = &self.book.site;
        let forms = site.forms.iter();
        let forms = forms.filter(|(_, _, page)| own.contains(&page_key(page)));
        let forms: HashSet<Key> = forms
            .map(|(method, url, _)| key_of(method, url, site))
            .collect();
        let stays = |call: &&Named| {
            let key = key_of(&call.method, &call.url, site);
            self.book.taken.contains(&key)
                || match call.by {
                    NamedBy::Page(_) => own.contains(&page_key(&call.url)),
                    NamedBy::Form { .. } => forms.contains(&key),
                    _ => true,
                }
        };
        self.book.site.named = site.named.iter().filter(stays).cloned().collect();
    }

    /// Opens the pages that the site showed to the search for paths although it refused the
    /// start page. Once in a scan, when that search and all other sessions are over: what they
    /// still ask for would look like calls of these pages.
    pub(super) fn open_found_pages<'a>(&mut self, captured: &dyn Fn() -> &'a [CapturedRequest]) {
        let busy = !self.pool.is_empty()
            || !self.queue.is_empty()
            || self.pages_left() > 0
            || self.book.open > 0;
        if !self.by_calls() || !self.swept || busy {
            return;
        }
        let known = self.links.iter().chain(&self.book.later);
        let known: HashSet<String> = known.map(|page| page_key(page)).collect();
        let (site, wide) = (self.site(), self.holds_wide());
        let mut found = parse_links(&self.take_found_pages(), &site, LINKS_READ, wide);
        found.retain(|page| !known.contains(&page_key(page)));
        if self.links.len() >= self.link_cap() {
            // The report counts them among the pages that stayed closed.
            self.book.later.extend(found);
            return;
        }
        // What the search and the sessions called is no call of a page. The calls of the site are
        // counted anew once these pages are read.
        let Some(all) = self.book.all.take_if(|_| !found.is_empty()) else {
            return;
        };
        let is_page = |row: &CapturedRequest| row.resource_type == "Document";
        let others = captured().iter().filter(|row| row.is_call || is_page(row));
        let others = others.filter(|row| {
            let key = key_of(&row.method, &row.url, &self.book.site);
            !all.iter().any(|known| is_try_of(known, &key))
        });
        let others: Vec<String> = others.map(|row| row.request_id.clone()).collect();
        self.book.aside.extend(others);
        let searched = self.searched();
        self.book.aside.extend(searched);
        // Their calls were left over by nobody.
        self.book.late = 0;
        let line = format!("{} page(s) that the search for paths found", found.len());
        self.log(LineKind::Phase, line, None);
        self.book.later.extend(found);
        self.open_the_rest();
    }

    /// How many pages the scan opens at most.
    pub(super) fn link_cap(&self) -> usize {
        self.pages.map_or(FRONTIER_LINKS, |max| max as usize)
    }

    /// The pages that are not open yet, or not long enough.
    fn pages_left(&self) -> usize {
        self.queue.iter().filter(|job| job.task.is_none()).count() + self.collecting.len()
    }

    /// Says how many pages stayed closed. A scan that was stopped had room for some of them.
    pub(super) fn note_closed_pages(&mut self) {
        let cap = self.link_cap();
        let room = cap.saturating_sub(self.links.len());
        let closed = self.book.later.len().saturating_sub(room);
        self.cut("scan.cut.pages", cap + closed, cap);
    }

    /// The pages that were open long enough: the capture has what they called, and their
    /// links are read.
    fn look_at_pages(&mut self) {
        let queue = std::mem::take(&mut self.queue);
        let done = |job: &Job| {
            job.task.is_none()
                && self.open_tab(&job.url).is_some_and(|slot| {
                    let mut agents = self.agent_tabs.iter();
                    agents.any(|agent| agent.tab == slot && agent.since.elapsed() >= LOADS)
                })
        };
        let (done, waiting): (Vec<Job>, Vec<Job>) = queue.into_iter().partition(done);
        self.queue = waiting.into();
        for job in done {
            self.mark_tile(&job.url, TabStatus::Done, 0);
            self.record("page_opened", json!({ "page": job.url }));
            if let Some(slot) = self.open_tab(&job.url)
                && self.collecting.insert(slot)
            {
                self.explore_actions.push(ScanAction::CollectLinks(slot));
            }
        }
    }

    /// The other loopback hosts and the subdomains that the pages call are in the scope of
    /// the scan, each once.
    fn follow_hosts(&mut self, captured: &[CapturedRequest]) {
        if self.landed.is_none() {
            let mut landed = captured
                .iter()
                .filter(|row| page_key(&row.url) == page_key(&self.target));
            self.landed = landed.find_map(|row| row.moved_to.clone());
        }
        let mut hosts = connected_hosts(captured, &self.site());
        hosts.retain(|host| self.book.hosts.insert(host.clone()));
        if !hosts.is_empty() {
            self.log(
                LineKind::Phase,
                format!("Scope expanded: {}", hosts.join(", ")),
                None,
            );
            self.explore_actions.push(ScanAction::AddScopeHosts(hosts));
        }
    }

    /// Queues the session that makes a second user, once, when the site has somebody signed
    /// in. It works beside the others.
    fn queue_second_user(&mut self, captured: &[CapturedRequest]) {
        let may = self.intensity == "full" && self.disposable();
        let signed_in =
            |row: &CapturedRequest| is_signed_in(row) && matches!(row.status, Some(200..300));
        if self.book.second_user || !may || !self.is_of_site(captured, signed_in) {
            return;
        }
        self.book.second_user = true;
        let mut job = Job::new(self.target.clone());
        job.task = Some(Task::SecondUser);
        self.queue.push_front(job);
    }

    /// Queues the session that looks for hidden paths, once in a scan.
    fn queue_paths(&mut self, all: &[Call]) {
        if self.intensity != "full" || std::mem::replace(&mut self.swept, true) {
            return;
        }
        let mut job = Job::new(self.target.clone());
        let known = all.iter().take(OTHERS).map(Call::name);
        job.task = Some(Task::Paths(known.collect()));
        self.queue.push_back(job);
    }

    /// Reads what the site names, once the first pages are open and once all of them are, and
    /// again after a pause of the site that came in between.
    fn read_site(&mut self, pages_left: usize) {
        if let Some((_, result)) = &self.book.reading {
            let read = result.lock().unwrap_or_else(PoisonError::into_inner).take();
            if let Some(site) = read {
                self.book.learn(site);
                self.book.reading = None;
                if self.followed_found_pages() {
                    self.leave_out_pages_of_sessions();
                }
            }
            return;
        }
        let due = match self.book.read_after {
            None => true,
            Some(pages) => {
                let after_pause = self.book.site.lists_wait && !self.site_pause.is_on();
                after_pause || pages_left == 0 && pages != self.book.looked
            }
        };
        let Some(read) = self.book.read.clone().filter(|_| due) else {
            return;
        };
        self.book.read_after = Some(self.book.looked);
        let result = Arc::new(Mutex::new(None));
        self.book.reading = Some((Instant::now(), result.clone()));
        let run = move || {
            // A script that breaks the reader names nothing.
            let site = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read()));
            let mut result = result.lock().unwrap_or_else(PoisonError::into_inner);
            *result = Some(site.unwrap_or_default());
        };
        if cfg!(test) {
            run();
            return self.read_site(pages_left);
        }
        std::thread::spawn(run);
    }

    /// Opens the pages without a session and gives each call of the site to one.
    pub(super) fn hand_out_calls<'a>(&mut self, captured: &dyn Fn() -> &'a [CapturedRequest]) {
        if !self.by_calls() {
            return;
        }
        self.look_at_pages();
        let since = *self.book.since.get_or_insert_with(Instant::now);
        let first = self.row_size(self.agent_slots());
        let opening = self.pages_left() > 0;
        if opening && self.book.looked < first && since.elapsed() < FIRST_PAGES {
            return;
        }
        self.read_site(self.pages_left());
        let reads = |(since, _): &(Instant, _)| since.elapsed() < READING;
        if self.book.reading.as_ref().is_some_and(reads) {
            return;
        }
        self.open_the_rest();
        let pages_left = self.pages_left();
        let waiting = self.queue.iter().filter(|job| job.task.is_some()).count();
        let free = self.agent_slots().saturating_sub(self.pool.len() + waiting);
        let lately = self.book.checked.is_some_and(|at| at.elapsed() < AGAIN);
        if free == 0 {
            self.book.no_tab = None;
            return;
        }
        if lately && !self.pool.is_empty() {
            return;
        }
        self.book.checked = Some(Instant::now());
        let waited = self.book.no_tab.take();
        let captured = captured();
        self.follow_hosts(captured);
        self.queue_second_user(captured);
        let by_session = |id: &String| self.book.own.contains(id) || self.book.aside.contains(id);
        let kept = self.without_tried(captured);
        let of_pages = kept.iter().filter(|row| !by_session(&row.request_id));
        let of_pages: Vec<CapturedRequest> = of_pages.cloned().collect();
        let mut all = site_calls(&of_pages, &self.site(), &self.book.site, &self.book.later);
        self.hear_of_fields(&all);
        // What a session sent is judged by its last answer, so each of them is awaited.
        let calls = |job: &Job| matches!(job.task, Some(Task::Calls { .. }));
        let busy = self.queue.iter().any(calls)
            || self
                .pool
                .iter()
                .any(|turn| turn.job.as_ref().is_some_and(calls));
        if pages_left == 0 && !busy && self.sent_waits() {
            let own = std::mem::take(&mut self.book.own);
            let clicked = captured.iter().filter(|row| own.contains(&row.request_id));
            self.hear_of_sent(&all, clicked);
            self.book.own = own;
        }
        for heard in &self.book.heard {
            if !all.iter().any(|call| call.key == heard.key) {
                all.push(heard.clone());
            }
        }
        let read = self.book.reading.is_none() && self.book.read_after == Some(self.book.looked);
        if pages_left == 0 && read {
            self.check_rights(&of_pages);
        }
        if pages_left == 0 && read && self.book.all.is_none() {
            self.book.all = Some(all.iter().map(|call| call.key.clone()).collect());
        }
        let known = |key: &Key| {
            self.book.all.as_ref().is_none_or(|all| all.contains(key))
                || self.book.heard.iter().any(|call| call.key == *key)
        };
        let mut open: Vec<&Call> = all
            .iter()
            .filter(|call| known(&call.key) && !self.book.taken.contains(&call.key))
            .collect();
        let mut held = 0;
        if pages_left > 0 || !read {
            // Calls that differ in one word are maybe one: the first of them goes out, and the
            // others wait until all pages are read.
            let of_method = |(method, place): &Key| format!("{method}@{place}");
            let wordy = wordy(all.iter().map(|call| of_method(&call.key)));
            let mut first: HashMap<String, String> = HashMap::new();
            let taken = self.book.taken.iter().map(of_method).collect::<Vec<_>>();
            let mut waits = |kind: String| {
                let mut words = open_words(&kind);
                words.retain(|word| wordy.contains(word));
                let other = |word: &String| first.get(word).is_some_and(|known| *known != kind);
                let waits = words.iter().any(other);
                if !waits {
                    first.extend(words.into_iter().map(|word| (word, kind.clone())));
                }
                waits
            };
            for kind in taken {
                waits(kind);
            }
            let before = open.len();
            open.retain(|call| !waits(of_method(&call.key)));
            held = before - open.len();
        }
        // Which tasks are worth the few places is known once the last session has ended that can
        // name one. Until then a half of them goes to what is worth it for sure.
        let names = |job: &Job| match &job.task {
            Some(Task::Calls { calls, .. }) => !calls.iter().all(Call::is_task),
            _ => false,
        };
        let more = open.iter().any(|call| !call.is_task())
            || self.queue.iter().any(names)
            || self
                .pool
                .iter()
                .any(|turn| turn.job.as_ref().is_some_and(names));
        open.sort_by_cached_key(|call| self.worth(call));
        let sure = |call: &Call| call.is_task() && self.worth(call).0 < READS;
        let early = open.iter().filter(|call| sure(call)).count() >= AT_LEAST;
        let (mut tasks, mut over) = (self.book.tasks, Vec::new());
        open.retain(|call| {
            let fits = match (call.is_task(), more) {
                (false, _) => return true,
                (true, true) => early && sure(call) && tasks < EARLY,
                (true, false) => tasks < TASKS,
            };
            tasks += usize::from(fits);
            match more {
                true => held += usize::from(!fits),
                false if !fits => over.push((*call).clone()),
                false => {}
            }
            fits
        });
        self.book.untried.extend(over.iter().map(Call::name));
        self.book
            .taken
            .extend(over.into_iter().map(|call| call.key));
        self.book.open = open.len() + held;
        // One or two calls wait for more while pages are still opened.
        let round = |call: &&Call| self.book.tabless.contains(&call.key);
        let of_round = open.iter().any(round);
        if open.is_empty() || open.len() < LEAST && pages_left > 0 && !of_round {
            // A seat that no call needs.
            if open.is_empty() && pages_left == 0 && read {
                self.queue_paths(&all);
                self.check_early(&of_pages);
            }
            return;
        }
        let left = SESSIONS.saturating_sub(self.book.sessions);
        if left == 0 {
            let open: Vec<Call> = open.into_iter().cloned().collect();
            return self.leave_untried(&open);
        }
        let on_calls = |job: &Option<Job>| {
            let task = job.as_ref().and_then(|job| job.task.as_ref());
            matches!(task, Some(Task::Calls { .. }))
        };
        let few = open.len() <= FEW && self.book.sessions > 0 && !of_round;
        if few {
            // A session for one call goes over the whole site for it, so two of these are
            // enough and the report names the rest. The first begins with the first free seat,
            // and the last one when no other session can leave a call behind any more.
            let running = self.pool.iter().any(|turn| on_calls(&turn.job));
            if running && self.book.late + 1 >= LATE {
                // The seat is free for the rest.
                if pages_left == 0 && read {
                    self.queue_paths(&all);
                    self.check_early(&of_pages);
                }
                return;
            }
            if self.book.late >= LATE {
                let open: Vec<Call> = open.into_iter().cloned().collect();
                return self.leave_untried(&open);
            }
        }
        let of_each = open.len().div_ceil(free);
        // Once the first sessions work, three with three calls each cost more than one or two.
        let least = if self.book.sessions == 0 {
            LEAST
        } else {
            LATER
        };
        let size = match open.len() <= free * MOST + FEW {
            true => of_each.max(least),
            false => MOST,
        };
        // The sessions that are left take all of them.
        let size = size.max(open.len().div_ceil(left));
        let parts: Vec<Vec<Call>> = open
            .chunks(size)
            .take(free.min(left))
            .map(|part| part.iter().map(|call| (*call).clone()).collect())
            .collect();
        let spare = parts.len() < free;
        // Each session gets a tab of its own. A page that is read leaves its tab in a moment, and
        // no session waits for longer than that.
        let mut tabs = self.tabs_free().len().min(parts.len());
        let since = waited.map_or_else(Instant::now, |wait| wait.since);
        if tabs < parts.len() && pages_left > 0 && since.elapsed() < TAB_WAIT {
            let waiting = &parts[tabs..];
            let sessions = waiting.len();
            self.book.no_tab = Some(NoTab { since, sessions });
            if !few {
                let keys = waiting.iter().flatten().map(|call| call.key.clone());
                self.book.tabless.extend(keys);
            }
        } else {
            tabs = parts.len();
        }
        self.book.late += usize::from(few && tabs > 0);
        for part in parts.into_iter().take(tabs) {
            self.give_calls(part, &all);
        }
        if spare && pages_left == 0 && read {
            self.queue_paths(&all);
            self.check_early(&of_pages);
        }
    }

    /// What the server listens to can be known after the session of a call began: that is
    /// one more call.
    fn hear_of_fields(&mut self, all: &[Call]) {
        for call in all {
            if call.fields.is_empty() || !self.book.taken.contains(&call.key) {
                continue;
            }
            let told = self.book.told_fields.entry(call.key.clone()).or_default();
            let mut new = call.fields.clone();
            new.retain(|field| !told.contains(field));
            if !new.is_empty() {
                told.extend(new.iter().cloned());
                self.book.heard.push(call.rest(&new));
            }
        }
    }

    /// No session is left for these: the report names them.
    fn leave_untried(&mut self, calls: &[Call]) {
        self.book.open = 0;
        self.book.untried.extend(calls.iter().map(Call::name));
        self.book
            .taken
            .extend(calls.iter().map(|call| call.key.clone()));
    }

    /// Whether a page loads or is read in a tab now. That one is free after it.
    pub(super) fn reads_a_page(&self) -> bool {
        let pages = self.queue.iter().filter(|job| job.task.is_none());
        !self.awaiting_tab.is_empty()
            || !self.loading.is_empty()
            || !self.collecting.is_empty()
            || pages.filter_map(|job| self.open_tab(&job.url)).count() > 0
    }

    /// The open tabs that a session can have: nobody works in them. While pages wait for a tab and
    /// the scan may open no other one, one of its tabs goes on with them.
    fn tabs_free(&self) -> Vec<usize> {
        let open = self.slots.iter().copied();
        let mut free: Vec<usize> = open
            .filter(|slot| !self.closed_tabs.contains(slot) && !self.slot_busy(*slot))
            .collect();
        let without_a_tab = self.without_a_tab();
        let waits = |job: &Job| job.task.is_none() && without_a_tab(job);
        if !self.may_grow() && !self.reads_a_page() && self.queue.iter().any(waits) {
            free.pop();
        }
        free
    }

    /// The free tabs that stay for sessions: those that wait for one, and the first ones of a
    /// scan, which begin once the first pages are read.
    pub(super) fn tabs_that_calls_need(&self) -> usize {
        if !self.by_calls() {
            return 0;
        }
        let queued = self.queue.iter().filter(|job| job.task.is_some()).count();
        let seats = self.agent_slots().saturating_sub(self.pool.len() + queued);
        match (&self.book.no_tab, self.book.checked) {
            (Some(wait), _) => seats.min(wait.sessions),
            (None, None) => seats,
            (None, Some(_)) => 0,
        }
    }

    /// The page whose tab the next session for calls gets, with the tab: one that nobody works
    /// in, else an open one that the fewest work in. The one that goes on with the pages comes
    /// last, since what a page calls would count as sent by the session. `None` when no tab is
    /// open.
    fn tab_for_calls(&self) -> Option<(usize, String)> {
        let on = |slot: usize, job: &Job| self.tab_of.get(&job.url) == Some(&slot);
        let works = |job: &Job| matches!(job.task, Some(Task::Calls { .. }));
        let load = |slot: usize| {
            let mut pages = self.queue.iter().filter(|job| job.task.is_none());
            let read = self.collecting.contains(&slot) || pages.any(|job| on(slot, job));
            let running = self.pool.iter().filter_map(|turn| turn.job.as_ref());
            let jobs = self.queue.iter().chain(running);
            let sessions = jobs.filter(|job| works(job) && on(slot, job)).count();
            (read || !self.slot_busy(slot), sessions)
        };
        let open = self.slots.iter().copied();
        let open = open.filter(|slot| !self.closed_tabs.contains(slot));
        let free = self.tabs_free().first().copied();
        let slot = free.or_else(|| open.min_by_key(|slot| load(*slot)))?;
        Some((slot, self.on_tab.get(&slot)?.clone()))
    }

    /// Gives the session of `job` a tab when it has calls and the tab it had closed: somebody
    /// closed it before the session began, or before it began again.
    pub(super) fn seat_calls(&mut self, job: &mut Job) {
        let calls = matches!(job.task, Some(Task::Calls { .. }));
        if !calls || self.open_tab(&job.url).is_some() {
            return;
        }
        if let Some((slot, page)) = self.tab_for_calls() {
            job.url = page;
            let now = crate::app::now_ms;
            self.book.worked.entry(slot).or_insert_with(now);
        }
    }

    /// Queues a session for `part` of the calls `all`, on a tab that no other one works in when
    /// there is one ([`Self::tab_for_calls`]).
    fn give_calls(&mut self, part: Vec<Call>, all: &[Call]) {
        let others = all.iter().filter(|call| !part.contains(call));
        let others: Vec<String> = others
            .take(OTHERS)
            .map(|call| format!("{}{}", call.name(), self.done_with(&call.key)))
            .collect();
        let page = self.tab_for_calls().map(|(slot, page)| {
            let now = crate::app::now_ms;
            self.book.worked.entry(slot).or_insert_with(now);
            page
        });
        let mut job = Job::new(page.unwrap_or_else(|| self.target.clone()));
        self.log(
            LineKind::Phase,
            format!("A session gets {} call(s) of the site", part.len()),
            None,
        );
        self.book.open = self.book.open.saturating_sub(part.len());
        self.book.sessions += 1;
        self.book.tasks += part.iter().filter(|call| call.is_task()).count();
        // What this session leaves behind is left over.
        for call in &part {
            self.book.tabless.remove(&call.key);
        }
        self.book
            .taken
            .extend(part.iter().map(|call| call.key.clone()));
        let fields = part
            .iter()
            .map(|call| (call.key.clone(), call.fields.clone()));
        self.book.told_fields.extend(fields);
        job.task = Some(Task::Calls {
            calls: part,
            others,
        });
        self.queue.push_back(job);
    }

    /// Writes down what a session said it tried of its calls `given`: the last line of its
    /// answer. The calls it says nothing of are not finished.
    pub(super) fn note_tried(&mut self, worker: u32, given: &[Call], answer: &str) {
        self.book.ends += 1;
        // Its calls can have got another name since it began.
        let mut given = given.to_vec();
        for call in &mut given {
            call.key = refold(std::mem::take(&mut call.key), &self.book.site);
        }
        let given = &given[..];
        let mut said: Vec<Key> = Vec::new();
        let mut reasons: Vec<(Key, String)> = Vec::new();
        // The parameters it tried, each at its call.
        let mut tried_fields: Vec<(Key, String)> = Vec::new();
        // What it had no time for by name, and all that it wrote, each at its call.
        let mut left_open: Vec<(Key, String)> = Vec::new();
        let mut wrote: Vec<(Key, String)> = Vec::new();
        let no_time = |text: &str| {
            static TIME: LazyLock<Regex> = LazyLock::new(|| {
                Regex::new(r"(?i)\btime\b|시간").expect("built-in pattern compiles")
            });
            TIME.is_match(text)
        };
        let only_time = |text: &str| {
            static ONLY: LazyLock<Regex> = LazyLock::new(|| {
                let words = r"(?i)^\W*(?:(?:no|out of|not enough|ran out of)?\s*time|시간(?:이|\s)*(?:부족|없음|모자람?|초과)?)\W*$";
                Regex::new(words).expect("built-in pattern compiles")
            });
            ONLY.is_match(text)
        };
        // The array can go over several lines, and words can stand behind it.
        let tried = answer.rsplit_once("TRIED").and_then(|(_, tried)| {
            let from = tried.find('[')?;
            let mut values = serde_json::Deserializer::from_str(&tried[from..]).into_iter();
            values.next()?.ok()
        });
        let tried: Option<Value> = tried;
        for call in tried.iter().filter_map(Value::as_array).flatten() {
            let named = call["call"].as_str().unwrap_or_default();
            let (method, path) = named.split_once(' ').unwrap_or(("GET", named));
            let (path, operation) = path.trim().split_once(' ').unwrap_or((path.trim(), ""));
            let url = url::Url::parse(&self.target).and_then(|target| target.join(path));
            let Ok(url) = url else { continue };
            let words = |what: &str| {
                let words = call[what].as_array().into_iter().flatten();
                let words = words.filter_map(Value::as_str).map(str::to_owned);
                words.collect::<Vec<String>>()
            };
            let (weak, held) = (words("weak"), words("held"));
            let mut key = key_of(method, url.as_str(), &self.book.site);
            let of_address = format!("{} {}", key.1, operation.trim());
            let of_address = (key.0.clone(), of_address);
            if self.book.taken.contains(&of_address) {
                key = of_address;
            }
            // One line for all calls of a kind stands for each of them.
            let mut keys = vec![key.clone()];
            if !self.book.taken.contains(&key) {
                let own = given.iter().map(|call| &call.key);
                let mut own: Vec<Key> = own.filter(|own| fits(own, &key)).cloned().collect();
                if own.is_empty() {
                    let mut others = self.book.taken.iter();
                    own.extend(others.find(|other| fits(other, &key)).cloned());
                }
                if !own.is_empty() {
                    keys = own
                        .into_iter()
                        .map(|(_, place)| (key.0.clone(), place))
                        .collect();
                }
            }
            let name = |field: String| field.split('=').next().unwrap_or_default().to_owned();
            let tried_names: Vec<String> = words("fields").into_iter().map(name).collect();
            for name in &tried_names {
                tried_fields.extend(keys.iter().map(|key| (key.clone(), name.clone())));
            }
            // What its session could not try and why. A call with nothing to try has no reason.
            let why = match &call["open"] {
                Value::Object(open) => {
                    let whys = open.values().filter_map(Value::as_str);
                    whys.collect::<Vec<_>>().join(", ")
                }
                other => other.as_str().unwrap_or_default().to_owned(),
            };
            let open: Vec<(String, String)> = match &call["open"] {
                Value::Object(open) => open
                    .iter()
                    .map(|(what, why)| (what.clone(), why.as_str().unwrap_or_default().to_owned()))
                    .collect(),
                other => {
                    let text = other.as_str().unwrap_or_default();
                    let what = text.rsplit_once(':').map_or(text, |(what, _)| what);
                    vec![(what.to_owned(), text.to_owned())]
                }
            };
            for (what, why) in &open {
                // `no time` alone names nothing, and the time of a booking is something.
                let named = !["", "why"].contains(&what.trim()) && !only_time(what);
                if no_time(why) && named {
                    left_open.extend(keys.iter().map(|key| (key.clone(), without_breaks(what))));
                }
            }
            let mut all = [weak.clone(), held.clone()].concat();
            all.extend(open.into_iter().map(|(what, why)| format!("{what} {why}")));
            let all = all.join(" ").to_lowercase();
            wrote.extend(keys.iter().map(|key| (key.clone(), all.clone())));
            let tried = !weak.is_empty() || !held.is_empty();
            match !tried && !why.trim().is_empty() {
                true => reasons.extend(keys.iter().map(|key| (key.clone(), one_line(&why)))),
                false => said.extend(keys.iter().cloned()),
            }
            if tried {
                // It is done, whoever's list it was on.
                for key in keys {
                    let known = self.book.held.entry(key.clone()).or_default();
                    known.extend(held.iter().cloned());
                    let known = self.book.weak.entry(key.clone()).or_default();
                    known.extend(weak.iter().cloned());
                    let known = self.book.tried.entry(key.clone()).or_default();
                    known.extend(tried_names.iter().cloned());
                    self.book.taken.insert(key);
                }
                continue;
            }
            // Heard of on the way and not tried. A second login is nothing another session has.
            let login = [
                "account",
                "login",
                "role",
                "user",
                "계정",
                "로그인",
                "역할",
                "사용자",
            ];
            let lifted = !login.iter().any(|word| why.to_lowercase().contains(word));
            let known = |key: &Key| self.book.taken.iter().any(|taken| fits(taken, key));
            if lifted && !known(&key) {
                let line = format!(
                    "{} (다른 세션이 알게 되었고 시험하지 못했다){}",
                    one_line(named),
                    mark_of(&key)
                );
                self.book.heard.push(Call {
                    key,
                    line,
                    sample: String::new(),
                    fields: Vec::new(),
                });
            }
        }
        // The method of a call that only a script names is found by its session.
        let is = |(method, place): &Key, call: &Call| {
            // `/seats [tutor]` is what is left of `/seats`.
            let whole = call
                .key
                .1
                .split_once(" [")
                .map_or(&*call.key.1, |(whole, _)| whole);
            place == whole && (*method == call.key.0 || call.key.0 == UNKNOWN_METHOD)
        };
        // A parameter that the server listens to and nobody tried keeps its call open, once.
        for call in given
            .iter()
            .filter(|call| said.iter().any(|key| is(key, call)))
        {
            let mut left = call.fields.clone();
            left.retain(|field| {
                let name = field.split('=').next().unwrap_or(field);
                let mut tried = tried_fields.iter();
                !tried.any(|(key, tried)| tried == name && is(key, call))
            });
            if !left.is_empty() {
                self.book.heard.push(call.rest(&left));
            }
        }
        let mut left: Vec<String> = Vec::new();
        // What a session names and has no time for is a task of its own, once.
        let whats = |call: &Call| -> Vec<String> {
            let mut whats: Vec<String> = Vec::new();
            for (_, what) in left_open.iter().filter(|(key, _)| is(key, call)) {
                if !whats.contains(what) {
                    whats.push(what.clone());
                }
            }
            whats
        };
        for call in given
            .iter()
            .filter(|call| said.iter().any(|key| is(key, call)))
        {
            let mut whats = whats(call);
            if call.is_task() {
                left.extend(whats.iter().map(|what| format!("{}: {what}", call.name())));
                continue;
            }
            // Its line told it so, and no session before it did it.
            let whole = call.whole();
            if !whats.is_empty() {
                *self.book.named.entry(whole.clone()).or_default() += 1;
            }
            let before = [&self.book.held, &self.book.weak];
            let before = before
                .iter()
                .filter_map(|words| words.get(&whole))
                .flatten();
            let before: Vec<String> = before.map(|word| word.to_lowercase()).collect();
            for mark in marks_of(&whole) {
                let mut words = wrote.iter().filter(|(key, _)| is(key, call));
                if call.line.contains(&format!("({mark})"))
                    && !words.any(|(_, words)| words.contains(mark))
                    && !before.iter().any(|word| word.contains(mark))
                {
                    whats.insert(0, mark.to_owned());
                }
            }
            if !whats.is_empty() {
                self.book.leave(call, whats);
            }
        }
        // It tries calls that it finds on the way as well, and leaves some of that open.
        let mut others: BTreeMap<&Key, Vec<String>> = BTreeMap::new();
        for (key, what) in &left_open {
            if !given.iter().any(|call| is(key, call)) && said.contains(key) {
                others.entry(key).or_default().push(what.clone());
            }
        }
        for (key, whats) in others {
            let call = Call {
                key: key.clone(),
                line: String::new(),
                sample: String::new(),
                fields: Vec::new(),
            };
            *self.book.named.entry(key.clone()).or_default() += 1;
            self.book.leave(&call, whats);
        }
        for call in given
            .iter()
            .filter(|call| !said.iter().any(|key| is(key, call)))
        {
            let why = reasons
                .iter()
                .find(|(key, _)| is(key, call))
                .map(|(_, why)| why);
            // It ended with its tools used up, and not because the call cannot be tried.
            let no_time = why.is_some_and(|why| {
                let why = why.to_lowercase();
                ["time", "시간"].iter().any(|word| why.contains(word))
            });
            if no_time && self.book.again.insert(call.key.clone()) {
                self.book.taken.remove(&call.key);
                let mut call = call.clone();
                let whats = whats(&call);
                if !whats.is_empty() {
                    let whats = without_breaks(&whats.join("; "));
                    call.line.push_str(&format!("; 먼저 이것을 한다: {whats}"));
                }
                self.book.heard.push(call);
                continue;
            }
            left.push(match why {
                Some(why) => format!("{}: {why}", call.name()),
                None => call.name(),
            });
        }
        self.record(
            "tried",
            json!({ "worker": worker_name(worker), "calls": tried, "unfinished": left }),
        );
        self.book.unfinished.extend(left);
    }

    /// The calls that have no result, for the report: those whose session said nothing about
    /// them or could not try them, and those that no session got.
    pub(super) fn calls_notes(&self, lang: Lang) -> Vec<String> {
        let (unfinished, untried) = (&self.book.unfinished, &self.book.untried);
        let all = [("scan.unfinished", unfinished), ("scan.untried", untried)];
        all.into_iter()
            .filter_map(|(key, calls)| names_note(lang, key, calls, OTHERS))
            .collect()
    }

    /// What the sessions so far found at the call `key`, for the prompt of the next one.
    fn done_with(&self, key: &Key) -> String {
        let of = |words: &HashMap<Key, Vec<String>>, what: &str| {
            let words = words.get(key).filter(|words| !words.is_empty())?;
            let words: BTreeSet<String> = words.iter().map(|word| one_line(word)).collect();
            let words: Vec<String> = words.into_iter().take(12).collect();
            Some(format!("{what}: {}", words.join(", ")))
        };
        let done = [of(&self.book.weak, "약점"), of(&self.book.held, "막힘")];
        let done: Vec<String> = done.into_iter().flatten().collect();
        match done.is_empty() {
            true => String::new(),
            false => format!(" (시험했다. {})", done.join("; ")),
        }
    }

    /// Whether a session of calls that others left works for nothing: it is the last one,
    /// `alone`, and found nothing for a while. The whole scan waits for it.
    fn is_done_finding(&mut self, turn: &Turn, alone: bool) -> bool {
        let now = Instant::now();
        let found = turn.outcome.finding_adds;
        let last = self.book.finds.entry(turn.id).or_insert((0, now));
        if last.0 != found {
            *last = (found, now);
        }
        // Each of its calls was heard of or left by another one. A call that is new to all
        // has its whole time.
        let left = |call: &Call| {
            let key = refold(call.key.clone(), &self.book.site);
            self.book.heard.iter().any(|heard| heard.key == key)
        };
        let task = turn.job.as_ref().and_then(|job| job.task.as_ref());
        let (of_left, tasks) = match task {
            Some(Task::Calls { calls, .. }) => {
                (calls.iter().all(left), calls.iter().any(Call::is_task))
            }
            _ => (false, false),
        };
        let quiet = match (found, tasks) {
            (0, true) => TASK_BEGINS,
            (0, false) => BEGINS,
            _ => QUIET,
        };
        alone && of_left && last.1.elapsed() >= quiet
    }

    /// Tells a session of calls to write down what it has once it used its tools, or once it is
    /// `alone` and finds nothing more.
    pub(super) fn ask_to_end(&mut self, turn: &mut Turn, alone: bool) {
        let task = turn.job.as_ref().and_then(|job| job.task.as_ref());
        let Some(Task::Calls { calls, .. }) = task else {
            return;
        };
        let most = TOOLS * (calls.len() + 1);
        let quiet = self.is_done_finding(turn, alone);
        let ends = quiet || usize::from(turn.calls) >= most;
        // An interrupt takes the call along that is on its way, and a finding with it.
        let saves = turn
            .outcome
            .saves
            .is_some_and(|since| since.elapsed() < SAVES);
        if turn.done || !ends || saves || !self.book.told.insert(turn.id) {
            return;
        }
        if quiet {
            // What it leaves goes to no other session: the report names it.
            let task = turn.job.as_ref().and_then(|job| job.task.as_ref());
            if let Some(Task::Calls { calls, .. }) = task {
                let keys = calls.iter().map(|call| call.key.clone());
                self.book.again.extend(keys);
            }
        }
        // A CLI that is gone says so by itself at the next drain.
        if let Some(session) = turn.session.as_mut() {
            let _ = session.interrupt_with(END_PROMPT);
        }
        let line = match quiet {
            true => "The last session finds nothing more and is told to end".to_owned(),
            false => format!("A session used {most} tools and is told to end"),
        };
        self.log(LineKind::Phase, line, None);
        self.record(
            "told_to_end",
            json!({ "worker": worker_name(turn.id), "tools": turn.calls, "alone": quiet }),
        );
    }

    /// Whether a session tried the kind `check` on `endpoint` and the site refused it. `param` is
    /// what the check wrote into, if it did.
    pub(super) fn held(&self, endpoint: &str, check: &str, param: Option<&str>) -> Held {
        let (method, url) = endpoint.split_once(' ').unwrap_or(("GET", endpoint));
        let key = key_of(method, url, &self.book.site);
        let of = |own: &Key, words: &Vec<String>| {
            let tried = self.book.tried.get(own).into_iter().flatten();
            let mut tried = tried.map(String::as_str);
            let there = param.is_none_or(|param| tried.any(|name| is_one_of(param, name)));
            let refused = words.iter().filter(|word| means(word, check));
            let refused = refused.map(|word| match there && is_just(word, check) {
                true => Held::Here,
                false => Held::Near,
            });
            refused.max().unwrap_or(Held::No)
        };
        match self.book.held.get(&key) {
            Some(words) => of(&key, words),
            None => {
                let held = self.book.held.iter();
                let held = held.filter(|(own, _)| fits(own, &key));
                held.map(|(own, words)| of(own, words))
                    .max()
                    .unwrap_or(Held::No)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use rever_cli_spec::shelf::ShelfSite;
    use rever_core::traffic::StoredRequest;
    use rever_scan_report::ReportMeta;
    use rever_tools_redteam::findings::Finding;

    use super::super::probes::Probe;
    use super::*;
    use crate::agent::AgentSession;
    use crate::scan_report::report_input;
    use crate::scan_report::tests::{site, structure};

    const LAB: &str = "http://127.0.0.1:8099/";

    fn call(id: &str, method: &str, path: &str) -> CapturedRequest {
        CapturedRequest::from(&StoredRequest {
            request_id: id.to_owned(),
            method: method.to_owned(),
            url: format!("{LAB}{path}"),
            resource_type: "Fetch".to_owned(),
            status: Some(200),
            mime_type: Some("application/json".to_owned()),
            ..StoredRequest::default()
        })
    }

    fn named(method: &str, path: &str, by: NamedBy) -> Named {
        Named {
            method: method.to_owned(),
            url: format!("{LAB}{path}"),
            by,
        }
    }

    #[test]
    fn a_call_is_listed_once_with_all_that_is_known_of_it() {
        let mut page = call("p", "GET", "beds?view=1");
        page.resource_type = "Document".to_owned();
        let captured = [
            page,
            call("c", "GET", "api/beds?near=a"),
            call("d", "GET", "api/beds?near=b&page=2"),
            call("b", "GET", "api/beds/7"),
            call("a", "GET", "api/beds/9"),
            call("w", "POST", "api/beds/9/water"),
        ];
        let script = |method: &str, path: &str| named(method, path, NamedBy::Script);
        let form = |method: &str, path: &str| {
            let by = NamedBy::Form {
                fields: vec!["day".into(), "bed (max 9)".into()],
                odd: String::new(),
            };
            named(method, path, by)
        };
        let site = port_key(LAB).unwrap();
        let more = [
            script("GET", "api/beds/:id"),
            script("DELETE", "api/beds/:id"),
            script("?", "api/beds"),
            script("?", "api/tools"),
            form("POST", "visit"),
            form("GET", "api/beds"),
            named("GET", "about", NamedBy::Page("s".into())),
        ];
        let more = Site {
            named: more.into(),
            ..Site::default()
        };
        let mut more = more;
        for (id, text) in [("b", "받은 답: {}"), ("s", "화면의 글: Us"), ("w", "")] {
            more.samples.insert(id.to_owned(), text.to_owned());
        }
        let calls = site_calls(&captured, &site, &more, &[]);
        let samples: Vec<&str> = calls.iter().map(|call| call.sample.as_str()).collect();
        assert_eq!(
            samples,
            ["화면의 글: Us", "", "", "받은 답: {}", "", "", ""]
        );
        let lines: Vec<String> = calls.into_iter().map(|call| call.line).collect();
        assert_eq!(
            lines,
            [
                "GET /about (서버가 만든 페이지, 요청 s)",
                "GET /api/beds?near=a (요청 c, HTTP 200); ?near&page 로도 부른다; 폼 칸: day, bed (max 9)",
                "DELETE /api/beds/:id (스크립트에만 있다. 아직 아무도 부르지 않았다); 되돌리는 호출이다(dependent)",
                "GET /api/beds/7 (요청 b, HTTP 200); 같은 종류의 주소가 2개다: 7, 9",
                "POST /api/beds/9/water (요청 w, HTTP 200)",
                "/api/tools (스크립트에만 있다. 메서드도 거기서 찾는다)",
                "POST /visit (폼. 칸: day, bed (max 9). 아직 아무도 보내지 않았다)",
            ]
        );
    }

    /// An address that takes many operations is as many calls, and none of its own.
    #[test]
    fn the_operations_of_an_address_are_calls() {
        let does = |name: &str, request: Option<(&str, u16)>| {
            let request = request.map(|(id, status)| (id.to_owned(), status));
            let name = name.to_owned();
            named("POST", "graphql", NamedBy::Operation { name, request })
        };
        let site = Site {
            named: vec![
                does("AddBed", Some(("g1", 200))),
                does("Beds", Some(("g2", 401))),
                does("MoveBed", None),
                // A session sent it to try something.
                does("Beds2", Some(("own", 200))),
            ],
            ..Site::default()
        };
        let captured = [call("g1", "POST", "graphql"), call("g2", "POST", "graphql")];
        let mut scan = ScanRun::new(LAB, 4, "full");
        let calls = site_calls(&captured, &port_key(LAB).unwrap(), &site, &[]);
        let lines: Vec<&str> = calls.iter().map(|call| call.line.as_str()).collect();
        assert_eq!(
            lines,
            [
                "POST /graphql AddBed (요청 g1, HTTP 200)",
                "POST /graphql Beds (요청 g2, HTTP 401)",
                "POST /graphql MoveBed (스크립트에만 있다. 아직 아무도 부르지 않았다)",
            ]
        );
        scan.give_calls(calls.clone(), &calls);
        assert!(scan.is_in_book(&format!("POST {LAB}graphql")));
        assert!(!scan.is_in_book(&format!("POST {LAB}graph")));
        let answer = r#"TRIED [{"call":"POST /graphql AddBed","weak":["idor"]},{"call":"POST /graphql MoveBed","held":["idor"]}]"#;
        scan.note_tried(1, &calls, answer);
        assert_eq!(scan.book.unfinished, ["POST /graphql Beds"]);
    }

    /// One path that has all the pages of a site has as many calls, for the sessions and for
    /// the checks.
    #[test]
    fn the_screens_of_a_path_are_calls() {
        let screen = |name: &str| format!("office.php?page={name}");
        let page = |name: &str| named("GET", &screen(name), NamedBy::Page(name.to_owned()));
        let mut scan = ScanRun::new(LAB, 4, "full");
        scan.book.site = Site {
            named: vec![page("keys"), page("people")],
            screens: [("/office.php".to_owned(), "page".to_owned())].into(),
            ..Site::default()
        };
        let sent = |id: &str, name: &str| call(id, "POST", &screen(name));
        let captured = [sent("a", "keys"), sent("b", "people"), sent("c", "keys")];
        let calls = site_calls(&captured, &port_key(LAB).unwrap(), &scan.book.site, &[]);
        let names: Vec<String> = calls.iter().map(Call::name).collect();
        assert_eq!(
            names,
            [
                "GET /office.php?page=keys",
                "POST /office.php?page=keys",
                "GET /office.php?page=people",
                "POST /office.php?page=people",
            ]
        );
        scan.give_calls(calls.clone(), &calls);
        let answer = r#"TRIED [{"call":"GET /office.php?page=people","held":["idor"]},{"call":"POST /office.php?page=keys","held":["csrf"]},{"call":"POST /office.php?page=people","held":["csrf"]}]"#;
        scan.note_tried(1, &calls, answer);
        assert_eq!(scan.book.unfinished, ["GET /office.php?page=keys"]);
        let mut checked = vec![format!("POST {LAB}{}", screen("keys"))];
        scan.add_screens(&mut checked, &captured);
        let checked = scan.one_of_each(checked);
        assert_eq!(checked.len(), 2, "{checked:?}");
    }

    /// A firewall and a wrong state refuse a call of a page with a 405 too. Only the sender tells
    /// it from what a session tried, in this scan (`own`) or in the one before it.
    #[test]
    fn a_method_that_a_session_only_tried_is_no_call_and_one_that_a_page_sent_is() {
        let row = |id: &str, method: &str, path: &str, status: u16| {
            let mut row = call(id, method, path);
            row.status = Some(status);
            row
        };
        let mut captured = vec![
            row("p1", "GET", "api/orders", 200),
            row("p2", "POST", "api/orders", 405),
            row("p3", "GET", "api.php?do=list", 200),
            row("p4", "POST", "api.php?do=save", 405),
            // A script has it as `? /api/parts`.
            row("p5", "GET", "api/parts", 200),
            row("p6", "PUT", "api/parts", 405),
            row("s1", "DELETE", "api/parts", 405),
            row("s2", "PATCH", "api/orders", 501),
            // One address for a call of the site, and two by what stands in them.
            row("p7", "GET", "api/guide/7", 200),
            row("s3", "PUT", "api/guide/%7Bid%7D", 405),
            // Nobody but a session saw that something is there.
            row("s4", "GET", "api/found", 200),
            row("s5", "DELETE", "api/found", 405),
            row("s6", "POST", "api/alone", 405),
            row("p11", "GET", "api/gone", 404),
            row("s13", "DELETE", "api/gone", 405),
            // The site took it, or said who may.
            row("s7", "PUT", "api/orders", 403),
            // A page used the method here itself, with another query or without luck.
            row("s8", "GET", "api.php?keep=1", 405),
            row("s9", "PUT", "api/parts?force=1", 405),
            // A session clicked, and the page sent what its form and its script name.
            row("p10", "GET", "login", 200),
            row("s10", "POST", "login", 405),
            row("s11", "PUT", "login", 405),
        ];
        for (id, method, port, status) in [
            ("p8", "GET", 3000, 200),
            ("p9", "POST", 3000, 405),
            // Nobody but this one was at the address.
            ("s12", "PUT", 3001, 405),
        ] {
            let mut other_port = row(id, method, "", status);
            other_port.url = format!("http://127.0.0.1:{port}/api/seats");
            other_port.initiator = port_key(LAB);
            captured.push(other_port);
        }
        let form = NamedBy::Form {
            fields: vec!["name".to_owned()],
            odd: String::new(),
        };
        let of_site = vec![
            named(UNKNOWN_METHOD, "api/parts", NamedBy::Script),
            named("POST", "login", form),
            named("PUT", "login", NamedBy::Script),
        ];
        let of_session = captured.iter().map(|row| row.request_id.clone());
        let of_session: Vec<String> = of_session.filter(|id| id.starts_with('s')).collect();
        for this_scan in [false, true] {
            let mut row = Row::with(
                None,
                vec![LAB.to_owned()],
                captured.clone(),
                of_site.clone(),
            );
            for id in &of_session {
                row.scan.session_calls.note(id);
                if this_scan {
                    row.scan.book.own.insert(id.clone());
                }
            }
            for _ in 0..12 {
                row.pump();
            }
            let prompts = row.prompts.concat();
            let checked = row.scan.probe_plan.iter();
            let checked: Vec<&str> = checked.map(|plan| plan.endpoint.as_str()).collect();
            for line in [
                "POST /api/orders (요청 p2, HTTP 405)",
                "POST /api.php?do=save (요청 p4, HTTP 405)",
                "PUT /api/parts (요청 p6, HTTP 405)",
                "POST /api/seats (요청 p9, HTTP 405)",
            ] {
                assert!(prompts.contains(line), "{line}: {prompts}");
                let (call, _) = line.split_once(" (").unwrap();
                let (method, path) = call.split_once(" /").unwrap();
                let there = |it: &&str| it.starts_with(method) && it.ends_with(path);
                assert!(checked.iter().any(there), "{call}: {checked:?}");
            }
            for tried in ["s1", "s2", "s3"] {
                assert!(!prompts.contains(&format!("요청 {tried},")), "{prompts}");
            }
            for tried in ["DELETE /api/parts", "PATCH /api/orders", "PUT /api/guide"] {
                let (method, path) = tried.split_once(" /").unwrap();
                let there = |it: &&str| it.starts_with(method) && it.contains(path);
                assert!(!checked.iter().any(there), "{tried}: {checked:?}");
            }
            for kept in ["s4", "s5", "s6", "s7", "s10", "s11", "s12", "s13"] {
                let in_list = prompts.contains(&format!("요청 {kept},"));
                assert_eq!(in_list, !this_scan, "{kept}: {prompts}");
            }
            for kept in [
                "DELETE http://127.0.0.1:8099/api/found",
                "DELETE http://127.0.0.1:8099/api/gone",
                "PUT http://127.0.0.1:8099/api/orders",
                "GET http://127.0.0.1:8099/api.php?keep=1",
                "PUT http://127.0.0.1:8099/api/parts?force=1",
                "POST http://127.0.0.1:8099/login",
                "PUT http://127.0.0.1:8099/login",
                "PUT http://127.0.0.1:3001/api/seats",
            ] {
                assert!(checked.contains(&kept), "{kept}: {checked:?}");
            }
        }
    }

    /// The report and the number of endpoints go by the sender too, and keep a call in doubt.
    #[test]
    fn a_method_that_a_session_only_tried_is_not_counted_and_not_in_the_report() {
        let sent = |id: &str, method: &str, path: &str, status: u16| StoredRequest {
            request_id: id.to_owned(),
            method: method.to_owned(),
            url: format!("{LAB}{path}"),
            resource_type: "Fetch".to_owned(),
            status: Some(status),
            ..StoredRequest::default()
        };
        let mut rows = vec![
            sent("p1", "GET", "api/orders", 200),
            // A firewall can refuse a call of a page like that.
            sent("p2", "POST", "api/orders", 405),
            sent("s1", "DELETE", "api/orders", 405),
            sent("s2", "PATCH", "api/orders", 501),
            sent("p3", "PUT", "api/orders", 405),
            sent("s3", "PUT", "api/orders", 405),
            // Nobody but a session saw that something is there.
            sent("s4", "POST", "api/alone", 405),
            // A form names it.
            sent("p4", "GET", "login", 200),
            sent("s5", "POST", "login", 405),
        ];
        let mut scan = ScanRun::new(LAB, 4, "full");
        for row in rows.iter().filter(|row| row.request_id.starts_with('s')) {
            scan.session_calls.note(&row.request_id);
        }
        let form = NamedBy::Form {
            fields: vec!["name".to_owned()],
            odd: String::new(),
        };
        scan.book.site.named = vec![named("POST", "login", form)];
        let mut look = |rows: &[StoredRequest]| {
            for row in rows {
                scan.capture
                    .lock()
                    .unwrap()
                    .map
                    .observe(row, &mut Vec::new());
            }
            let captured: Vec<_> = rows.iter().map(CapturedRequest::from).collect();
            scan.leave_out_tried(&captured);
            let rows = report_rows(&scan, &[]);
            assert_eq!(scan.site_endpoints(), rows.len());
            rows
        };
        let mut kept = vec![
            "GET /api/orders",
            "GET /login",
            "POST /api/alone",
            "POST /api/orders",
            "POST /login",
            "PUT /api/orders",
        ];
        assert_eq!(look(&rows), kept);
        // The capture let go of a try, and a page sends the other one after all.
        rows.retain(|row| row.request_id != "s1");
        rows.push(sent("p5", "PATCH", "api/orders", 405));
        kept.insert(2, "PATCH /api/orders");
        assert_eq!(look(&rows), kept);
        // The page of a map that has nothing but a try: the shelf, which has it too, does not
        // stand in for that map.
        let mut scan = ScanRun::new(LAB, 4, "full");
        let page = StoredRequest {
            resource_type: "Document".to_owned(),
            ..sent("p1", "GET", "login", 200)
        };
        let tried = sent("s1", "DELETE", "login", 405);
        scan.session_calls.note("s1");
        scan.capture.lock().unwrap().take_in(&tried);
        scan.leave_out_tried(&[&page, &tried].map(CapturedRequest::from));
        let shelf = [site(
            "http://127.0.0.1:8099",
            vec![structure("DELETE", "/login")],
        )];
        assert!(report_rows(&scan, &shelf).is_empty());
    }

    /// A page is refused where a request without an Origin gets through.
    #[test]
    fn a_method_that_a_tool_got_through_or_that_has_a_finding_is_no_mere_try() {
        let row = |id: &str, method: &str, status: u16| StoredRequest {
            request_id: id.to_owned(),
            resource_type: "Fetch".to_owned(),
            ..sent_for("me", method, "api/orders", status)
        };
        let rows = [
            row("p1", "GET", 200),
            row("s1", "DELETE", 405),
            row("s2", "PUT", 501),
        ];
        let captured = rows.each_ref().map(CapturedRequest::from);
        let counted = |sent: Option<StoredRequest>, title: Option<&str>| {
            let mut scan = ScanRun::new(LAB, 4, "full");
            for row in &rows {
                let mut capture = scan.capture.lock().unwrap();
                capture.map.observe(row, &mut Vec::new());
            }
            for id in ["s1", "s2"] {
                scan.session_calls.note(id);
            }
            let sent: Vec<_> = sent.into_iter().map(Arc::new).collect();
            scan.read_sent_with(move || sent.clone());
            let found = title.map(|title| {
                let found = json!({
                    "id": "f", "title": title, "category": "auth", "severity": "high",
                    "status": "validated", "url": format!("{LAB}api/orders")
                });
                Finding(found.as_object().unwrap().clone())
            });
            let found: Vec<_> = found.into_iter().collect();
            scan.read_findings_with(move || found.clone());
            scan.leave_out_tried(&captured);
            let rows = report_rows(&scan, &[]);
            assert_eq!(scan.site_endpoints(), rows.len());
            rows
        };
        let (read, delete) = ("GET /api/orders", "DELETE /api/orders");
        assert_eq!(counted(None, None), [read]);
        let by_tool = |status| Some(row("sent-1", "DELETE", status));
        assert_eq!(counted(by_tool(204), None), [delete, read]);
        assert_eq!(counted(by_tool(403), None), [read]);
        // Rever wrote this one down, and the site answered nothing.
        let seen = by_tool(200).map(|row| StoredRequest {
            resource_type: SEEN_IN_PAGE.to_owned(),
            ..row
        });
        assert_eq!(counted(seen, None), [read]);
        let of_method = "DELETE /api/orders: anybody deletes an order";
        assert_eq!(counted(None, Some(of_method)), [delete, read]);
        // One without a method is about the address, which has a row.
        assert_eq!(counted(None, Some("Orders without a limit")), [read]);
    }

    /// The rows of the report of a Red Team scan.
    fn report_rows(scan: &ScanRun, shelf: &[ShelfSite]) -> Vec<String> {
        let seen = scan.capture.lock().unwrap().map.sorted();
        let meta = ReportMeta::default();
        let mut input = report_input(meta, LAB, &seen, &[], shelf, Vec::new(), String::new());
        scan.drop_tried(&seen, &mut input.endpoints);
        let rows = input.endpoints.iter();
        let mut rows: Vec<_> = rows
            .map(|row| format!("{} {}", row.method, row.path))
            .collect();
        rows.sort();
        rows
    }

    #[test]
    fn an_answer_of_another_host_of_the_site_makes_no_call_a_try() {
        let at = |id: &str, method: &str, host: &str, status: u16| {
            let mut row = call(id, method, "");
            row.url = format!("https://{host}.example.com/orders");
            row.status = Some(status);
            row
        };
        let captured = [
            at("p1", "GET", "api", 200),
            at("s1", "POST", "app", 405),
            at("s2", "POST", "api", 405),
        ];
        let scan = ScanRun::new("https://www.example.com/", 4, "full");
        for id in ["s1", "s2"] {
            scan.session_calls.note(id);
        }
        let kept = scan.without_tried(&captured);
        let kept: Vec<&str> = kept.iter().map(|row| row.request_id.as_str()).collect();
        assert_eq!(kept, ["p1", "s1"]);
    }

    #[test]
    fn the_calls_of_sessions_are_kept_as_long_as_the_capture_can_hold_them() {
        let calls = SessionCalls::default();
        for n in 0..=SCAN_ENTRIES {
            calls.note(&n.to_string());
        }
        let kept = calls.0.lock().unwrap();
        assert_eq!((kept.len(), kept[0].as_str()), (SCAN_ENTRIES, "1"));
    }

    /// A session that used up its tools leaves calls behind. They go to one more, and what that
    /// one leaves is named. Two sessions at most begin for what is left over.
    #[test]
    fn a_call_that_nobody_had_time_for_gets_one_more_session() {
        let mut row = Row::of(
            1,
            vec![call("a", "GET", "api/one"), call("b", "GET", "api/two")],
            Vec::new(),
        );
        while row.scan.book.sessions == 0 {
            row.pump();
        }
        let given = site_calls(
            &row.captured,
            &port_key(LAB).unwrap(),
            &Site::default(),
            &[],
        );
        let answer = r#"TRIED [{"call":"GET /api/one","held":["idor"]},{"call":"GET /api/two","open":{"why":"no time"}}]"#;
        let before = row.scan.book.unfinished.clone();
        row.scan.note_tried(1, &given, answer);
        assert_eq!(row.scan.book.unfinished, before);
        row.scan.phase = Phase::Workers;
        row.pump();
        assert_eq!((row.scan.book.sessions, row.scan.book.late), (2, 1));
        let asked = row.prompts.iter();
        let asked = asked.filter(|prompt| prompt.contains("* GET /api/two (요청 b"));
        assert_eq!(asked.count(), 2);
        row.scan.note_tried(
            2,
            &given[1..],
            &answer.replace("GET /api/one", "GET /api/none"),
        );
        assert_eq!(
            row.scan.book.unfinished.last().unwrap(),
            "GET /api/two: no time"
        );
        for name in ["three", "four"] {
            let heard = format!(r#"TRIED [{{"call":"GET /api/{name}","open":{{"why":"late"}}}}]"#);
            row.scan.note_tried(3, &[], &heard);
            row.scan.phase = Phase::Workers;
            row.pump();
        }
        assert_eq!(
            (row.scan.book.sessions, &*row.scan.book.untried),
            (3, &["GET /api/four".to_owned()][..])
        );
    }

    #[test]
    fn a_socket_is_a_call_with_its_whole_address() {
        let mut live = call("w", "GET", "");
        live.url = "ws://127.0.0.1:8099/live?room=7".to_owned();
        live.resource_type = "WebSocket".to_owned();
        live.status = Some(101);
        let calls = site_calls(&[live], &port_key(LAB).unwrap(), &Site::default(), &[]);
        assert_eq!(
            calls[0].line,
            "GET /live?room=7 (웹소켓, 주소 ws://127.0.0.1:8099/live?room=7) (요청 w, HTTP 101)"
        );
        let calls = [(calls[0].line.as_str(), "")];
        let prompt = super::super::prompts::calls_prompt(None, LAB, &calls, &[], true);
        assert!(prompt.contains("ws_send({url, payload"), "{prompt}");
    }

    /// The server listens to more than the pages send. What nobody tried of it goes to one more
    /// session, and not twice.
    #[test]
    fn a_parameter_that_nobody_tried_keeps_its_call_open_once() {
        let mut scan = ScanRun::new(LAB, 4, "full");
        let captured = [call("a", "GET", "api/seats?q=x")];
        let site = Site {
            fields: vec![(
                format!("{LAB}api/seats?q=x"),
                vec!["tutor".to_owned(), "debug=1".to_owned()],
            )],
            ..Site::default()
        };
        let calls = site_calls(&captured, &port_key(LAB).unwrap(), &site, &[]);
        assert!(
            calls[0].line.ends_with("파라미터: tutor, debug=1"),
            "{}",
            calls[0].line
        );
        scan.give_calls(calls.clone(), &calls);
        // What it tried at another call says nothing of this one.
        let answer = r#"TRIED [{"call":"GET /api/rooms","fields":["tutor"],"held":["sqli"]},{"call":"GET /api/seats","fields":["q","debug=1"],"held":["sqli"]}]"#;
        scan.note_tried(1, &calls, answer);
        let left = scan.book.heard.clone();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].name(), "GET /api/seats [tutor]");
        assert!(scan.book.unfinished.is_empty());
        scan.give_calls(left.clone(), &left);
        let writes = Site {
            unsent: vec![(
                "PATCH".to_owned(),
                format!("{LAB}api/orders/7"),
                vec!["price".to_owned()],
            )],
            ..Site::default()
        };
        let write = [call("w", "PATCH", "api/orders/9")];
        let line = &site_calls(&write, &port_key(LAB).unwrap(), &writes, &[])[0].line;
        assert!(line.ends_with("보내지 않는 필드: price"), "{line}");
        let answer = r#"TRIED [{"call":"GET /api/seats","fields":["tutor"],"weak":["idor"]}]"#;
        scan.note_tried(2, &left, answer);
        assert_eq!((scan.book.heard.len(), scan.book.unfinished.len()), (1, 0));
        // One that was found after the call was given out is one more call, once.
        let mut later = calls;
        later[0].fields.push("hidden=1".to_owned());
        scan.hear_of_fields(&later);
        scan.hear_of_fields(&later);
        let heard: Vec<String> = scan.book.heard.iter().map(Call::name).collect();
        assert_eq!(
            heard,
            ["GET /api/seats [tutor]", "GET /api/seats [hidden=1]"]
        );
    }

    /// The pages of one kind are one line that names them, and of numbers it names two.
    #[test]
    fn a_line_says_how_many_addresses_its_call_has() {
        let page = |path: &str| named("GET", path, NamedBy::Page(format!("r-{path}")));
        let mut site = Site {
            named: ["texts/lift", "texts/bins", "texts/for-us", "texts/ask"]
                .map(page)
                .into(),
            ..Site::default()
        };
        site.items.add("GET", "/texts/{id}");
        site.items.add("GET", "/texts/ask");
        let captured: Vec<CapturedRequest> = (1..=9)
            .map(|n| call(&format!("c{n}"), "GET", &format!("api/beds/{n}/soil?x={n}")))
            .collect();
        let closed = [format!("{LAB}texts/roof"), format!("{LAB}other")];
        let lines: Vec<String> = site_calls(&captured, &port_key(LAB).unwrap(), &site, &closed)
            .into_iter()
            .map(|call| call.line)
            .collect();
        assert_eq!(
            lines,
            [
                "GET /api/beds/1/soil?x=1 (요청 c1, HTTP 200); 같은 종류의 주소가 9개다: 1, 2, …",
                "GET /texts/lift (서버가 만든 페이지, 요청 r-texts/lift); 같은 종류의 주소가 4개다: bins, for-us, lift, roof",
                "GET /texts/ask (서버가 만든 페이지, 요청 r-texts/ask)",
            ]
        );
    }

    #[test]
    fn two_pages_of_a_kind_are_opened_and_every_kind_comes_first() {
        let page = |path: &str| format!("{LAB}{path}");
        let pages = [
            "",
            "beds",
            "beds/1",
            "beds/2",
            "beds/3",
            "beds/Tq7LmZ0xVb3KdR9w",
            "beds?kind=a",
            "beds?kind=b",
            "beds?kind=c",
            "me?tab=orders",
            "me?tab=safety",
            "tools",
        ];
        let kept = |most: usize| of_each_kind(pages.iter().map(|p| page(p)).collect(), most);
        let expected = [
            "",
            "beds",
            "beds/1",
            "beds?kind=a",
            "me?tab=orders",
            "me?tab=safety",
            "tools",
            "beds/2",
            "beds?kind=b",
        ];
        assert_eq!(kept(20), expected.map(page));
        assert_eq!(kept(3), ["", "beds", "beds/1"].map(page));
    }

    /// A scan whose sessions are only written down: each gets a prompt and never starts.
    struct Row {
        scan: ScanRun,
        captured: Vec<CapturedRequest>,
        prompts: Vec<String>,
        tabs: usize,
        /// The links of each page.
        linked: Vec<String>,
        /// The checks of the machine, and whether they were asked for beside the sessions.
        checks: Vec<(bool, Vec<Probe>)>,
        /// The tabs that are open, the most of them at once and the page of each that opened.
        open: Vec<usize>,
        most: usize,
        opened: Vec<String>,
        /// The pages that were loaded into the tab they have.
        loaded: Vec<String>,
        /// The tab each session was told, and whether it was open then.
        told: Vec<Option<(usize, bool)>>,
        /// One page after the other gives its links, one with each pump: these wait.
        unread: Option<VecDeque<usize>>,
        /// Whether a page is read with each pump.
        reads: bool,
        /// The page that closes its tab by itself.
        closes: Option<String>,
        /// Whether no tab opens.
        fails: bool,
        /// The sessions start and work until [`Self::end_session`].
        works: Option<super::super::Scratch>,
    }

    impl Row {
        fn of(pages: usize, captured: Vec<CapturedRequest>, named: Vec<Named>) -> Self {
            let pages = (1..=pages).map(|n| format!("{LAB}page{n}"));
            Self::with(None, pages.collect(), captured, named)
        }

        /// A site with its start page and `pages` more, which are read one after the other, and
        /// sessions that work.
        fn at_work(agents: usize, pages: usize, calls: usize) -> Self {
            let captured = (0..calls)
                .map(|n| call(&format!("r{n}"), "GET", &format!("api/part{n:02}")))
                .collect();
            let links = (1..=pages).map(|n| format!("{LAB}page{n}"));
            let links = [LAB.to_owned()].into_iter().chain(links).collect();
            let mut row = Self::with(Some(agents), links, captured, Vec::new());
            row.unread = Some(VecDeque::new());
            row.works = Some(working_cli());
            row
        }

        fn with(
            agents: Option<usize>,
            links: Vec<String>,
            captured: Vec<CapturedRequest>,
            named: Vec<Named>,
        ) -> Self {
            let mut scan = ScanRun::new(LAB, None, "full");
            scan.read_site_with(move || Site {
                named: named.clone(),
                ..Site::default()
            });
            scan.set_agents(agents);
            scan.links = links;
            let mut actions = Vec::new();
            scan.enter_workers(&mut |_| Err("no session".to_owned()), &[], &mut actions);
            let mut row = Self {
                scan,
                captured,
                prompts: Vec::new(),
                tabs: 0,
                linked: Vec::new(),
                checks: Vec::new(),
                open: Vec::new(),
                most: 0,
                opened: Vec::new(),
                loaded: Vec::new(),
                told: Vec::new(),
                unread: None,
                reads: true,
                closes: None,
                fails: false,
                works: None,
            };
            row.answer(actions);
            row
        }

        fn answer(&mut self, actions: Vec<ScanAction>) {
            for action in actions {
                match action {
                    ScanAction::OpenTab(url) if self.fails => {
                        self.scan.tab_opened(&url, None);
                        self.opened.push(url);
                    }
                    ScanAction::OpenTab(url) => {
                        self.tabs += 1;
                        self.open.push(self.tabs);
                        self.most = self.most.max(self.open.len());
                        self.scan.tab_opened(&url, Some(self.tabs));
                        if self.closes.as_ref() == Some(&url) {
                            self.close(self.tabs);
                        }
                        self.opened.push(url);
                    }
                    ScanAction::LoadInTab(tab, url) => {
                        self.scan.tab_opened(&url, Some(tab));
                        self.loaded.push(url);
                    }
                    ScanAction::CloseTab(tab) => self.open.retain(|open| *open != tab),
                    ScanAction::CollectLinks(tab) if self.unread.is_some() => {
                        self.unread
                            .iter_mut()
                            .for_each(|unread| unread.push_back(tab));
                    }
                    ScanAction::CollectLinks(tab) => {
                        let links = serde_json::to_string(&self.linked).unwrap();
                        self.scan.links_collected(tab, &links);
                    }
                    ScanAction::RunProbes(probes) => {
                        let beside = self.scan.phase == Phase::Workers;
                        if beside {
                            let early = self.scan.early.as_mut().unwrap();
                            early.running = false;
                            early.outcomes = vec![Ok("{}".to_owned()); probes.len()];
                        }
                        self.checks.push((beside, probes));
                    }
                    _ => {}
                }
            }
        }

        fn pump(&mut self) {
            let unread = self.unread.as_mut().filter(|_| self.reads);
            if let Some(tab) = unread.and_then(VecDeque::pop_front) {
                self.scan.links_collected(tab, "[]");
            }
            let (prompts, told) = (&mut self.prompts, &mut self.told);
            let (open, works) = (&self.open, &self.works);
            let actions = self.scan.pump(
                &mut |prompt| {
                    prompts.push(prompt.to_owned());
                    if prompt.contains("이 세션이 맡은 호출은") {
                        told.push(told_tab(prompt).map(|tab| (tab, open.contains(&tab))));
                    }
                    let bin = works.as_ref().ok_or("no session")?;
                    let path = format!("{}:/usr/bin:/bin", bin.path().display());
                    AgentSession::spawn_scan_worker(bin.path(), None, &[("PATH", path)], || ())
                },
                &self.captured,
            );
            self.answer(actions);
        }

        /// Somebody closes a tab.
        fn close(&mut self, tab: usize) {
            self.open.retain(|open| *open != tab);
            self.scan.tab_closed(tab);
        }

        /// The session that began first ends, with an error or without.
        fn end_session(&mut self, failed: Option<&str>) {
            let Some(turn) = self.scan.pool.first_mut() else {
                return;
            };
            turn.done = true;
            turn.failed = failed.map(str::to_owned);
        }
    }

    /// The tab that the prompt of a session for calls names as the open page.
    fn told_tab(prompt: &str) -> Option<usize> {
        let (_, from) = prompt.split_once("탭 t")?;
        let (tab, _) = from.split_once(" 은 이 사이트의 열린 페이지다")?;
        tab.parse().ok()
    }

    /// The folder of a CLI that takes its prompt and says nothing. Its output stays open, since
    /// the end of that is the end of the session.
    fn working_cli() -> super::super::Scratch {
        use std::os::unix::fs::PermissionsExt as _;
        let bin = super::super::Scratch::new("calls-at-work");
        let cli = bin.path().join("claude");
        std::fs::write(&cli, "#!/bin/sh\nexec cat 3>&1 > /dev/null\n").unwrap();
        std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o755)).unwrap();
        bin
    }

    /// A page that the site refused is not read before it was loaded once more, and never a third
    /// time.
    #[test]
    fn a_page_that_the_site_refused_is_loaded_once_more_before_it_is_read() {
        let mut row = Row::of(2, Vec::new(), Vec::new());
        let page = format!("{LAB}page1");
        let refuse = |row: &Row| {
            let refused = StoredRequest {
                method: "GET".to_owned(),
                url: page.clone(),
                resource_type: "Document".to_owned(),
                status: Some(429),
                started_at: crate::app::now_ms(),
                response_headers: Some([("retry-after".to_owned(), "1".to_owned())].into()),
                tab_id: Some(7),
                ..StoredRequest::default()
            };
            row.scan.hear_answers(&[&refused], &[7].into());
        };
        refuse(&row);
        row.pump();
        let left = |row: &Row| row.scan.queue.iter().any(|job| job.url == page);
        assert!(left(&row) && row.scan.reads_a_page());
        assert_eq!(row.loaded, Vec::<String>::new());
        row.scan.site_pause.wait(|| false);
        row.pump();
        assert_eq!(row.loaded, std::slice::from_ref(&page));
        refuse(&row);
        row.scan.site_pause.wait(|| false);
        for _ in 0..3 {
            row.pump();
        }
        assert_eq!((row.loaded.len(), left(&row)), (1, false));
    }

    /// What the tab 7 of a scan loaded or fetched just now.
    fn in_tab(id: &str, kind: &str, path: &str, status: u16, mime: &str) -> StoredRequest {
        StoredRequest {
            request_id: id.to_owned(),
            method: "GET".to_owned(),
            url: format!("{LAB}{path}"),
            resource_type: kind.to_owned(),
            status: Some(status),
            mime_type: Some(mime.to_owned()),
            started_at: crate::app::now_ms() + 1,
            tab_id: Some(7),
            ..StoredRequest::default()
        }
    }

    /// The scan starts with this answer in place of its page, and a page names a form.
    fn started_with(start: &StoredRequest) -> Row {
        let form = NamedBy::Form {
            fields: vec!["mail".into()],
            odd: String::new(),
        };
        let captured = vec![CapturedRequest::from(start)];
        let named = vec![named("POST", "session", form)];
        let mut row = Row::with(None, vec![LAB.to_owned()], captured, named);
        // The scan was made after the answer, and it leaves out what is older.
        row.scan.started_ms = start.started_at;
        row.scan.hear_answers(&[start], &[7].into());
        row
    }

    #[test]
    fn a_refused_start_page_goes_to_a_session_and_to_the_checks_like_a_call() {
        for (status, is_call) in [(401, true), (403, true), (200, false)] {
            let mut start = in_tab("s", "Document", "", status, "text/html");
            start.request_headers = Some([("cookie".to_owned(), "a=b".to_owned())].into());
            start.response_headers = Some([("location".to_owned(), "/welcome".to_owned())].into());
            let mut row = started_with(&start);
            for _ in 0..12 {
                row.pump();
            }
            let named = row.opened.contains(&format!("{LAB}welcome"));
            assert_eq!(named, is_call, "{status}: {:?}", row.opened);
            let line = format!("GET / (요청 s, HTTP {status})");
            let handed = row.prompts.iter().any(|prompt| prompt.contains(&line));
            assert_eq!(handed, is_call, "{status}: {:#?}", row.prompts);
            let endpoint = format!("GET {LAB}");
            let mut plans = row.scan.probe_plan.iter();
            let checked = plans.any(|plan| plan.endpoint == endpoint);
            assert_eq!(checked, is_call, "{status}");
            // Who may read a refusal is no question.
            let mut checks = row.checks.iter().flat_map(|(_, probes)| probes);
            let of_start = |probe: &Probe| probe.check == "cors" && probe.args["requestId"] == "s";
            assert!(!checks.any(of_start), "{status}");
        }
    }

    /// Somebody was signed in at the start page before the scan, and that login ended.
    #[test]
    fn what_the_start_page_answered_before_does_not_stand_in_for_its_refusal() {
        let start = in_tab("s", "Document", "", 401, "text/html");
        let mut row = started_with(&start);
        let mut before = in_tab("old", "Document", "", 200, "text/html");
        before.started_at = 1;
        before.request_headers = Some([("cookie".to_owned(), "a=b".to_owned())].into());
        row.captured.push(CapturedRequest::from(&before));
        for _ in 0..12 {
            row.pump();
        }
        let prompts = row.prompts.concat();
        assert!(prompts.contains("GET / (요청 s, HTTP 401)"), "{prompts}");
        let mut checks = row.checks.iter().flat_map(|(_, probes)| probes);
        assert!(!checks.any(|probe| probe.args["requestId"] == "old"));
    }

    /// The search for paths got two pages of a site that refused its start page. They are read
    /// like any page, and what the search itself asked for is no call of theirs.
    #[test]
    fn a_page_that_the_search_for_paths_got_is_opened_and_the_scan_goes_on_with_its_calls() {
        let start = in_tab("s", "Document", "", 401, "text/html");
        let mut row = started_with(&start);
        row.captured.push(call("o", "GET", "api/orders/7"));
        row.scan.links.push(format!("{LAB}help"));
        row.works = Some(working_cli());
        let searches = |row: &Row| {
            let mut prompts = row.prompts.iter();
            prompts.any(|prompt| prompt.starts_with("path_probe("))
        };
        for _ in 0..12 {
            row.pump();
        }
        assert!(searches(&row), "{:#?}", row.prompts);
        let absent = format!("{}x1", rever_core::sweep::ABSENT_MARKER);
        let search = [
            in_tab("a", "Fetch", &absent, 401, "text/plain"),
            in_tab("b", "Fetch", "status", 200, "text/html; charset=utf-8"),
            in_tab("c", "Fetch", "metrics", 200, "text/plain"),
            in_tab("d", "Fetch", "admin/", 401, "text/html"),
            // It looks like one more item of a known call.
            in_tab("e", "Fetch", "api/orders/old2", 401, "text/plain"),
            // The scan had this page.
            in_tab("f", "Fetch", "help", 200, "text/html"),
        ];
        row.captured
            .extend(search.iter().map(CapturedRequest::from));
        let rows: Vec<&StoredRequest> = search.iter().collect();
        row.scan.hear_answers(&rows, &[7].into());
        row.pump();
        let status = format!("{LAB}status");
        assert!(!row.opened.contains(&status), "while a session goes on");
        row.scan.book.late = LATE;
        while !row.scan.pool.is_empty() {
            row.end_session(None);
            row.scan.reap_pool();
        }
        row.pump();
        assert_eq!(row.opened.last(), Some(&status), "{:?}", row.opened);
        assert_eq!(row.scan.phase, Phase::Workers);
        row.captured.push(call("p", "GET", "api/parts"));
        let before = row.prompts.len();
        for _ in 0..12 {
            row.pump();
            row.end_session(None);
        }
        let later = row.prompts[before..].concat();
        assert!(
            later.contains("GET /api/parts (요청 p, HTTP 200)"),
            "{later}"
        );
        for id in ["a", "b", "c", "d", "e", "f"] {
            assert!(!later.contains(&format!("요청 {id},")), "{id}: {later}");
        }
        assert!(!row.opened.contains(&format!("{LAB}help")), "it was open");
        // Once, and then the scan goes on to its checks.
        assert_eq!(row.opened.iter().filter(|page| **page == status).count(), 1);
        assert_eq!(row.scan.phase, Phase::Probing);
    }

    /// A session looks at pages by itself and tries addresses. What it opened is no page of the
    /// scan, and a form of it only counts when a page of the scan has it too.
    #[test]
    fn the_pages_and_the_forms_that_only_a_session_opened_are_no_calls() {
        let html = |id: &str, path: &str, forms: &[&str]| {
            let form = |to: &&str| {
                format!("<form method=post action='/{to}'><input name=a><button>Go</button></form>")
            };
            let forms: String = forms.iter().map(form).collect();
            let text = format!("The desk has {path}. ").repeat(20);
            let mut page = in_tab(id, "Document", path, 200, "text/html");
            page.response_body = Some(format!("<html><p>{text}</p>{forms}</html>"));
            page
        };
        // The frame that a script fills in names nothing.
        let mut frame = in_tab("z", "Document", "status", 200, "text/html");
        frame.response_body = Some("<html><p id=app></p></html>".to_owned());
        let parts = in_tab("p", "Fetch", "api/parts", 200, "application/json");
        for (found, calls) in [
            (
                vec![html("z", "status", &["note", "enter"])],
                vec!["GET /status (", "POST /note (", "POST /enter ("],
            ),
            (vec![frame, parts], vec!["GET /api/parts ("]),
        ] {
            let start = in_tab("s", "Document", "", 401, "text/html");
            let mut row = started_with(&start);
            let rows = Arc::new(Mutex::new(vec![Arc::new(start)]));
            let store = rows.clone();
            let read = move || super::super::named::read_site(&store.lock().unwrap(), LAB);
            row.scan.read_site_with(read);
            row.works = Some(working_cli());
            for _ in 0..12 {
                row.pump();
            }
            let absent = format!("{}x1", rever_core::sweep::ABSENT_MARKER);
            let search = [
                in_tab("a", "Fetch", &absent, 401, "text/plain"),
                in_tab("b", "Fetch", "status", 200, "text/html"),
            ];
            row.scan.hear_answers(&search.each_ref(), &[7].into());
            let came = |row: &mut Row, page: StoredRequest| {
                row.captured.insert(0, CapturedRequest::from(&page));
                rows.lock().unwrap().insert(0, Arc::new(page));
            };
            let attack = "seek?q=%3Cscript%3E1%3C/script%3E";
            came(&mut row, html("x", "gate", &["enter", "lost"]));
            came(&mut row, html("y", attack, &["seek-more"]));
            while !row.scan.pool.is_empty() {
                row.end_session(None);
                row.scan.reap_pool();
            }
            row.pump();
            let status = format!("{LAB}status");
            assert_eq!(row.opened.last(), Some(&status), "{:?}", row.opened);
            for page in found {
                came(&mut row, page);
            }
            let before = row.prompts.len();
            for _ in 0..12 {
                row.pump();
                row.end_session(None);
            }
            let later = row.prompts[before..].concat();
            for call in calls {
                assert!(later.contains(call), "{call}: {later}");
            }
            for call in ["/gate", "/seek", "/lost"] {
                assert!(!later.contains(call), "{call}: {later}");
            }
        }
    }

    /// The store holds the searches for paths of the agent in the chat and of the first scan.
    #[test]
    fn a_second_scan_has_the_calls_of_the_first_and_none_that_a_search_sent() {
        type Rows = Arc<Mutex<Vec<Arc<StoredRequest>>>>;
        let html = |id: &str, path: &str| {
            let mut page = in_tab(id, "Document", path, 200, "text/html");
            let text = format!("The desk has {path}. ").repeat(20);
            page.response_body = Some(format!("<html><p>{text}</p></html>"));
            page
        };
        // What a page or a tool fetches is of this type in the engine.
        let json = |id: String, path: &str, status: u16| {
            in_tab(&id, "XHR", path, status, "application/json")
        };
        let came = |rows: &Rows, new: Vec<StoredRequest>| {
            let new = new.into_iter().map(Arc::new);
            rows.lock().unwrap().splice(0..0, new.rev());
        };
        let (rows, mut fetches) = (Rows::default(), Vec::new());
        let mut search = |by: &str| {
            let absent = format!("{}{by}", rever_core::sweep::ABSENT_MARKER);
            let words = [absent.as_str(), "old-desk"].into_iter();
            let words = words.chain(rever_core::sweep::WORDLIST.iter().copied());
            let sent = words.enumerate().map(|(n, word)| StoredRequest {
                tab_id: Some(3),
                ..json(format!("{by}{n}"), word, 403)
            });
            let sent: Vec<StoredRequest> = sent.collect();
            fetches.extend(sent.iter().map(|row| rever_tools_api::sent::PageFetch {
                url: row.url.clone(),
                from: row.started_at,
                until: row.started_at,
            }));
            (sent, fetches.clone())
        };
        let scan = |fetches: &[rever_tools_api::sent::PageFetch]| {
            let links = ["", "help"].map(|page| format!("{LAB}{page}")).to_vec();
            let mut row = Row::with(None, links, Vec::new(), Vec::new());
            let before = rows.lock().unwrap().clone();
            row.scan.leave_out_searches(&before, fetches);
            let (rows, left_out) = (rows.clone(), row.scan.searched_before.clone());
            let read = move || {
                let mut rows = rows.lock().unwrap().clone();
                rows.retain(|row| !left_out.contains(&row.request_id));
                rows
            };
            let of_site = read.clone();
            row.scan
                .read_site_with(move || super::super::named::read_site(&of_site(), LAB));
            row.works = Some(working_cli());
            for _ in 0..12 {
                let captured = read();
                let captured = captured.iter().map(|row| CapturedRequest::from(&**row));
                row.captured = captured.collect();
                row.pump();
                row.end_session(None);
            }
            let calls = row.scan.book.all.iter().flatten();
            let calls = calls.map(|(method, place)| {
                let (_, path) = place.split_once('/').unwrap();
                format!("{method} /{path}")
            });
            calls.collect::<BTreeSet<String>>()
        };

        // The user opened a page whose address is a word of the list, and it calls another.
        let of_user = vec![html("u1", "admin"), json("u2".to_owned(), "health", 200)];
        came(&rows, of_user);
        let (sent, fetches) = search("chat");
        came(&rows, sent);
        let parts = json("p3".to_owned(), "api/parts?shelf=3", 200);
        came(&rows, vec![html("p1", ""), html("p2", "help"), parts]);
        let calls = ["/", "/admin", "/api/parts", "/health", "/help"];
        let mut calls: BTreeSet<String> = calls.map(|path| format!("GET {path}")).into();
        assert_eq!(scan(&fetches), calls);
        let (sent, fetches) = search("scan");
        came(&rows, sent);
        // The page of the user went on.
        came(&rows, vec![json("u3".to_owned(), "status", 200)]);
        calls.insert("GET /status".to_owned());
        assert_eq!(scan(&fetches), calls);
    }

    #[test]
    fn a_page_that_the_search_for_paths_got_stays_closed_at_the_page_limit() {
        let start = in_tab("s", "Document", "", 401, "text/html");
        let mut row = started_with(&start);
        row.scan.pages = Some(1);
        row.works = Some(working_cli());
        for _ in 0..12 {
            row.pump();
        }
        assert!(row.scan.swept && !row.scan.pool.is_empty());
        let absent = format!("{}x1", rever_core::sweep::ABSENT_MARKER);
        let search = [
            in_tab("a", "Fetch", &absent, 401, "text/plain"),
            in_tab("b", "Fetch", "status", 200, "text/html"),
        ];
        row.scan.hear_answers(&search.each_ref(), &[7].into());
        for _ in 0..12 {
            row.end_session(None);
            row.pump();
        }
        assert!(!row.opened.contains(&format!("{LAB}status")));
        let mut log = row.scan.log.iter();
        assert!(!log.any(|line| line.text.contains("search for paths found")));
        let notes = row.scan.notes(rever_ui_kit::i18n::Lang::En).concat();
        let closed = "Pages found and not opened: 1. The page limit is 1.";
        assert!(notes.contains(closed), "{notes}");
        assert_eq!(row.scan.phase, Phase::Probing);
    }

    /// The scan closes the tab of a page that was read when another page waits, the start page
    /// first. A session for calls that begins at that moment is told an open tab, and so are the
    /// ones after it.
    #[test]
    fn a_session_for_calls_is_told_an_open_tab_while_pages_wait_for_one() {
        // The model's API can say no for a while, and the sessions that have their calls wait.
        for pause in [0..0, 12..30] {
            let mut row = Row::at_work(4, 20, 40);
            for round in 0..160 {
                let until = Instant::now() + Duration::from_secs(3600);
                row.scan.pause_until = pause.contains(&round).then_some(until);
                row.pump();
                if round % 8 == 7 {
                    row.end_session(None);
                }
            }
            assert!(row.told.len() >= 6, "{:?}", row.told);
            let wrong = |told: &&Option<(usize, bool)>| !matches!(told, Some((_, true)));
            assert_eq!(row.told.iter().find(wrong), None, "{:?}", row.told);
            // The first four begin together, each in a tab of its own.
            let first: BTreeSet<_> = row.told.iter().take(4).flatten().collect();
            assert_eq!(first.len(), 4, "{:?}", row.told);
            // Each page was opened once, and never more tabs than a scan may have.
            let pages: BTreeSet<&String> = row.opened.iter().collect();
            assert_eq!((pages.len(), row.opened.len(), row.most), (21, 21, 8));
        }
    }

    /// The tabs of the pages that are read first stay for the sessions, and the others go on with
    /// the pages: the sessions begin together, and not one after the other as tabs get free.
    #[test]
    fn the_first_sessions_for_calls_find_a_tab_each() {
        let mut row = Row::at_work(4, 20, 40);
        while row.told.is_empty() {
            row.pump();
        }
        assert_eq!(row.told.len(), 4, "{:?}", row.told);
        assert!(row.opened.len() > 8, "{:?}", row.opened);
        // One agent has two tabs: one page after the other is read beside its session.
        let mut row = Row::at_work(1, 6, 40);
        for _ in 0..40 {
            row.pump();
        }
        assert_eq!((row.opened.len(), row.told.len()), (7, 1), "{:?}", row.told);
    }

    /// Somebody closes tabs while the sessions work: the one that begins again and the ones
    /// after it are told a tab that is open, and none at all when no tab is left.
    #[test]
    fn a_session_is_told_no_tab_that_somebody_closed() {
        let mut row = Row::at_work(4, 3, 40);
        for _ in 0..8 {
            row.pump();
        }
        let tabs: Vec<usize> = row.told.iter().flatten().map(|told| told.0).collect();
        assert_eq!((tabs.len(), row.open.len()), (4, 4), "{:?}", row.told);
        // The model's API cut the first session off, and it begins again.
        row.close(tabs[0]);
        row.end_session(Some("API Error: 500"));
        row.pump();
        row.scan.pause_until = None;
        row.pump();
        assert_eq!(row.told.len(), 5, "{:?}", row.told);
        assert_eq!(
            row.scan.pool.last().unwrap().job.as_ref().unwrap().attempts,
            1
        );
        // One more after another, in the tabs that are left.
        for _ in 0..2 {
            row.close(row.open[0]);
            row.end_session(None);
            row.pump();
        }
        assert!(row.told.len() >= 6, "{:?}", row.told);
        assert!(
            row.told
                .iter()
                .all(|told| told.is_some_and(|(_, open)| open)),
            "{:?}",
            row.told
        );
        let before = row.told.len();
        while let Some(tab) = row.open.first().copied() {
            row.close(tab);
        }
        row.end_session(None);
        row.pump();
        assert!(row.told.len() > before, "{:?}", row.told);
        assert!(
            row.told[before..].iter().all(Option::is_none),
            "{:?}",
            row.told
        );
        let last = row.prompts.last().unwrap();
        assert!(last.contains("이 세션에는 탭이 없다"), "{last}");
    }

    fn ago(time: Duration) -> Option<Instant> {
        Instant::now().checked_sub(time)
    }

    /// Eight calls make three sessions. Two find a tab, and the calls of the third one were not
    /// left over by anybody: they get the next tab, few as they are. Calls that turn up after
    /// that are, also when their session has to wait for its tab.
    #[test]
    fn a_session_that_waited_for_its_tab_is_late_only_when_its_calls_were_left_over() {
        let mut row = Row::at_work(4, 20, 8);
        for _ in 0..3 {
            row.pump();
        }
        row.reads = false;
        row.scan.book.since = ago(FIRST_PAGES);
        row.pump();
        assert_eq!((row.told.len(), row.scan.book.late), (2, 0));
        row.pump();
        assert_eq!(row.told.len(), 2);
        row.reads = true;
        row.pump();
        assert_eq!((row.told.len(), row.scan.book.late), (3, 0));

        let more = |n: usize| call(&format!("m{n}"), "GET", &format!("api/more{n:02}"));
        row.reads = false;
        row.captured.extend((0..3).map(more));
        row.pump();
        assert_eq!((row.told.len(), row.scan.book.late), (3, 0));
        row.reads = true;
        row.pump();
        assert_eq!((row.told.len(), row.scan.book.late), (4, 1));
        // The last one for such calls waits until no other session can leave one behind.
        row.captured.extend((3..6).map(more));
        row.end_session(None);
        for _ in 0..4 {
            row.pump();
        }
        assert_eq!((row.told.len(), row.scan.book.late), (4, 1));
        assert!(
            row.told
                .iter()
                .all(|told| told.is_some_and(|(_, open)| open))
        );
    }

    /// Two calls waited for a tab and got their session, which left them behind. Now they are
    /// left over.
    #[test]
    fn a_call_that_waited_for_a_tab_once_can_be_left_over_later() {
        let mut row = Row::at_work(4, 20, 8);
        for _ in 0..3 {
            row.pump();
        }
        row.reads = false;
        row.scan.book.since = ago(FIRST_PAGES);
        row.pump();
        let waited: Vec<Key> = row.scan.book.tabless.iter().cloned().collect();
        assert_eq!((row.told.len(), waited.len()), (2, 2));
        row.reads = true;
        for _ in 0..3 {
            row.pump();
        }
        assert_eq!((row.told.len(), row.scan.book.late), (3, 0));
        for key in &waited {
            row.scan.book.taken.remove(key);
        }
        row.captured.push(call("m", "GET", "api/more"));
        for _ in 0..3 {
            row.pump();
        }
        assert_eq!((row.told.len(), row.scan.book.late), (4, 1));
    }

    /// No tab opens for the start page. The session that waits under its address begins without
    /// one, and does not have it asked for in each round.
    #[test]
    fn a_page_whose_tab_does_not_open_is_asked_for_once_more_at_most() {
        let calls = (0..4).map(|n| call(&format!("r{n}"), "GET", &format!("api/part{n:02}")));
        let mut row = Row::with(Some(1), Vec::new(), calls.collect(), Vec::new());
        row.fails = true;
        row.scan.pause_until = Some(Instant::now() + Duration::from_secs(600));
        for _ in 0..12 {
            row.pump();
        }
        let waits = |job: &Job| job.url == LAB && job.task.is_some();
        assert!(row.scan.queue.iter().any(waits), "{:?}", row.scan.phase);
        assert_eq!(row.opened, [LAB, LAB]);
        row.scan.pause_until = None;
        row.pump();
        assert_eq!(row.told, [None]);
    }

    /// A wait that ended a minute ago does not count for the next session: it would work in a tab
    /// whose page is still read.
    #[test]
    fn a_wait_for_a_tab_begins_anew_for_a_later_session() {
        let mut row = Row::at_work(4, 20, 2);
        row.reads = false;
        row.scan.book.since = ago(FIRST_PAGES);
        let since = ago(3 * TAB_WAIT).unwrap();
        let sessions = 1;
        row.scan.book.no_tab = Some(NoTab { since, sessions });
        // Two calls wait for more while pages are opened.
        row.pump();
        assert!(row.scan.book.no_tab.is_none());
        // No seat is free either.
        row.scan.book.no_tab = Some(NoTab { since, sessions });
        let parallel = std::mem::replace(&mut row.scan.parallel, 0);
        row.pump();
        row.scan.parallel = parallel;
        let more = |n: usize| call(&format!("m{n}"), "GET", &format!("api/more{n:02}"));
        row.captured.extend((0..12).map(more));
        for _ in 0..3 {
            row.pump();
        }
        assert!(row.told.is_empty(), "{:?}", row.told);
        assert!(
            row.scan
                .book
                .no_tab
                .is_some_and(|wait| wait.since.elapsed() < TAB_WAIT)
        );
    }

    /// The last page of a sign-in closes its window by itself. It gets one more tab, and the scan
    /// goes on without it.
    #[test]
    fn a_page_that_closes_its_tab_by_itself_does_not_hold_the_scan() {
        let mut row = Row::at_work(4, 12, 12);
        row.closes = Some(format!("{LAB}page9"));
        for round in 0..80 {
            row.pump();
            if round % 4 == 3 {
                row.end_session(None);
            }
        }
        let page = |n: usize| {
            let url = format!("{LAB}page{n}");
            row.opened.iter().filter(|opened| **opened == url).count()
        };
        assert_eq!([8, 9, 10].map(page), [1, 2, 1], "{:?}", row.opened);
        assert_ne!(row.scan.phase, Phase::Workers);
    }

    /// Eight agents have eight tabs. One goes on with the pages while pages wait, so the sessions
    /// do not hold up what they are there for.
    #[test]
    fn the_pages_go_on_beside_as_many_sessions_as_there_are_tabs() {
        let mut row = Row::at_work(8, 20, 60);
        for _ in 0..100 {
            row.pump();
        }
        assert_eq!((row.opened.len(), row.most), (21, 8));
        assert_eq!(row.told.len(), 8, "{:?}", row.told);
        assert!(
            row.told
                .iter()
                .all(|told| told.is_some_and(|(_, open)| open))
        );
    }

    /// Pages that never give their links hold their tabs. The sessions wait for a while and work
    /// in those tabs then, so the scan goes on.
    #[test]
    fn a_session_for_calls_waits_for_a_tab_and_not_for_ever() {
        let mut row = Row::at_work(4, 20, 40);
        row.reads = false;
        row.scan.book.since = ago(FIRST_PAGES);
        for _ in 0..4 {
            row.pump();
        }
        assert_eq!((row.told.len(), row.open.len()), (0, 8));
        assert!(row.scan.calls_wait());
        row.scan.book.no_tab.as_mut().unwrap().since = ago(TAB_WAIT).unwrap();
        row.pump();
        assert_eq!(row.told.len(), 4, "{:?}", row.told);
        assert!(
            row.told
                .iter()
                .all(|told| told.is_some_and(|(_, open)| open))
        );
        assert_eq!(row.most, 8);
    }

    #[test]
    fn each_call_goes_to_one_session_and_no_page_gets_one() {
        let captured: Vec<CapturedRequest> = (0..11)
            .map(|n| call(&format!("r{n}"), "GET", &format!("api/part{n:02}")))
            .collect();
        let mut row = Row::of(
            3,
            captured,
            vec![named(
                "POST",
                "visit",
                NamedBy::Form {
                    fields: Vec::new(),
                    odd: String::new(),
                },
            )],
        );
        for _ in 0..6 {
            row.pump();
        }
        let sessions: Vec<&String> = row
            .prompts
            .iter()
            .filter(|prompt| prompt.contains("이 세션이 맡은 호출은"))
            .collect();
        // Twelve calls and four seats.
        assert_eq!(sessions.len(), 4, "{:#?}", row.prompts);
        for n in 0..11 {
            let line = format!("GET /api/part{n:02} (요청 r{n}, HTTP 200)");
            assert_eq!(
                sessions.iter().filter(|p| p.contains(&line)).count(),
                1,
                "{line}"
            );
        }
        assert!(sessions[0].contains("탭 t1 은 이 사이트의 열린 페이지다"));
        for asked in [
            "1) 소유자",
            "2) 권한",
            "4) 순서와 횟수",
            "7) 신원",
            "8) 페이지",
        ] {
            assert!(sessions[0].contains(asked), "{asked}");
        }
        assert!(
            sessions[0].contains("다른 세션이 맡았거나 이미 시험한 호출은")
                && sessions[0].contains("* POST /visit")
        );
        assert!(!row.prompts.iter().any(|p| p.contains("이 이 페이지다")));
        // The pages and the calls are done, so the scan went on to its checks.
        assert_ne!(row.scan.phase, Phase::Workers);
        assert!(row.scan.is_in_book(&format!("GET {LAB}api/part03?x=1")));
        assert!(!row.scan.is_in_book(&format!("PUT {LAB}api/part03")));
    }

    /// The site lists the names of its items, so an address with one is the address of all.
    #[test]
    fn an_item_that_the_site_lists_stands_for_the_others() {
        let mut scan = ScanRun::new(LAB, None, "full");
        scan.book.site.items.add("GET", "/api/coins/{id}");
        let of = |path: &str| format!("GET {LAB}api/{path}");
        let kept = scan.one_of_each(vec![
            of("coins/ether"),
            of("coins/dash"),
            of("coins/dash?at=1"),
            of("coins"),
        ]);
        assert_eq!(
            kept,
            [of("coins/ether"), of("coins/dash?at=1"), of("coins")]
        );
    }

    /// The links of the target bring the other pages, and theirs the next ones.
    #[test]
    fn the_pages_come_from_the_links_and_two_of_a_kind_are_opened() {
        let mut row = Row::of(1, vec![call("a", "GET", "api/one")], Vec::new());
        row.linked = ["page1", "beds", "beds/1", "beds/2", "beds/3", "about"]
            .map(|path| format!("{LAB}{path}"))
            .to_vec();
        for _ in 0..6 {
            row.pump();
        }
        let opened: Vec<&str> = row
            .scan
            .links
            .iter()
            .map(|page| &page[LAB.len()..])
            .collect();
        assert_eq!(opened, ["page1", "beds", "beds/1", "about", "beds/2"]);
        assert_eq!((row.tabs, row.scan.book.looked), (5, 5));
    }

    /// A list of many texts takes no place from the other areas of the site.
    #[test]
    fn the_texts_of_one_area_wait_for_the_other_pages() {
        let mut row = Row::of(1, vec![call("a", "GET", "api/one")], Vec::new());
        row.scan.pages = Some(9);
        let texts = (b'a'..b'k').map(|n| format!("texts/{}", char::from(n)));
        let others = ["page1", "beds", "about", "me/orders"].map(str::to_owned);
        row.linked = texts
            .chain(others)
            .map(|path| format!("{LAB}{path}"))
            .collect();
        for _ in 0..12 {
            row.pump();
        }
        let opened: Vec<&str> = row
            .scan
            .links
            .iter()
            .map(|page| &page[LAB.len()..])
            .collect();
        let first = [
            "page1",
            "texts/a",
            "texts/b",
            "texts/c",
            "texts/d",
            "beds",
            "about",
            "me/orders",
        ];
        assert_eq!(opened[..8], first);
        assert_eq!((opened[8], opened.len()), ("texts/e", 9));
        assert_eq!(row.scan.book.later.len(), 5);
        let notes = row.scan.notes(rever_ui_kit::i18n::Lang::En);
        assert!(
            notes.contains(&"Pages found and not opened: 5. The page limit is 9. You can change it in the pages field.".to_owned()),
            "{notes:?}"
        );
    }

    /// The user hears of the pages behind the limit also from a scan that has no checks and from
    /// one that ends before them. A page counts once, however many others link to it.
    #[test]
    fn every_scan_says_how_many_pages_the_limit_kept_closed() {
        let names = (b'a'..=b'z').flat_map(|a| (b'a'..=b'j').map(move |b| [a, b].map(char::from)));
        let pages: Vec<String> = names.map(|[a, b]| format!("{LAB}{a}{b}")).collect();
        for (intensity, stops) in [("full", false), ("readonly", false), ("full", true)] {
            let mut row = Row::of(1, Vec::new(), Vec::new());
            row.scan.intensity = intensity.to_owned();
            row.scan.pages = Some(3);
            row.linked = pages.clone();
            for _ in 0..12 {
                if stops && !row.scan.book.later.is_empty() {
                    row.scan.stop();
                }
                row.pump();
            }
            assert_eq!(
                row.scan.phase == Phase::Report,
                stops || intensity == "readonly"
            );
            let notes = row.scan.notes(rever_ui_kit::i18n::Lang::En);
            // The start page and two of the 260 it links to are open.
            let said = "Pages found and not opened: 258. The page limit is 3. You can change it in the pages field.";
            assert_eq!(
                notes.iter().filter(|note| *note == said).count(),
                1,
                "{intensity} {stops}: {notes:?}"
            );
        }
    }

    #[test]
    fn a_stopped_scan_counts_no_page_that_the_limit_had_room_for() {
        let mut row = Row::of(1, Vec::new(), Vec::new());
        row.scan.pages = Some(3);
        row.scan.book.later = ["a", "b", "c"].map(|page| format!("{LAB}{page}")).to_vec();
        row.scan.stop();
        row.pump();
        let notes = row.scan.notes(rever_ui_kit::i18n::Lang::En);
        assert!(
            notes
                .iter()
                .any(|note| note.starts_with("Pages found and not opened: 1. ")),
            "{notes:?}"
        );
    }

    /// Sections with the same pages take no place from the areas behind them: three are opened
    /// to see that they are alike, and the others come last.
    #[test]
    fn pages_that_differ_in_the_name_of_a_section_come_last() {
        let mut row = Row::of(1, vec![call("a", "GET", "api/one")], Vec::new());
        row.scan.pages = Some(8);
        let sections = [
            "c/support/1",
            "c/ideas/2",
            "c/news/3",
            "c/music/4",
            "c/films/5",
        ];
        let own = ["me/list", "me/people", "me/plans"];
        let links = sections.iter().chain(&own);
        row.linked = links.map(|path| format!("{LAB}{path}")).collect();
        for _ in 0..12 {
            row.pump();
        }
        let links = row.scan.links.iter();
        let opened: Vec<&str> = links.map(|page| &page[LAB.len()..]).collect();
        let first = [&["page1"], &sections[..3], &own[..], &["c/music/4"]].concat();
        assert_eq!(opened, first);
        assert_eq!(row.scan.book.later, [format!("{LAB}c/films/5")]);
    }

    /// While pages are still opened, one of the calls that differ in a word goes out. What a
    /// session has under one name is had for all of them once the names are known.
    #[test]
    fn calls_that_differ_in_a_name_go_to_one_session() {
        let sections = [("a", "support"), ("b", "ideas"), ("c", "news")];
        let mut captured: Vec<CapturedRequest> = sections
            .iter()
            .map(|(id, name)| call(id, "GET", &format!("c/{name}/7/votes")))
            .collect();
        captured.extend(["one", "two", "three"].map(|n| call(n, "GET", &format!("api/{n}"))));
        // The four of them are two sessions with a tab each.
        let mut row = Row::of(2, captured.clone(), Vec::new());
        row.scan.queue = [Job::new(format!("{LAB}page9"))].into();
        row.scan.book.looked = 9;
        row.scan.hand_out_calls(&|| &captured);
        let had = |scan: &ScanRun| {
            let taken = scan.book.taken.iter();
            taken.filter(|(_, place)| place.contains("/votes")).count()
        };
        assert_eq!((had(&row.scan), row.scan.book.taken.len()), (1, 4));
        // The pages do not say that they are one, so each is a call.
        let mut apart = Row::of(1, captured.clone(), Vec::new());
        apart.scan.queue.clear();
        apart.scan.book.looked = 9;
        apart.scan.hand_out_calls(&|| &captured);
        assert_eq!(had(&apart.scan), 3);

        let mut scan = ScanRun::new(LAB, 4, "full");
        let site = port_key(LAB).unwrap();
        let given = site_calls(&captured[..1], &site, &Site::default(), &[]);
        scan.give_calls(given.clone(), &given);
        let mut read = Site::default();
        read.items.add("GET", "/c/{id}/:id/votes");
        scan.book.learn(read);
        let all = site_calls(&captured[..3], &site, &scan.book.site, &[]);
        assert_eq!(all.len(), 1);
        assert!(
            scan.book.taken.contains(&all[0].key),
            "{:?}",
            scan.book.taken
        );
        // Its session writes the name that it was given.
        let answer = r#"TRIED [{"call":"GET /c/support/7/votes","held":["idor"]}]"#;
        scan.note_tried(1, &given, answer);
        assert!(scan.book.unfinished.is_empty() && scan.book.heard.is_empty());
        assert_eq!(
            scan.held(&format!("GET {LAB}c/ideas/9/votes"), "idor", None),
            Held::Here
        );
    }

    /// What a session names and has no time for goes to the next one by itself and not as the
    /// whole call, what others rely on first. A call that takes something back is not done
    /// before somebody tried it after something came of it.
    #[test]
    fn what_a_session_left_open_for_time_is_a_task_of_its_own() {
        let site = port_key(LAB).unwrap();
        let captured = [
            call("a", "GET", "api/bills"),
            call("b", "PATCH", "api/bills/7/cost"),
            call("c", "POST", "api/bills/7/undo"),
            call("d", "POST", "api/bills/7/notes"),
        ];
        let mut scan = ScanRun::new(LAB, 4, "full");
        let given = site_calls(&captured, &site, &Site::default(), &[]);
        let undo = given.iter().find(|call| call.name().ends_with("/undo"));
        assert!(undo.unwrap().line.contains("dependent"));
        scan.give_calls(given.clone(), &given);
        let answer = r#"TRIED [
            {"call":"GET /api/bills","held":["idor"],"open":{"many pages":"no time"}},
            {"call":"PATCH /api/bills/7/cost","held":["idor","sqli"],"open":{"change of an agreed one":"no time","negative share":"no time","role":"no second role"}},
            {"call":"POST /api/bills/7/undo","held":["idor"]},
            {"call":"POST /api/bills/7/notes","held":["xss_stored"],"open":{"long texts":"no time"}}]"#;
        scan.note_tried(1, &given, answer);
        let mut left = scan.book.heard.clone();
        left.sort_by_cached_key(|call| scan.worth(call));
        let names: Vec<String> = left.iter().map(Call::name).collect();
        assert_eq!(
            names[0],
            "PATCH /api/bills/:id/cost [change of an agreed one; negative share]"
        );
        assert!(
            names[1].starts_with("POST /api/bills/:id/undo [dependent"),
            "{names:?}"
        );
        assert_eq!(
            names[2..],
            [
                "POST /api/bills/:id/notes [long texts]",
                "GET /api/bills [many pages]"
            ]
        );
        assert!(
            left[0].line.contains("다시 하지 않는다: idor, sqli"),
            "{}",
            left[0].line
        );
        assert!(scan.calls_wait() || !scan.by_calls());
        // It ends with weak or held, and what is left then is named and goes to nobody.
        scan.give_calls(left.clone(), &left);
        let answer = r#"TRIED [
            {"call":"PATCH /api/bills/7/cost","weak":["step_skip"],"open":{"negative share":"no time"}},
            {"call":"POST /api/bills/7/undo","held":["dependent"]},
            {"call":"POST /api/bills/7/notes","held":["size"]},
            {"call":"GET /api/bills","held":["paging"]}]"#;
        scan.note_tried(2, &left, answer);
        assert!(scan.heard_of().next().is_none());
        assert_eq!(scan.book.unfinished.len(), 1);
        assert!(scan.book.unfinished[0].ends_with(": negative share"));
        assert_eq!(scan.book.tasks, 4);
        // What it is about can have the word time in it and be long, and a call that it found
        // itself has things left as well.
        let long =
            "change the time of a paid booking and look at the bill of the other one ".repeat(4);
        let mut scan = ScanRun::new(LAB, 4, "full");
        let one = given[..1].to_vec();
        scan.give_calls(one.clone(), &one);
        let answer = format!(
            r#"TRIED [{{"call":"GET /api/bills","held":["idor"],"open":{{"{}":"no time"}}}},
            {{"call":"POST /api/bills/7/pay","held":["idor"],"open":{{"twice at the same time":"no time"}}}},
            {{"call":"GET /api/other","held":["idor"],"open":"no time"}}]"#,
            long.trim()
        );
        scan.note_tried(1, &one, &answer);
        let names: Vec<String> = scan.book.heard.iter().map(Call::name).collect();
        assert_eq!(
            names,
            [
                format!("GET /api/bills [{}]", long.trim()),
                "POST /api/bills/:id/pay [twice at the same time]".to_owned()
            ]
        );
        assert!(scan.book.heard[0].line.contains(long.trim()));
        // What an earlier session did is done.
        let mut scan = ScanRun::new(LAB, 4, "full");
        let rest = vec![undo.unwrap().rest(&["by".to_owned()])];
        scan.give_calls(rest.clone(), &rest);
        scan.note_tried(
            1,
            &rest,
            r#"TRIED [{"call":"POST /api/bills/7/undo","held":["idor"]}]"#,
        );
        assert!(scan.book.heard.is_empty());
        // A session that names it is done with it.
        for word in [
            r#""held":["dependent","idor"]"#,
            r#""weak":["dependent"]"#,
            r#""held":["idor"],"open":{"dependent":"no second user"}"#,
        ] {
            let mut scan = ScanRun::new(LAB, 4, "full");
            let undo = vec![undo.unwrap().clone()];
            scan.give_calls(undo.clone(), &undo);
            let answer = format!(r#"TRIED [{{"call":"POST /api/bills/7/undo",{word}}}]"#);
            scan.note_tried(1, &undo, &answer);
            assert!(scan.book.heard.is_empty(), "{word}");
        }
    }

    /// The few places for tasks go to what is worth most, and not to the session that ends
    /// first.
    #[test]
    fn the_places_for_tasks_go_to_what_is_worth_most() {
        let site = port_key(LAB).unwrap();
        let mut captured: Vec<CapturedRequest> = (0..12)
            .map(|n| call(&format!("r{n}"), "GET", &format!("api/part{}", letter(n))))
            .collect();
        captured.push(call("w", "POST", "api/rules"));
        captured.push(call("x", "PATCH", "api/notes"));
        let mut row = Row::of(1, captured.clone(), Vec::new());
        while row.scan.book.sessions == 0 {
            row.pump();
        }
        row.scan.queue.clear();
        row.scan.phase = Phase::Workers;
        let given = site_calls(&captured, &site, &Site::default(), &[]);
        let (reads, writes): (Vec<Call>, Vec<Call>) =
            given.into_iter().partition(|call| call.key.0 == "GET");
        let line = |call: &str, what: &str| {
            format!(r#"{{"call":"{call}","held":["idor"],"open":{{"{what}":"no time"}}}}"#)
        };
        let lines = reads.iter().map(|call| line(&call.name(), "next page"));
        let first = format!("TRIED [{}]", lines.collect::<Vec<_>>().join(","));
        let mut other = super::super::live_turn(LAB);
        other.job.as_mut().unwrap().task = Some(Task::Calls {
            calls: writes.clone(),
            others: Vec::new(),
        });
        row.scan.pool.push(other);
        row.scan.note_tried(1, &reads, &first);
        row.scan.hand_out_calls(&|| &captured);
        assert_eq!(
            row.scan.book.tasks, 0,
            "small reads wait for the other session"
        );
        assert!(row.scan.calls_wait() && row.scan.book.untried.is_empty());
        row.scan.pool.clear();
        let second = [
            line("POST /api/rules", "what the rule reads when it runs"),
            line("PATCH /api/notes", "long text"),
            // It met this one on its way, and names it as well.
            line("GET /api/parta", "hidden rows"),
        ];
        let second = format!("TRIED [{}]", second.join(","));
        row.scan.note_tried(2, &writes, &second);
        row.scan.hand_out_calls(&|| &captured);
        let tasks = row.scan.queue.iter().filter_map(|job| match &job.task {
            Some(Task::Calls { calls, .. }) => Some(calls),
            _ => None,
        });
        let names: Vec<String> = tasks.flatten().map(Call::name).collect();
        assert_eq!(
            names[..3],
            [
                "GET /api/parta [next page; hidden rows]",
                "POST /api/rules [what the rule reads when it runs]",
                "PATCH /api/notes [long text]",
            ]
        );
        assert_eq!((names.len(), row.scan.book.untried.len()), (TASKS, 2));
        assert!(
            row.scan
                .book
                .untried
                .iter()
                .all(|name| name.starts_with("GET "))
        );
    }

    /// The page of a copy says that nobody else has it. The user who had the first thing has to
    /// ask for it.
    #[test]
    fn a_copy_is_asked_for_by_who_had_the_first_thing() {
        let site = port_key(LAB).unwrap();
        for (path, mark) in [
            ("api/boards/7/copy", "copy"),
            ("api/duplicateBoard", "copy"),
            ("api/boards/7/undoVote", "dependent"),
            ("api/boards/import", "import"),
        ] {
            let mut scan = ScanRun::new(LAB, 4, "full");
            let given = site_calls(&[call("a", "POST", path)], &site, &Site::default(), &[]);
            assert!(
                given[0].line.contains(&format!("({mark})")),
                "{}",
                given[0].line
            );
            let line = (given[0].line.as_str(), "");
            let prompt = super::super::prompts::calls_prompt(Some(1), LAB, &[line], &[], true);
            let asked = "두 번째 계정이 볼 수 있게 한 뒤에 복사하고";
            assert_eq!(prompt.contains(asked), mark == "copy", "{path}");
            scan.give_calls(given.clone(), &given);
            let answer = format!(r#"TRIED [{{"call":"POST /{path}","held":["idor"]}}]"#);
            scan.note_tried(1, &given, &answer);
            let left: Vec<Vec<String>> = scan.book.heard.iter().map(Call::whats).collect();
            assert_eq!(left, [[mark]], "{path}");
            // Its line says the same to the next session.
            assert!(scan.book.heard[0].line.contains(&format!("({mark})")));
        }
        let read = site_calls(
            &[call("a", "GET", "api/copy")],
            &site,
            &Site::default(),
            &[],
        );
        assert!(!read[0].line.contains("(copy)"));
        // The file that the site writes itself is what an import is tried with.
        let both = [
            call("a", "GET", "api/boards/7/export"),
            call("b", "POST", "api/boards/import"),
        ];
        let calls = site_calls(&both, &site, &Site::default(), &[]);
        let import = calls.iter().find(|call| call.key.0 == "POST").unwrap();
        assert!(
            import
                .line
                .ends_with("내보내는 호출: GET /api/boards/:id/export"),
            "{}",
            import.line
        );
        let line = (import.line.as_str(), "");
        let prompt = super::super::prompts::calls_prompt(Some(1), LAB, &[line], &[], true);
        assert!(prompt.contains("받은 파일을 그대로"));
    }

    /// What a session sent with a login to `path`, about the user `name`.
    fn sent_for(name: &str, method: &str, path: &str, status: u16) -> StoredRequest {
        let login = ("Cookie".to_owned(), "sid=1".to_owned());
        StoredRequest {
            method: method.to_owned(),
            url: format!("{LAB}{path}"),
            status: Some(status),
            request_headers: Some([login].into_iter().collect()),
            request_post_data: Some(format!(r#"{{"email":"{name}@example.com"}}"#)),
            ..StoredRequest::default()
        }
    }

    /// A site can allow a foreign origin at one of its addresses only.
    #[test]
    fn some_reads_with_a_login_are_asked_for_a_foreign_origin_when_no_answer_allowed_one() {
        let read = |name: &str| CapturedRequest {
            has_cookie: true,
            ..call(name, "GET", &format!("api/{name}?q=1"))
        };
        let scan = ScanRun::new(LAB, 4, "full");
        let asked = |captured: &[CapturedRequest]| -> Vec<String> {
            let endpoints = captured.iter().map(|row| format!("GET {}", row.url));
            let endpoints: Vec<String> = endpoints.collect();
            let checks = scan.plan_checks(&endpoints, captured, &LetIn::default());
            let probes = checks.probes.iter().enumerate();
            let cors = probes.filter(|(_, probe)| probe.check == "cors");
            cors.map(|(at, probe)| {
                let mut plans = checks.plan.iter();
                let own = plans.find(|plan| plan.indices.contains(&at)).unwrap();
                assert_eq!(own.endpoint, probe.endpoint);
                probe.args["requestId"].as_str().unwrap().to_owned()
            })
            .collect()
        };
        let mut captured = ["ws", "a", "b", "c", "d", "e", "f"].map(read);
        // A socket has checks of its own and nothing that allows an origin.
        captured[0].url = "ws://127.0.0.1:8099/ws".to_owned();
        assert_eq!(asked(&captured), ["a", "b", "c", "d", "e"]);
        // An answer that never ends. Its token is checked all the same.
        captured[1].endless = true;
        captured[1].authorization = Some("Bearer eyJhbGciOiJIUzI1NiJ9.e30.c2ln".to_owned());
        assert_eq!(asked(&captured), ["b", "c", "d", "e", "f"]);
        captured[6].response_acao = Some("https://b.test".to_owned());
        assert_eq!(asked(&captured), ["f"]);
        captured[6].response_acao = None;
        captured.iter_mut().for_each(|row| row.has_cookie = false);
        assert!(asked(&captured).is_empty());
    }

    /// A user that a session let into a group is no stranger to it any more, nor to what is below
    /// it. What was asked before that counts, and every other thing is checked.
    #[test]
    fn a_second_user_who_was_let_in_is_a_stranger_everywhere_else() {
        let paths = [
            "api/groups/7",
            "api/groups/7/bills/3",
            "api/bills/4",
            "api/notes/5",
        ];
        // Somebody is signed in, or nothing belongs to anybody.
        let signed_in = |path: &str| CapturedRequest {
            authorization: Some("Bearer x".to_owned()),
            ..call(path, "GET", path)
        };
        let captured = paths.map(signed_in);
        let endpoints = paths.map(|path| format!("GET {LAB}{path}"));
        let mut scan = ScanRun::new(LAB, 4, "full");
        scan.with_second_user = true;
        scan.read_answers_with(|id| {
            let answer = match id {
                "api/bills/4" => r#"{"id":4,"group_id":7}"#,
                _ => r#"{"id":5}"#,
            };
            Some(answer.to_owned())
        });
        // The places of `paths` that are asked for, how many are left out and what is unjudged.
        let checks = |scan: &ScanRun| {
            let let_in = scan.let_in(&captured);
            let checks = scan.plan_checks(&endpoints, &captured, &let_in);
            let place = |endpoint: &String| endpoints.iter().position(|known| known == endpoint);
            let asked = checks.probes.iter().filter(|probe| probe.check == "idor");
            let asked: Vec<usize> = asked.filter_map(|probe| place(&probe.endpoint)).collect();
            let mut unjudged: Vec<usize> = checks.unjudged.iter().filter_map(place).collect();
            unjudged.sort_unstable();
            (asked, checks.left_out.len(), unjudged)
        };
        let all = vec![0, 1, 2, 3];
        for (method, path, status, said) in [
            // Nobody was let into anything.
            (
                "POST",
                "api/groups/7/invitations",
                403,
                (all.clone(), 0, vec![]),
            ),
            ("POST", "api/bills", 201, (all.clone(), 0, vec![])),
            (
                "DELETE",
                "api/groups/7/members/2",
                204,
                (all.clone(), 0, vec![]),
            ),
            // Into the group. A bill names it in its answer and does not lie below it.
            (
                "POST",
                "api/groups/7/invitations",
                201,
                (vec![2, 3], 2, vec![2]),
            ),
            (
                "POST",
                "api/groups/7/addMember",
                200,
                (vec![2, 3], 2, vec![2]),
            ),
            // Into something that no call names.
            (
                "POST",
                "api/invitations/9/accept",
                200,
                (all.clone(), 0, all.clone()),
            ),
        ] {
            let row = Arc::new(sent_for(&scan.second_user, method, path, status));
            scan.read_sent_with(move || vec![row.clone()]);
            assert_eq!(checks(&scan), said, "{method} {path} {status}");
        }

        // The finding of a thing that nobody can judge says so, and the machine proves nothing.
        let proof = r#"{"vulnerable":true,"verdict":"confirmed"}"#;
        let let_in = scan.let_in(&captured);
        scan.unjudged = scan.plan_checks(&endpoints, &captured, &let_in).unjudged;
        let finding = scan.finding_of("idor", &endpoints[2], None, proof);
        assert!(!finding.confirmed && finding.body.contains("Not judged: "));
        scan.unjudged.clear();
        let finding = scan.finding_of("idor", &endpoints[2], None, proof);
        assert!(finding.confirmed && !finding.body.contains("Not judged: "));

        // One of them was asked for before.
        scan.phase = Phase::Workers;
        scan.check_rights(&captured[..1]);
        assert!(scan.rights_asked && scan.early.is_some());
        assert_eq!(checks(&scan), (all.clone(), 0, vec![1, 2, 3]));
        // The site did not answer that, so it is asked for after they were let in, and an
        // invitation into the group takes it out. It is told that nobody checked it.
        let early = scan.early.as_mut().unwrap();
        let away = "Could not tell: 3 of 3 requests had no answer (connection refused).";
        early.outcomes = vec![Err(away.to_owned()); early.probes.len()];
        early.probes.retain(|probe| probe.check == "idor");
        assert_eq!(early.probes.len(), 1);
        assert_eq!(checks(&scan), (all.clone(), 0, all.clone()));
        let into = "api/groups/7/invitations";
        let row = Arc::new(sent_for(&scan.second_user, "POST", into, 201));
        scan.read_sent_with(move || vec![row.clone()]);
        assert_eq!(checks(&scan), (vec![2, 3], 2, vec![2]));
        scan.keep_left_early();
        let named: Vec<&str> = scan.silent.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(named, ["idor GET /api/groups/7"]);

        // Without a login nobody gives a right: the second user signs up.
        let row = Arc::new(StoredRequest {
            request_headers: None,
            ..sent_for(&scan.second_user, "POST", "api/members", 201)
        });
        scan.read_sent_with(move || vec![row.clone()]);
        assert_eq!(checks(&scan), (all, 0, vec![]));
    }

    /// One group stands for all of them. When the second user was let into just that one, the
    /// check goes to another group that the pages asked for.
    #[test]
    fn another_thing_of_its_kind_takes_the_place_of_one_that_is_theirs_too() {
        let signed_in = |path: &str| CapturedRequest {
            authorization: Some("Bearer x".to_owned()),
            ..call(path, "GET", path)
        };
        let mut scan = ScanRun::new(LAB, 4, "full");
        scan.with_second_user = true;
        let path = "api/groups/7/invitations";
        let row = Arc::new(sent_for(&scan.second_user, "POST", path, 201));
        scan.read_sent_with(move || vec![row.clone()]);
        scan.read_answers_with(|id| {
            let answer = match id {
                "api/bills/4" => r#"{"id":4,"group_id":7}"#,
                _ => r#"{"id":5}"#,
            };
            Some(answer.to_owned())
        });
        for (first, others, stands) in [
            ("api/groups/7", &["api/groups/8"][..], "api/groups/8"),
            (
                "api/groups/7",
                &["api/groups/7/bills", "api/bills/8"],
                "api/groups/7",
            ),
            // A bill of that group, and one that is not.
            ("api/bills/4", &["api/bills/5"], "api/bills/5"),
        ] {
            let paths = [first].into_iter().chain(others.iter().copied());
            let captured: Vec<CapturedRequest> = paths.map(signed_in).collect();
            let mut endpoints = vec![format!("GET {LAB}{first}")];
            scan.take_foreign(&mut endpoints, &captured, &scan.let_in(&captured));
            assert_eq!(endpoints, [format!("GET {LAB}{stands}")]);
        }
    }

    /// A group was found open beside the sessions, and the site did not say whether the second
    /// user is kept out of it. They were let into it since, so another group is asked for at the
    /// end. The finding is about the first one.
    #[test]
    fn a_finding_names_what_its_check_asked_for() {
        use rever_core::traffic::{RequestPatch, TrafficStore};

        let mut store = TrafficStore::default();
        let captured = ["7", "8"].map(|id| {
            let request = RequestPatch {
                request_id: id.to_owned(),
                url: Some(format!("{LAB}api/groups/{id}")),
                method: Some("GET".to_owned()),
                status: Some(200),
                ..RequestPatch::default()
            };
            store.upsert(request, 1);
            CapturedRequest {
                authorization: Some("Bearer x".to_owned()),
                ..call(id, "GET", &format!("api/groups/{id}"))
            }
        });
        let mut scan = ScanRun::new(LAB, 4, "full");
        scan.with_second_user = true;
        scan.read_answers_with(|id| Some(format!(r#"{{"id":{id}}}"#)));
        scan.phase = Phase::Workers;
        scan.check_early(&captured[..1]);
        let probes = scan.early.as_ref().unwrap().probes.clone();
        scan.keep_requests(&probes, &store);
        let early = scan.early.as_mut().unwrap();
        let away = "Could not tell: 3 of 3 requests had no answer (connection refused).";
        let said = |probe: &Probe| match probe.check {
            "broken_auth" => Ok(r#"{"brokenAuth":true}"#.to_owned()),
            "idor" => Err(away.to_owned()),
            _ => Ok("{}".to_owned()),
        };
        early.outcomes = probes.iter().map(said).collect();
        early.running = false;
        let into = "api/groups/7/invitations";
        let row = Arc::new(sent_for(&scan.second_user, "POST", into, 201));
        scan.read_sent_with(move || vec![row.clone()]);

        let mut actions = Vec::new();
        scan.enter_probes(
            &mut |_| Err("no session".to_owned()),
            &captured,
            &mut actions,
        );
        let Some(ScanAction::RunProbes(probes)) = actions.pop() else {
            panic!("no checks at the end");
        };
        let auth = probes.iter().find(|probe| probe.check == "broken_auth");
        assert!(auth.unwrap().endpoint.ends_with("groups/8"), "{probes:?}");
        scan.keep_requests(&probes, &store);
        let known = scan.said_early(&probes).into_iter();
        let outcomes = known.map(|known| known.unwrap_or_else(|| Ok("{}".to_owned())));
        let outcomes = outcomes.collect();
        scan.set_probe_outcomes(outcomes);
        let [finding] = scan.pending_machine_findings.as_slice() else {
            panic!("{:?}", scan.pending_machine_findings);
        };
        assert!(finding.url.ends_with("groups/7"), "{finding:?}");
        let request = finding.request.as_ref().unwrap();
        assert!(request.url.ends_with("groups/7"), "{request:?}");
    }

    /// The whole scan waits for its last session. When that has what others left and finds
    /// nothing more, it ends, and what it leaves goes to no other one.
    #[test]
    fn a_last_session_that_finds_nothing_more_is_told_to_end() {
        let mut scan = ScanRun::new(LAB, 4, "full");
        let site = port_key(LAB).unwrap();
        let calls = site_calls(&[call("a", "GET", "api/one")], &site, &Site::default(), &[]);
        scan.give_calls(calls.clone(), &calls);
        let ago = |secs| {
            Instant::now()
                .checked_sub(Duration::from_secs(secs))
                .unwrap()
        };
        let mut turn = super::super::live_turn(LAB);
        turn.job.as_mut().unwrap().task = Some(Task::Calls {
            calls: calls.clone(),
            others: Vec::new(),
        });
        let told =
            |turn: &mut Turn, scan: &mut ScanRun, since: Instant, finds: u32, alone: bool| {
                scan.book.told.clear();
                turn.outcome.finding_adds = finds;
                scan.book.finds.insert(turn.id, (finds, since));
                scan.ask_to_end(turn, alone);
                !scan.book.told.is_empty()
            };
        // Its calls are new to all.
        assert!(!told(&mut turn, &mut scan, ago(200), 1, true));
        scan.book.heard = calls.clone();
        assert!(!told(&mut turn, &mut scan, ago(200), 1, false));
        assert!(!told(&mut turn, &mut scan, ago(80), 1, true));
        assert!(!told(&mut turn, &mut scan, ago(100), 0, true));
        turn.outcome.saves = Some(Instant::now());
        assert!(!told(&mut turn, &mut scan, ago(100), 1, true));
        turn.outcome.saves = Some(ago(30));
        assert!(told(&mut turn, &mut scan, ago(100), 1, true));
        let answer = r#"TRIED [{"call":"GET /api/one","open":{"why":"no time"}}]"#;
        scan.note_tried(1, &calls, answer);
        assert!(scan.book.heard.len() == 1 && scan.heard_of().next().is_none());
        assert_eq!(scan.book.unfinished.len(), 1);
    }

    /// A session can find calls in the scripts that no page makes, and send them. What it does
    /// not name in its last answer is judged by the next one.
    #[test]
    fn what_a_session_sent_and_did_not_judge_goes_to_the_next_one() {
        let sent = |id: &str, method: &str, path: &str, status: u16, mime: &str| {
            let mime = ("Content-Type".to_owned(), mime.to_owned());
            Arc::new(StoredRequest {
                request_id: id.to_owned(),
                method: method.to_owned(),
                url: format!("{LAB}{path}"),
                status: Some(status),
                request_post_data: Some(r#"{"to":3}"#.to_owned()),
                response_headers: Some([mime].into_iter().collect()),
                response_body: Some(r#"{"ok":true}"#.to_owned()),
                ..StoredRequest::default()
            })
        };
        let json = "application/json";
        let rows = vec![
            sent("s9", "POST", "api/cards/7/undo", 200, json),
            sent("s8", "POST", "api/cards/7/approve", 403, json),
            sent("s7", "POST", "api/cards/7/vote", 200, json),
            // It names this one, tries values and spellings, and meets the frame of the site.
            sent("s6", "GET", "api/cards/-1", 200, json),
            sent("s5", "GET", "api/Cards/7", 200, json),
            sent("s4", "GET", "nowhere", 200, "text/html"),
            sent("s3", "POST", "api/cards/7/move", 404, json),
            sent("t1", "PUT", "api/cards/7", 403, json),
            sent("s2", "POST", "api/cards/7/vote", 200, json),
            sent("s1", "GET", "api/cards/7", 200, json),
            sent("t2", "GET", "api/cards/me", 200, json),
        ];
        let mut row = Row::of(1, vec![call("a", "GET", "api/cards/7")], Vec::new());
        while row.scan.book.sessions == 0 {
            row.pump();
        }
        row.scan.read_sent_with(move || rows.clone());
        row.scan.queue.clear();
        row.scan.phase = Phase::Workers;
        let site = port_key(LAB).unwrap();
        let given = site_calls(&row.captured, &site, &Site::default(), &[]);
        let answer = r#"TRIED [{"call":"GET /api/cards/7","held":["idor"]}]"#;
        row.scan.note_tried(1, &given, answer);
        assert!(row.scan.calls_wait());
        let captured = row.captured.clone();
        row.scan.hand_out_calls(&|| &captured);
        let calls = row.scan.queue.iter().find_map(|job| match &job.task {
            Some(Task::Calls { calls, .. }) => Some(calls.clone()),
            _ => None,
        });
        let calls = calls.unwrap();
        let names: Vec<String> = calls.iter().map(Call::name).collect();
        let more = ["vote", "approve", "undo"].map(|name| format!("POST /api/cards/:id/{name}"));
        let expected = [vec!["GET /api/cards/me".to_owned()], more.to_vec()].concat();
        assert_eq!(names, expected);
        assert!(calls[1].line.contains("s7") && calls[1].sample.contains("보낸 본문"));
        // Nothing more is sent, so the scan goes on.
        assert!(!row.scan.sent_waits() && row.scan.heard_of().next().is_none());
    }

    /// The lists of the site are not asked in a pause, and nothing else would ask them later.
    #[test]
    fn the_site_is_read_again_after_a_pause_that_cut_the_reading() {
        use rever_scope::site_pause;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mut row = Row::of(1, vec![call("a", "GET", "api/one")], Vec::new());
        while row.scan.book.sessions == 0 {
            row.pump();
        }
        (row.scan.phase, row.scan.book.open) = (Phase::Workers, 0);
        assert!(!row.scan.calls_wait());
        let times = Arc::new(AtomicUsize::new(0));
        let read = times.clone();
        row.scan.read_site_with(move || {
            read.fetch_add(1, Ordering::Relaxed);
            Site::default()
        });

        // In the pause it waits, and the scan with it.
        row.scan.book.site.lists_wait = true;
        row.scan.site_pause.answered(site_pause::Answer {
            url: LAB,
            sent_ms: site_pause::now_ms(),
            status: 429,
            retry_after: Some("1"),
            is_page: false,
        });
        row.scan.read_site(0);
        assert!(times.load(Ordering::Relaxed) == 0 && row.scan.calls_wait());
        row.scan.site_pause.wait(|| false);
        row.scan.read_site(0);
        assert!(times.load(Ordering::Relaxed) == 1 && !row.scan.calls_wait());
    }

    /// The last session can end with its tools used up. What it left waits for one more.
    #[test]
    fn the_scan_waits_for_a_call_that_the_last_session_left() {
        let captured = vec![call("a", "GET", "api/one"), call("b", "GET", "api/two")];
        let mut row = Row::of(1, captured, Vec::new());
        while row.scan.book.sessions == 0 {
            row.pump();
        }
        (row.scan.phase, row.scan.book.open) = (Phase::Workers, 0);
        assert!(!row.scan.calls_wait());
        let site = port_key(LAB).unwrap();
        let given = site_calls(&row.captured, &site, &Site::default(), &[]);
        let answer = r#"TRIED [{"call":"GET /api/one","held":["idor"]},{"call":"GET /api/two","open":{"why":"no time"}}]"#;
        row.scan.note_tried(1, &given, answer);
        assert!(row.scan.calls_wait());
    }

    /// Somebody is signed in, so the data of a second user can be asked for. That user is made
    /// beside the first sessions.
    #[test]
    fn a_second_user_is_made_once_and_beside_the_calls() {
        let mut signed_in = call("a", "GET", "api/me");
        signed_in.authorization = Some("Bearer x".to_owned());
        for (first, expected) in [(signed_in, 1), (call("a", "GET", "api/me"), 0)] {
            let mut row = Row::of(1, vec![first, call("b", "GET", "api/two")], Vec::new());
            for _ in 0..4 {
                row.pump();
            }
            let makes = |prompt: &&String| prompt.contains("redteam_alt_session_set");
            assert_eq!(row.prompts.iter().filter(makes).count(), expected);
        }
    }

    /// The machine checks what the pages read while the sessions work, and not again at the
    /// end. A call that writes waits for the end, and one that never ends gets no check.
    #[test]
    fn the_checks_of_what_is_read_run_beside_the_sessions_and_once() {
        let mut news = call("n", "GET", "api/news?from=1");
        news.endless = true;
        let mut live = news.clone();
        (live.request_id, live.url) = ("l".to_owned(), "ws://127.0.0.1:8099/live".to_owned());
        live.resource_type = "WebSocket".to_owned();
        let captured = vec![
            live,
            call("a", "GET", "api/one?x=1"),
            call("b", "POST", "api/two?y=1"),
            news,
        ];
        let mut row = Row::of(1, captured, Vec::new());
        for _ in 0..6 {
            row.pump();
        }
        let [(true, early), (false, end)] = row.checks.as_slice() else {
            panic!("{:?}", row.checks);
        };
        let of = |probes: &[Probe], path: &str| {
            let probes = probes.iter();
            probes.filter(|probe| probe.endpoint.contains(path)).count()
        };
        assert!(of(early, "api/one") > 3, "{early:?}");
        assert_eq!(of(early, "/live"), 1, "{early:?}");
        assert_eq!((of(early, "api/two"), of(early, "api/news")), (0, 0));
        assert!(
            of(end, "api/two") > 3 && of(end, "api/news") == 0,
            "{end:?}"
        );
        let known = row.scan.said_early(end);
        for (probe, known) in end.iter().zip(known) {
            let known = known.is_some();
            let read = ["api/one", "/live"]
                .iter()
                .any(|path| probe.endpoint.contains(path));
            assert_eq!(known, read, "{probe:?}");
        }
        assert_eq!(
            end.iter()
                .filter(|p| p.tool == "refused_path_probe")
                .count(),
            1
        );
    }

    /// What the checks beside the sessions found is recorded when the user stops the scan before
    /// its last checks, and each screen of one path has checks of its own.
    #[test]
    fn what_an_early_check_found_is_never_lost() {
        let screen = |id: &str, name: &str| call(id, "GET", &format!("office.php?page={name}"));
        let captured = vec![screen("a", "keys"), screen("b", "people")];
        let mut scan = ScanRun::new(LAB, 4, "full");
        scan.book.site.screens = [("/office.php".to_owned(), "page".to_owned())].into();
        scan.phase = Phase::Workers;
        scan.check_early(&captured);
        let pump = |scan: &mut ScanRun| scan.pump(&mut |_| Err("no session".to_owned()), &captured);
        let early = scan.early.as_mut().unwrap();
        let probes = early.probes.clone();
        let of = |name: &str| {
            probes
                .iter()
                .filter(|it| it.endpoint.ends_with(name))
                .count()
        };
        assert!(
            of("=keys") > 1 && of("=keys") == of("=people"),
            "{probes:?}"
        );
        // Each says another thing.
        let said = |at: usize| Ok(format!(r#"{{"at":{at}}}"#));
        early.outcomes = (0..probes.len()).map(said).collect();
        let outcomes: Vec<_> = early.outcomes.iter().cloned().map(Some).collect();
        assert_eq!(scan.said_early(&probes), outcomes);
        // The site did not answer the first one, so that is asked once more at the end.
        let away = "Could not tell: 4 of 4 requests had no answer (connection refused).";
        scan.early.as_mut().unwrap().outcomes[0] = Err(away.to_owned());
        let said = scan.said_early(&probes);
        assert_eq!((&said[0], &said[1..]), (&None, &outcomes[1..]));
        let early = scan.early.as_mut().unwrap();
        early.asked_again.clear();
        let hit = probes.iter().rposition(|it| it.check != "jwt").unwrap();
        early.outcomes[hit] = Ok(r#"{"vulnerable":true,"verdict":"confirmed"}"#.to_owned());
        // The last of them is still under way when the user stops.
        scan.stop();
        assert!(pump(&mut scan).is_empty());
        scan.early.as_mut().unwrap().running = false;
        pump(&mut scan);
        let actions = pump(&mut scan);
        let [ScanAction::PersistFindings(items)] = actions.as_slice() else {
            panic!("no finding");
        };
        let report = pump(&mut scan);
        assert!(matches!(report[..], [ScanAction::ExportReport]));
        assert_eq!(items.len(), 1);
        assert!(items[0].title.contains("Machine probe"), "{:?}", items[0]);
        let notes = scan.notes(rever_ui_kit::i18n::Lang::En);
        let silent = "Not checked, since the site did not answer all requests: 1 (";
        assert!(
            notes.iter().any(|note| note.starts_with(silent)),
            "{notes:?}"
        );
    }

    /// The user stopped the scan before the site had answered one check. The report has to say
    /// that nobody looked.
    #[test]
    fn checks_that_a_stop_cut_off_are_told() {
        let captured = [call("a", "GET", "api/notes?q=1")];
        let mut scan = ScanRun::new(LAB, 4, "full");
        scan.phase = Phase::Workers;
        scan.check_early(&captured);
        let early = scan.early.as_mut().unwrap();
        let cut = early.probes.len();
        early.outcomes = vec![Err(rever_tools_http::STOPPED.to_owned()); cut];
        scan.stop();
        scan.keep_left_early();
        let notes = scan.notes(rever_ui_kit::i18n::Lang::En);
        let told = format!("{cut} checks or steps did not run.");
        let is_told = notes.iter().any(|note| note.starts_with(&told));
        assert!(cut > 1 && is_told, "{notes:?}");
    }

    /// A name that is twice in the query is one parameter: no check of it stays behind when the
    /// site answers at the end.
    #[test]
    fn a_parameter_that_is_there_twice_is_checked_once() {
        let captured = [call("a", "GET", "search?tag=a&tag=b")];
        let mut scan = ScanRun::new(LAB, 4, "full");
        scan.phase = Phase::Workers;
        scan.check_early(&captured);
        let early = scan.early.as_mut().unwrap();
        let probes = early.probes.clone();
        let xss = probes.iter().filter(|probe| probe.check == "xss");
        assert_eq!(xss.count(), 1, "{probes:?}");
        let away = "Could not tell: 4 of 4 requests had no answer (connection refused).";
        early.outcomes = vec![Err(away.to_owned()); probes.len()];
        assert!(scan.said_early(&probes).iter().all(Option::is_none));
        scan.keep_left_early();
        assert!(scan.silent.is_empty(), "{:?}", scan.silent);
    }

    /// A few calls that are left over start no session while others work on theirs, and the
    /// parts are a little larger before four calls stay behind.
    #[test]
    fn a_few_calls_start_no_session_of_their_own() {
        let calls = |from: usize, to: usize| -> Vec<CapturedRequest> {
            let row = |n| call(&format!("r{n}"), "GET", &format!("api/part{}", letter(n)));
            (from..to).map(row).collect()
        };
        // Four seats: 28 are seven each, and of 40 the first parts are six each.
        for (count, size) in [(28, 7), (40, 6), (3, 3)] {
            let mut row = Row::of(1, calls(0, count), Vec::new());
            while row.scan.book.sessions == 0 {
                row.pump();
            }
            let prompt = row
                .prompts
                .iter()
                .find(|p| p.contains("이 세션이 맡은 호출은"))
                .unwrap();
            let given = prompt.matches("(요청 r").count();
            assert_eq!(given, size, "{count}");
        }
        let mut row = Row::of(1, calls(0, 6), Vec::new());
        while row.scan.book.sessions == 0 {
            row.pump();
        }
        let sessions = row.scan.book.sessions;
        let heard = |scan: &mut ScanRun, name: &str| {
            let answer =
                format!(r#"TRIED [{{"call":"GET /api/{name}","open":{{"why":"no time"}}}}]"#);
            scan.note_tried(1, &[], &answer);
            scan.phase = Phase::Workers;
        };
        let mut working = super::super::live_turn(LAB);
        working.job.as_mut().unwrap().task = Some(Task::Calls {
            calls: Vec::new(),
            others: Vec::new(),
        });
        row.scan.pool.push(working);
        // The first of them begins with the first free seat, and the second waits for the end.
        heard(&mut row.scan, "later");
        row.scan.hand_out_calls(&|| &[]);
        assert_eq!(row.scan.book.sessions, sessions + 1);
        heard(&mut row.scan, "last");
        (row.scan.swept, row.scan.early) = (false, None);
        row.scan.hand_out_calls(&|| &[]);
        assert_eq!(row.scan.book.sessions, sessions + 1, "it waits");
        assert!(
            row.scan.swept && row.scan.early.is_some(),
            "the rest does not"
        );
        row.scan.pool.clear();
        row.scan.hand_out_calls(&|| &[]);
        assert_eq!(row.scan.book.sessions, sessions + 2);
        // Seven that turn up later are two sessions and not three.
        row.scan.queue.clear();
        for n in 0..7 {
            heard(&mut row.scan, &format!("found{}", letter(n)));
        }
        row.scan.hand_out_calls(&|| &[]);
        let sizes = row.scan.queue.iter().filter_map(|job| match &job.task {
            Some(Task::Calls { calls, .. }) => Some(calls.len()),
            _ => None,
        });
        assert_eq!(sizes.collect::<Vec<_>>(), [5, 2]);
        // What was tried before stands in the prompt of the next one.
        let answer = r#"TRIED [{"call":"GET /api/parta","weak":["price"],"held":["idor","csrf"]}]"#;
        row.scan.note_tried(1, &[], answer);
        let key = key_of("GET", &format!("{LAB}api/parta"), &Site::default());
        assert_eq!(
            row.scan.done_with(&key),
            " (시험했다. 약점: price; 막힘: csrf, idor)"
        );
    }

    /// The hidden paths are looked for as soon as no call needs the seat, beside the sessions
    /// that work on the calls. The session knows the calls and names all its paths at once.
    #[test]
    fn the_hidden_paths_are_looked_for_beside_the_calls_and_once() {
        // Three calls are one session, and thirty take each of the four seats first.
        for (calls, together) in [(3, true), (30, false)] {
            let captured: Vec<CapturedRequest> = (0..calls)
                .map(|n| call(&format!("r{n}"), "GET", &format!("api/part{}", letter(n))))
                .collect();
            let mut row = Row::of(1, captured, Vec::new());
            let sweeps = |row: &Row| -> Vec<usize> {
                let prompts = row.prompts.iter().enumerate();
                let sweep = prompts.filter(|(_, prompt)| prompt.starts_with("path_probe("));
                sweep.map(|(at, _)| at).collect()
            };
            while row.prompts.is_empty() {
                row.pump();
            }
            assert_eq!(!sweeps(&row).is_empty(), together, "{calls}");
            for _ in 0..12 {
                row.pump();
            }
            let found = sweeps(&row);
            assert_eq!(found.len(), 1, "{:#?}", row.prompts);
            let prompt = &row.prompts[found[0]];
            assert!(prompt.contains("GET /api/partb") && prompt.contains("wordlist: [...]"));
        }
    }

    /// `a`, `b` … `z`, `aa` … for a name that is no number.
    fn letter(n: usize) -> String {
        let last = char::from(b'a' + u8::try_from(n % 26).unwrap());
        format!("{}{last}", "z".repeat(n / 26))
    }

    /// A login header in the capture says that nobody has to sign in.
    #[test]
    fn a_scan_of_a_site_that_is_signed_in_starts_with_its_pages() {
        let mut signed_in = call("a", "GET", "api/me");
        signed_in.authorization = Some("Bearer x".to_owned());
        for (captured, sessions) in [(signed_in, 0), (call("a", "GET", "api/me"), 1)] {
            let mut scan = ScanRun::new(LAB, 4, "full");
            scan.read_site_with(Site::default);
            let mut asked = 0;
            let mut spawn = |_: &str| {
                asked += 1;
                Err("no session".to_owned())
            };
            scan.pump(&mut spawn, &[captured]);
            assert_eq!(asked, sessions);
            assert_eq!(scan.phase == Phase::Workers, sessions == 0);
        }
    }

    /// What a session calls after all pages were open is its own find.
    #[test]
    fn a_call_that_turns_up_after_the_pages_starts_no_session() {
        let mut row = Row::of(1, vec![call("a", "GET", "api/one")], Vec::new());
        for _ in 0..3 {
            row.pump();
        }
        let before = row.scan.book.sessions;
        row.captured.push(call("b", "GET", "api/two"));
        row.scan.phase = Phase::Workers;
        row.pump();
        assert_eq!((before, row.scan.book.sessions), (1, 1));
    }

    /// Only a page, a form or a script names a call of the site. What a session sent to try
    /// something is none, and what it did beyond its list is done.
    #[test]
    fn what_a_session_sent_is_no_call_and_what_it_did_is_done() {
        let mut row = Row::of(2, vec![call("a", "GET", "api/one")], Vec::new());
        for _ in 0..3 {
            row.pump();
        }
        let worked = *row.scan.book.worked.keys().next().unwrap();
        let sent = |id: &str, started_at: u64| StoredRequest {
            request_id: id.to_owned(),
            started_at,
            ..StoredRequest::default()
        };
        row.scan.note_own_call(Some(worked), &sent("page", 1));
        row.scan
            .note_own_call(Some(worked), &sent("test", u64::MAX));
        row.scan
            .note_own_call(Some(worked + 9), &sent("other", u64::MAX));
        row.scan.note_own_call(None, &sent("none", u64::MAX));
        assert_eq!(row.scan.book.own, HashSet::from(["test".to_owned()]));
        row.scan
            .note_own_call(Some(worked), &sent("test", u64::MAX));
        assert_eq!(*row.scan.session_calls.0.lock().unwrap(), ["test"]);

        let answer = r#"TRIED [
            {"call":"POST /api/two/7","held":["csrf"]},
            {"call":"GET /api/three","open":{"why":"no time"}},
            {"call":"GET /api/four","open":{"role":"no second account"}},
            {"call":"GET /api/two/8","weak":[],"held":[],"open":{}}]"#;
        row.scan.note_tried(
            1,
            &[],
            &format!("I looked at TRIED things.\n{answer}\nDone."),
        );
        assert!(row.scan.is_in_book(&format!("POST {LAB}api/two/9")));
        let heard: Vec<String> = row.scan.book.heard.iter().map(Call::name).collect();
        assert_eq!(heard, ["GET /api/three", "GET /api/two/:id"]);
    }

    #[test]
    fn what_a_session_tried_is_in_the_log_of_the_scan() {
        let dir = super::super::Scratch::new("tried");
        let mut scan = ScanRun::new(LAB, 4, "full");
        scan.open_run_log(dir.path(), "ClaudeCode test-model");
        let given = |method: &str, path: &str| Call {
            key: key_of(method, &format!("{LAB}{path}"), &Site::default()),
            line: String::new(),
            sample: String::new(),
            fields: Vec::new(),
        };
        scan.note_tried(
            3,
            &[
                given("GET", "a"),
                given(UNKNOWN_METHOD, "beds/7"),
                given("GET", "forgotten"),
                given("POST", "pay"),
                given("GET", "about"),
            ],
            "Two of them.\nTRIED [{\"call\":\"GET /a\",\"weak\":[\"idor\"]},{\"call\":\"POST /beds/:id\",\"held\":[\"csrf\"]},{\"call\":\"POST /pay\",\"open\":{\"role\":\"no second role\"}},{\"call\":\"GET /about\",\"weak\":[],\"open\":{}}]",
        );
        scan.note_tried(4, &[given("PUT", "beds/3/soil")], "nothing said");
        let path = scan.close_run_log(0, 0).unwrap();
        let log = std::fs::read_to_string(path).unwrap();
        let tried: Vec<Value> = log
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|line| line["event"] == "tried")
            .collect();
        assert_eq!(tried[0]["calls"][0]["weak"][0], "idor");
        assert_eq!(
            tried[0]["unfinished"],
            json!(["GET /forgotten", "POST /pay: no second role"])
        );
        assert_eq!(tried[1]["unfinished"], json!(["PUT /beds/:id/soil"]));
        let said = "Calls of the site not finished: 3 (GET /forgotten, POST /pay: no second role, \
                    PUT /beds/:id/soil). Their session did not try them or did not say what it tried.";
        assert_eq!(scan.notes(Lang::En), [said]);
        scan.book.untried = vec!["GET /late".to_owned(), "GET /last".to_owned()];
        let said = "Calls of the site that no session looked at: 2 (GET /last, GET /late).";
        assert_eq!(scan.notes(Lang::En)[1], said);
        // What the site refused counts for every item of the call.
        assert_eq!(
            scan.held(&format!("POST {LAB}beds/9?x=1"), "csrf", None),
            Held::Here
        );
        assert_eq!(
            scan.held(&format!("POST {LAB}beds/9"), "sqli", None),
            Held::No
        );
        assert_eq!(
            scan.held(&format!("GET {LAB}beds/9"), "csrf", None),
            Held::No
        );
        // A name of its own for what the site changes, and one line for all of a kind.
        let names = [
            given("GET", "beds/Tq7LmZ0xVb3KdR9w/soil"),
            given("POST", "do/beds.dig"),
        ];
        scan.book
            .taken
            .extend(names.iter().map(|call| call.key.clone()));
        let answer = r#"TRIED [{"call":"GET /beds/:code/soil","held":["idor"]},{"call":"POST /do/:id","held":["csrf"]}]"#;
        let before = (scan.book.unfinished.len(), scan.book.heard.len());
        scan.note_tried(5, &names, answer);
        let after = (scan.book.unfinished.len(), scan.book.heard.len());
        assert_eq!(after, before);
        assert_eq!(
            scan.held(
                &format!("GET {LAB}beds/Zq7LmZ0xVb3KdR9w/soil"),
                "idor",
                None
            ),
            Held::Here
        );
        assert_eq!(
            scan.held(&format!("POST {LAB}do/beds.dig"), "csrf", None),
            Held::Here
        );
        assert_eq!(
            scan.held(&format!("POST {LAB}do/it/beds.dig"), "csrf", None),
            Held::No
        );
        assert_eq!(
            (&tried[0]["worker"], &tried[1]["calls"]),
            (&json!("w3"), &Value::Null)
        );
    }
}
