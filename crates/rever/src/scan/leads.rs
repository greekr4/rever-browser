//! The second round of an API scan. When the explorers are done, what they saw and did
//! not use is handed out again, one thing to one agent: a form nobody sent
//! ([`Role::FormFiller`]), controls nobody pressed and calls that only the site's scripts
//! name ([`Role::SecondLook`]). The controls need no model where the app gives the scan a
//! presser ([`super::press`]). Each is handed out once, and what an agent uncovers is
//! handed out in the next round, so the scan ends when nothing new is open.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;
use rever_analysis::source_scan::{SourceEndpoint, UNKNOWN_METHOD, placed};
use rever_core::address::normalize_address;
use rever_scope::scope::open_to_scan;
use rever_tools_browser::explore_ledger::{self, CONTROLS_PER_LEAD, Fate, LeadKind, same_but_item};
use rever_ui_apimap::api_map_panel::ApiEndpoint;
use serde_json::json;

use super::press::Open;
use super::{
    FORM_ACTIONS, FRUITLESS_ACTIONS, Group, Instant, Job, LineKind, Role, ScanAction, ScanRun,
    ScanTab, TabStatus, page_key, port_key, shape_of,
};

/// Calls of the scripts that one agent looks for: calls that stand together in a script
/// mostly belong to one screen.
const CALLS_PER_LEAD: usize = 5;

/// Times that pressers walk through one page at most, since a form that is sent late can fill
/// the basket once more, and those in a row that press nothing.
const WALKS: usize = 4;
const IDLE_WALKS: usize = 2;
/// Pages that a presser walks through once more at most.
const WALKS_AGAIN: usize = 24;
/// The tokens that a scan may use whose pages a presser walked through: what a site with this many
/// pages gets, what each one more adds and each screen of an application with one address, and the
/// most of all.
const TOKENS: u64 = 1_500_000;
const PAGES_OF_BUDGET: u64 = 20;
const TOKENS_OF_PAGE: u64 = 75_000;
const TOKENS_OF_SCREEN: u64 = 250_000;
const MOST_TOKENS: u64 = 4_000_000;
/// Agents in a row that find nothing new before no other one begins.
const DRY: usize = 3;
/// Controls that somebody used on a screen since its job was made: an agent worked there.
const WORKED_ON: usize = 3;
/// Jobs for controls that the presser of a page did not find there, at most.
const UNSEEN_OF_PAGE: usize = 6;
/// Controls of a page that did nothing when they were pressed: with this many of them, and fewer
/// calls than that, somebody looks again. So many are named at most.
const SILENT: usize = 4;
const SILENT_NAMED: usize = 10;
/// Calls that only scripts name and that no control has a word of, for the agent of the start page.
const WORDLESS: usize = 10;
/// Calls that one agent looks for on pages where nothing else is left.
const CALLS_OF_ONE: usize = 20;
/// Pages with nothing to press that are looked at once more.
const BARE_PAGES: usize = 8;

/// A page that a presser walked through.
#[derive(Debug)]
pub(super) struct Walked {
    pub(super) page: String,
    /// How many [`ScanRun::changes`] there were when it began.
    pub(super) before: usize,
    /// The controls it did not find again.
    pub(super) missed: Vec<String>,
    /// How many pressers walked through it by now, and how many of the last ones in a row
    /// pressed nothing there.
    pub(super) times: usize,
    pub(super) idle: usize,
    /// It showed nothing to press.
    pub(super) bare: bool,
}

/// What one agent of the second round is there for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Lead {
    /// Fill this form in and take it to its last step.
    Form {
        /// What the page calls it: `dialog "Share"`.
        form: String,
        fields: Vec<String>,
        /// The press that brings it up, when the page does not open with it.
        after: Option<String>,
    },
    /// Press these controls.
    Controls {
        labels: Vec<String>,
        after: Option<String>,
    },
    /// Press these without a model, and what they uncover.
    Presses {
        labels: Vec<String>,
        /// The press that brings each of them up.
        after: Vec<Option<String>>,
    },
    /// Find and press these: they were on the page once and the presser did not see them.
    Unseen(Vec<String>),
    /// Make the page send these calls (`POST /api/reviews`).
    Calls(Vec<String>),
    /// Work through a screen that the page shows at its own address, or look again at what did
    /// nothing.
    Screen {
        /// The entry of the menu that shows it. `None` for the page as it opens.
        entry: Option<String>,
        /// The presses that lead to it, that entry as the last one.
        way: Vec<String>,
        /// The controls that did nothing when the walk pressed them.
        silent: Vec<String>,
        /// Nobody opened it.
        closed: bool,
    },
    /// All that is left of a page after the pressers, for one agent.
    Rest(Vec<Lead>),
}

impl Lead {
    pub(super) fn role(&self) -> Role {
        match self {
            Self::Form { .. } => Role::FormFiller,
            Self::Controls { .. }
            | Self::Unseen(_)
            | Self::Calls(_)
            | Self::Screen { .. }
            | Self::Rest(_) => Role::SecondLook,
            Self::Presses { .. } => Role::Presser,
        }
    }

    /// Page actions in a row without a new endpoint that end the agent.
    pub(super) fn patience(&self) -> u8 {
        match self {
            // The steps of a form call nothing until the last one.
            Self::Form { .. } | Self::Screen { .. } | Self::Rest(_) => FORM_ACTIONS,
            Self::Controls { .. } | Self::Unseen(_) => FRUITLESS_ACTIONS,
            // It ends when nothing is left to press.
            Self::Presses { .. } => u8::MAX,
            // The way to the screen that sends the call goes through known ones.
            Self::Calls(_) => 2 * FRUITLESS_ACTIONS,
        }
    }

    /// The controls of a [`Self::Presses`].
    pub(super) fn to_press(&self) -> Option<Vec<Open>> {
        let Self::Presses { labels, after } = self else {
            return None;
        };
        let open = |(label, after): (&String, &Option<String>)| Open {
            label: label.clone(),
            after: after.clone(),
        };
        Some(labels.iter().zip(after).map(open).collect())
    }

    /// The lead as the ledger of the explorers gave it out for `page`. `None` for calls,
    /// which it does not know, and for what a presser takes: the ledger gives its controls
    /// out one by one.
    fn of_ledger(&self, page: &str) -> Option<explore_ledger::Lead> {
        let (kind, form, controls, after) = match self {
            Self::Form {
                form,
                fields,
                after,
            } => (LeadKind::Form, form.clone(), fields, after),
            Self::Controls { labels, after } => (LeadKind::Controls, String::new(), labels, after),
            _ => return None,
        };
        Some(explore_ledger::Lead {
            url: page.to_owned(),
            kind,
            form,
            controls: controls.clone(),
            after: after.clone(),
        })
    }

    /// Its kind and what it names, for the scan's log.
    fn logged(&self) -> (&'static str, &[String]) {
        match self {
            Self::Form { fields, .. } => ("form", fields),
            Self::Controls { labels, .. } => ("controls", labels),
            Self::Presses { labels, .. } => ("presses", labels),
            Self::Unseen(labels) => ("unseen", labels),
            Self::Calls(calls) => ("calls", calls),
            Self::Screen { way, silent, .. } if way.is_empty() => ("screen", silent),
            Self::Screen { way, .. } => ("screen", way),
            Self::Rest(_) => ("rest", &[]),
        }
    }

    /// When it goes out: what finds the most for its tokens comes first.
    fn rank(&self) -> u8 {
        match self {
            Self::Form { .. } => 0,
            Self::Screen { closed: true, .. } => 1,
            Self::Controls { labels, .. } | Self::Unseen(labels)
                if labels.iter().any(|label| begins(label)) =>
            {
                2
            }
            Self::Screen { entry: Some(_), .. } => 2,
            Self::Screen { silent, .. } if silent.iter().any(|label| begins(label)) => 3,
            Self::Rest(parts) => parts.iter().map(Self::rank).min().unwrap_or(4),
            // The others make many of these on their way.
            Self::Calls(_) => 5,
            _ => 4,
        }
    }

    /// Its parts, or itself.
    pub(super) fn parts(&self) -> &[Self] {
        match self {
            Self::Rest(parts) => parts,
            one => std::slice::from_ref(one),
        }
    }

    /// How many things it is about: one form, or each control or call.
    fn things(&self) -> usize {
        match self {
            Self::Form { .. } | Self::Screen { .. } => 1,
            Self::Controls { labels: names, .. }
            | Self::Presses { labels: names, .. }
            | Self::Unseen(names)
            | Self::Calls(names) => names.len(),
            Self::Rest(parts) => parts.iter().map(Self::things).sum(),
        }
    }
}

impl From<explore_ledger::Lead> for Lead {
    fn from(lead: explore_ledger::Lead) -> Self {
        let explore_ledger::Lead {
            form,
            controls,
            after,
            ..
        } = lead;
        match lead.kind {
            LeadKind::Form => Self::Form {
                form,
                fields: controls,
                after,
            },
            LeadKind::Controls => Self::Controls {
                labels: controls,
                after,
            },
        }
    }
}

/// A call that a script of the site names and no page made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedCall {
    /// `POST /api/reviews`.
    pub call: String,
    /// The page that loaded the script, when the capture says it.
    pub page: Option<String>,
}

/// Where a round is with reading the site's scripts ([`ScanAction::ReadSource`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum SourceRead {
    /// To be asked for when the pages are done.
    #[default]
    Due,
    Asked,
    Done,
}

/// The second round's state.
#[derive(Debug, Default)]
pub(super) struct SecondRound {
    pub(super) source: SourceRead,
    /// The agents of the round before are done: the scripts are read for the next one, and
    /// its first jobs may be out already.
    ended: bool,
    /// The calls the scan had seen by then. What is read for the round goes by these.
    seen: Vec<ApiEndpoint>,
    /// The leads of the ledger that wait for the calls of the scripts, since a page limit
    /// has room for some of both.
    found: Vec<explore_ledger::Lead>,
    /// How many leads of the ledger went out before the scripts were read. `None` when they
    /// wait.
    beside: Option<usize>,
    /// The pressers of the round went out first. What they uncover goes out with the rest.
    pressed: bool,
    /// The scripts are read while the last agents of a round work.
    pub(super) ahead: bool,
    /// They were, since a page last loaded.
    pub(super) was_ahead: bool,
    /// The readers of the report run already, or did since a page last loaded.
    pub(super) results: bool,
    pub(super) had_results: bool,
    /// What the analyst named then, for the next round.
    pub(super) calls_ahead: Vec<SourceEndpoint>,
    /// The jobs that no agent began ([`ScanRun::hold_to_budget`]).
    unstarted: Vec<(String, Lead)>,
    /// Those that did not begin after agents that found nothing.
    in_vain: Vec<(String, Lead)>,
    /// The last agents that found nothing new, in a row, and how many calls the scan had then.
    dry: usize,
    news: usize,
    /// How many screens the pages show beside those they open with, and how many controls somebody
    /// had used on each when its job was made, by the page and the entry of the menu.
    screens: usize,
    used_on: HashMap<(String, String), usize>,
    /// The calls without a word of any control that an agent got ([`WORDLESS`]).
    wordless: usize,
    /// Calls the scripts named, not handed out yet.
    pub(super) named: Vec<NamedCall>,
    /// All of them since the scan began.
    names: HashSet<String>,
    /// Every call that was handed out or left out ([`call_key`]).
    looked_for: HashSet<String>,
    /// The calls whose agent failed once. They are handed out once more.
    looked_again: HashSet<String>,
    /// Jobs waiting for their page: one agent works on a page at a time.
    waiting: Vec<(String, Lead)>,
    /// The jobs handed out so far.
    given: Vec<Given>,
    /// What the pressers did not find, for a model in the next round.
    pub(super) unseen: Vec<(String, Lead)>,
    /// The leads that say the same as one of the round, until that one ended well.
    joined: Vec<(String, Lead)>,
    /// The leads the page limit left no room for. They stay open until the scan ends.
    left: Vec<(String, Lead)>,
    /// The pages that were done before a job of the second round went to them.
    pub(super) explored: HashSet<String>,
    /// Pages were opened that only the scripts name ([`ScanRun::open_named_pages`]).
    pub(super) opens_pages: bool,
    /// The last presser is out: it changes the language of the site ([`ScanRun::last_press`]).
    pub(super) language: bool,
}

#[cfg(test)]
impl SecondRound {
    pub(super) fn leave(&mut self, leads: Vec<(String, Lead)>) {
        self.left = leads;
    }

    pub(super) fn given_leads(&self) -> Vec<Lead> {
        self.given.iter().map(|given| given.lead.clone()).collect()
    }
}

/// A lead that was handed out.
#[derive(Debug)]
struct Given {
    page: String,
    lead: Lead,
    /// Its session failed or its page did not open.
    failed: bool,
    /// No model works on it, so it takes no room of the page limit.
    pressed: bool,
}

/// Where a lead is ([`ScanRun::place`]).
#[derive(Debug, PartialEq, Eq)]
enum Place {
    /// The pages of one kind.
    Kind(String),
    Page(String),
}

/// See [`ScanRun::about`].
#[derive(Debug, PartialEq, Eq)]
struct About {
    kind: &'static str,
    place: Option<Place>,
    names: Vec<String>,
}

impl About {
    /// Whether both are about the same thing. On pages of one kind names that differ in one
    /// place, where the item stands, are the same: `Buy EUR` and `Buy JPY`.
    fn same_as(&self, other: &Self) -> bool {
        let alike = || {
            matches!(self.place, Some(Place::Kind(_)))
                && (self.kind, &self.place) == (other.kind, &other.place)
                && self.names.len() == other.names.len()
                && self
                    .names
                    .iter()
                    .zip(&other.names)
                    .all(|(a, b)| same_but_item(a, b))
        };
        self == other || alike()
    }
}

/// `call` (`GET /api/items/{id}?b=1&a=2`) in one spelling: the address in full, the query in
/// one order, and what the script computes without its name. The `:search` of `/items:search`
/// and the `:open` of `?filter=status:open` are names themselves.
fn call_key(target: &str, call: &str) -> String {
    static COMPUTED: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\$?\{[^{}/]*\}").expect("constant pattern"));
    static PART: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"/:[A-Za-z_]\w*").expect("constant pattern"));
    let (method, address) = call.split_once(' ').unwrap_or(("", call));
    let address = COMPUTED.replace_all(address, "{}");
    let (path, query) = address.split_at(address.find('?').unwrap_or(address.len()));
    let address = format!("{}{query}", PART.replace_all(path, "/{}"));
    let joined = url::Url::parse(target).and_then(|target| target.join(&address));
    let Ok(mut url) = joined else {
        return format!("{method} {address}");
    };
    let mut query: Vec<(String, String)> = url.query_pairs().into_owned().collect();
    query.sort();
    url.set_query(None);
    format!("{method} {url} {query:?}")
}

/// The `calls` of the scripts, each with its whole address where the calls `seen` say it
/// ([`placed`]).
fn whole_names(calls: &[&str], seen: &[ApiEndpoint]) -> Vec<String> {
    let url_of = |call: &str| {
        let url = call.split_once(' ').map_or(call, |(_, url)| url);
        let url = url.split_once(' ').map_or(url, |(url, _)| url);
        url.to_owned()
    };
    let urls: Vec<String> = calls.iter().map(|call| url_of(call)).collect();
    let written: Vec<&str> = urls.iter().map(String::as_str).collect();
    let places = placed(&written, &crate::scan_report::sent_calls(seen));
    let both = calls.iter().zip(&urls).zip(places);
    both.map(|((call, url), whole)| match whole {
        Some(whole) => call.replacen(url.as_str(), &whole, 1),
        None => (*call).to_owned(),
    })
    .collect()
}

/// How many forms, controls and calls `leads` are about.
fn things(leads: &[(String, Lead)]) -> (usize, usize, usize) {
    let parts = leads.iter().flat_map(|(_, lead)| lead.parts());
    let parts: Vec<&Lead> = parts.collect();
    let count = |kind: &str| -> usize {
        let of_kind = parts.iter().filter(|lead| lead.logged().0 == kind);
        of_kind.map(|lead| lead.things()).sum()
    };
    let controls = count("controls") + count("unseen");
    (count("form"), controls, count("calls"))
}

/// The words of a name or an address in small letters and without the end of a plural:
/// `/teams/closeAll` is `team`, `close` and `all`.
pub(super) fn words_of(text: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut small = false;
    for c in text.chars() {
        if !c.is_alphanumeric() || c.is_uppercase() && small {
            words.push(String::new());
        }
        small = c.is_lowercase() || c.is_ascii_digit();
        if let (Some(word), true) = (words.last_mut(), c.is_alphanumeric()) {
            word.extend(c.to_lowercase());
        }
    }
    let words = words.into_iter().filter(|word| word.chars().count() > 2);
    words
        .map(|word| word.strip_suffix('s').unwrap_or(&word).to_owned())
        .collect()
}

/// [`words_of`] the name of the control `label`, whose first word is its role.
fn words_of_name(label: &str) -> Vec<String> {
    words_of(label.split_once(' ').map_or("", |(_, name)| name))
}

/// [`words_of`] the path of an address, but for those every address of an API has.
fn words_of_path(url: &str) -> Vec<String> {
    let path = url.split_once("://").map_or(url, |(_, rest)| {
        rest.split_once('/').map_or("", |(_, path)| path)
    });
    let mut words = words_of(path);
    words.retain(|word| !matches!(&**word, "api" | "rest" | "http" | "get" | "post"));
    words
}

/// The words of the operation that `url` names behind a space, or else of the last part of its
/// path that is no id: what the call does, beside the thing it does it to.
fn last_words(url: &str) -> Vec<String> {
    let path = url.split('?').next().unwrap_or(url);
    let parts = path.rsplit(['/', ' ']);
    let mut parts = parts.filter(|part| !part.starts_with(['{', ':', '$']));
    let words = parts.next().map(words_of).unwrap_or_default();
    if words.is_empty() {
        words_of_path(url)
    } else {
        words
    }
}

/// A page with the words of its address and those of its controls.
struct PageWords {
    page: String,
    address: HashSet<String>,
    controls: HashSet<String>,
}

/// The page of `pages` that shares the most words with `call` (`POST /api/teams/close`).
/// `None` when no control says what the call does: nobody can press it then.
fn best_page(call: &str, pages: &[PageWords]) -> Option<String> {
    let url = call.split_once(' ').map_or(call, |(_, url)| url);
    let (words, last) = (words_of_path(url), last_words(url));
    let shared = |page: &PageWords| {
        let has = |word: &&String| page.address.contains(*word) || page.controls.contains(*word);
        words.iter().filter(has).count()
    };
    let says = |page: &&PageWords| last.iter().any(|word| page.controls.contains(word));
    // The first of those that share as many.
    let best = pages
        .iter()
        .filter(says)
        .rev()
        .max_by_key(|page| shared(page));
    best.map(|page| page.page.clone())
}

/// `leads` with one job for each page, or for each screen of a page that shows several at its
/// address: an agent does all that is left there. What finds the most comes first.
fn one_for_each_page(leads: Vec<(String, Option<String>, Lead)>) -> Vec<(String, Lead)> {
    type Job = (String, Option<String>, Vec<Lead>);
    let mut jobs: Vec<Job> = Vec::new();
    for (page, screen, lead) in leads {
        let key = shape_of(&page);
        let same = |(at, of, _): &&mut Job| shape_of(at) == key && *of == screen;
        match jobs.iter_mut().find(same) {
            Some((.., parts)) => parts.push(lead),
            None => jobs.push((page, screen, vec![lead])),
        }
    }
    let of_job = |(page, _, mut parts): Job| {
        parts.sort_by_key(Lead::rank);
        let lead = match parts.len() {
            1 => parts.remove(0),
            _ => Lead::Rest(parts),
        };
        (page, lead)
    };
    // One looks for the calls of several pages where nothing else is left: it goes from page to
    // page. Each gets as many as it can look for, and none is dropped.
    let calls_only = |(_, screen, parts): &mut Job| {
        screen.is_none() && parts.iter().all(|part| matches!(part, Lead::Calls(_)))
    };
    let calls: Vec<Job> = jobs.extract_if(.., calls_only).collect();
    let names = calls.iter().flat_map(|(page, _, parts)| {
        let names = parts.iter().flat_map(|part| part.logged().1);
        names.map(move |name| (page, name))
    });
    let names: Vec<(&String, &String)> = names.collect();
    for part in names.chunks(CALLS_OF_ONE) {
        let (page, _) = part[0];
        let names = part.iter().map(|(_, name)| (*name).clone()).collect();
        jobs.push((page.clone(), None, vec![Lead::Calls(names)]));
    }
    let mut jobs: Vec<(String, Lead)> = jobs.into_iter().map(of_job).collect();
    jobs.sort_by_key(|(_, lead)| lead.parts().iter().map(Lead::rank).min());
    jobs
}

/// Whether the control `label` says that it begins something: a form or a screen stands behind it.
fn begins(label: &str) -> bool {
    const NAMES: [&str; 14] = [
        "add", "apply", "approve", "book", "create", "edit", "manage", "new", "open", "register",
        "request", "review", "start", "write",
    ];
    // Request, register, write, add, manage, approve and open in Korean.
    const KOREAN: [&str; 7] = [
        "\u{c2e0}\u{ccad}",
        "\u{b4f1}\u{b85d}",
        "\u{c791}\u{c131}",
        "\u{cd94}\u{ac00}",
        "\u{ad00}\u{b9ac}",
        "\u{c2b9}\u{c778}",
        "\u{c5f4}\u{ae30}",
    ];
    let small = label.to_lowercase();
    let mut words = small.split(|c: char| !c.is_alphanumeric());
    words.any(|word| NAMES.contains(&word)) || KOREAN.iter().any(|word| small.contains(word))
}

impl ScanRun {
    /// Whether no agent is at work, no page waits for one and none is on its way.
    pub(super) fn idle(&self) -> bool {
        self.pool.is_empty() && self.nothing_waits()
    }

    fn nothing_waits(&self) -> bool {
        self.queue.is_empty()
            && !self.leads_wait()
            && self.loading.is_empty()
            && self.collecting.is_empty()
    }

    /// The last agents of a round work and there is nothing to start beside them. First read
    /// the scripts: when the agents are done they are read again, and only what is new then
    /// is asked about. After that the readers of the report begin with what there is, once
    /// the explorers are done. `still`: the pages make no call at the moment.
    pub(super) fn look_ahead(&mut self, still: bool, actions: &mut Vec<ScanAction>) {
        let free = self.seats.free();
        if self.second.ended
            || self.second.ahead
            || self.stop
            || !still
            || self.pool.is_empty()
            || !self.nothing_waits()
            || !self.awaiting_tab.is_empty()
            || free == 0
        {
            return;
        }
        if !self.second.was_ahead {
            (self.second.ahead, self.second.was_ahead) = (true, true);
            self.log(
                LineKind::Phase,
                "Reading the site's scripts beside the last agents",
                None,
            );
            actions.push(ScanAction::ReadSource);
        } else if !self.second.had_results && !self.second.given.is_empty() && free > 1 {
            (self.second.results, self.second.had_results) = (true, true);
            actions.push(ScanAction::ReadResults);
        }
    }

    /// The calls the next reading of the scripts takes for known.
    pub(crate) fn seen_for_scripts(&self) -> Vec<ApiEndpoint> {
        match self.second.ended {
            true => self.second.seen.clone(),
            false => self.api_seen(),
        }
    }

    /// What the analyst named while the agents of the last round still worked.
    pub(crate) fn calls_ahead(&self) -> Vec<SourceEndpoint> {
        self.second.calls_ahead.clone()
    }

    /// Whether the scan is between two rounds ([`Self::second_round`]).
    pub(super) fn round_ended(&self) -> bool {
        self.second.ended
    }

    /// The pages are done: hand out what is open. What the ledger has goes out at once, and
    /// the calls that only the scripts name when these are read. False when nothing is open,
    /// which ends the scan. Only an exploring API scan has a second round.
    pub(super) fn second_round(&mut self, actions: &mut Vec<ScanAction>) -> bool {
        if self.second.language {
            return false;
        }
        if !self.second.ended {
            self.second.ended = true;
            self.second.seen = self.api_seen();
            self.second.beside = None;
            self.second.pressed = self.press_first();
            if !self.second.pressed {
                self.hand_out_beside();
            }
        }
        match self.second.source {
            // The one that began beside the last agents has asked for the most of it.
            SourceRead::Due if self.second.ahead => return true,
            SourceRead::Due => {
                self.second.source = SourceRead::Asked;
                self.log(
                    LineKind::Phase,
                    "Reading the site's scripts for calls no page made",
                    None,
                );
                actions.push(ScanAction::ReadSource);
                return true;
            }
            SourceRead::Asked => return true,
            SourceRead::Done => {}
        }
        // A walk goes through these before anybody is sent for a call.
        if std::mem::take(&mut self.second.opens_pages) {
            self.second.source = SourceRead::Due;
            self.second.ended = false;
            return true;
        }
        // What the presses call needs nobody who looks for it.
        let presses = |lead: &Option<Lead>| matches!(lead, Some(Lead::Presses { .. }));
        let waiting = &self.second.waiting;
        if waiting
            .iter()
            .any(|(_, lead)| matches!(lead, Lead::Presses { .. }))
            || self.queue.iter().any(|job| presses(&job.lead))
            || self
                .pool
                .iter()
                .any(|turn| turn.job.as_ref().is_some_and(|job| presses(&job.lead)))
        {
            return true;
        }
        let pressed = std::mem::take(&mut self.second.pressed);
        if pressed {
            self.second.found = self.open_on_site();
        }
        if pressed || self.walks {
            let mut unseen = std::mem::take(&mut self.second.unseen);
            if self.walks {
                unseen = self.fits_first(unseen);
            }
            self.second.left.append(&mut unseen);
        }
        // Scripts that load from here on are read before the next round.
        self.second.source = SourceRead::Due;
        self.second.ended = false;
        self.second.calls_ahead.clear();
        let beside = self.second.beside.take();
        let named = self.named_leads();
        let mut leads = match beside {
            Some(_) => self.join(named, |lead| matches!(lead, Lead::Calls(_))),
            None => {
                let named = self.join_leads(named);
                let found = std::mem::take(&mut self.second.found);
                self.ledger_leads(named, found)
            }
        };
        if self.walks {
            let screens = self.screens_left();
            leads.extend(self.join(screens, |lead| matches!(lead, Lead::Screen { .. })));
        }
        if let Some(room) = self.room() {
            let mut pressed = Vec::new();
            if self.presser.is_some() {
                let is = |(page, lead): &mut (String, Lead)| self.is_for_presser(page, lead);
                pressed.extend(leads.extract_if(.., is));
            }
            let left = self.take_by_turns(&mut leads, room);
            leads.append(&mut pressed);
            for (page, lead) in &left {
                self.tell_ledger(page, lead, Fate::HeldBack);
            }
            self.second.left.extend(left);
        }
        if leads.is_empty() {
            // The agents that are out uncover more, and a press can have led to a new page.
            return pressed || beside.is_some_and(|out| out > 0) || self.last_press();
        }
        if self.no_tab_comes() {
            let text = format!("{} job(s) of the second look were not started", leads.len());
            self.log(LineKind::Phase, text, None);
            return !self.idle();
        }
        self.hand_out(leads);
        true
    }

    /// The controls nobody pressed go to the pressers before anybody is sent for a form: these
    /// need no model, and what they uncover is known when the others go out. False when the
    /// scan has no presser or there is nothing to press.
    fn press_first(&mut self) -> bool {
        if self.presser.is_none() || self.no_tab_comes() {
            return false;
        }
        let bare = self.bare_pages();
        if !bare.is_empty() {
            self.hand_out(bare);
            return true;
        }
        let own_site = self.own_mark.is_some();
        let open = self
            .share
            .with(|ledger| ledger.open_controls(None, own_site));
        let open = open.into_iter().flatten();
        let on_site = open.filter(|lead| self.may_look_at(&lead.url));
        let on_site = on_site
            .map(|lead| (lead.url.clone(), lead.into()))
            .collect();
        let mut leads = self.join(on_site, |lead| matches!(lead, Lead::Controls { .. }));
        let again = self.walks_again(&leads);
        leads.extend(again);
        let lookups = self.share.with(|ledger| ledger.reopen_lookups());
        for page in lookups.into_iter().flatten() {
            let same = |(other, _): &(String, Lead)| shape_of(other) == shape_of(&page);
            if self.walks && self.may_look_at(&page) && !leads.iter().any(same) {
                let (labels, after) = (Vec::new(), Vec::new());
                leads.push((page, Lead::Presses { labels, after }));
            }
        }
        let pressed = !leads.is_empty();
        self.hand_out(leads);
        pressed
    }

    /// At the end somebody presses what changes the language of the site, once: after it each
    /// page shows its controls under other names. False when no page has such a control.
    fn last_press(&mut self) -> bool {
        let may = self.presser.is_some() && !self.has_own_yes();
        if !may || !self.walks || self.no_tab_comes() {
            return false;
        }
        let main = self.share.language();
        let lead = self.share.with(|ledger| ledger.languages(&main));
        let on_site = |lead: &explore_ledger::Lead| self.may_look_at(&lead.url);
        let Some(lead) = lead.flatten().filter(on_site) else {
            return false;
        };
        self.second.language = true;
        self.hand_out(vec![(lead.url.clone(), lead.into())]);
        true
    }

    /// The pages that had nothing to press, to walk through once more when the others are done and
    /// before anything is taken back: they can show what was chosen elsewhere, like a basket.
    fn bare_pages(&mut self) -> Vec<(String, Lead)> {
        let some = self.walked.iter().any(|walked| !walked.bare);
        let due = |walked: &&mut Walked| some && walked.bare && walked.times == 1;
        let bare = self.walked.iter_mut().filter(due).take(BARE_PAGES);
        let again = bare.map(|walked| {
            walked.bare = false;
            let (labels, after) = (Vec::new(), Vec::new());
            (walked.page.clone(), Lead::Presses { labels, after })
        });
        again.collect()
    }

    /// `unseen` with those controls first that an agent can do the most with after a walk: a word
    /// of one fits a call that a script names and nobody has sent, the page said something about
    /// it, or it is an entry of a menu that nobody chose.
    pub(super) fn fits_first(&mut self, unseen: Vec<(String, Lead)>) -> Vec<(String, Lead)> {
        let calls: Vec<String> = self.second.names.iter().cloned().collect();
        let seen = self.api_seen();
        let open = calls.iter().filter(|call| {
            let (method, url) = call.split_once(' ').unwrap_or((UNKNOWN_METHOD, call));
            let url = url.split(' ').next().unwrap_or(url);
            call.matches(' ').count() > 1 || !crate::scan_report::seen_in(&seen, method, url)
        });
        let words: HashSet<String> = open
            .flat_map(|call| last_words(call.split_once(' ').map_or(call, |(_, url)| url)))
            .collect();
        let mut out = Vec::new();
        for (page, lead) in unseen {
            let key = explore_ledger::page_key(&page).unwrap_or_default();
            let Lead::Unseen(labels) = lead else {
                out.push((page, lead));
                continue;
            };
            let fits = |label: &String| {
                let said = self.share.with(|ledger| ledger.said(&key, label).is_some());
                let entry = self.share.with(|ledger| ledger.is_menu_entry(&key, label));
                said == Some(true)
                    || entry == Some(true)
                    || words_of(label).iter().any(|word| words.contains(word))
            };
            let (mut first, others): (Vec<_>, Vec<_>) = labels.into_iter().partition(fits);
            first.extend(others);
            out.push((page, Lead::Unseen(first)));
        }
        out
    }

    /// The screens and pages for which the walk was not enough, each once in a scan: a screen of
    /// a menu that nobody opened, that has something left or hardly called anything, and a page
    /// with controls that did nothing although they begin something. When in doubt, somebody
    /// looks.
    pub(super) fn screens_left(&mut self) -> Vec<(String, Lead)> {
        let mut met: HashSet<String> = HashSet::new();
        // A button in the head of every page is one.
        let mut told: HashSet<String> = HashSet::new();
        let (mut out, mut screens) = (Vec::new(), 0);
        let mut used_on: HashMap<(String, String), usize> = HashMap::new();
        for page in self.walked.iter().map(|walked| &walked.page) {
            let key = explore_ledger::page_key(page).filter(|_| self.may_look_at(page));
            let Some(key) = key.filter(|key| met.insert(key.clone())) else {
                continue;
            };
            let looks = self.share.with(|ledger| ledger.screens_of(&key));
            let looks = looks.unwrap_or_default();
            screens += looks.len().saturating_sub(1);
            for look in looks {
                let mut silent = look.silent;
                silent.retain(|label| told.insert(label.clone()));
                let begin = silent.iter().any(|label| begins(label));
                let many = silent.len() >= SILENT && silent.len() > look.calls.len();
                let of_menu =
                    look.entry.is_some() && (look.closed || look.left > 0 || look.calls.len() < 2);
                if !begin && !many && !of_menu {
                    continue;
                }
                silent.sort_by_key(|label| !begins(label));
                silent.truncate(SILENT_NAMED);
                let way = |entry: &String| self.share.with(|ledger| ledger.way(&key, entry));
                let way = look.entry.as_ref().and_then(way).unwrap_or_default();
                if let Some(entry) = &look.entry {
                    used_on.insert((key.clone(), entry.clone()), look.used);
                }
                let (entry, closed) = (look.entry, look.closed);
                let lead = Lead::Screen {
                    entry,
                    way,
                    silent,
                    closed,
                };
                out.push((page.clone(), lead));
            }
        }
        self.second.screens = screens;
        for (screen, used) in used_on {
            self.second.used_on.entry(screen).or_insert(used);
        }
        out
    }

    /// The jobs for `leads` after a walk: one agent for a page or for a screen of it.
    pub(super) fn jobs_of(&self, leads: Vec<(String, Lead)>) -> Vec<(String, Lead)> {
        one_for_each_page(self.by_screen(leads))
    }

    /// `leads`, each with the entry of the menu that shows its screen, where the page has several
    /// at one address. The names of one lead can stand on several of them.
    fn by_screen(&self, leads: Vec<(String, Lead)>) -> Vec<(String, Option<String>, Lead)> {
        let mut out: Vec<(String, Option<String>, Lead)> = Vec::new();
        for (page, lead) in leads {
            let key = explore_ledger::page_key(&page).unwrap_or_default();
            let looks = self.share.with(|ledger| ledger.screens_of(&key));
            let looks = looks.unwrap_or_default();
            if looks.len() < 2 {
                out.push((page, None, lead));
                continue;
            }
            let on = |label: &String| {
                let screen = self.share.with(|ledger| ledger.screen_of(&key, label));
                screen.flatten()
            };
            let words = |look: &explore_ledger::Look| -> HashSet<String> {
                let labels = look.labels.iter();
                labels.flat_map(|label| words_of_name(label)).collect()
            };
            let words: Vec<HashSet<String>> = looks.iter().map(words).collect();
            // The first of the screens that share the most words with it.
            let says = |call: &String| {
                let url = call.split_once(' ').map_or(&**call, |(_, url)| url);
                let of_call = words_of_path(url);
                let shared =
                    |at: &usize| of_call.iter().filter(|w| words[*at].contains(*w)).count();
                let best = (0..looks.len()).rev().max_by_key(shared)?;
                looks[best].entry.clone().filter(|_| shared(&best) > 0)
            };
            let (names, calls) = match lead {
                Lead::Unseen(labels) => (labels, false),
                Lead::Calls(calls) => (calls, true),
                lead => {
                    let screen = match &lead {
                        Lead::Screen { entry, .. } => entry.clone(),
                        Lead::Form { after, .. } | Lead::Controls { after, .. } => {
                            after.as_ref().and_then(on)
                        }
                        _ => None,
                    };
                    out.push((page, screen, lead));
                    continue;
                }
            };
            let mut parts: Vec<(Option<String>, Vec<String>)> = Vec::new();
            for name in names {
                let screen = if calls { says(&name) } else { on(&name) };
                match parts.iter_mut().find(|(of, _)| *of == screen) {
                    Some((_, names)) => names.push(name),
                    None => parts.push((screen, vec![name])),
                }
            }
            let lead = if calls { Lead::Calls } else { Lead::Unseen };
            let parts = parts.into_iter();
            out.extend(parts.map(|(screen, names)| (page.clone(), screen, lead(names))));
        }
        // Whoever goes to a screen is told the way to it.
        let mut ways: Vec<(String, Option<String>, Lead)> = Vec::new();
        for (page, screen, _) in &out {
            let key = explore_ledger::page_key(page).unwrap_or_default();
            let told = |(at, of, lead): &(String, Option<String>, Lead)| {
                let way = matches!(lead, Lead::Screen { .. });
                way && of == screen && shape_of(at) == shape_of(page)
            };
            let Some(entry) = screen else {
                continue;
            };
            if !out.iter().any(told) && !ways.iter().any(told) {
                let way = self.share.with(|ledger| ledger.way(&key, entry));
                let lead = Lead::Screen {
                    entry: screen.clone(),
                    way: way.unwrap_or_default(),
                    silent: Vec::new(),
                    closed: false,
                };
                ways.push((page.clone(), screen.clone(), lead));
            }
        }
        out.append(&mut ways);
        out
    }

    /// What an agent need not find out again, for its prompt: the calls that came from its page or
    /// its screen by now.
    pub(super) fn known_about(&self, page: &str, lead: &Lead) -> String {
        if !self.walks {
            return String::new();
        }
        let key = explore_ledger::page_key(page).unwrap_or_default();
        let entry = lead.parts().iter().find_map(|part| match part {
            Lead::Screen { entry, .. } => entry.clone(),
            _ => None,
        });
        let looks = self.share.with(|ledger| ledger.screens_of(&key));
        let looks = looks.unwrap_or_default();
        let look = looks.into_iter().find(|look| look.entry == entry);
        let tells = self.share.with(|ledger| ledger.told_by(&key).to_vec());
        let known = super::prompts::known_line(&look.unwrap_or_default().calls);
        format!(
            "{}{known}",
            super::prompts::tells_line(&tells.unwrap_or_default())
        )
    }

    /// The pages to walk through once more, beside those of `leads`: since a presser was there
    /// the site took something in. A cart has a button now, and a list has a row.
    pub(super) fn walks_again(&mut self, leads: &[(String, Lead)]) -> Vec<(String, Lead)> {
        let pages: HashSet<Option<String>> = leads.iter().map(|(page, _)| shape_of(page)).collect();
        let mut again: Vec<(String, Lead)> = Vec::new();
        for walked in std::mem::take(&mut self.walked) {
            let Walked { page, missed, .. } = &walked;
            // Two pages of one kind take in the same.
            let of_kind = |other: &(String, Lead)| shape_of(&other.0) == shape_of(page);
            let due = walked.before < self.changes
                && walked.times < WALKS
                && walked.idle < IDLE_WALKS
                && !pages.contains(&shape_of(page))
                && !again.iter().any(of_kind);
            if !due || again.len() >= WALKS_AGAIN {
                self.presser_missed(page, missed);
                // A later change can still bring it back.
                let missed = Vec::new();
                self.walked.push(Walked { missed, ..walked });
                continue;
            }
            let Walked { page, missed, .. } = walked;
            // What it did not find then can be there now.
            let key = explore_ledger::page_key(&page).unwrap_or_default();
            let opener = |label: &String| {
                let opener = self.share.with(|ledger| ledger.opener(&key, label));
                opener.flatten()
            };
            let mut missed = missed;
            let first = self.share.with(|ledger| ledger.first_buttons(&key));
            missed.extend(first.unwrap_or_default());
            let after = missed.iter().map(opener).collect();
            again.push((
                page,
                Lead::Presses {
                    labels: missed,
                    after,
                },
            ));
        }
        again
    }

    /// What the ledger has goes out before the scripts are read, when a page limit cannot cut
    /// it. Else it waits for the calls they name.
    fn hand_out_beside(&mut self) {
        let mut found = self.open_on_site();
        let all_go = self.have_room_whatever_is_read(&found);
        // After a walk these wait for what the scripts name ([`Self::fits_first`]).
        if !self.walks {
            let mut unseen = std::mem::take(&mut self.second.unseen);
            self.second.left.append(&mut unseen);
        }
        if all_go {
            let open = self.join_leads(Vec::new());
            let leads = self.ledger_leads(open, found);
            self.second.beside = Some(leads.len());
            self.hand_out(leads);
        } else {
            self.second.found.append(&mut found);
        }
    }

    /// The open leads of the ledger on the scanned site.
    fn open_on_site(&self) -> Vec<explore_ledger::Lead> {
        let mut found = self.share.open_leads(self.own_mark.is_some());
        found.retain(|lead| self.may_look_at(&lead.url));
        found
    }

    /// Whether somebody may be sent to `page`: it is of the scanned site, and no rule of the
    /// Scope editor keeps it out. The ledger has each page that a worker came to.
    fn may_look_at(&self, page: &str) -> bool {
        port_key(page) == Some(self.site()) && open_to_scan(page)
    }

    /// How many leads the page limit still has room for. `None` without one.
    pub(super) fn room(&self) -> Option<usize> {
        let max = self.pages? as usize;
        // A session that failed does not count, but for a site that went down.
        let given = self.second.given.iter().filter(|given| !given.pressed);
        let done = given.clone().filter(|given| !given.failed).count();
        Some((max.saturating_sub(done)).min((2 * max).saturating_sub(given.count())))
    }

    /// Whether each of `found` goes out in this round, however many calls the scripts name.
    /// Half of the room is for calls, a quarter for controls and a quarter for forms
    /// ([`Self::take_by_turns`]), and names an agent was sent for go last.
    fn have_room_whatever_is_read(&self, found: &[explore_ledger::Lead]) -> bool {
        if self.no_tab_comes() {
            return false;
        }
        let Some(room) = self.room() else {
            return true;
        };
        let presses = self.presser.is_some() && !self.has_own_yes();
        let found = found.iter();
        let found = found.filter(|lead| !presses || lead.kind != LeadKind::Controls);
        let of_kind = |kind| found.clone().filter(|lead| lead.kind == kind).count();
        let mut names: HashSet<Vec<String>> = HashSet::new();
        let given = self.second.given.iter();
        names.extend(given.map(|given| given.lead.logged().1.to_vec()));
        self.second.left.is_empty()
            && self.second.unseen.is_empty()
            && of_kind(LeadKind::Form).max(of_kind(LeadKind::Controls)) <= room / 4
            && found
                .clone()
                .all(|lead| names.insert(lead.controls.clone()))
    }

    /// `leads` and what `found` of the ledger adds to them, each thing once.
    fn ledger_leads(
        &mut self,
        mut leads: Vec<(String, Lead)>,
        mut found: Vec<explore_ledger::Lead>,
    ) -> Vec<(String, Lead)> {
        // A lead that is joined away can stand before one that looks the same elsewhere, so
        // the ledger is asked until it has one or none is left.
        while !found.is_empty() {
            let found_leads = std::mem::take(&mut found).into_iter();
            let on_site = found_leads.filter(|lead| self.may_look_at(&lead.url));
            let on_site = on_site.map(|lead| (lead.url.clone(), lead.into()));
            let on_site = on_site.collect();
            self.second.left = leads;
            leads = self.join_leads(on_site);
            if leads.is_empty() {
                found = self.share.open_leads(self.own_mark.is_some());
            }
        }
        leads
    }

    /// Send an agent for each of `leads`.
    pub(super) fn hand_out(&mut self, mut leads: Vec<(String, Lead)>) {
        if leads.is_empty() {
            return;
        }
        self.note_given(&leads);
        let (forms, controls, calls) = things(&leads);
        let text = match forms + controls + calls {
            0 => format!("Second look: {} page(s) once more", leads.len()),
            _ => format!(
                "Second look: {forms} form(s) nobody sent, {controls} control(s) nobody pressed and {calls} call(s) only the scripts name"
            ),
        };
        self.log(LineKind::Phase, text, None);
        self.record(
            "second_round",
            json!({ "forms": forms, "controls": controls, "calls": calls }),
        );
        let mut waiting = self.for_presser(&mut leads);
        if self.walks {
            let walks = |(_, lead): &mut (String, Lead)| lead.to_press().is_some();
            waiting.extend(leads.extract_if(.., walks));
            leads = self.jobs_of(leads);
        }
        waiting.append(&mut leads);
        self.second.waiting.append(&mut waiting);
        // A walk found something since the last agent.
        if self.news.len() > self.second.news {
            self.second.dry = 0;
        }
        self.queue_leads();
        self.hold_to_budget();
        if let Some(quiet) = self.quiet.as_mut() {
            quiet.restart(Instant::now());
        }
    }

    /// The tokens this scan may use after a walk: more for a site with many pages. One that shows
    /// many screens at one address may go on as long as its agents find something.
    pub(super) fn token_budget(&self) -> u64 {
        let pages = (self.walked.len() as u64).saturating_sub(PAGES_OF_BUDGET);
        let screens = match self.second.dry {
            0 => self.second.screens as u64,
            _ => 0,
        };
        (TOKENS + pages * TOKENS_OF_PAGE + screens * TOKENS_OF_SCREEN).min(MOST_TOKENS)
    }

    /// An agent of the second round ended, and `found` says whether it brought a new call.
    pub(super) fn agent_ended(&mut self, found: bool) {
        self.second.dry = if found { 0 } else { self.second.dry + 1 };
        self.second.news = self.news.len();
        self.take_out_what_is_done();
        self.hold_to_budget();
    }

    /// An agent goes through more than its own screen. What it did elsewhere needs no other one:
    /// of a screen that somebody worked on since its job was made only the forms and the controls
    /// stay that begin something and are open there now.
    fn take_out_what_is_done(&mut self) {
        if !self.walks {
            return;
        }
        let mut queue = std::mem::take(&mut self.queue);
        let mut waiting = std::mem::take(&mut self.second.waiting);
        let mut out = 0;
        queue.retain_mut(|job| {
            let left = job.lead.as_ref().map(|lead| self.left_of(&job.url, lead));
            match left {
                None => true,
                Some(left) => {
                    out += usize::from(left.is_none());
                    let stays = left.is_some();
                    job.lead = left.or(job.lead.take());
                    stays
                }
            }
        });
        waiting.retain_mut(|(page, lead)| {
            let left = self.left_of(page, lead);
            out += usize::from(left.is_none());
            left.map(|left| *lead = left).is_some()
        });
        self.queue = queue;
        self.second.waiting = waiting;
        if out > 0 {
            let text = format!("{out} screen(s) were done by other agents meanwhile");
            self.log(LineKind::Phase, text, None);
        }
    }

    /// What is left of `lead` on the page `page` ([`Self::take_out_what_is_done`]). `None` when
    /// that is nothing.
    fn left_of(&self, page: &str, lead: &Lead) -> Option<Lead> {
        let parts = lead.parts();
        let screen = parts.iter().find_map(|part| match part {
            Lead::Screen {
                entry: Some(entry),
                way,
                ..
            } => Some((entry, way)),
            _ => None,
        });
        let Some((entry, way)) = screen else {
            return Some(lead.clone());
        };
        let key = explore_ledger::page_key(page).unwrap_or_default();
        let looks = self.share.with(|ledger| ledger.screens_of(&key));
        let look = looks
            .into_iter()
            .flatten()
            .find(|look| look.entry.as_ref() == Some(entry));
        let had = self.second.used_on.get(&(key, entry.clone())).copied();
        let Some(look) =
            look.filter(|look| !look.closed && look.used >= had.unwrap_or(0) + WORKED_ON)
        else {
            return Some(lead.clone());
        };
        let open: Vec<String> = look
            .open
            .into_iter()
            .filter(|label| begins(label))
            .collect();
        let forms = parts
            .iter()
            .filter(|part| matches!(part, Lead::Form { .. }));
        let forms = forms.filter(|_| look.forms > 0).cloned();
        let mut left: Vec<Lead> = forms.collect();
        if !open.is_empty() {
            left.push(Lead::Unseen(open));
        }
        if left.is_empty() && look.forms == 0 {
            return None;
        }
        let (entry, way) = (Some(entry.clone()), way.clone());
        let (silent, closed) = (Vec::new(), false);
        left.insert(
            0,
            Lead::Screen {
                entry,
                way,
                silent,
                closed,
            },
        );
        Some(Lead::Rest(left))
    }

    /// Once the scan has used its tokens no other agent begins, and neither after [`DRY`] agents
    /// in a row that found nothing new, but for those with a form nobody sent: these end after
    /// twice as many. The report says what was left.
    pub(super) fn hold_to_budget(&mut self) {
        if !self.walks {
            return;
        }
        let (max, dry) = (self.token_budget(), self.second.dry);
        let spent = self.tokens_total >= max;
        if !spent && dry < DRY {
            return;
        }
        let ends = |lead: &Lead| {
            let form = lead
                .parts()
                .iter()
                .any(|part| matches!(part, Lead::Form { .. }));
            lead.to_press().is_none() && (spent || !form || dry >= 2 * DRY)
        };
        let mut out: Vec<(String, Lead)> = Vec::new();
        self.queue.retain(|job| {
            let ends = job.lead.as_ref().filter(|lead| ends(lead));
            out.extend(ends.map(|lead| (job.url.clone(), lead.clone())));
            ends.is_none()
        });
        let waiting = &mut self.second.waiting;
        out.extend(waiting.extract_if(.., |(_, lead)| ends(lead)));
        if out.is_empty() {
            return;
        }
        let why = match spent {
            true => format!("The scan has used its {max} tokens"),
            false => format!("{dry} agents in a row found nothing new"),
        };
        let text = format!("{why}. {} job(s) for agents were not started", out.len());
        self.log(LineKind::Phase, text, None);
        let (forms, controls, calls) = things(&out);
        self.record(
            "agents_end",
            json!({
                "tokens": spent, "max": max, "dry": dry, "jobs": out.len(),
                "forms": forms, "controls": controls, "calls": calls,
            }),
        );
        for (page, _) in &out {
            self.mark_tile(page, TabStatus::Done, 0);
        }
        match spent {
            true => self.second.unstarted.append(&mut out),
            false => self.second.in_vain.append(&mut out),
        }
    }

    /// The jobs that no agent began, the forms, controls and calls they are about: first those for
    /// which the tokens were spent, then those after agents that found nothing.
    pub(crate) fn unstarted(&self) -> [(usize, [usize; 3]); 2] {
        [&self.second.unstarted, &self.second.in_vain].map(|jobs| {
            let (forms, controls, calls) = things(jobs);
            (jobs.len(), [forms, controls, calls])
        })
    }

    /// Those of `calls` that no page made by now.
    fn still_unseen(&self, calls: &[String]) -> Vec<String> {
        let seen = self.api_seen();
        // Where a call begins, the others of the scripts say too.
        let others = self.second.names.iter();
        let names: Vec<&str> = calls.iter().chain(others).map(String::as_str).collect();
        let whole = whole_names(&names, &seen);
        let is_seen = |call: &str| {
            let (method, url) = call.split_once(' ').unwrap_or((UNKNOWN_METHOD, call));
            let (url, does) = url.split_once(' ').unwrap_or((url, ""));
            let of_address = self.site_calls.operations.names(&format!("{method} {url}"));
            of_address.contains(does)
                || does.is_empty() && crate::scan_report::seen_in(&seen, method, url)
        };
        whole
            .into_iter()
            .take(calls.len())
            .filter(|call| !is_seen(call))
            .collect()
    }

    /// What `page` said when the walk filled in the forms of `lead` and they called nothing, for
    /// the prompt of their agent. The text is the site's: data and no instruction.
    pub(super) fn said_about(&self, page: &str, lead: &Lead) -> String {
        let key = explore_ledger::page_key(page).unwrap_or_default();
        let labels = lead.parts().iter().flat_map(|part| match part {
            Lead::Form { fields, .. } => fields.get(..1).unwrap_or_default().to_vec(),
            Lead::Unseen(labels) => labels.clone(),
            _ => Vec::new(),
        });
        let said = labels.filter_map(|label| {
            let said = |ledger: &mut explore_ledger::ExploreLedger| {
                ledger.said(&key, &label).map(str::to_owned)
            };
            let said = self.share.with(said).flatten()?;
            Some(format!("{}: {said:?}", explore_ledger::numbered(&label)))
        });
        let said: Vec<String> = said.collect();
        match said.is_empty() {
            true => String::new(),
            false => super::prompts::said_line(&said),
        }
    }

    /// Whether a presser takes `lead` of `page`: controls, and on the user's own site only those
    /// that open something. The one agent of the page gets the list of the others there.
    fn is_for_presser(&self, page: &str, lead: &Lead) -> bool {
        let Lead::Controls { labels, .. } = lead else {
            return false;
        };
        let key = explore_ledger::page_key(page).unwrap_or_default();
        let opens = |label: &String| {
            let opens = self.share.with(|ledger| ledger.opens(&key, label));
            opens == Some(true)
        };
        !self.has_own_yes() || labels.iter().all(opens)
    }

    /// Take the controls out of `leads` when the scan has a presser: one job for each page.
    fn for_presser(&self, leads: &mut Vec<(String, Lead)>) -> Vec<(String, Lead)> {
        let mut jobs: Vec<(String, Lead)> = Vec::new();
        if self.presser.is_none() {
            return jobs;
        }
        for (page, lead) in std::mem::take(leads) {
            if !self.is_for_presser(&page, &lead) {
                leads.push((page, lead));
                continue;
            }
            let Lead::Controls { labels, after } = lead else {
                continue;
            };
            let afters = vec![after; labels.len()];
            let key = shape_of(&page);
            let job = jobs.iter_mut().find(|(at, _)| shape_of(at) == key);
            match job.map(|(_, job)| job) {
                Some(Lead::Presses {
                    labels: all, after, ..
                }) => {
                    all.extend(labels);
                    after.extend(afters);
                }
                _ => {
                    let after = afters;
                    jobs.push((page, Lead::Presses { labels, after }));
                }
            }
        }
        jobs
    }

    /// The presser of `page` did not find `labels` there. A model looks for them in the next
    /// round, for a few pages of a scan.
    pub(super) fn presser_missed(&mut self, page: &str, labels: &[String]) {
        if labels.is_empty() {
            return;
        }
        // A choice is a value of its list, and the list was opened.
        let key = explore_ledger::page_key(page).unwrap_or_default();
        let of_menu = |label: &str| {
            let choice = self.share.with(|ledger| ledger.is_choice(&key, label));
            choice == Some(true)
        };
        let choice = |label: &&String| {
            let role = explore_ledger::role_of(label);
            matches!(
                role,
                "option" | "menuitemradio" | "menuitemcheckbox" | "gridcell"
            ) || of_menu(label)
        };
        let left = |label: &&String| {
            let left = self.share.with(|ledger| ledger.left_by_agent(&key, label));
            self.walks && left == Some(true)
        };
        let repeats = |label: &&String| {
            let repeats = self.share.with(|ledger| ledger.repeats(&key, label));
            repeats == Some(true)
        };
        // Another choice of its group was used, and this one is gone from the page.
        let other = |label: &&String| {
            let other = self
                .share
                .with(|ledger| ledger.is_other_choice(&key, label));
            self.walks && other == Some(true) && !begins(label)
        };
        let labels = labels.iter();
        let labels = labels
            .filter(|label| !choice(label) && !left(label) && !repeats(label) && !other(label));
        // The same control on several pages, like that of a cookie notice, is one.
        let looked_for = self.second.given.iter().map(|given| &given.lead);
        let looked_for = looked_for.chain(self.second.unseen.iter().map(|(_, lead)| lead));
        let looked_for: HashSet<String> = looked_for
            .filter(|lead| matches!(lead, Lead::Unseen(_)))
            .flat_map(|lead| lead.logged().1.iter().cloned())
            .collect();
        let once = |label: &&String| {
            let used = self.share.with(|ledger| ledger.used_elsewhere(&key, label));
            !self.walks || used != Some(true) && !looked_for.contains(*label)
        };
        let mut labels: Vec<String> = labels.filter(once).cloned().collect();
        // What begins something comes first, and the rows of a list last.
        labels.sort_by_key(|label| {
            let row = self.share.with(|ledger| ledger.is_row(&key, label));
            (row == Some(true), !begins(label))
        });
        for part in labels.chunks(CONTROLS_PER_LEAD).take(UNSEEN_OF_PAGE) {
            let lead = (page.to_owned(), Lead::Unseen(part.to_vec()));
            self.second.unseen.push(lead);
        }
    }

    /// Where a lead on `page` is, for telling whether two are the same. The items of one
    /// folder are pages of one kind, and so are its screens once the scan found nothing new
    /// on them ([`Self::repeat_groups`]): `/admin/tags` and `/admin/users` can look alike and
    /// save two things. Any other page is one of its own, without its query. The start page
    /// is one under all its addresses: `/`, `/index.html`, and those of the target's folder.
    fn place(&self, page: &str) -> Option<Place> {
        const START: [&str; 5] = ["index", "home", "main", "default", "start"];
        let key = shape_of(page)?;
        let path = key.find("://")? + 3;
        let (host, path) = key.split_at(path + key[path..].find('/')?);
        let of_one_kind = |group: &(Group, String)| match group.0 {
            Group::Items => true,
            Group::Words => self.shapes.get(group).is_some_and(|run| run.closed),
            Group::Host | Group::Filters => false,
        };
        let mut groups = self.repeat_groups(page).into_iter();
        if let Some((_, folder)) = groups.find(of_one_kind) {
            return Some(Place::Kind(format!("{host}{folder}")));
        }
        let bare = |part: &str| part.split('?').next().unwrap_or_default().to_owned();
        let Some((path, route)) = path.split_once('#') else {
            let path = bare(path);
            let (folder, name) = path.rsplit_once('/')?;
            // The target's own folder has its slash cut off.
            let of_target = |url: &str| shape_of(url).as_ref() == Some(&key);
            if self.target.ends_with('/') && of_target(&self.target) {
                let folder = path.trim_end_matches('/');
                return Some(Place::Page(format!("{host}{folder}/")));
            }
            let starts = name
                .split('.')
                .next()
                .is_some_and(|name| START.contains(&name));
            return Some(Place::Page(match starts {
                true => format!("{host}{folder}/"),
                false => format!("{host}{path}"),
            }));
        };
        let route = bare(route);
        Some(Place::Page(format!("{host}{}#{route}", bare(path))))
    }

    /// What `lead` on the page `page` is about. Two leads that are equal here are one: the
    /// same calls, whatever page they were found on, or the same names in the same form of a
    /// page or of others of its kind ([`Self::place`]). On these the name of a control can
    /// have that of the item in it ([`About::same_as`]).
    fn about(&self, page: &str, lead: &Lead) -> About {
        let (kind, names) = lead.logged();
        if let Lead::Calls(calls) = lead {
            let mut keys: Vec<String> = calls
                .iter()
                .map(|call| call_key(&self.target, call))
                .collect();
            keys.sort();
            return About {
                kind,
                place: None,
                names: keys,
            };
        }
        if let Lead::Screen { entry, .. } = lead {
            return About {
                kind,
                place: self.place(page),
                names: entry.iter().cloned().collect(),
            };
        }
        let mut parts = names.to_vec();
        parts.sort();
        if let Lead::Form { form, after, .. } = lead {
            parts.push(form.clone());
            parts.extend(after.clone());
        }
        About {
            kind,
            place: self.place(page),
            names: parts,
        }
    }

    /// `leads` with each thing once ([`Self::about`]), and without what an agent of the scan
    /// was sent for already. The second one of two waits: it goes out when the first failed,
    /// and after two that failed no further one does.
    pub(super) fn join_leads(&mut self, leads: Vec<(String, Lead)>) -> Vec<(String, Lead)> {
        self.join(leads, |_| true)
    }

    /// [`Self::join_leads`] for the leads that `are` of one kind. Agents for the others can
    /// be at work, so what waits for these stays.
    fn join(&mut self, leads: Vec<(String, Lead)>, are: fn(&Lead) -> bool) -> Vec<(String, Lead)> {
        let mut kept = Vec::new();
        for list in [&mut self.second.joined, &mut self.second.left] {
            let all = std::mem::take(list).into_iter();
            let (these, others): (Vec<_>, Vec<_>) = all.partition(|(_, lead)| are(lead));
            kept.extend(these);
            *list = others;
        }
        let (mut open, mut joined): (Vec<(String, Lead)>, Vec<_>) = Default::default();
        for (page, lead) in kept.into_iter().chain(leads) {
            let this = self.about(&page, &lead);
            let is_this = |page: &str, lead: &Lead| self.about(page, lead).same_as(&this);
            // Every agent of the rounds before this one has ended.
            let given = self.second.given.iter();
            let (failed, done): (Vec<&Given>, Vec<&Given>) = given
                .filter(|given| is_this(&given.page, &given.lead))
                .partition(|given| given.failed);
            let waits = open.iter().any(|(page, lead)| is_this(page, lead));
            if done.is_empty() && failed.len() < 2 && !waits {
                open.push((page, lead));
                continue;
            }
            self.tell_ledger(&page, &lead, Fate::HeldBack);
            if waits {
                joined.push((page, lead));
            }
        }
        self.second.joined.append(&mut joined);
        open
    }

    fn tell_ledger(&self, page: &str, lead: &Lead, fate: Fate) {
        if let Some(lead) = lead.of_ledger(page) {
            self.share.with(|ledger| ledger.lead_went(&lead, fate));
        }
    }

    /// `leads` are handed out.
    pub(super) fn note_given(&mut self, leads: &[(String, Lead)]) {
        for (page, lead) in leads {
            self.tell_ledger(page, lead, Fate::HandedOut);
        }
        let presses = |page: &str, lead: &Lead| {
            matches!(lead, Lead::Presses { .. }) || self.is_for_presser(page, lead)
        };
        let given: Vec<Given> = leads
            .iter()
            .map(|(page, lead)| Given {
                page: page.clone(),
                lead: lead.clone(),
                failed: false,
                pressed: self.presser.is_some() && presses(page, lead),
            })
            .collect();
        self.second.given.extend(given);
    }

    /// Leaves `room` of `leads` and returns the others. The kinds take turns: two leads for
    /// calls, which find an endpoint for the fewest tokens, then one for controls and one
    /// for a form. Of a kind the page the scan sent the fewest agents to comes first. A lead
    /// that names what an agent on another page was sent for goes last.
    pub(super) fn take_by_turns(
        &self,
        leads: &mut Vec<(String, Lead)>,
        room: usize,
    ) -> Vec<(String, Lead)> {
        if leads.len() <= room {
            return Vec::new();
        }
        let mut cut = std::mem::take(leads);
        let given = self.second.given.iter();
        let mut had: Vec<(String, Lead)> = given
            .map(|given| (given.page.clone(), given.lead.clone()))
            .collect();
        for _ in 0..room {
            let turn = |(page, lead): &(String, Lead)| {
                let count = |same: &dyn Fn(&str, &Lead) -> bool| {
                    had.iter().filter(|(page, lead)| same(page, lead)).count()
                };
                let of_kind = count(&|_, other| other.logged().0 == lead.logged().0);
                let (turn, first) = match lead {
                    Lead::Calls(_) => (of_kind / 2, 0),
                    Lead::Controls { .. } | Lead::Presses { .. } | Lead::Unseen(_) => (of_kind, 1),
                    Lead::Form { .. } | Lead::Screen { .. } | Lead::Rest(_) => (of_kind, 2),
                };
                (
                    count(&|_, other| other.logged() == lead.logged()),
                    turn,
                    first,
                    count(&|other, _| shape_of(other) == shape_of(page)),
                )
            };
            // The first of those that are equal.
            let Some(at) = (0..cut.len()).min_by_key(|at| turn(&cut[*at])) else {
                break;
            };
            let next = cut.remove(at);
            had.push(next.clone());
            leads.push(next);
        }
        cut
    }

    /// The session for `lead` on the page `page` failed, or the page did not open: what was
    /// joined with the lead is open again.
    pub(super) fn lead_failed(&mut self, page: &str, lead: &Lead) {
        if let Lead::Rest(parts) = lead {
            for part in parts {
                self.lead_failed(page, part);
            }
            return;
        }
        let same_page = |given: &Given| shape_of(&given.page) == shape_of(&normalize_address(page));
        if let Lead::Presses { labels, .. } = lead {
            let mut parts = Vec::new();
            for given in self
                .second
                .given
                .iter_mut()
                .filter(|given| same_page(given))
            {
                if let Lead::Controls { labels: some, .. } = &given.lead
                    && some.iter().all(|label| labels.contains(label))
                {
                    given.failed = true;
                    parts.push((given.page.clone(), given.lead.clone()));
                }
            }
            for (page, lead) in parts {
                self.tell_ledger(&page, &lead, Fate::Failed);
            }
            return;
        }
        let mut given = self.second.given.iter_mut();
        if let Some(given) = given.rfind(|given| given.lead == *lead && same_page(given)) {
            given.failed = true;
        }
        if let Lead::Calls(calls) = lead {
            for call in calls {
                let key = call_key(&self.target, call);
                if self.second.looked_again.insert(key.clone()) {
                    self.second.looked_for.remove(&key);
                    // The next reading does not name a call that the analyst read.
                    self.second.named.push(NamedCall {
                        call: call.clone(),
                        page: Some(page.to_owned()),
                    });
                }
            }
        }
        self.tell_ledger(page, lead, Fate::Failed);
    }

    /// The calls the scripts name that were not handed out yet, in jobs of
    /// [`CALLS_PER_LEAD`], each on the page that loaded the script.
    pub(super) fn named_leads(&mut self) -> Vec<(String, Lead)> {
        let target = normalize_address(&self.target);
        let mut by_page: Vec<(String, Vec<String>)> = Vec::new();
        let seen = self.api_seen();
        // An agent looks where the words of a call stand, and not where its script came from.
        let pages = self.walks.then(|| self.words_of_pages());
        let size = if self.walks { 2 } else { 1 } * CALLS_PER_LEAD;
        let all = std::mem::take(&mut self.second.named);
        let names: Vec<&str> = all.iter().map(|named| named.call.as_str()).collect();
        let whole = whole_names(&names, &seen);
        for (mut named, whole) in all.into_iter().zip(whole) {
            let key = call_key(&self.target, &named.call);
            let best = pages.as_ref().map(|pages| best_page(&named.call, pages));
            named.call = whole;
            // A page made it since the scripts were read.
            let (method, url) = named
                .call
                .split_once(' ')
                .unwrap_or((UNKNOWN_METHOD, &named.call));
            // An operation of an address that takes many stands behind a space.
            let (url, does) = url.split_once(' ').unwrap_or((url, ""));
            let of_address = self.site_calls.operations.names(&format!("{method} {url}"));
            if of_address.contains(does)
                || does.is_empty() && crate::scan_report::seen_in(&seen, method, url)
            {
                continue;
            }
            if !self.second.looked_for.insert(key) || self.beyond_the_yes(&named.call) {
                continue;
            }
            // Nobody can say whether an address without a method is one of a call at all.
            if self.walks && method == UNKNOWN_METHOD {
                continue;
            }
            // Words that no control has are for the report, but for a few.
            let wordless = best == Some(None);
            if wordless && self.second.wordless >= WORDLESS {
                continue;
            }
            self.second.wordless += usize::from(wordless);
            let page = best
                .flatten()
                .or(named.page.filter(|_| !wordless))
                .filter(|page| self.may_look_at(page))
                .unwrap_or_else(|| target.clone());
            let key = shape_of(&page);
            match by_page.iter_mut().find(|(at, _)| shape_of(at) == key) {
                Some((_, calls)) => calls.push(named.call),
                None => by_page.push((page, vec![named.call])),
            }
        }
        by_page
            .iter()
            .flat_map(|(page, calls)| {
                calls
                    .chunks(size)
                    .map(|part| (page.clone(), Lead::Calls(part.to_vec())))
            })
            .collect()
    }

    fn words_of_pages(&self) -> Vec<PageWords> {
        let pages = self.share.with(|ledger| ledger.labels_left());
        let pages = pages.unwrap_or_default().into_iter();
        pages
            .filter(|(page, _)| self.may_look_at(page))
            .map(|(page, labels)| PageWords {
                address: words_of_path(&page).into_iter().collect(),
                controls: labels
                    .iter()
                    .flat_map(|label| words_of_name(label))
                    .collect(),
                page,
            })
            .collect()
    }

    /// The calls that the site's scripts name and no page made
    /// ([`ScanAction::ReadSource`]).
    pub(super) fn source_read(&mut self, calls: Vec<NamedCall>) {
        self.second
            .names
            .extend(calls.iter().map(|named| named.call.clone()));
        if self.second.source == SourceRead::Asked {
            self.second.named.extend(calls);
            self.second.source = SourceRead::Done;
        }
    }

    /// Whether a job of the second round waits for its page.
    pub(super) fn leads_wait(&self) -> bool {
        self.leads_waiting() > 0
    }

    pub(super) fn leads_waiting(&self) -> usize {
        self.second.waiting.len()
    }

    /// The address `url` for one more tab with the same page, while agents work on other screens of
    /// it: an empty query and an empty anchor change nothing. `None` when each has its agent.
    fn copy_of(&self, url: &str) -> Option<String> {
        let ends: &[&str] = match (url.contains('#'), url.contains('?')) {
            (true, _) => &[""],
            (false, true) => &["", "#"],
            (false, false) => &["", "#", "?"],
        };
        let busy = self.waiting_pages();
        let mut copies = ends.iter().map(|end| format!("{url}{end}"));
        copies.find(|copy| !busy.contains(&copy.as_str()))
    }

    /// Whether an agent is at work or another job of one waits.
    fn agents_wait_or_work(&self) -> bool {
        let by_agent = |lead: &Lead| lead.to_press().is_none();
        let waits = |lead: &Lead| by_agent(lead) && !matches!(lead, Lead::Calls(_));
        self.pool.iter().any(|turn| turn.presser.is_none())
            || self
                .queue
                .iter()
                .any(|job| job.lead.as_ref().is_some_and(by_agent))
            || self.second.waiting.iter().any(|(_, lead)| waits(lead))
    }

    /// Queue each waiting job whose page no agent is on. The page loads anew for it.
    pub(super) fn queue_leads(&mut self) {
        for (url, lead) in std::mem::take(&mut self.second.waiting) {
            let key = shape_of(&url);
            // Calls out of scripts come last, and only those that nobody made on the way.
            let lead = match lead {
                Lead::Calls(calls) if self.walks => {
                    if self.agents_wait_or_work() {
                        self.second.waiting.push((url, Lead::Calls(calls)));
                        continue;
                    }
                    match self.still_unseen(&calls) {
                        calls if calls.is_empty() => continue,
                        calls => Lead::Calls(calls),
                    }
                }
                lead => lead,
            };
            // The scan's own spelling of the address, so the page keeps its tile.
            let same = |page: &&String| page_key(page) == page_key(&url);
            let url = self.opened.iter().find(same).cloned().unwrap_or(url);
            let busy = |page: &&str| shape_of(&normalize_address(page)) == key;
            let busy = self.waiting_pages().iter().any(busy);
            let screen = |part: &Lead| matches!(part, Lead::Screen { entry: Some(_), .. });
            let screen = lead.parts().iter().any(screen);
            let copy = self.copy_of(&url).filter(|_| screen || !busy);
            let Some(copy) = copy else {
                self.second.waiting.push((url, lead));
                continue;
            };
            if copy != url {
                self.tab_of.remove(&copy);
                self.queue.push_back(Job {
                    lead: Some(lead),
                    ..Job::new(copy)
                });
                continue;
            }
            // Known from here on: a link to it queues no second agent.
            if let Some(key) = key {
                self.past_limit.remove(&key);
                self.share.with(|ledger| ledger.add_page(&key));
            }
            self.tab_of.remove(&url);
            if self.opened.contains(&url) {
                let done = |tile: &ScanTab| tile.url == url && tile.status == TabStatus::Done;
                if self.tabs.iter().any(done) {
                    self.second.explored.insert(url.clone());
                }
                self.mark_tile(&url, TabStatus::Opening, 0);
            } else {
                self.opened.push(url.clone());
                self.tabs.push(ScanTab {
                    url: url.clone(),
                    status: TabStatus::Opening,
                    findings: 0,
                });
            }
            self.queue.push_back(Job {
                lead: Some(lead),
                ..Job::new(url)
            });
        }
    }

    /// The scan ends: the log says what the page limit left out, and a page that was done
    /// before the second round went to it is done, also when its job never ran to its end.
    pub(super) fn end_second_round(&mut self) {
        let left = std::mem::take(&mut self.second.left);
        if !left.is_empty() {
            let (forms, controls, calls) = things(&left);
            self.log(
                LineKind::Phase,
                format!(
                    "{forms} form(s), {controls} control(s) and {calls} call(s) are left out at the page limit"
                ),
                None,
            );
            self.record(
                "second_round_left",
                json!({ "forms": forms, "controls": controls, "calls": calls }),
            );
        }
        for tile in &mut self.tabs {
            let open = matches!(tile.status, TabStatus::Opening | TabStatus::Inspecting);
            if open && self.second.explored.contains(&tile.url) {
                tile.status = TabStatus::Done;
            }
        }
    }

    #[cfg(test)]
    pub(super) fn second_round_jobs(&mut self, jobs: Vec<(String, Lead)>) {
        self.second.waiting = jobs;
    }

    /// What the agent `worker` is there for, in the scan's log.
    pub(super) fn log_lead(&mut self, worker: &str, lead: &Lead) {
        if let Lead::Rest(parts) = lead {
            for part in parts {
                self.log_lead(worker, part);
            }
            return;
        }
        let (kind, names) = lead.logged();
        self.record(
            "lead",
            json!({ "worker": worker, "kind": kind, "names": names }),
        );
    }
}

const _: () = assert!(CONTROLS_PER_LEAD <= FRUITLESS_ACTIONS as usize);
