//! The second round of an API scan. When the explorers are done, what they saw and did
//! not use is handed out again, one thing to one agent: a form nobody sent
//! ([`Role::FormFiller`]), controls nobody pressed and calls that only the site's scripts
//! name ([`Role::SecondLook`]). Each is handed out once, and what an agent uncovers is
//! handed out in the next round, so the scan ends when nothing new is open.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;
use rever_analysis::source_scan::SourceEndpoint;
use rever_core::address::normalize_address;
use rever_tools_browser::explore_ledger::{self, CONTROLS_PER_LEAD, Fate, LeadKind};
use rever_ui_apimap::api_map_panel::ApiEndpoint;
use serde_json::json;

use super::{
    FORM_ACTIONS, FRUITLESS_ACTIONS, Group, Instant, Job, LineKind, Role, ScanAction, ScanRun,
    ScanTab, TabStatus, page_key, port_key, shape_of,
};

/// Calls of the scripts that one agent looks for: calls that stand together in a script
/// mostly belong to one screen.
const CALLS_PER_LEAD: usize = 5;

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
    /// Make the page send these calls (`POST /api/reviews`).
    Calls(Vec<String>),
}

impl Lead {
    pub(super) fn role(&self) -> Role {
        match self {
            Self::Form { .. } => Role::FormFiller,
            Self::Controls { .. } | Self::Calls(_) => Role::SecondLook,
        }
    }

    /// Page actions in a row without a new endpoint that end the agent.
    pub(super) fn patience(&self) -> u8 {
        match self {
            // The steps of a form call nothing until the last one.
            Self::Form { .. } => FORM_ACTIONS,
            Self::Controls { .. } => FRUITLESS_ACTIONS,
            // The way to the screen that sends the call goes through known ones.
            Self::Calls(_) => 2 * FRUITLESS_ACTIONS,
        }
    }

    /// The lead as the ledger of the explorers gave it out for `page`. `None` for calls,
    /// which it does not know.
    fn of_ledger(&self, page: &str) -> Option<explore_ledger::Lead> {
        let (kind, form, controls, after) = match self {
            Self::Form {
                form,
                fields,
                after,
            } => (LeadKind::Form, form.clone(), fields, after),
            Self::Controls { labels, after } => (LeadKind::Controls, String::new(), labels, after),
            Self::Calls(_) => return None,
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
            Self::Calls(calls) => ("calls", calls),
        }
    }

    /// How many things it is about: one form, or each control or call.
    fn things(&self) -> usize {
        match self {
            Self::Form { .. } => 1,
            Self::Controls { labels: names, .. } | Self::Calls(names) => names.len(),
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
    /// The scripts are read while the last agents of a round work.
    pub(super) ahead: bool,
    /// They were, since a page last loaded.
    pub(super) was_ahead: bool,
    /// The readers of the report run already, or did since a page last loaded.
    pub(super) results: bool,
    pub(super) had_results: bool,
    /// What the analyst named then, for the next round.
    pub(super) calls_ahead: Vec<SourceEndpoint>,
    /// Calls the scripts named, not handed out yet.
    named: Vec<NamedCall>,
    /// Every call that was handed out or left out ([`call_key`]).
    looked_for: HashSet<String>,
    /// The calls whose agent failed once. They are handed out once more.
    looked_again: HashSet<String>,
    /// Jobs waiting for their page: one agent works on a page at a time.
    waiting: Vec<(String, Lead)>,
    /// The jobs handed out so far.
    given: Vec<Given>,
    /// The leads that say the same as one of the round, until that one ended well.
    joined: Vec<(String, Lead)>,
    /// The leads the page limit left no room for. They stay open until the scan ends.
    left: Vec<(String, Lead)>,
    /// The pages that were done before a job of the second round went to them.
    pub(super) explored: HashSet<String>,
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

/// How many forms, controls and calls `leads` are about.
fn things(leads: &[(String, Lead)]) -> (usize, usize, usize) {
    let count = |kind: &str| -> usize {
        let of_kind = leads.iter().filter(|(_, lead)| lead.logged().0 == kind);
        of_kind.map(|(_, lead)| lead.things()).sum()
    };
    (count("form"), count("controls"), count("calls"))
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
        if !self.second.ended {
            self.second.ended = true;
            self.second.seen = self.api_seen();
            self.second.beside = None;
            let site = Some(self.site());
            let mut found = self.share.open_leads(self.own_mark.is_some());
            found.retain(|lead| port_key(&lead.url) == site);
            if self.have_room_whatever_is_read(&found) {
                let open = self.join_leads(Vec::new());
                let leads = self.ledger_leads(open, found);
                self.second.beside = Some(leads.len());
                self.hand_out(leads);
            } else {
                self.second.found = found;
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
        if let Some(room) = self.room() {
            let left = self.take_by_turns(&mut leads, room);
            for (page, lead) in &left {
                self.tell_ledger(page, lead, Fate::HeldBack);
            }
            self.second.left.extend(left);
        }
        if leads.is_empty() {
            // The agents that are out uncover more.
            return beside.is_some_and(|out| out > 0);
        }
        if self.no_tab_comes() {
            let text = format!("{} job(s) of the second look were not started", leads.len());
            self.log(LineKind::Phase, text, None);
            return !self.idle();
        }
        self.hand_out(leads);
        true
    }

    /// How many leads the page limit still has room for. `None` without one.
    fn room(&self) -> Option<usize> {
        let max = self.pages? as usize;
        // A session that failed does not count, but for a site that went down.
        let given = &self.second.given;
        let done = given.iter().filter(|given| !given.failed).count();
        Some((max.saturating_sub(done)).min((2 * max).saturating_sub(given.len())))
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
        let of_kind = |kind| found.iter().filter(|lead| lead.kind == kind).count();
        let mut names: HashSet<Vec<String>> = HashSet::new();
        let given = self.second.given.iter();
        names.extend(given.map(|given| given.lead.logged().1.to_vec()));
        self.second.left.is_empty()
            && of_kind(LeadKind::Form).max(of_kind(LeadKind::Controls)) <= room / 4
            && found.iter().all(|lead| names.insert(lead.controls.clone()))
    }

    /// `leads` and what `found` of the ledger adds to them, each thing once.
    fn ledger_leads(
        &mut self,
        mut leads: Vec<(String, Lead)>,
        mut found: Vec<explore_ledger::Lead>,
    ) -> Vec<(String, Lead)> {
        let site = Some(self.site());
        // A lead that is joined away can stand before one that looks the same elsewhere, so
        // the ledger is asked until it has one or none is left.
        while !found.is_empty() {
            let found_leads = std::mem::take(&mut found).into_iter();
            let on_site = found_leads.filter(|lead| port_key(&lead.url) == site);
            let on_site = on_site.map(|lead| (lead.url.clone(), lead.into()));
            self.second.left = leads;
            leads = self.join_leads(on_site.collect());
            if leads.is_empty() {
                found = self.share.open_leads(self.own_mark.is_some());
            }
        }
        leads
    }

    /// Send an agent for each of `leads`.
    fn hand_out(&mut self, mut leads: Vec<(String, Lead)>) {
        if leads.is_empty() {
            return;
        }
        self.note_given(&leads);
        let (forms, controls, calls) = things(&leads);
        self.log(
            LineKind::Phase,
            format!(
                "Second look: {forms} form(s) nobody sent, {controls} control(s) nobody pressed and {calls} call(s) only the scripts name"
            ),
            None,
        );
        self.record(
            "second_round",
            json!({ "forms": forms, "controls": controls, "calls": calls }),
        );
        self.second.waiting.append(&mut leads);
        self.queue_leads();
        if let Some(quiet) = self.quiet.as_mut() {
            quiet.restart(Instant::now());
        }
    }

    /// Where a lead on `page` is, for telling whether two are the same. The items of one
    /// folder are pages of one kind, and so are its screens once the scan found nothing new
    /// on them ([`Self::repeat_groups`]): `/admin/tags` and `/admin/users` can look alike and
    /// save two things. Any other page is one of its own, without its query. The start page
    /// is one under all its addresses: `/`, `/index.html`, and those of the target's folder.
    fn place(&self, page: &str) -> Option<String> {
        const START: [&str; 5] = ["index", "home", "main", "default", "start"];
        let key = shape_of(page)?;
        let path = key.find("://")? + 3;
        let (host, path) = key.split_at(path + key[path..].find('/')?);
        let of_one_kind = |group: &(Group, String)| match group.0 {
            Group::Items => true,
            Group::Words => self.shapes.get(group).is_some_and(|run| run.closed),
            Group::Host => false,
        };
        let mut groups = self.repeat_groups(page).into_iter();
        if let Some((_, folder)) = groups.find(of_one_kind) {
            return Some(format!("{host}{folder}"));
        }
        let bare = |part: &str| part.split('?').next().unwrap_or_default().to_owned();
        let Some((path, route)) = path.split_once('#') else {
            let path = bare(path);
            let (folder, name) = path.rsplit_once('/')?;
            // The target's own folder has its slash cut off.
            let of_target = |url: &str| shape_of(url).as_ref() == Some(&key);
            if self.target.ends_with('/') && of_target(&self.target) {
                return Some(format!("{host}{}/", path.trim_end_matches('/')));
            }
            let starts = name
                .split('.')
                .next()
                .is_some_and(|name| START.contains(&name));
            return Some(match starts {
                true => format!("{host}{folder}/"),
                false => format!("{host}{path}"),
            });
        };
        Some(format!("{host}{}#{}", bare(path), bare(route)))
    }

    /// What `lead` on the page `page` is about. Two leads that are equal here are one: the
    /// same calls, whatever page they were found on, or the same names in the same form of a
    /// page or of others of its kind ([`Self::place`]).
    fn about(&self, page: &str, lead: &Lead) -> (&'static str, Vec<String>) {
        let (kind, names) = lead.logged();
        if let Lead::Calls(calls) = lead {
            let mut keys: Vec<String> = calls
                .iter()
                .map(|call| call_key(&self.target, call))
                .collect();
            keys.sort();
            return (kind, keys);
        }
        let mut parts = names.to_vec();
        parts.sort();
        parts.extend(self.place(page));
        if let Lead::Form { form, after, .. } = lead {
            parts.push(form.clone());
            parts.extend(after.clone());
        }
        (kind, parts)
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
            let is_this = |page: &str, lead: &Lead| self.about(page, lead) == this;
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
        let given = leads.iter().map(|(page, lead)| Given {
            page: page.clone(),
            lead: lead.clone(),
            failed: false,
        });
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
                    Lead::Controls { .. } => (of_kind, 1),
                    Lead::Form { .. } => (of_kind, 2),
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
        let same_page = |given: &Given| shape_of(&given.page) == shape_of(&normalize_address(page));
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
        let site = Some(self.site());
        let target = normalize_address(&self.target);
        let mut by_page: Vec<(String, Vec<String>)> = Vec::new();
        for named in std::mem::take(&mut self.second.named) {
            let key = call_key(&self.target, &named.call);
            if !self.second.looked_for.insert(key) || self.beyond_the_yes(&named.call) {
                continue;
            }
            let page = named
                .page
                .filter(|page| port_key(page) == site)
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
                    .chunks(CALLS_PER_LEAD)
                    .map(|part| (page.clone(), Lead::Calls(part.to_vec())))
            })
            .collect()
    }

    /// The calls that the site's scripts name and no page made
    /// ([`ScanAction::ReadSource`]).
    pub(super) fn source_read(&mut self, calls: Vec<NamedCall>) {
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

    /// Queue each waiting job whose page no agent is on. The page loads anew for it.
    pub(super) fn queue_leads(&mut self) {
        for (url, lead) in std::mem::take(&mut self.second.waiting) {
            let key = shape_of(&url);
            let busy = |page: &&str| shape_of(&normalize_address(page)) == key;
            if self.waiting_pages().iter().any(busy) {
                self.second.waiting.push((url, lead));
                continue;
            }
            // The scan's own spelling of the address, so the page keeps its tile.
            let same = |page: &&String| page_key(page) == page_key(&url);
            let url = self.opened.iter().find(same).cloned().unwrap_or(url);
            // Known from here on: a link to it queues no second agent.
            if let Some(key) = key {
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
        let (kind, names) = lead.logged();
        self.record(
            "lead",
            json!({ "worker": worker, "kind": kind, "names": names }),
        );
    }
}

const _: () = assert!(CONTROLS_PER_LEAD <= FRUITLESS_ACTIONS as usize);
