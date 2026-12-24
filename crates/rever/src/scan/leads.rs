//! The second round of an API scan. When the explorers are done, what they saw and did
//! not use is handed out again, one thing to one agent: a form nobody sent
//! ([`Role::FormFiller`]), controls nobody pressed and calls that only the site's scripts
//! name ([`Role::SecondLook`]). Each is handed out once, and what an agent uncovers is
//! handed out in the next round, so the scan ends when nothing new is open.

use std::collections::HashSet;

use rever_core::address::normalize_address;
use rever_tools_browser::explore_ledger::{self, CONTROLS_PER_LEAD, LeadKind};
use serde_json::json;

use super::{
    FORM_ACTIONS, FRUITLESS_ACTIONS, Instant, Job, LineKind, Role, ScanAction, ScanRun, ScanTab,
    TabStatus, page_key, scope_key, shape_of,
};

/// Calls of the scripts that one agent looks for: calls that stand together in a script
/// mostly belong to one screen.
const CALLS_PER_LEAD: usize = 5;

/// What one agent of the second round is there for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Lead {
    /// Fill this form in and take it to its last step.
    Form {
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
            controls, after, ..
        } = lead;
        match lead.kind {
            LeadKind::Form => Self::Form {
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

/// Where the scan is with reading the site's scripts ([`ScanAction::ReadSource`]).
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
    /// Calls the scripts named, not handed out yet.
    named: Vec<NamedCall>,
    /// Every call that was handed out.
    looked_for: HashSet<String>,
    /// Jobs waiting for their page: one agent works on a page at a time.
    waiting: Vec<(String, Lead)>,
    /// Jobs handed out so far.
    given: usize,
    /// The pages that were done before a job of the second round went to them.
    pub(super) explored: HashSet<String>,
}

impl ScanRun {
    /// The pages are done: hand out what is open. False when nothing is, which ends the
    /// scan. Only an exploring API scan has a second round.
    pub(super) fn second_round(&mut self, actions: &mut Vec<ScanAction>) -> bool {
        match self.second.source {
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
        let site = scope_key(&self.target);
        let mut leads: Vec<(String, Lead)> = self
            .share
            .open_leads()
            .into_iter()
            .filter(|lead| scope_key(&lead.url) == site)
            .map(|lead| (lead.url.clone(), lead.into()))
            .collect();
        leads.extend(self.named_leads());
        if let Some(max) = self.explore_limit() {
            let left = (max as usize).saturating_sub(self.second.given);
            let cut = leads.drain(left.min(leads.len())..);
            let left_out: usize = cut.map(|(_, lead)| lead.things()).sum();
            if left_out > 0 {
                self.log(
                    LineKind::Phase,
                    format!(
                        "{left_out} open form(s), control(s) or call(s) are left out at the page limit"
                    ),
                    None,
                );
            }
        }
        if leads.is_empty() {
            return false;
        }
        self.second.given += leads.len();
        let count = |kind: &str| -> usize {
            let of_kind = leads.iter().filter(|(_, lead)| lead.logged().0 == kind);
            of_kind.map(|(_, lead)| lead.things()).sum()
        };
        let (forms, controls, calls) = (count("form"), count("controls"), count("calls"));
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
        true
    }

    /// The calls the scripts name that were not handed out yet, in jobs of
    /// [`CALLS_PER_LEAD`], each on the page that loaded the script.
    fn named_leads(&mut self) -> Vec<(String, Lead)> {
        let site = scope_key(&self.target);
        let target = normalize_address(&self.target);
        let mut by_page: Vec<(String, Vec<String>)> = Vec::new();
        for named in std::mem::take(&mut self.second.named) {
            if !self.second.looked_for.insert(named.call.clone()) {
                continue;
            }
            let page = named
                .page
                .filter(|page| scope_key(page) == site)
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
            self.second.named = calls;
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

    /// The scan ends: a page that was done before the second round went to it is done,
    /// also when its job never ran to its end.
    pub(super) fn end_second_round(&mut self) {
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
