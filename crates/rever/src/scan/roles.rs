//! The roles of a scan's agents: what each one is started for, how long it may run,
//! which tools it has and whether it owns a tab. Every session of a Red Team scan and of
//! an API scan starts from this table, so a role is the same agent in both. The prompts
//! are in [`super::prompts`], the order of the phases in [`super::ScanRun::pump`].

use std::time::Duration;

use super::{
    ALT_TENANT_DEADLINE, AUTH_DEADLINE, DISCOVERY_DEADLINE, ESCALATE_DEADLINE, EXPLORE_IDLE,
    EXPLORE_TOOLS, EXPLORE_TOOLS_PUBLIC, PROBE_DEADLINE, SCAN_TOOLS, WORKER_DEADLINE,
};

/// What an agent of a scan is there for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    /// Signs in on the target.
    SignIn,
    /// Registers the second account of the access checks.
    SecondAccount,
    /// Lists the pages of the site.
    Discovery,
    /// Uses one page like a person, so the page calls its API. Tests nothing.
    Explorer,
    /// Takes one form to its last step.
    FormFiller,
    /// Does one thing the explorers left open.
    SecondLook,
    /// Inspects one page and tests what it finds there.
    PageAgent,
    /// Tests one endpoint.
    Probe,
    /// Tries addresses no page links to.
    PathSweep,
    /// Proves the impact of what was found.
    Escalation,
    /// Says which calls a script makes that the static pass could not read.
    SourceAnalyst,
    /// Says what could be wrong with an endpoint, from its names.
    ApiAnalyst,
    /// Says what the server's answers give away.
    ServerAnalyst,
}

impl Role {
    /// The role's name in the scan log (`mission` of `worker_start`).
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::SignIn => "auth",
            Self::SecondAccount => "alt_tenant",
            Self::Discovery => "discovery",
            Self::Explorer => "explore",
            Self::FormFiller => "form",
            Self::SecondLook => "second_look",
            Self::PageAgent => "page",
            Self::Probe => "probe",
            Self::PathSweep => "path_sweep",
            Self::Escalation => "escalate",
            Self::SourceAnalyst => "source_analyst",
            Self::ApiAnalyst => "api_analyst",
            Self::ServerAnalyst => "server_analyst",
        }
    }

    /// The role's name in the report and in the panel.
    pub(crate) fn title(self) -> &'static str {
        match self {
            Self::SourceAnalyst => "Source analyst",
            Self::ApiAnalyst => "API analyst",
            Self::ServerAnalyst => "Server analyst",
            _ => self.name(),
        }
    }

    /// How long one agent may run. The time of one that uses a page starts again with
    /// each page action, any other's counts from its start.
    pub(crate) fn limit(self) -> Duration {
        match self {
            Self::SignIn => AUTH_DEADLINE,
            Self::SecondAccount => ALT_TENANT_DEADLINE,
            Self::Discovery => DISCOVERY_DEADLINE,
            Self::Explorer | Self::FormFiller | Self::SecondLook => EXPLORE_IDLE,
            Self::PageAgent => WORKER_DEADLINE,
            Self::Probe | Self::PathSweep => PROBE_DEADLINE,
            Self::Escalation => ESCALATE_DEADLINE,
            Self::SourceAnalyst | Self::ApiAnalyst | Self::ServerAnalyst => {
                crate::scan_summary::CALL_TIME
            }
        }
    }

    /// Whether the agent works in a tab the scan opened for its page.
    pub(super) fn owns_tab(self) -> bool {
        self.uses_pages() || self == Self::PageAgent
    }

    /// The tools the agent is told of, fewer for one that uses a page of a target that
    /// `holds_writes`: its capture may hold the user's other sites.
    pub(super) fn tools(self, holds_writes: bool) -> &'static [&'static str] {
        match self {
            // They read what they are given: no browser, no requests.
            Self::SourceAnalyst | Self::ApiAnalyst | Self::ServerAnalyst => &[],
            _ if !self.uses_pages() => SCAN_TOOLS,
            _ if holds_writes => EXPLORE_TOOLS_PUBLIC,
            _ => EXPLORE_TOOLS,
        }
    }

    /// Whether the agent uses a page like a person: its only tools are those of the page,
    /// and it neither sends requests nor records findings.
    fn uses_pages(self) -> bool {
        matches!(self, Self::Explorer | Self::FormFiller | Self::SecondLook)
    }
}
