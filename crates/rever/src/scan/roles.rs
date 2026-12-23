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
pub(super) enum Role {
    /// Signs in on the target.
    SignIn,
    /// Registers the second account of the access checks.
    SecondAccount,
    /// Lists the pages of the site.
    Discovery,
    /// Uses one page like a person, so the page calls its API. Tests nothing.
    Explorer,
    /// Inspects one page and tests what it finds there.
    PageAgent,
    /// Tests one endpoint.
    Probe,
    /// Tries addresses no page links to.
    PathSweep,
    /// Proves the impact of what was found.
    Escalation,
}

impl Role {
    /// The role's name in the scan log (`mission` of `worker_start`).
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::SignIn => "auth",
            Self::SecondAccount => "alt_tenant",
            Self::Discovery => "discovery",
            Self::Explorer => "explore",
            Self::PageAgent => "page",
            Self::Probe => "probe",
            Self::PathSweep => "path_sweep",
            Self::Escalation => "escalate",
        }
    }

    /// How long one agent may run. An explorer's time starts again with each page
    /// action, any other's counts from its start.
    pub(super) fn limit(self) -> Duration {
        match self {
            Self::SignIn => AUTH_DEADLINE,
            Self::SecondAccount => ALT_TENANT_DEADLINE,
            Self::Discovery => DISCOVERY_DEADLINE,
            Self::Explorer => EXPLORE_IDLE,
            Self::PageAgent => WORKER_DEADLINE,
            Self::Probe | Self::PathSweep => PROBE_DEADLINE,
            Self::Escalation => ESCALATE_DEADLINE,
        }
    }

    /// Whether the agent works in a tab the scan opened for its page.
    pub(super) fn owns_tab(self) -> bool {
        matches!(self, Self::Explorer | Self::PageAgent)
    }

    /// The tools the agent is told of, fewer for an explorer whose target `holds_writes`:
    /// its capture may hold the user's other sites.
    pub(super) fn tools(self, holds_writes: bool) -> &'static [&'static str] {
        match self {
            Self::Explorer if holds_writes => EXPLORE_TOOLS_PUBLIC,
            Self::Explorer => EXPLORE_TOOLS,
            _ => SCAN_TOOLS,
        }
    }
}
