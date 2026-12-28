//! The roles of an API scan's agents: what each one is started for and how long it may
//! run. The prompts of those that use a page are in [`super::prompts`], those of the
//! analysts in [`crate::scan_analysts`].

use std::time::Duration;

use super::EXPLORE_IDLE;

/// What an agent of an API scan is there for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    /// Uses one page like a person, so the page calls its API. Tests nothing.
    Explorer,
    /// Takes one form to its last step.
    FormFiller,
    /// Does one thing the explorers left open.
    SecondLook,
    /// Presses what the explorers left, without a model ([`super::press`]).
    Presser,
    /// Says which calls a script makes that the static pass could not read.
    SourceAnalyst,
    /// Says what could be wrong with an endpoint, from its names.
    ApiAnalyst,
    /// Says what the server's answers give away.
    ServerAnalyst,
}

impl Role {
    /// What the scan log calls the role (`mission` of `worker_start`), and the report an
    /// analyst.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Explorer => "explore",
            Self::FormFiller => "form",
            Self::SecondLook => "second_look",
            Self::Presser => "press",
            Self::SourceAnalyst => "Source analyst",
            Self::ApiAnalyst => "API analyst",
            Self::ServerAnalyst => "Server analyst",
        }
    }

    /// How long one agent may run. The time of one that uses a page starts again with
    /// each page action, an analyst's counts from its start.
    pub(crate) fn limit(self) -> Duration {
        match self {
            Self::Explorer | Self::FormFiller | Self::SecondLook | Self::Presser => EXPLORE_IDLE,
            Self::SourceAnalyst | Self::ApiAnalyst | Self::ServerAnalyst => {
                crate::scan_summary::CALL_TIME
            }
        }
    }
}
