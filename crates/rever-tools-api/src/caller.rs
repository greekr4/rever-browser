//! Who made the running tool call. The control server marks calls from
//! processes outside the app; a tool that hands out secrets masks them then.
//! A call from a process the app started itself (a scan's worker) names that
//! process and stays a call of the app's own.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

tokio::task_local! {
    static EXTERNAL: bool;
    static AGENT: AgentId;
    static ACTING: ();
    static SAVED_STEPS: ();
}

/// Which outside agent made a call, as revb derived it for its agent session (see
/// `rever_control::agent`). Not a secret and not an authentication: another local
/// agent could send the same id. Pages never see it. Only the id of a process of the
/// app's own ([`AgentId::own`]) comes from the kernel and not from the caller.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AgentId(Arc<str>);

impl AgentId {
    /// The one agent every caller that sends no id shares (an older revb).
    pub const LEGACY: &str = "legacy";

    /// Starts the id of a process of the app's own. No id off the wire holds a `/`.
    pub const OWN: &str = "own/";

    pub fn legacy() -> Self {
        Self(Arc::from(Self::LEGACY))
    }

    /// The id a caller sent. None, or one that is not a short plain token, is the
    /// shared legacy agent.
    pub fn from_wire(raw: Option<&str>) -> Self {
        raw.filter(|raw| {
            (1..=96).contains(&raw.len())
                && raw
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-'))
        })
        .map_or_else(Self::legacy, |raw| Self(Arc::from(raw)))
    }

    /// The id of a process the app started itself, `process` being what the control
    /// socket read of it (`pid:42:7`). No caller can send one, whatever pid it names:
    /// [`AgentId::from_wire`] refuses it.
    pub fn own(process: &str) -> Self {
        Self(Arc::from(format!("{}{process}", Self::OWN)))
    }

    /// Whether this names a process of the app's own ([`AgentId::own`]).
    pub fn is_own(&self) -> bool {
        self.0.starts_with(Self::OWN)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Run `call` as a call from outside the app, by the shared legacy agent.
pub async fn as_external<T>(call: impl Future<Output = T>) -> T {
    EXTERNAL.scope(true, call).await
}

/// Run `call` as a call from outside the app, by `agent`.
pub async fn as_external_agent<T>(agent: AgentId, call: impl Future<Output = T>) -> T {
    EXTERNAL.scope(true, AGENT.scope(agent, call)).await
}

/// Run `call` as one from `agent`, a process the app started itself ([`AgentId::own`]).
/// It is no call from outside: it may do and see all the app's own callers may.
pub async fn as_own_agent<T>(agent: AgentId, call: impl Future<Output = T>) -> T {
    AGENT.scope(agent, call).await
}

/// Who sent the running call: the outside [`agent`], or the process of the app's own.
/// `None` for the app itself (a macro, a workflow).
pub fn sender() -> Option<AgentId> {
    agent().or_else(|| AGENT.try_with(Clone::clone).ok())
}

/// Run `call` as the steps of a saved macro. The refs they name were counted from r1 on each
/// page, whoever runs them ([`holder`]).
pub async fn as_saved_steps<T>(call: impl Future<Output = T>) -> T {
    SAVED_STEPS.scope((), call).await
}

/// Whose refs the running call gives and uses: those of its [`sender`]. The steps of a macro
/// that an agent of the user runs have the app's own, so that they never pass for refs the
/// agent got itself.
pub fn holder() -> Option<AgentId> {
    let saved = SAVED_STEPS.try_with(|_| ()).is_ok();
    sender().filter(|who| !saved || works_for_scan(Some(who)))
}

/// Whether the running call is a step of a saved macro with the refs of the app itself.
pub fn in_saved_steps() -> bool {
    SAVED_STEPS.try_with(|_| ()).is_ok() && holder().is_none()
}

/// Whether the refs that the running call gets go on from page to page, and are judged when it uses
/// them. That is so for an outside agent and for the agent of the app's chat: the user works in the
/// same page between two of their calls. The refs of the app itself and of a scan start at r1 on
/// each page.
pub fn keeps_refs() -> bool {
    !works_for_scan(holder().as_ref())
}

/// The outside agent the running call came from; `None` for the app's own callers.
pub fn agent() -> Option<AgentId> {
    is_external().then(|| {
        AGENT
            .try_with(Clone::clone)
            .unwrap_or_else(|_| AgentId::legacy())
    })
}

/// The processes the app started for the sessions of a scan, by pid and start time: the
/// system gives a pid again. One stays in the list after its end: a call it made may still
/// be sending.
static SCAN_SESSIONS: Mutex<Vec<(u32, Option<u64>)>> = Mutex::new(Vec::new());

/// What the process `pid` that `started` then asks for from now on is a scan's
/// ([`works_for_scan`]). `None`, when nobody could read the start, stands for any.
pub fn add_scan_session(pid: u32, started: Option<u64>) {
    let mut sessions = SCAN_SESSIONS.lock().unwrap_or_else(PoisonError::into_inner);
    if !sessions.contains(&(pid, started)) {
        sessions.push((pid, started));
    }
}

/// Whether what `sender` asks for is the running scan's: one of its sessions asks, or the
/// app itself, whose checks name nobody. The agent of the app's chat and an outside agent
/// work for the user, also while a scan runs.
pub fn works_for_scan(sender: Option<&AgentId>) -> bool {
    let Some(id) = sender else {
        return true;
    };
    let Some(process) = id.as_str().strip_prefix(AgentId::OWN) else {
        return false;
    };
    let named = process.strip_prefix("pid:").and_then(|rest| {
        let (pid, started) = rest.split_once(':')?;
        Some((pid.parse::<u32>().ok()?, started.parse::<u64>().ok()?))
    });
    // A process of the app's own that nobody can name may be a session's.
    let Some((pid, started)) = named else {
        return true;
    };
    let sessions = SCAN_SESSIONS.lock().unwrap_or_else(PoisonError::into_inner);
    sessions
        .iter()
        .any(|&(known, since)| known == pid && since.is_none_or(|since| since == started))
}

/// Whether the sessions of the running scan get their answers short ([`is_brief`]).
static BRIEF: AtomicBool = AtomicBool::new(false);

/// From now on the sessions of a scan get short answers, or whole ones.
pub fn set_brief(brief: bool) {
    BRIEF.store(brief, Ordering::Relaxed);
}

/// Whether the running call is of a session that asks many things in a row: it reads all its
/// earlier answers again at each turn. It gets what tells one thing from another, and the whole
/// when it asks for it.
pub fn is_brief() -> bool {
    BRIEF.load(Ordering::Relaxed) && sender().is_some() && is_scans()
}

/// What is set once the user stops the scan that runs.
static SCAN_STOP: Mutex<Option<Arc<AtomicBool>>> = Mutex::new(None);

/// Tells the tools how a scan that begins says that it was stopped.
pub fn set_scan_stop(stop: Arc<AtomicBool>) {
    *SCAN_STOP.lock().unwrap_or_else(PoisonError::into_inner) = Some(stop);
}

/// Whether the running call is of a session whose scan was stopped: a tool that asks the site
/// many times ends between two of them.
pub fn is_stopped() -> bool {
    let stop = SCAN_STOP.lock().unwrap_or_else(PoisonError::into_inner);
    let stopped = stop
        .as_ref()
        .is_some_and(|stop| stop.load(Ordering::Relaxed));
    drop(stop);
    stopped && sender().is_some() && is_scans()
}

/// [`works_for_scan`] for the running call.
pub fn is_scans() -> bool {
    works_for_scan(sender().as_ref())
}

/// Run `call` as one that acts on the page (a click, typing, a script): every page
/// command it sends counts as driving its tab, also a script that only finds an element.
pub async fn as_action<T>(call: impl Future<Output = T>) -> T {
    ACTING.scope((), call).await
}

/// Whether the running call acts on the page ([`as_action`]).
pub fn acting() -> bool {
    ACTING.try_with(|_| ()).is_ok()
}

/// Whether the running tool call came from outside the app. The app's own
/// agents and in-process callers (macros, workflows) read false.
pub fn is_external() -> bool {
    EXTERNAL.try_with(|external| *external).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_a_marked_call_is_external() {
        assert!(!is_external());
        assert!(as_external(async { is_external() }).await);
        assert!(!is_external());
    }

    #[tokio::test]
    async fn an_outside_call_carries_its_agent_and_an_old_one_is_legacy() {
        assert_eq!(agent(), None);
        let id = AgentId::from_wire(Some("pid:42:7"));
        assert_eq!(id.as_str(), "pid:42:7");
        let seen = as_external_agent(id.clone(), async { (is_external(), agent()) }).await;
        assert_eq!(seen, (true, Some(id)));
        assert_eq!(
            as_external(async { agent() }).await,
            Some(AgentId::legacy())
        );
        assert_eq!(agent(), None);
    }

    #[tokio::test]
    async fn a_process_of_the_apps_own_is_named_and_is_not_outside() {
        let own = AgentId::own("pid:42:7");
        let seen = as_own_agent(own.clone(), async { (is_external(), agent(), sender()) }).await;
        assert_eq!(seen, (false, None, Some(own.clone())));
        // An outside caller is its own sender, and cannot send the id of such a process.
        let outside = AgentId::from_wire(Some("pid:42:7"));
        let seen = as_external_agent(outside.clone(), async { sender() }).await;
        assert_eq!(seen, Some(outside.clone()));
        assert_eq!((own.is_own(), outside.is_own()), (true, false));
        assert_eq!(AgentId::from_wire(Some(own.as_str())), AgentId::legacy());
        assert_eq!(sender(), None);
    }

    #[tokio::test]
    async fn only_a_session_of_the_scan_and_the_app_itself_work_for_a_scan() {
        // Pids no other test uses: the list is one for the whole process.
        let (session, chat) = (AgentId::own("pid:900001:7"), AgentId::own("pid:900002:7"));
        add_scan_session(900_001, Some(7));
        // The process that has the pid of a session after its end.
        let next = AgentId::own("pid:900001:8");
        assert!(is_scans(), "a check of the app's own");
        assert!(as_own_agent(session, async { is_scans() }).await);
        assert!(!as_own_agent(chat, async { is_scans() }).await);
        assert!(!as_own_agent(next, async { is_scans() }).await);
        // Nobody could read when this one started.
        add_scan_session(900_003, None);
        assert!(works_for_scan(Some(&AgentId::own("pid:900003:9"))));
        assert!(!as_external(async { is_scans() }).await);
        // An outside agent that names the session's process is outside.
        let forged = AgentId::from_wire(Some("pid:900001:7"));
        assert!(!as_external_agent(forged, async { is_scans() }).await);
        assert!(works_for_scan(Some(&AgentId::own("?"))));
    }

    #[tokio::test]
    async fn the_steps_of_a_macro_have_the_refs_of_the_app_and_not_of_the_agent_that_runs_it() {
        add_scan_session(900_011, Some(7));
        let [chat, session] = ["pid:900012:7", "pid:900011:7"].map(AgentId::own);
        let holders = async { (holder(), as_saved_steps(async { holder() }).await) };
        let outside = AgentId::from_wire(Some("pid:42:7"));
        let seen = as_external_agent(outside.clone(), holders).await;
        assert_eq!(seen, (Some(outside), None));
        for (who, in_steps) in [(chat, None), (session.clone(), Some(session))] {
            let holders = async { (holder(), as_saved_steps(async { holder() }).await) };
            let seen = as_own_agent(who.clone(), holders).await;
            assert_eq!(seen, (Some(who), in_steps));
        }
        assert_eq!(holder(), None);
    }

    #[tokio::test]
    async fn only_the_refs_an_agent_of_the_user_got_itself_are_kept() {
        add_scan_session(900_021, Some(7));
        let seen = || async { (keeps_refs(), in_saved_steps()) };
        let both = || async { [seen().await, as_saved_steps(seen()).await] };
        let outside = AgentId::from_wire(Some("pid:42:7"));
        let agent = [(true, false), (false, true)];
        assert_eq!(as_external_agent(outside, both()).await, agent);
        let [chat, session] = ["pid:900022:7", "pid:900021:7"].map(AgentId::own);
        assert_eq!(as_own_agent(chat, both()).await, agent);
        assert_eq!(as_own_agent(session, both()).await, [(false, false); 2]);
        assert_eq!(both().await, [(false, false), (false, true)]);
    }

    #[tokio::test]
    async fn only_a_call_marked_as_an_action_acts() {
        assert!(!acting());
        assert!(as_action(async { acting() }).await);
        assert!(!as_external(async { acting() }).await);
    }

    #[test]
    fn an_id_that_is_not_a_plain_token_is_the_legacy_agent() {
        for raw in [None, Some(""), Some("a b"), Some("x\ny"), Some("é")] {
            assert_eq!(AgentId::from_wire(raw), AgentId::legacy(), "{raw:?}");
        }
        assert_eq!(
            AgentId::from_wire(Some("a".repeat(97).as_str())),
            AgentId::legacy()
        );
        assert_eq!(AgentId::from_wire(Some("env:ci-1")).as_str(), "env:ci-1");
    }
}
