//! Port of `src/renderer/src/stores/tool-profile.ts` — the interface's copy of the tool
//! profile the main process owns.
//!
//! `window.rev.toolProfile` is the [`ToolProfileHost`]. Its `set` is asynchronous in the
//! Electron app, and a change from the main process can land while it is in flight, so
//! besides [`ToolProfileStore::set_profile`] the two halves are there on their own:
//! [`ToolProfileStore::begin_set`] before the call and [`ToolProfileStore::settle`] with
//! its result.

use rever_tool_profile::tool_profile_line::ToolProfileId;
use serde_json::Value;

/// `window.rev.toolProfile`, as far as this store uses it.
pub trait ToolProfileHost {
    /// The profile the main process has now, as it came over IPC.
    fn get(&self) -> Value;
    fn set(&self, profile: ToolProfileId) -> Result<(), String>;
}

fn as_profile(value: &Value) -> Option<ToolProfileId> {
    value.as_str().and_then(ToolProfileId::parse)
}

/// A `set` that was sent and has not been answered yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingSet {
    profile: ToolProfileId,
    prev: ToolProfileId,
}

// Mirror of the main-process profile. Not persisted: main owns the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolProfileStore {
    profile: ToolProfileId,
}

impl Default for ToolProfileStore {
    fn default() -> Self {
        Self {
            profile: ToolProfileId::Browse,
        }
    }
}

impl ToolProfileStore {
    /// Starts on `browse`, then takes the main process's profile when it is a valid one.
    pub fn load(host: &dyn ToolProfileHost) -> Self {
        let mut store = Self::default();
        store.sync(&host.get());
        store
    }

    pub fn profile(&self) -> ToolProfileId {
        self.profile
    }

    /// What the main process reports (the answer to `get`, or an `onChange`). Anything
    /// that is not a profile id is ignored. Returns whether the value was taken.
    pub fn sync(&mut self, value: &Value) -> bool {
        let Some(profile) = as_profile(value) else {
            return false;
        };
        self.profile = profile;
        true
    }

    /// Show the new profile at once; the host's `set` follows.
    pub fn begin_set(&mut self, profile: ToolProfileId) -> PendingSet {
        let prev = std::mem::replace(&mut self.profile, profile);
        PendingSet { profile, prev }
    }

    /// The host's `set` answered. A failure puts the previous profile back, unless the
    /// profile changed again in the meantime.
    pub fn settle<E>(&mut self, pending: PendingSet, result: Result<(), E>) -> Result<(), E> {
        if result.is_err() && self.profile == pending.profile {
            self.profile = pending.prev;
        }
        result
    }

    /// The error is the caller's to log (`console.warn('[tool-profile] set failed:', e)`).
    pub fn set_profile(
        &mut self,
        host: &dyn ToolProfileHost,
        profile: ToolProfileId,
    ) -> Result<(), String> {
        let pending = self.begin_set(profile);
        self.settle(pending, host.set(profile))
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use serde_json::json;

    use super::*;

    struct FakeHost {
        current: Value,
        fail: bool,
        sets: RefCell<Vec<ToolProfileId>>,
    }

    impl FakeHost {
        fn new(current: Value, fail: bool) -> Self {
            Self {
                current,
                fail,
                sets: RefCell::default(),
            }
        }
    }

    impl ToolProfileHost for FakeHost {
        fn get(&self) -> Value {
            self.current.clone()
        }

        fn set(&self, profile: ToolProfileId) -> Result<(), String> {
            self.sets.borrow_mut().push(profile);
            if self.fail {
                Err("ipc closed".to_owned())
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn starts_as_browse() {
        assert_eq!(ToolProfileStore::default().profile(), ToolProfileId::Browse);
    }

    #[test]
    fn starts_with_main_process_profile() {
        let host = FakeHost::new(json!("reverse"), false);
        assert_eq!(
            ToolProfileStore::load(&host).profile(),
            ToolProfileId::Reverse
        );
    }

    #[test]
    fn ignores_values_that_are_not_profiles() {
        for junk in [
            json!("Browse"),
            json!("probe "),
            json!(""),
            json!(null),
            json!(1),
            json!({ "profile": "probe" }),
            json!(["probe"]),
        ] {
            let host = FakeHost::new(junk.clone(), false);
            assert_eq!(
                ToolProfileStore::load(&host).profile(),
                ToolProfileId::Browse,
                "{junk}"
            );
        }
        let mut store = ToolProfileStore::default();
        assert!(store.sync(&json!("probe")));
        assert!(!store.sync(&json!("admin")));
        assert_eq!(store.profile(), ToolProfileId::Probe);
    }

    #[test]
    fn changing_notifies_host_and_shows_new_profile() {
        let host = FakeHost::new(json!("browse"), false);
        let mut store = ToolProfileStore::load(&host);
        assert_eq!(store.set_profile(&host, ToolProfileId::Probe), Ok(()));
        assert_eq!(store.profile(), ToolProfileId::Probe);
        assert_eq!(*host.sets.borrow(), [ToolProfileId::Probe]);
    }

    #[test]
    fn host_failure_reverts_to_previous_profile_and_returns_error() {
        let host = FakeHost::new(json!("reverse"), true);
        let mut store = ToolProfileStore::load(&host);
        assert_eq!(
            store.set_profile(&host, ToolProfileId::Probe),
            Err("ipc closed".to_owned())
        );
        assert_eq!(store.profile(), ToolProfileId::Reverse);
    }

    #[test]
    fn new_profile_shows_while_awaiting_reply() {
        let mut store = ToolProfileStore::default();
        let pending = store.begin_set(ToolProfileId::Reverse);
        assert_eq!(store.profile(), ToolProfileId::Reverse);
        assert_eq!(store.settle(pending, Ok::<(), String>(())), Ok(()));
        assert_eq!(store.profile(), ToolProfileId::Reverse);
    }

    #[test]
    fn failure_does_not_revert_if_profile_changed_again_while_waiting() {
        let mut store = ToolProfileStore::default();
        let pending = store.begin_set(ToolProfileId::Reverse);
        // The main process announced another profile before the failure came back.
        store.sync(&json!("probe"));
        assert_eq!(store.settle(pending, Err("ipc closed")), Err("ipc closed"));
        assert_eq!(store.profile(), ToolProfileId::Probe);
    }

    #[test]
    fn failed_change_to_same_profile_leaves_it_unchanged() {
        let host = FakeHost::new(json!("probe"), true);
        let mut store = ToolProfileStore::load(&host);
        assert!(store.set_profile(&host, ToolProfileId::Probe).is_err());
        assert_eq!(store.profile(), ToolProfileId::Probe);
    }
}
