//! Port of `src/renderer/src/stores/navigation-request.ts` — a navigation
//! asked for from outside the browser pane, waiting for the pane to pick it up.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingNavigation {
    pub url: String,
    /// When it was requested, in milliseconds since the epoch. Makes a repeat
    /// request for the same URL a new value.
    pub ts: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NavigationRequestStore {
    pending: Option<PendingNavigation>,
}

impl NavigationRequestStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn pending(&self) -> Option<&PendingNavigation> {
        self.pending.as_ref()
    }

    /// `now_ms` stands in for `Date.now()`.
    pub fn request(&mut self, url: impl Into<String>, now_ms: u64) {
        self.pending = Some(PendingNavigation {
            url: url.into(),
            ts: now_ms,
        });
    }

    pub fn clear(&mut self) {
        self.pending = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_with_no_pending_navigation() {
        assert_eq!(NavigationRequestStore::new().pending(), None);
    }

    #[test]
    fn request_stores_url_and_time_and_clear_empties_it() {
        let mut store = NavigationRequestStore::new();
        store.request("https://a.test", 1_000);
        assert_eq!(
            store.pending(),
            Some(&PendingNavigation {
                url: "https://a.test".to_owned(),
                ts: 1_000
            })
        );
        store.clear();
        assert_eq!(store.pending(), None);
    }

    #[test]
    fn re_requesting_same_url_is_new_request_because_time_differs() {
        let mut store = NavigationRequestStore::new();
        store.request("https://a.test", 1_000);
        let first = store.pending().cloned();
        store.request("https://a.test", 2_000);
        assert_ne!(store.pending().cloned(), first);
        assert_eq!(store.pending().map(|p| p.ts), Some(2_000));
    }

    #[test]
    fn new_request_replaces_previous_one() {
        let mut store = NavigationRequestStore::new();
        store.request("https://a.test", 1_000);
        store.request("https://b.test", 1_001);
        assert_eq!(
            store.pending().map(|p| p.url.as_str()),
            Some("https://b.test")
        );
    }
}
