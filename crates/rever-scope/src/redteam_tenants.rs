//! Port of `src/main/mcp/redteam-tenants.ts` — red-team multi-tenant state.
//!
//! Confirming BOLA/IDOR (broken object-level authorization) needs a SECOND
//! identity: the scan registers a throwaway attacker account during auth
//! bootstrap and stashes its session Cookie here, so idor_probe can replay an
//! owner's resource request with the attacker's cookie and see whether the
//! server lets a different tenant read it.
//!
//! A plain string (the raw `Cookie:` header value for the alternate tenant).

use std::sync::Mutex;

use crate::{js_trim, lock};

static ALT_SESSION: Mutex<Option<String>> = Mutex::new(None);

pub fn set_alt_session(cookie: Option<&str>) {
    *lock(&ALT_SESSION) = cookie
        .map(js_trim)
        .filter(|c| !c.is_empty())
        .map(str::to_string);
}

pub fn get_alt_session() -> Option<String> {
    lock(&ALT_SESSION).clone()
}

pub fn clear_alt_session() {
    *lock(&ALT_SESSION) = None;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::isolated;

    #[test]
    fn returns_stored_cookie() {
        let _clean = isolated(clear_alt_session);
        set_alt_session(Some("ats_token=B; other=1"));
        assert_eq!(get_alt_session().as_deref(), Some("ats_token=B; other=1"));
    }

    #[test]
    fn blank_or_empty_value_clears_to_none() {
        let _clean = isolated(clear_alt_session);
        set_alt_session(Some("ats_token=B"));
        set_alt_session(Some("   "));
        assert_eq!(get_alt_session(), None);
    }

    #[test]
    fn clear_empties_it() {
        let _clean = isolated(clear_alt_session);
        set_alt_session(Some("x=1"));
        clear_alt_session();
        assert_eq!(get_alt_session(), None);
    }
}
