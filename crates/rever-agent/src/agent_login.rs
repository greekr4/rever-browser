//! What a sign-in through an agent's own CLI says about itself, and the clock and file
//! reader that [`crate::grok_login`] reads it with. Credentials are only inspected for
//! shape: tokens are never logged or returned to the UI.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginInfo {
    pub logged_in: bool,
    /// Plan/mode the credential advertises ('max', 'chatgpt', 'api-key'), or null.
    pub plan: Option<String>,
}

impl LoginInfo {
    pub const NO_LOGIN: Self = Self {
        logged_in: false,
        plan: None,
    };

    pub(crate) fn logged_in(plan: Option<&str>) -> Self {
        Self {
            logged_in: true,
            plan: plan.map(str::to_owned),
        }
    }
}

/// Milliseconds since the Unix epoch (`Date.now()`).
pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
        })
}

/// Like Node's `readFile(path, 'utf8')`, bytes that are not UTF-8 are replaced
/// rather than failing the read.
pub(crate) fn read_file_or_none(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_is_none_and_non_utf8_bytes_read_as_replacement_char() {
        let dir = crate::test_support::TempDir::new("agent-login");
        assert_eq!(read_file_or_none(&dir.path().join("missing.json")), None);
        let file = dir.path().join("auth.json");
        assert!(std::fs::write(&file, b"{\"a\":\"\xff\"}").is_ok());
        assert_eq!(
            read_file_or_none(&file).as_deref(),
            Some("{\"a\":\"\u{fffd}\"}")
        );
    }
}
