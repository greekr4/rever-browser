//! The API keys of the providers the app calls directly (`src/main/settings.ts`).
//!
//! Kept in the macOS login keychain, one item per provider, read and written with the
//! `security` tool, and on Windows in the Credential Manager. A provider without a saved
//! key falls back to its environment variable. The key files the Electron app wrote are
//! not read: they were encrypted with that app's own keychain secret.

#[cfg(not(windows))]
use std::io::Write;
#[cfg(not(windows))]
use std::process::{Command, Stdio};

#[cfg(windows)]
use rever_core::windows_keys;

/// The keychain service every provider's key is saved under; the provider is the account.
const SERVICE: &str = "rever-browser API key";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApiProvider {
    Anthropic,
    Openai,
    Grok,
    Glm,
    Deepseek,
}

impl ApiProvider {
    fn account(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::Openai => "openai",
            Self::Grok => "grok",
            Self::Glm => "glm",
            Self::Deepseek => "deepseek",
        }
    }

    fn env_var(self) -> &'static str {
        match self {
            Self::Anthropic => "ANTHROPIC_API_KEY",
            Self::Openai => "OPENAI_API_KEY",
            Self::Grok => "XAI_API_KEY",
            Self::Glm => "GLM_API_KEY",
            Self::Deepseek => "DEEPSEEK_API_KEY",
        }
    }
}

/// A test hook: the keychain file to read keys from (`REVER_TEST_KEYCHAIN`), for a
/// test instance whose home is a bare folder and so has no keychain list. The bench
/// passes the path of the user's login keychain; the key never passes through it.
/// Only a build with test hooks reads it, and only an absolute path.
#[cfg(not(windows))]
fn test_keychain(hooks: bool, value: Option<&str>) -> Option<&str> {
    value.filter(|path| hooks && std::path::Path::new(path).is_absolute())
}

/// The `security` arguments that print the provider's saved key, from `keychain`
/// when one is named and else from the user's keychain list.
#[cfg(not(windows))]
fn find_args(provider: ApiProvider, keychain: Option<&str>) -> Vec<&str> {
    let mut args = vec![
        "find-generic-password",
        "-s",
        SERVICE,
        "-a",
        provider.account(),
        "-w",
    ];
    args.extend(keychain);
    args
}

/// The provider's key: the saved one first, then the environment variable.
pub fn api_key(provider: ApiProvider) -> Option<String> {
    saved_key(provider)
        .or_else(|| {
            std::env::var(provider.env_var())
                .ok()
                .map(|key| key.trim().to_owned())
        })
        .filter(|key| !key.is_empty())
}

#[cfg(not(windows))]
fn saved_key(provider: ApiProvider) -> Option<String> {
    let hook = std::env::var("REVER_TEST_KEYCHAIN").ok();
    let keychain = test_keychain(crate::scan::TEST_HOOKS, hook.as_deref());
    Command::new("security")
        .args(find_args(provider, keychain))
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

#[cfg(windows)]
fn saved_key(provider: ApiProvider) -> Option<String> {
    windows_keys::read(&windows_name(provider))
}

/// What the Control Panel lists the key as.
#[cfg(windows)]
fn windows_name(provider: ApiProvider) -> String {
    format!("{SERVICE}/{}", provider.account())
}

/// The line `security -i` runs to save `key`, or `None` for a key it cannot carry. The
/// line is written to the tool's input, so the key never shows in a process list; that
/// input is split like a shell's, so a key with a space, a quote or a backslash is
/// refused instead of being saved as something else.
#[cfg(not(windows))]
fn save_command(provider: ApiProvider, key: &str) -> Option<String> {
    let plain = key
        .chars()
        .all(|c| c.is_ascii_graphic() && !matches!(c, '"' | '\'' | '\\'));
    (plain && !key.is_empty()).then(|| {
        let account = provider.account();
        format!("add-generic-password -U -s \"{SERVICE}\" -a {account} -w {key}\n")
    })
}

/// Save the provider's key; an empty one removes it.
#[cfg(windows)]
pub fn set_api_key(provider: ApiProvider, key: &str) -> Result<(), String> {
    let (name, key) = (windows_name(provider), key.trim());
    if key.is_empty() {
        // As below: one that is not there is the wanted end state.
        let _ = windows_keys::remove(&name);
        return Ok(());
    }
    if !key.chars().all(|c| c.is_ascii_graphic()) {
        return Err("this does not look like an API key".to_owned());
    }
    windows_keys::save(&name, key).map_err(|error| format!("Windows did not take the key: {error}"))
}

/// Save the provider's key; an empty one removes it.
#[cfg(not(windows))]
pub fn set_api_key(provider: ApiProvider, key: &str) -> Result<(), String> {
    let key = key.trim();
    if key.is_empty() {
        // Deleting a key that is not there fails, which is the wanted end state.
        let _ = Command::new("security")
            .args([
                "delete-generic-password",
                "-s",
                SERVICE,
                "-a",
                provider.account(),
            ])
            .output();
        return Ok(());
    }
    let line = save_command(provider, key).ok_or("this does not look like an API key")?;
    let mut child = Command::new("security")
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("could not run `security`: {error}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(line.as_bytes())
            .map_err(|error| error.to_string())?;
    }
    let out = child
        .wait_with_output()
        .map_err(|error| error.to_string())?;
    // `security -i` reports a failed command on stderr and still exits 0.
    let complaint = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    if out.status.success() && complaint.is_empty() {
        Ok(())
    } else {
        Err(format!("the keychain did not take the key: {complaint}"))
    }
}

#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;

    #[test]
    fn key_becomes_one_line_input_for_keychain_tool() {
        assert_eq!(
            save_command(ApiProvider::Openai, "sk-proj_Ab-12").as_deref(),
            Some(
                "add-generic-password -U -s \"rever-browser API key\" -a openai -w sk-proj_Ab-12\n"
            )
        );
    }

    #[test]
    fn deepseek_key_is_saved_under_its_own_account() {
        assert_eq!(
            save_command(ApiProvider::Deepseek, "sk-0123abcd").as_deref(),
            Some(
                "add-generic-password -U -s \"rever-browser API key\" -a deepseek -w sk-0123abcd\n"
            )
        );
        assert_eq!(ApiProvider::Deepseek.env_var(), "DEEPSEEK_API_KEY");
    }

    #[test]
    fn a_test_keychain_is_read_only_by_a_test_build_and_only_as_an_absolute_path() {
        let path = "/Users/me/Library/Keychains/login.keychain-db";
        assert_eq!(test_keychain(true, Some(path)), Some(path));
        assert_eq!(test_keychain(false, Some(path)), None);
        assert_eq!(test_keychain(true, Some("login.keychain-db")), None);
        assert_eq!(test_keychain(true, None), None);
        assert_eq!(
            find_args(ApiProvider::Glm, Some(path)),
            [
                "find-generic-password",
                "-s",
                SERVICE,
                "-a",
                "glm",
                "-w",
                path
            ]
        );
        assert_eq!(find_args(ApiProvider::Glm, None).last(), Some(&"-w"));
    }

    #[test]
    fn rejects_key_with_characters_that_could_break_line() {
        for key in ["", "sk a", "sk\"a", "sk'a", "sk\\a", "sk\na", "키"] {
            assert_eq!(save_command(ApiProvider::Glm, key), None, "{key:?}");
        }
    }
}

#[cfg(test)]
mod keychain {
    use super::*;

    /// Touches the real login keychain, so it only runs with `REVER_KEYCHAIN_TEST=1`.
    #[test]
    fn reads_back_saved_key_and_clears_it_with_empty_value() {
        if std::env::var("REVER_KEYCHAIN_TEST").is_err() {
            return;
        }
        // GLM is used only because no real key is saved under it here.
        assert_eq!(
            api_key(ApiProvider::Glm),
            None,
            "a real GLM key is saved: not touching it"
        );
        set_api_key(ApiProvider::Glm, "  sk-test_Round-trip.1  ").unwrap();
        assert_eq!(
            api_key(ApiProvider::Glm).as_deref(),
            Some("sk-test_Round-trip.1")
        );
        // Saving again replaces the item instead of failing on a duplicate.
        set_api_key(ApiProvider::Glm, "sk-second").unwrap();
        assert_eq!(api_key(ApiProvider::Glm).as_deref(), Some("sk-second"));
        set_api_key(ApiProvider::Glm, "").unwrap();
        assert_eq!(api_key(ApiProvider::Glm), None);
    }
}
