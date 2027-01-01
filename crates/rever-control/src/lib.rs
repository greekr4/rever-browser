//! The tool catalog and control plane.
//!
//! Argument validation, result paging and the per-session tool profile — the
//! parts of serving a tool call that do not depend on how the call arrives.
//! The control socket owns the wire format.

use std::io::Write;
use std::path::Path;

pub mod agent;
pub mod client;
pub mod paging;
#[cfg(windows)]
mod pipe;
pub mod socket;
pub mod tool_profile;
pub mod tool_profile_state;
pub mod validation;
#[cfg(windows)]
mod windows_process;

pub use tool_profile_state::ToolProfileState;

/// Node's `writeFileSync(file, text, { mode: 0o600 })` followed by `chmodSync`:
/// both files this crate writes carry a secret or a setting only the user may read.
#[cfg(not(windows))]
pub fn write_private_file(file: &Path, text: &str) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(file)?.write_all(text.as_bytes())?;
    // `mode` only applies when the file is created; an existing file keeps its
    // old bits, so tighten it explicitly.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// The same for Windows, where whoever has the old file open would read on in it: a new file
/// takes its place.
#[cfg(windows)]
pub fn write_private_file(file: &Path, text: &str) -> std::io::Result<()> {
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    let fresh = file.with_file_name(format!(".{name}.{}.new", std::process::id()));
    let _ = std::fs::remove_file(&fresh);
    let written = rever_core::windows_rights::new_private_file(&fresh)
        .and_then(|mut file| file.write_all(text.as_bytes()))
        .and_then(|()| std::fs::rename(&fresh, file));
    if written.is_err() {
        let _ = std::fs::remove_file(&fresh);
    }
    written
}

#[cfg(all(test, windows))]
mod tests {
    use rever_core::windows_rights::is_for_user_alone;

    use super::*;

    #[test]
    fn a_private_file_is_a_new_one_for_the_user_alone() {
        // What is made in here can be read by every user of the computer.
        let public = std::env::var_os("PUBLIC").unwrap();
        let folder = Path::new(&public).join(format!("rever-private-{}", std::process::id()));
        std::fs::create_dir(&folder).unwrap();
        let (file, other) = (folder.join("control-endpoint.json"), folder.join("other"));
        std::fs::write(&file, "old").unwrap();
        std::fs::hard_link(&file, &other).unwrap();

        write_private_file(&file, "token").unwrap();

        let read = |path: &Path| std::fs::read_to_string(path).unwrap();
        assert_eq!((read(&file), read(&other)), ("token".into(), "old".into()));
        assert!(!is_for_user_alone(&other).unwrap());
        assert!(is_for_user_alone(&file).unwrap());
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 2);
        std::fs::remove_dir_all(folder).unwrap();
    }
}
