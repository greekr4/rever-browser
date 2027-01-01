//! Starting Rever on Windows so that it is no part of the program that called revb, as with
//! `open` on macOS. An agent runs revb in a job, with pipes and with settings of its own, and
//! Rever outlives all three.

use std::ffi::{OsString, c_void};
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, HANDLE_FLAG_INHERIT, SetHandleInformation,
};
use windows_sys::Win32::Security::{TOKEN_DUPLICATE, TOKEN_QUERY};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::Threading::{
    CREATE_BREAKAWAY_FROM_JOB, GetCurrentProcess, OpenProcessToken,
};

use crate::launch::Launcher;

/// Starts the program itself. Rever looks by itself whether one runs on the data folder.
pub struct Open;

impl Launcher for Open {
    fn launch(&self, app: &Path, data_dir: &Path) -> Result<(), String> {
        let mut rever = Command::new(app);
        if let Some(variables) = variables_of_the_desktop() {
            rever.env_clear().envs(variables);
        }
        rever
            .env("REVER_USER_DATA_DIR", data_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // Not the folder of the caller, which could not be deleted as long as Rever runs.
        if let Some(folder) = app.parent() {
            rever.current_dir(folder);
        }
        keep_own_pipes();
        // A job can end all that is in it, and not every one lets a program out.
        let started = match rever.creation_flags(CREATE_BREAKAWAY_FROM_JOB).spawn() {
            Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
                rever.creation_flags(0).spawn()
            }
            started => started,
        };
        started
            .map(drop)
            .map_err(|e| format!("cannot start {}: {e}", app.display()))
    }
}

/// Whoever reads the output of revb reads until nobody is left who could write. A program that
/// is started gets every handle that can be inherited, also those it is not told of.
// shortcut: the three handles revb is given, `CommandExt::inherit_handles(false)` from Rust 1.101 on.
fn keep_own_pipes() {
    let (input, output, errors) = (io::stdin(), io::stdout(), io::stderr());
    for handle in [
        input.as_raw_handle(),
        output.as_raw_handle(),
        errors.as_raw_handle(),
    ] {
        // SAFETY: a handle of this process, or none, for which the call only fails.
        unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) };
    }
}

/// The variables a program gets that the user starts from the desktop, or `None` when Windows
/// does not tell.
fn variables_of_the_desktop() -> Option<Vec<(OsString, OsString)>> {
    let mut token = null_mut();
    let mut block: *mut c_void = null_mut();
    // SAFETY: the token is owned once the call gave one, and it outlives the second call.
    unsafe {
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_DUPLICATE,
            &mut token,
        ) == 0
        {
            return None;
        }
        let token = OwnedHandle::from_raw_handle(token);
        if CreateEnvironmentBlock(&mut block, token.as_raw_handle(), 0) == 0 {
            return None;
        }
    }
    let mut variables = Vec::new();
    let mut next: *const u16 = block.cast_const().cast();
    // SAFETY: the block is a row of texts that each end in a zero, and an empty one ends it. It
    // is freed after the last one was copied.
    unsafe {
        while *next != 0 {
            let length = (0..).take_while(|&at| *next.add(at) != 0).count();
            let line = std::slice::from_raw_parts(next, length);
            next = next.add(length + 1);
            // The folder of a drive is kept as `=C:=C:\a`: its name starts with the sign.
            let sign = line
                .iter()
                .skip(1)
                .position(|&unit| unit == u16::from(b'='));
            if let Some(at) = sign.map(|at| at + 1).filter(|_| line[0] != u16::from(b'=')) {
                let text = |units: &[u16]| OsString::from_wide(units);
                variables.push((text(&line[..at]), text(&line[at + 1..])));
            }
        }
        DestroyEnvironmentBlock(block);
    }
    Some(variables)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rever_gets_the_variables_of_the_desktop_and_none_of_the_caller() {
        let variables = variables_of_the_desktop().unwrap();
        let value = |name: &str| {
            let mut all = variables.iter();
            all.find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.clone())
        };
        for name in ["SystemRoot", "USERPROFILE", "LOCALAPPDATA"] {
            assert_eq!(value(name), std::env::var_os(name), "{name}");
        }
        assert!(value("PATH").is_some());
        // Cargo sets it for its tests.
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
        assert_eq!(value("CARGO_MANIFEST_DIR"), None);
    }
}
