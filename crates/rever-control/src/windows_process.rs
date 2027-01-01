//! Processes on Windows, for the question whose a call is.
//!
//! An id alone proves little here. Windows gives it out again once its process is gone, and a
//! process whose parent ended keeps the id of that parent. So a process is believed only while
//! it runs and is held open, for then its id is given to no other, and a parent only when it
//! began before its child. On any doubt the line ends there. Git Bash ends the shell between an
//! agent and what it runs all the time, so the job of the agent counts too, see
//! [`rever_core::windows_jobs`]. Who is in none and below no one of ours is an outside caller.
//!
//! What this cannot tell: a process of the same user that wants to can start a child in the
//! name of another process of that user, or write into its memory. Windows draws no border
//! between the programs of one user, so this keeps honest outside agents apart, and the access
//! list of the pipe keeps the other users out.

use std::ops::Deref;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;

use rever_core::windows_jobs::agent_of;
use rever_core::windows_rights::{user, user_of};
use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation};
use windows_sys::Win32::Foundation::{FILETIME, WAIT_TIMEOUT};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_BASIC_INFORMATION, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, QueryFullProcessImageNameW,
    WaitForSingleObject,
};

use crate::agent::Process;

/// From 1601, where Windows starts to count, to 1970, in steps of 100 nanoseconds.
const TO_UNIX_EPOCH: u64 = 116_444_736_000_000_000;

/// A running process. As long as this value lives, its id is given to no other.
pub(crate) struct Held {
    handle: OwnedHandle,
    is: Process,
}

impl Deref for Held {
    type Target = Process;

    fn deref(&self) -> &Process {
        &self.is
    }
}

impl Held {
    /// `None` for a process that is gone, that ended, or that says nothing about itself.
    pub(crate) fn open(pid: u32) -> Option<Self> {
        // SAFETY: the handle is checked before it is owned.
        let handle = unsafe {
            let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
            let process = OpenProcess(access, 0, pid);
            if process.is_null() {
                return None;
            }
            OwnedHandle::from_raw_handle(process)
        };
        let process = handle.as_raw_handle();
        let mut basic = PROCESS_BASIC_INFORMATION::default();
        let [mut began, mut ended, mut kernel, mut user] = [FILETIME::default(); 4];
        // SAFETY: each call writes into a value of ours that is as long as it says.
        unsafe {
            let status = NtQueryInformationProcess(
                process,
                ProcessBasicInformation,
                (&raw mut basic).cast(),
                size_of_val(&basic) as u32,
                std::ptr::null_mut(),
            );
            if status < 0
                || GetProcessTimes(process, &mut began, &mut ended, &mut kernel, &mut user) == 0
            {
                return None;
            }
        }
        let began = u64::from(began.dwHighDateTime) << 32 | u64::from(began.dwLowDateTime);
        let is = Process {
            pid,
            parent: u32::try_from(basic.InheritedFromUniqueProcessId).ok()?,
            name: name_of(&handle),
            started: began.checked_sub(TO_UNIX_EPOCH)? / 10,
        };
        let held = Self { handle, is };
        // One that ended still answers, as long as somebody holds it open.
        held.runs().then_some(held)
    }

    fn runs(&self) -> bool {
        // SAFETY: the handle is open as long as `self`.
        unsafe { WaitForSingleObject(self.handle.as_raw_handle(), 0) == WAIT_TIMEOUT }
    }

    /// Of the same user as this process. In doubt it is not.
    pub(crate) fn is_of_this_user(&self) -> bool {
        let whose = user_of(self.handle.as_raw_handle());
        matches!((whose, user()), (Ok(whose), Ok(user)) if whose == user)
    }
}

/// The program's file without its folder and its `.exe`.
fn name_of(process: &OwnedHandle) -> String {
    let mut path = [0_u16; 1024];
    let mut length = path.len() as u32;
    // SAFETY: the call writes at most `length` characters and says how many it wrote.
    let said = unsafe {
        let handle = process.as_raw_handle();
        QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, path.as_mut_ptr(), &mut length)
    };
    if said == 0 {
        return String::new();
    }
    let path = String::from_utf16_lossy(&path[..length as usize]);
    let name = Path::new(&path).file_stem().unwrap_or_default();
    name.to_string_lossy().into_owned()
}

/// `pid` and the processes it comes from, its parent first, all of them held by `hold`. It ends
/// where a parent is gone or where its id belongs to a process that began later.
pub(crate) fn line_of<H>(pid: u32, hold: impl Fn(u32) -> Option<H>) -> Vec<H>
where
    H: Deref<Target = Process>,
{
    let mut line: Vec<H> = hold(pid).into_iter().collect();
    // Each began before the one it started, so this ends, also where ids form a circle.
    while let Some(child) = line.last() {
        let Some(parent) = hold(child.parent).filter(|parent| parent.started < child.started)
        else {
            break;
        };
        line.push(parent);
    }
    line
}

/// The child of `root` that `pid` is or descends from, or `root` for `root` itself.
pub(crate) fn branch_of(pid: u32, root: u32) -> Option<Process> {
    let branch = |pid| branch_in(&line_of(pid, Held::open), root);
    branch(pid).or_else(|| branch(agent_of(Held::open(pid)?.handle.as_raw_handle())?))
}

fn branch_in<H: Deref<Target = Process>>(line: &[H], root: u32) -> Option<Process> {
    let at = line.iter().position(|one| one.pid == root)?;
    Some(Process::clone(&line[at.saturating_sub(1)]))
}

#[cfg(test)]
mod tests {
    use std::process::{Child, Command, Stdio};

    use super::*;

    fn process(pid: u32, parent: u32, started: u64) -> Process {
        Process {
            pid,
            parent,
            name: String::new(),
            started,
        }
    }

    /// The child of 5 that 30 comes from, when these processes run.
    fn branch(processes: &[Process]) -> Option<u32> {
        let hold = |pid| processes.iter().find(|one| one.pid == pid);
        branch_in(&line_of(30, hold), 5).map(|one| one.pid)
    }

    #[test]
    fn a_line_goes_up_to_the_root_through_parents_that_began_earlier() {
        let agent = process(20, 5, 200);
        let caller = process(30, 20, 300);
        let root = process(5, 1, 100);
        let all = [root.clone(), agent.clone(), caller.clone()];
        assert_eq!(branch(&all), Some(20));
        // The agent ended: nobody vouches for what it left behind.
        assert_eq!(branch(&[root.clone(), caller.clone()]), None);
        assert_eq!(branch(&[agent, caller]), None);
    }

    #[test]
    fn an_id_that_was_given_out_again_is_no_parent() {
        let caller = process(30, 5, 300);
        for (began, family) in [(299, Some(30)), (300, None), (301, None)] {
            assert_eq!(
                branch(&[process(5, 1, began), caller.clone()]),
                family,
                "{began}"
            );
        }
        // The same one step higher.
        let agent = process(20, 5, 200);
        let caller = process(30, 20, 300);
        assert_eq!(branch(&[process(5, 1, 250), agent, caller]), None);
    }

    #[test]
    fn a_circle_ends() {
        assert_eq!(branch(&[process(30, 30, 1)]), None);
    }

    fn waiting() -> Child {
        let mut command = Command::new("ping");
        command
            .args(["-n", "60", "127.0.0.1"])
            .stdout(Stdio::null());
        command.spawn().unwrap()
    }

    #[test]
    fn a_child_descends_from_this_process_and_this_one_not_from_it() {
        let me = std::process::id();
        let mut child = waiting();
        let found = branch_of(child.id(), me).unwrap();
        assert_eq!(
            (found.pid, found.parent, found.name.to_lowercase().as_str()),
            (child.id(), me, "ping")
        );
        assert_eq!(branch_of(me, child.id()), None);
        assert_eq!(branch_of(me, me).map(|one| one.pid), Some(me));
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn a_process_that_ended_is_gone_though_its_id_still_answers() {
        let mut child = waiting();
        assert!(Held::open(child.id()).is_some());
        child.kill().unwrap();
        child.wait().unwrap();
        // `child` still holds it, so the id is not free yet.
        assert!(Held::open(child.id()).is_none());
        assert_eq!(branch_of(child.id(), std::process::id()), None);
    }

    #[test]
    fn a_process_of_windows_is_not_of_this_user() {
        let is_ours = |pid| Held::open(pid).is_some_and(|process| process.is_of_this_user());
        assert!(is_ours(std::process::id()));
        // 4 is the system itself.
        assert!(!is_ours(4));
    }
}
