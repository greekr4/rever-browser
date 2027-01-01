//! The jobs of the agents that Rever started on Windows. A job holds a program and all that it
//! starts, also when those in between have ended, and nobody gets into it by himself: it has no
//! name. A process of the same user that wants to can still reach into another one, as the note
//! in `windows_process` of `rever-control` says.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::process::Child;
use std::ptr::null;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};

/// What ends every process in it when it is dropped, also by the end of Rever.
#[derive(Debug)]
pub struct Job(Arc<OwnedHandle>);

/// The program that Rever started, and the job it is in.
static AGENTS: Mutex<Vec<(u32, Arc<OwnedHandle>)>> = Mutex::new(Vec::new());

fn agents() -> MutexGuard<'static, Vec<(u32, Arc<OwnedHandle>)>> {
    AGENTS.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Job {
    pub fn new() -> io::Result<Self> {
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: the handle is checked before it is owned, and the limits are as long as it
        // says.
        unsafe {
            let job = CreateJobObjectW(null(), null());
            if job.is_null() {
                return Err(io::Error::last_os_error());
            }
            let job = OwnedHandle::from_raw_handle(job);
            let set = SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast(),
                size_of_val(&limits) as u32,
            );
            if set == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(Arc::new(job)))
        }
    }

    /// Takes in `agent` and all that it starts from now on. One that has ended stays out.
    pub fn take_in(&self, agent: &Child) {
        // SAFETY: both handles are open.
        let taken =
            unsafe { AssignProcessToJobObject(self.0.as_raw_handle(), agent.as_raw_handle()) };
        if taken != 0 {
            agents().push((agent.id(), self.0.clone()));
        }
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        agents().retain(|(_, job)| !Arc::ptr_eq(job, &self.0));
    }
}

/// The agent of Rever in whose job `process` is, by the id of the program Rever started.
pub fn agent_of(process: HANDLE) -> Option<u32> {
    let agents = agents();
    let (agent, _) = agents.iter().find(|(_, job)| {
        let mut is_in = 0;
        // SAFETY: the job is open, the caller vouches for `process`, and the answer goes into a
        // number of ours. In doubt it is in none.
        let said = unsafe { IsProcessInJob(process, job.as_raw_handle(), &mut is_in) };
        said != 0 && is_in != 0
    })?;
    Some(*agent)
}

#[cfg(test)]
mod tests {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use super::*;

    fn waits() -> Child {
        let mut command = Command::new("ping");
        command
            .args(["-n", "60", "127.0.0.1"])
            .stdout(Stdio::null());
        command.spawn().unwrap()
    }

    #[test]
    fn only_what_an_agent_started_is_in_its_job() {
        let (one, other) = (Job::new().unwrap(), Job::new().unwrap());
        let (mut agent, mut second, mut stranger) = (waits(), waits(), waits());
        one.take_in(&agent);
        other.take_in(&second);
        let of = |process: &Child| agent_of(process.as_raw_handle());
        assert_eq!(of(&agent), Some(agent.id()));
        assert_eq!(of(&second), Some(second.id()));
        assert_eq!(of(&stranger), None);
        // The job goes, and its agent with it, long before its minute is over. The other stays.
        let start = Instant::now();
        drop(one);
        agent.wait().unwrap();
        assert!(start.elapsed() < Duration::from_secs(30));
        assert_eq!(of(&agent), None);
        assert_eq!(of(&second), Some(second.id()));
        drop(other);
        second.wait().unwrap();
        stranger.kill().unwrap();
        stranger.wait().unwrap();
    }
}
