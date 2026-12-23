//! Lets the process that started a test instance drive all of it.
//!
//! Only in a build with the feature `test-hooks`, which no release build turns on:
//! without it neither this module nor the name of its variable is in the binary.
//!
//! A test harness starts the app from outside, so the control socket sees it as any
//! other outside agent and refuses what the app's own agents may do, starting a scan
//! among it. With `REVER_TEST_HARNESS=<its own pid>` in the environment of the app the
//! harness counts as one of the app's own. What that opens is kept to one caller:
//!
//! - The harness is the process that started the app, known by pid and start time as
//!   the kernel tells them. A variable that names another process turns nothing on, and
//!   so does one that an instance opened by the app itself inherits.
//! - The harness talks through `revb`, one short process per call. So the peer that is
//!   let in is a direct child of the harness that runs the `revb` beside the app. Another
//!   program the harness starts, or a `revb` started by anything else, is not.
//! - The data folder has to be named for the run (`REVER_USER_DATA_DIR`) and lie outside
//!   the user's Application Support folder, where the app keeps the user's own profiles.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::agent::{Process, process, running};

/// Holds the pid of the process that starts the app.
const ENV: &str = "REVER_TEST_HARNESS";

/// The process that started this app, trusted for its calls through `revb`.
#[derive(Clone, Debug)]
pub(crate) struct Harness {
    pid: u32,
    started: u64,
    revb: PathBuf,
}

impl Harness {
    /// Whether the client `pid` is a `revb` the harness itself started.
    pub(crate) fn trusts(&self, pid: u32) -> bool {
        running(self.pid, self.started)
            && process(pid).is_some_and(|peer| peer.parent == self.pid)
            && program(pid).is_some_and(|path| path == self.revb)
    }
}

/// The harness of this process, if its environment names one and nothing speaks against
/// it. Says on stderr whether the hook is on.
pub(crate) fn from_environment(data_dir: &Path) -> Option<Harness> {
    let start = Start {
        asked: std::env::var(ENV).ok(),
        named: std::env::var_os("REVER_USER_DATA_DIR").map(PathBuf::from),
        home: home(),
        parent: process(std::os::unix::process::parent_id()),
        app: std::env::current_exe().ok(),
    };
    match start.harness(data_dir) {
        Ok(harness) => {
            if let Some(harness) = &harness {
                eprintln!(
                    "[test-hooks] {ENV} is on: revb calls of process {} get every tool",
                    harness.pid
                );
            }
            harness
        }
        Err(why) => {
            eprintln!("[test-hooks] {ENV} is off: {why}");
            None
        }
    }
}

/// What this process was started with.
struct Start {
    asked: Option<String>,
    named: Option<PathBuf>,
    /// The user's home as the system knows it. `HOME` does not count: a harness gives
    /// the app a home of its own.
    home: Option<PathBuf>,
    parent: Option<Process>,
    app: Option<PathBuf>,
}

impl Start {
    /// `None` when nobody asked, the reason when the answer is no.
    fn harness(self, data_dir: &Path) -> Result<Option<Harness>, &'static str> {
        let Some(asked) = self.asked else {
            return Ok(None);
        };
        let parent = self
            .parent
            .filter(|parent| parent.pid > 1 && asked == parent.pid.to_string())
            .ok_or("it does not name the process that started the app")?;
        let named = self.named.ok_or("no data folder was named for the run")?;
        let data_dir = data_dir
            .canonicalize()
            .map_err(|_| "the data folder cannot be read")?;
        if named.canonicalize().ok().as_ref() != Some(&data_dir) {
            return Err("the data folder is not the one named for the run");
        }
        let home = self.home.ok_or("the home of the user is not known")?;
        // The default data folder and everything beside it.
        if lies_in(&data_dir, &home.join("Library").join("Application Support")) {
            return Err("the data folder is one of the user's own");
        }
        let revb = self
            .app
            .and_then(|app| app.with_file_name("revb").canonicalize().ok())
            .ok_or("there is no revb beside the app")?;
        Ok(Some(Harness {
            pid: parent.pid,
            started: parent.started,
            revb,
        }))
    }
}

/// Whether `folder` is `root` or lies inside it. Compared by device and inode: one
/// folder has several paths on macOS (letter case, `/System/Volumes/Data`).
fn lies_in(folder: &Path, root: &Path) -> bool {
    let id = |path: &Path| path.metadata().ok().map(|meta| (meta.dev(), meta.ino()));
    let Some(root) = id(root) else {
        return false;
    };
    folder.ancestors().any(|path| id(path) == Some(root))
}

/// The home folder in the user database, whatever `HOME` says.
fn home() -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found = std::ptr::null_mut();
    let mut buffer = [0 as libc::c_char; 4096];
    // SAFETY: every pointer outlives the call, and `buffer` is as long as it says.
    let status = unsafe {
        libc::getpwuid_r(
            libc::getuid(),
            &raw mut entry,
            buffer.as_mut_ptr(),
            buffer.len(),
            &raw mut found,
        )
    };
    if status != 0 || found.is_null() || entry.pw_dir.is_null() {
        return None;
    }
    // SAFETY: `pw_dir` is a C string inside `buffer`, which is still alive.
    let dir = unsafe { std::ffi::CStr::from_ptr(entry.pw_dir) };
    let dir = Path::new(std::ffi::OsStr::from_bytes(dir.to_bytes()));
    dir.is_absolute().then(|| dir.to_path_buf())
}

/// The file a process runs.
#[cfg(target_os = "macos")]
fn program(pid: u32) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let mut buffer = [0_u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: proc_pidpath writes at most `buffer.len()` bytes into `buffer`.
    let written = unsafe {
        libc::proc_pidpath(
            pid as libc::c_int,
            buffer.as_mut_ptr().cast(),
            buffer.len() as u32,
        )
    };
    let path = buffer.get(..usize::try_from(written).ok()?)?;
    let path = Path::new(std::ffi::OsStr::from_bytes(path));
    path.canonicalize().ok()
}

#[cfg(not(target_os = "macos"))]
fn program(_: u32) -> Option<PathBuf> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder with the home of a user, a data folder for a run and an app with its revb.
    struct Place(PathBuf);

    impl Place {
        fn new(name: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("rever-harness-{name}-{}", std::process::id()));
            for folder in [
                "home/Library/Application Support/rever-browser",
                "run",
                "app",
            ] {
                std::fs::create_dir_all(root.join(folder)).unwrap();
            }
            std::fs::write(root.join("app/revb"), "").unwrap();
            Self(root)
        }

        fn default_folder(&self) -> PathBuf {
            self.0
                .join("home/Library/Application Support/rever-browser")
        }

        /// A start that asks for the hook the way the bench does, with `folder` named.
        fn start(&self, folder: &Path) -> Start {
            Start {
                asked: Some("4242".to_owned()),
                named: Some(folder.to_path_buf()),
                home: Some(self.0.join("home")),
                parent: Some(Process {
                    pid: 4242,
                    parent: 1,
                    name: "scan-bench".to_owned(),
                    started: 7,
                }),
                app: Some(self.0.join("app/rever")),
            }
        }
    }

    impl Drop for Place {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_named_run_trusts_the_process_that_started_the_app() {
        let place = Place::new("on");
        let run = place.0.join("run");
        let harness = place.start(&run).harness(&run).unwrap().unwrap();
        assert_eq!((harness.pid, harness.started), (4242, 7));
        assert_eq!(
            harness.revb,
            place.0.join("app/revb").canonicalize().unwrap()
        );
    }

    #[test]
    fn without_the_variable_nothing_is_on_and_nothing_is_said() {
        let place = Place::new("unset");
        let run = place.0.join("run");
        let start = Start {
            asked: None,
            ..place.start(&run)
        };
        assert!(start.harness(&run).unwrap().is_none());
    }

    #[test]
    fn a_variable_that_names_another_process_turns_nothing_on() {
        let place = Place::new("other");
        let run = place.0.join("run");
        for asked in ["1", "4243", "", "yes"] {
            let start = Start {
                asked: Some(asked.to_owned()),
                ..place.start(&run)
            };
            assert!(start.harness(&run).is_err(), "{asked:?}");
        }
    }

    #[test]
    fn the_folders_of_the_user_are_refused_under_any_path() {
        let place = Place::new("default");
        let default = place.default_folder();
        let profile = default.join("profiles/p1");
        std::fs::create_dir_all(&profile).unwrap();
        let link = place.0.join("link");
        std::os::unix::fs::symlink(&default, &link).unwrap();
        for folder in [&default, &profile, &link] {
            assert_eq!(
                place.start(folder).harness(folder).unwrap_err(),
                "the data folder is one of the user's own",
                "{}",
                folder.display()
            );
        }
    }

    #[test]
    fn the_folder_in_use_has_to_be_the_one_that_was_named() {
        let place = Place::new("named");
        let run = place.0.join("run");
        let unnamed = Start {
            named: None,
            ..place.start(&run)
        };
        assert!(unnamed.harness(&run).is_err());
        assert!(place.start(&place.0.join("app")).harness(&run).is_err());
    }

    #[test]
    fn a_later_process_with_the_pid_of_the_harness_is_not_the_harness() {
        // This test process plays the harness, a `sleep` it starts plays revb.
        let me = process(std::process::id()).unwrap();
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let harness = Harness {
            pid: me.pid,
            started: me.started,
            revb: PathBuf::from("/bin/sleep"),
        };
        let later = Harness {
            started: me.started + 1,
            ..harness.clone()
        };
        let other_program = Harness {
            revb: PathBuf::from("/bin/cat"),
            ..harness.clone()
        };
        let answers = [&harness, &later, &other_program].map(|h| h.trusts(child.id()));
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(answers, [true, false, false]);
    }

    #[test]
    fn the_home_comes_from_the_user_database() {
        assert!(home().is_some_and(|home| home.is_dir()));
    }
}
