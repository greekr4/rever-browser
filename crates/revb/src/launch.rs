//! Finds the app's control endpoint and, when nothing answers, starts the app so
//! an agent can call revb cold.

use rever_control::client::ControlClient;
use rever_core::paths::LAUNCH_LOCK;
use serde::Deserialize;
use serde_json::json;
#[cfg(not(windows))]
use std::ffi::OsString;
use std::fs::{self, File, TryLockError};
#[cfg(unix)]
use std::io;
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(not(windows))]
pub const DEFAULT_APP: &str = "/Applications/Rever Browser.app";
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const ENDPOINT_FILE: &str = "control-endpoint.json";
const POLL: Duration = Duration::from_millis(250);

#[derive(Deserialize)]
pub struct Endpoint {
    pub socket: String,
    pub version: String,
    pub pid: i32,
    pub token: String,
}

/// Starts the app. Tests swap in a fake so nothing is ever launched.
pub trait Launcher {
    fn launch(&self, app: &Path, data_dir: &Path) -> Result<(), String>;
}

/// `open -g -a <app>` in the background with the caller's data folder. No URL is
/// ever passed.
#[cfg(not(windows))]
pub struct Open {
    /// Adds `-n`, only for a non-default data folder: an app already running on
    /// another folder would otherwise just be brought forward. Without it Launch
    /// Services starts the bundle once, so an app still starting is not doubled.
    pub new_instance: bool,
}

#[cfg(not(windows))]
fn open_args(app: &Path, data_dir: &Path, new_instance: bool) -> Vec<OsString> {
    let mut args: Vec<OsString> = Vec::new();
    if new_instance {
        args.push("-n".into());
    }
    args.push("-g".into());
    args.push("--env".into());
    args.push(format!("REVER_USER_DATA_DIR={}", data_dir.display()).into());
    args.push("-a".into());
    args.push(app.into());
    args
}

#[cfg(not(windows))]
impl Launcher for Open {
    fn launch(&self, app: &Path, data_dir: &Path) -> Result<(), String> {
        if !cfg!(target_os = "macos") {
            return Err("revb starts the app on macOS only".to_owned());
        }
        let status = Command::new("/usr/bin/open")
            .args(open_args(app, data_dir, self.new_instance))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| format!("cannot run open: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("open could not start {} ({status})", app.display()))
        }
    }
}

/// The app to start: `REVER_APP`, else the `rever.exe` beside this program.
#[cfg(windows)]
pub fn app_bundle(exe: Option<&Path>, override_app: Option<&str>) -> PathBuf {
    match override_app.filter(|app| !app.is_empty()) {
        Some(app) => PathBuf::from(app),
        None => exe.unwrap_or(Path::new("")).with_file_name("rever.exe"),
    }
}

/// The app to start: `REVER_APP`, else the `.app` holding this binary, else the
/// default install.
#[cfg(not(windows))]
pub fn app_bundle(exe: Option<&Path>, override_app: Option<&str>) -> PathBuf {
    if let Some(app) = override_app.filter(|app| !app.is_empty()) {
        return PathBuf::from(app);
    }
    exe.and_then(|exe| {
        exe.ancestors()
            .find(|dir| dir.extension().is_some_and(|ext| ext == "app"))
    })
    .map_or_else(|| PathBuf::from(DEFAULT_APP), Path::to_path_buf)
}

/// `--no-launch` or `REVER_NO_LAUNCH` set to anything but empty or `0`.
pub fn launch_allowed(no_launch_flag: bool, env: Option<&str>) -> bool {
    !no_launch_flag && !env.is_some_and(|value| !value.is_empty() && value != "0")
}

/// `REVER_LAUNCH_TIMEOUT` in seconds, else 30, at most 600.
pub fn timeout(env: Option<&str>) -> Duration {
    env.and_then(|secs| secs.trim().parse::<u64>().ok())
        .map_or(DEFAULT_TIMEOUT, |secs| Duration::from_secs(secs.min(600)))
}

/// The endpoint the app published in `dir`, if its process is alive.
pub fn read_endpoint(dir: &Path) -> Result<Endpoint, String> {
    let file = dir.join(ENDPOINT_FILE);
    let bytes = fs::read(&file).map_err(|e| {
        format!(
            "cannot read {} ({e}). Start the app, then retry.",
            file.display()
        )
    })?;
    let ep: Endpoint =
        serde_json::from_slice(&bytes).map_err(|_| "invalid control endpoint. Restart the app.")?;
    if ep.socket.is_empty() || ep.token.is_empty() || ep.pid <= 0 {
        return Err("invalid control endpoint. Restart the app.".into());
    }
    if is_gone(ep.pid) {
        return Err("Rever Browser is not running. Start the app, then retry.".into());
    }
    Ok(ep)
}

#[cfg(unix)]
fn is_gone(pid: i32) -> bool {
    // Signal zero checks for a stale endpoint without sending a signal.
    // SAFETY: kill with signal 0 only probes the pid and touches no memory.
    let failed = unsafe { libc::kill(pid, 0) } == -1;
    failed && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

#[cfg(windows)]
fn is_gone(pid: i32) -> bool {
    rever_control::agent::process(pid as u32).is_none()
}

/// A live endpoint whose socket accepts a connection.
pub fn live(dir: &Path) -> Result<Endpoint, String> {
    let ep = read_endpoint(dir)?;
    ControlClient::connect(&ep.socket, &ep.token)
        .map(|_| ep)
        .map_err(|_| "the control socket does not answer. Start the app, then retry.".into())
}

/// Live and showing at least one tab, so the first command has a page to act on.
fn ready(dir: &Path) -> Option<Endpoint> {
    let ep = live(dir).ok()?;
    let mut client = ControlClient::connect(&ep.socket, &ep.token).ok()?;
    let (text, failed) = client
        .call_tool("browser_tabs", &json!({"action": "list"}))
        .ok()?;
    (!failed && !text.trim().is_empty() && text.trim() != "no attached tabs").then_some(ep)
}

/// Exclusive launch lock next to the endpoint file. The kernel drops it when the
/// holder exits, so a crashed revb leaves no stale lock.
fn try_lock(dir: &Path) -> Result<Option<File>, String> {
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(LAUNCH_LOCK))
        .map_err(|e| format!("cannot open the launch lock in {}: {e}", dir.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(error)) => Err(format!("cannot take the launch lock: {error}")),
    }
}

/// A live endpoint for `dir`, starting `app` first when none answers. Only the
/// caller holding the lock launches; the others wait for the app it started.
pub fn ensure(
    dir: &Path,
    app: &Path,
    launcher: &dyn Launcher,
    wait: Duration,
) -> Result<Endpoint, String> {
    // A zero wait could never see the app ready, so it does not start one.
    let found = live(dir);
    if found.is_ok() || wait.is_zero() {
        return found;
    }
    // As Rever makes it, so that it is the user's alone from the first start on.
    #[cfg(windows)]
    let made = rever_core::windows_rights::make_private(dir);
    #[cfg(not(windows))]
    let made = fs::create_dir_all(dir);
    made.map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let deadline = Instant::now() + wait;
    let mut lock = None;
    loop {
        if lock.is_none() {
            lock = try_lock(dir)?;
            if lock.is_some() && ready(dir).is_none() {
                // A bundle is a folder, and on Windows the program is a file.
                let found = if cfg!(windows) {
                    app.is_file()
                } else {
                    app.is_dir()
                };
                if !found {
                    return Err(format!(
                        "Rever Browser not found at {}. Install it or set REVER_APP to the app, then retry.",
                        app.display()
                    ));
                }
                launcher.launch(app, dir)?;
            }
        }
        if let Some(ep) = ready(dir) {
            return Ok(ep);
        }
        if Instant::now() >= deadline {
            let (app, waited) = (app.display(), wait.as_secs());
            let by_hand = if cfg!(windows) {
                String::new()
            } else {
                format!(" with open -a \"{app}\"")
            };
            return Err(format!(
                "Rever Browser at {app} was not ready after {waited}s. Start it by hand{by_hand}, wait for the first tab, then retry."
            ));
        }
        thread::sleep(POLL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rever_control::socket::{self, ControlServer, Reply};
    use std::cell::Cell;
    use std::sync::Arc;
    use tempfile::TempDir;

    const SECRET: &str = "launch-test-secret";

    fn dir() -> TempDir {
        // Short, for the path of a Unix socket.
        #[cfg(unix)]
        return tempfile::tempdir_in("/tmp").unwrap();
        #[cfg(windows)]
        return tempfile::tempdir().unwrap();
    }

    fn write_endpoint(dir: &Path, socket: &Path, pid: i32) {
        let ep = json!({"socket": socket, "token": SECRET, "version": "0", "pid": pid});
        fs::write(dir.join(ENDPOINT_FILE), ep.to_string()).unwrap();
    }

    fn serve(dir: &Path, tabs: &'static str) -> ControlServer {
        socket::serve(
            &dir.join("c.sock"),
            SECRET,
            None,
            Arc::new(move |_, _, _: &socket::Client| {
                Reply::result(json!({"content":[{"type":"text","text":tabs}]}))
            }),
        )
        .unwrap()
    }

    /// Counts launches; optionally plays the app by publishing a live endpoint.
    #[derive(Default)]
    struct Fake {
        calls: Cell<u32>,
        start: bool,
        server: Cell<Option<ControlServer>>,
    }

    impl Launcher for Fake {
        fn launch(&self, _app: &Path, data_dir: &Path) -> Result<(), String> {
            self.calls.set(self.calls.get() + 1);
            if self.start {
                let server = serve(data_dir, "0 * Home about:blank");
                write_endpoint(data_dir, server.path(), std::process::id() as i32);
                self.server.set(Some(server));
            }
            Ok(())
        }
    }

    fn app_dir(dir: &Path) -> PathBuf {
        let app = dir.join("Rever Browser.app");
        if cfg!(windows) {
            fs::write(&app, "").unwrap();
        } else {
            fs::create_dir_all(&app).unwrap();
        }
        app
    }

    #[cfg(windows)]
    #[test]
    fn the_folder_made_for_the_first_start_is_for_the_user_alone() {
        use rever_core::windows_rights::is_for_user_alone;
        // What is made in here can be read by every user of the computer.
        let public = tempfile::tempdir_in(std::env::var_os("PUBLIC").unwrap()).unwrap();
        let data = public.path().join("rever");
        let fake = Fake {
            start: true,
            ..Fake::default()
        };
        ensure(
            &data,
            &app_dir(public.path()),
            &fake,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(!is_for_user_alone(public.path()).unwrap());
        assert!(is_for_user_alone(&data).unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn the_app_is_the_program_beside_revb() {
        let exe = Path::new(r"C:\Rever\revb.exe");
        assert_eq!(
            app_bundle(Some(exe), None),
            Path::new(r"C:\Rever\rever.exe")
        );
        assert_eq!(
            app_bundle(Some(exe), Some("")),
            Path::new(r"C:\Rever\rever.exe")
        );
        let other = r"D:\other\rever.exe";
        assert_eq!(app_bundle(Some(exe), Some(other)), Path::new(other));
    }

    #[cfg(not(windows))]
    #[test]
    fn bundle_is_the_app_holding_the_binary() {
        let exe = Path::new("/Apps/Rever Browser.app/Contents/MacOS/revb");
        assert_eq!(
            app_bundle(Some(exe), None),
            PathBuf::from("/Apps/Rever Browser.app")
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn bundle_falls_back_to_the_default_install_outside_a_bundle() {
        let exe = Path::new("/repo/target/debug/revb");
        assert_eq!(app_bundle(Some(exe), None), PathBuf::from(DEFAULT_APP));
        assert_eq!(app_bundle(None, Some("")), PathBuf::from(DEFAULT_APP));
    }

    #[cfg(not(windows))]
    #[test]
    fn rever_app_overrides_the_bundle() {
        let exe = Path::new("/Apps/Rever Browser.app/Contents/MacOS/revb");
        assert_eq!(
            app_bundle(Some(exe), Some("/tmp/Other.app")),
            PathBuf::from("/tmp/Other.app")
        );
    }

    #[test]
    fn opt_out_by_flag_or_env() {
        assert!(launch_allowed(false, None));
        assert!(launch_allowed(false, Some("0")));
        assert!(launch_allowed(false, Some("")));
        assert!(!launch_allowed(true, None));
        assert!(!launch_allowed(false, Some("1")));
    }

    #[test]
    fn timeout_reads_seconds_or_defaults() {
        assert_eq!(timeout(None), DEFAULT_TIMEOUT);
        assert_eq!(timeout(Some("x")), DEFAULT_TIMEOUT);
        assert_eq!(timeout(Some("5")), Duration::from_secs(5));
        assert_eq!(
            timeout(Some("18446744073709551615")),
            Duration::from_secs(600)
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn open_adds_a_new_instance_only_when_asked() {
        let (app, data) = (Path::new("/A.app"), Path::new("/d"));
        let plain = ["-g", "--env", "REVER_USER_DATA_DIR=/d", "-a", "/A.app"];
        assert_eq!(open_args(app, data, false), plain.map(OsString::from));
        let first = open_args(app, data, true);
        assert_eq!(
            (first[0].to_str(), &first[1..]),
            (Some("-n"), &plain.map(OsString::from)[..])
        );
    }

    #[test]
    fn zero_timeout_never_launches() {
        let dir = dir();
        let fake = Fake::default();
        let error = ensure(dir.path(), &app_dir(dir.path()), &fake, Duration::ZERO)
            .err()
            .unwrap();
        assert_eq!(fake.calls.get(), 0);
        assert!(error.contains("cannot read"));
    }

    #[test]
    fn missing_endpoint_is_not_live() {
        let dir = dir();
        assert!(live(dir.path()).err().unwrap().contains("cannot read"));
    }

    #[test]
    fn dead_pid_is_not_live() {
        let dir = dir();
        write_endpoint(dir.path(), &dir.path().join("c.sock"), i32::MAX);
        assert!(live(dir.path()).err().unwrap().contains("not running"));
    }

    #[test]
    fn live_pid_without_a_socket_is_not_live() {
        let dir = dir();
        let socket = dir.path().join("c.sock");
        write_endpoint(dir.path(), &socket, std::process::id() as i32);
        assert!(live(dir.path()).err().unwrap().contains("does not answer"));
    }

    #[test]
    fn live_pid_with_an_answering_socket_is_live() {
        let dir = dir();
        let server = serve(dir.path(), "0 * Home about:blank");
        write_endpoint(dir.path(), server.path(), std::process::id() as i32);
        assert!(live(dir.path()).is_ok());
    }

    #[test]
    fn live_app_is_used_without_launching() {
        let dir = dir();
        let server = serve(dir.path(), "no attached tabs");
        write_endpoint(dir.path(), server.path(), std::process::id() as i32);
        let fake = Fake::default();
        ensure(dir.path(), Path::new("/missing.app"), &fake, Duration::ZERO).unwrap();
        assert_eq!(fake.calls.get(), 0);
    }

    #[test]
    fn cold_start_launches_once_and_waits_for_a_tab() {
        let dir = dir();
        let data = dir.path().join("data");
        let fake = Fake {
            start: true,
            ..Fake::default()
        };
        let ep = ensure(&data, &app_dir(dir.path()), &fake, Duration::from_secs(5)).unwrap();
        assert_eq!((fake.calls.get(), ep.token.as_str()), (1, SECRET));
    }

    #[test]
    fn second_caller_waits_instead_of_launching() {
        let dir = dir();
        let held = try_lock(dir.path()).unwrap();
        assert!(held.is_some());
        let fake = Fake::default();
        let error = ensure(
            dir.path(),
            &app_dir(dir.path()),
            &fake,
            Duration::from_millis(1),
        )
        .err()
        .unwrap();
        assert_eq!(fake.calls.get(), 0);
        assert!(error.contains("was not ready after 0s"));
    }

    #[test]
    fn app_without_a_tab_times_out_with_the_app_path() {
        let dir = dir();
        let fake = Fake::default();
        let app = app_dir(dir.path());
        let error = ensure(dir.path(), &app, &fake, Duration::from_millis(1))
            .err()
            .unwrap();
        assert_eq!(fake.calls.get(), 1);
        let app = app.display();
        if cfg!(windows) {
            assert!(
                error.contains(&format!("at {app} was not ready")),
                "{error}"
            );
        } else {
            assert!(error.contains(&format!("open -a \"{app}\"")));
        }
    }

    #[test]
    fn missing_bundle_fails_without_launching() {
        let dir = dir();
        let fake = Fake::default();
        let error = ensure(
            dir.path(),
            &dir.path().join("Gone.app"),
            &fake,
            DEFAULT_TIMEOUT,
        )
        .err()
        .unwrap();
        assert_eq!(fake.calls.get(), 0);
        assert!(error.contains("Gone.app") && error.contains("REVER_APP"));
    }
}
