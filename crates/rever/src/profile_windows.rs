//! Profiles and proxy windows.
//!
//! The engine keeps one cookie jar and reads one proxy per process, so neither can
//! differ between the tabs of a window. A profile is therefore a window of its own: a
//! second process of this app with its own data folder, and a proxy is given to such a
//! window when it starts. Everything in it (cookies, storage, cache) is apart from the
//! other windows, which a per-tab partition in this engine could not promise.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::SystemTime;

use rever_core::kept_file;
use rever_core::kept_list::KeptList;
use rever_tools_api::tool::Cookie;
use rever_ui_setup::host::{BrowserProfile, ProfileKind};
use rever_ui_setup::profiles::DEFAULT_PROFILE_ID;
use rever_ui_state::tabs::{NEW_TAB_URL, ProxyConfig, ProxyScheme};
use url::Url;

/// The proxy of this window's process, as the engine takes it; empty for none.
pub(crate) const PROXY_ENV: &str = "REVER_PROXY";
/// The name a profile window shows.
pub(crate) const LABEL_ENV: &str = "REVER_WINDOW_LABEL";
const EPHEMERAL_ENV: &str = "REVER_EPHEMERAL";
const DATA_DIR_ENV: &str = "REVER_USER_DATA_DIR";

/// Written by the launcher: its process, which owns a window's data folder, and when that
/// started.
const OWNER_FILE: &str = "owner.pid";
/// Held by the app as long as it runs on a data folder.
pub(crate) const INSTANCE_LOCK: &str = "rever-instance.lock";
/// Written by a window that wants to start again with another proxy.
const NEXT_PROXY_FILE: &str = "next-proxy";
const EPHEMERAL_PREFIX: &str = "ephemeral-";
const PROFILES_FILE: &str = "profiles.json";

/// Runs a window and stays until it is closed for good: `sh -c LAUNCHER sh <app> [url]`.
/// A window that left a `next-proxy` file starts again with that proxy and its own
/// tabs; the wait for the old process to end is what keeps two from sharing a folder.
/// A folder marked ephemeral is deleted once its window is gone.
const LAUNCHER: &str = r#"
dir=$REVER_USER_DATA_DIR
mkdir -p "$dir" && echo "$$ $(LC_ALL=C TZ=UTC0 ps -o lstart= -p $$)" > "$dir/owner.pid"
while :; do
  "$@"
  [ -f "$dir/next-proxy" ] || break
  REVER_PROXY=$(cat "$dir/next-proxy")
  export REVER_PROXY
  rm -f "$dir/next-proxy"
  set -- "$1"
done
rm -f "$dir/owner.pid"
if [ -n "$REVER_EPHEMERAL" ]; then rm -rf "$dir"; fi
"#;

/// The proxy as the engine takes it. Only a plain HTTP proxy: the engine opens a
/// CONNECT tunnel and can speak neither TLS nor SOCKS to the proxy itself.
pub(crate) fn proxy_uri(proxy: &ProxyConfig) -> Result<String, String> {
    if proxy.scheme != ProxyScheme::Http {
        return Err("only HTTP proxies work in this engine".to_owned());
    }
    let mut url = Url::parse(&format!("http://{}:{}", proxy.host.trim(), proxy.port))
        .map_err(|error| format!("not a proxy address: {error}"))?;
    let user = proxy.username.as_deref().unwrap_or_default();
    if !user.is_empty() {
        let password = proxy.password.as_deref().filter(|word| !word.is_empty());
        if url.set_username(user).is_err() || url.set_password(password).is_err() {
            return Err("the proxy address cannot carry a user name".to_owned());
        }
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

/// The reverse of [`proxy_uri`], for the window that was started with one.
pub(crate) fn proxy_from_uri(uri: &str) -> Option<ProxyConfig> {
    let url = Url::parse(uri).ok()?;
    let decode = |text: &str| {
        percent_encoding::percent_decode_str(text)
            .decode_utf8_lossy()
            .into_owned()
    };
    Some(ProxyConfig {
        enabled: true,
        scheme: ProxyScheme::Http,
        host: url.host_str()?.to_owned(),
        port: url.port_or_known_default()?,
        username: Some(decode(url.username())).filter(|user| !user.is_empty()),
        password: url.password().map(decode),
    })
}

/// What this process's window is: `None` for the app's first window.
pub(crate) struct ThisWindow {
    /// The profile's name; empty for a window the proxy button opened.
    pub label: String,
    pub proxy: Option<ProxyConfig>,
}

pub(crate) fn this_window() -> Option<ThisWindow> {
    // The launcher always sets it, to "1" or to nothing.
    std::env::var(EPHEMERAL_ENV).ok()?;
    let proxy = std::env::var(PROXY_ENV)
        .ok()
        .and_then(|uri| proxy_from_uri(&uri));
    Some(ThisWindow {
        label: std::env::var(LABEL_ENV).unwrap_or_default(),
        proxy,
    })
}

/// The proxy the engine starts with, from the window's environment.
pub(crate) fn engine_proxy() -> Option<String> {
    std::env::var(PROXY_ENV).ok().filter(|uri| !uri.is_empty())
}

/// When the process `pid` started, in the words of the launcher.
fn started(pid: &str) -> Option<String> {
    let ps = Command::new("ps")
        .args(["-o", "lstart=", "-p", pid])
        .envs([("LC_ALL", "C"), ("TZ", "UTC0")])
        .output()
        .ok()?;
    let at = String::from_utf8_lossy(&ps.stdout).trim().to_owned();
    (!at.is_empty()).then_some(at)
}

/// Whether this process was started on the folder of a window whose launcher is still there,
/// and not by it. That one starts the next app on the folder, or deletes it.
pub(crate) fn is_anothers(folder: &Path) -> bool {
    this_window().is_none() && has_launcher(folder)
}

/// Whether the launcher that opened this folder's window still waits for it. A process that
/// got the launcher's number after a restart of the computer started at another time.
fn has_launcher(folder: &Path) -> bool {
    let owner = std::fs::read_to_string(folder.join(OWNER_FILE)).unwrap_or_default();
    let owner = owner.trim().split_once(' ');
    owner.is_some_and(|(pid, at)| started(pid).as_deref() == Some(at.trim()))
}

/// Whether an app runs on this data folder.
fn is_locked(folder: &Path) -> bool {
    std::fs::File::open(folder.join(INSTANCE_LOCK)).is_ok_and(|lock| {
        matches!(
            lock.try_lock_shared(),
            Err(std::fs::TryLockError::WouldBlock)
        )
    })
}

/// Whether a window is running on this data folder. Its launcher is there also while the app
/// starts, and the app also when somebody ended the launcher.
pub(crate) fn is_open(folder: &Path) -> bool {
    has_launcher(folder) || is_locked(folder)
}

/// A window to open: a process of this app on its own data folder.
pub(crate) struct WindowSpec {
    pub folder: PathBuf,
    pub url: String,
    /// As [`proxy_uri`] gives it.
    pub proxy: Option<String>,
    /// The folder is deleted when the window is closed.
    pub ephemeral: bool,
    pub label: String,
}

fn launch(app: &Path, spec: &WindowSpec) -> Command {
    let mut command = Command::new("/bin/sh");
    command.arg("-c").arg(LAUNCHER).arg("sh").arg(app);
    // A window that is given no address opens what it left open. A blank tab is none: it
    // would be one more beside those tabs.
    if spec.url != NEW_TAB_URL {
        command.arg(&spec.url);
    }
    command
        .env(DATA_DIR_ENV, &spec.folder)
        .env(PROXY_ENV, spec.proxy.as_deref().unwrap_or_default())
        .env(EPHEMERAL_ENV, if spec.ephemeral { "1" } else { "" })
        .env(LABEL_ENV, &spec.label)
        .stdin(Stdio::null());
    command
}

/// Open the window. Two windows on one folder would overwrite each other's cookies
/// and storage, so a profile whose window is open is not opened again.
pub(crate) fn open_window(app: &Path, spec: &WindowSpec) -> Result<(), String> {
    if !cfg!(unix) {
        return Err("profile windows are not available on this system yet".to_owned());
    }
    if is_open(&spec.folder) {
        return Err(format!("the window of {} is already open", spec.label));
    }
    let mut child = launch(app, spec)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("could not open the window: {error}"))?;
    // Reaped when the window closes, so no dead process is left behind.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

/// Ask the launcher to start this window again with another proxy (`None`: without
/// one). The caller quits the app; its tabs come back from its own storage.
pub(crate) fn restart_with_proxy(folder: &Path, proxy: Option<&str>) -> Result<(), String> {
    if !has_launcher(folder) {
        return Err("this window cannot change its proxy: open a proxy window".to_owned());
    }
    let file = folder.join(NEXT_PROXY_FILE);
    std::fs::write(&file, proxy.unwrap_or_default())
        .map_err(|error| format!("the proxy was not saved: {error}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // It can hold the proxy's password until the launcher reads it.
        let _ = std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// A folder for a window that leaves nothing behind.
pub(crate) fn ephemeral_folder(profiles_dir: &Path, stamp: u64) -> PathBuf {
    profiles_dir.join(format!("{EPHEMERAL_PREFIX}{stamp}"))
}

/// Delete the folders of ephemeral windows that ended without their launcher (a crash,
/// a power cut): what an incognito window held must not stay on the disk.
pub(crate) fn sweep_ephemeral(profiles_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(profiles_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let ephemeral = entry
            .file_name()
            .to_string_lossy()
            .starts_with(EPHEMERAL_PREFIX);
        if ephemeral && !is_open(&entry.path()) {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// Cookies brought from another browser for a profile whose window is not open yet:
/// each process has its own jar, so the window takes them in when it starts. Servo writes
/// the jar only when it ends, so the file stays until then ([`jar_is_written`]): a window
/// that crashed takes them in again.
const HANDOFF_FILE: &str = "import-cookies.json";

pub(crate) fn leave_cookies(folder: &Path, cookies: &[Cookie]) -> Result<(), String> {
    let rows: Vec<serde_json::Value> = cookies
        .iter()
        .map(|cookie| {
            serde_json::json!({
                "name": cookie.name, "value": cookie.value, "domain": cookie.domain,
                "path": cookie.path, "expires": cookie.expires,
                "httpOnly": cookie.http_only, "secure": cookie.secure,
                "sameSite": cookie.same_site,
            })
        })
        .collect();
    let bytes = serde_json::Value::from(rows).to_string();
    kept_file::save_private(&folder.join(HANDOFF_FILE), bytes.as_bytes(), false)
        .map(drop)
        .map_err(|error| format!("the cookies were not handed over: {error}"))
}

/// The cookies left for this window, if any.
pub(crate) fn left_cookies(folder: &Path) -> Vec<Cookie> {
    let rows: Vec<serde_json::Value> = kept_file::read_json(&folder.join(HANDOFF_FILE))
        .inspect_err(|error| eprintln!("rever: {HANDOFF_FILE}: {error}"))
        .ok()
        .flatten()
        .unwrap_or_default();
    let text =
        |row: &serde_json::Value, key: &str| row[key].as_str().unwrap_or_default().to_owned();
    rows.iter()
        .map(|row| Cookie {
            name: text(row, "name"),
            value: text(row, "value"),
            domain: text(row, "domain"),
            path: text(row, "path"),
            expires: row["expires"].as_f64(),
            http_only: row["httpOnly"].as_bool().unwrap_or(false),
            secure: row["secure"].as_bool().unwrap_or(false),
            same_site: row["sameSite"].as_str().map(str::to_owned),
        })
        .collect()
}

/// Servo, which was `started` for this window, ended and wrote its cookie `jar`. What was left
/// for the window by then is in it, unless the jar is an older one that could not be written
/// again. What came later was not read: it is for the next window.
pub(crate) fn jar_is_written(jar: &Path, started: SystemTime) {
    let Some(folder) = jar.parent().and_then(Path::parent) else {
        return;
    };
    let left = folder.join(HANDOFF_FILE);
    let written = |file: &Path| file.metadata().and_then(|file| file.modified()).ok();
    if written(&left).is_some_and(|at| at <= started) && written(jar) >= Some(started) {
        let _ = std::fs::remove_file(left);
    }
}

/// The named profiles: the saved ones, and the incognito ones of this run.
pub(crate) struct Profiles {
    base: PathBuf,
    saved: Vec<BrowserProfile>,
    /// The entries of the saved list that cannot be read. Their folders stay too.
    kept: KeptList,
    incognito: Vec<BrowserProfile>,
    /// The list is there and could not be read: the first save gives it another name.
    unreadable: bool,
    /// The name the unreadable list has now, until the user was told.
    untold: Option<String>,
}

impl Profiles {
    /// `base` is the data folder of the app's first window.
    pub(crate) fn load(base: &Path) -> Self {
        let saved = kept_file::read_json::<Vec<serde_json::Value>>(&base.join(PROFILES_FILE))
            .inspect_err(|error| eprintln!("rever: {PROFILES_FILE}: {error}"));
        let unreadable = saved.is_err();
        let (saved, kept) = KeptList::read(saved.ok().flatten().unwrap_or_default());
        for name in kept.unread() {
            eprintln!("rever: {PROFILES_FILE}: the profile {name} cannot be read");
        }
        Self {
            base: base.to_owned(),
            saved,
            kept,
            incognito: Vec::new(),
            unreadable,
            untold: unreadable.then(|| PROFILES_FILE.to_owned()),
        }
    }

    /// The file that holds the list that could not be read. Told once, and once more when
    /// a save gave it another name.
    pub(crate) fn take_untold(&mut self) -> Option<String> {
        self.untold.take()
    }

    pub(crate) fn profiles_dir(&self) -> PathBuf {
        self.base.join("profiles")
    }

    /// Default first, as the menu lists them.
    pub(crate) fn list(&self) -> Vec<BrowserProfile> {
        let default = BrowserProfile {
            id: DEFAULT_PROFILE_ID.to_owned(),
            name: "Default".to_owned(),
            kind: ProfileKind::Persistent,
            partition: String::new(),
            source: None,
        };
        std::iter::once(default)
            .chain(self.saved.iter().cloned())
            .chain(self.incognito.iter().cloned())
            .collect()
    }

    fn save(&mut self) -> Result<(), String> {
        let file = self.base.join(PROFILES_FILE);
        let mut write = || -> std::io::Result<()> {
            let bytes = serde_json::to_vec_pretty(&self.kept.write(&self.saved)?)?;
            if let Some(aside) = kept_file::save(&file, &bytes, self.unreadable)? {
                self.untold = Some(aside);
            }
            self.unreadable = false;
            Ok(())
        };
        write().map_err(|error| format!("the profile list was not saved: {error}"))
    }

    /// `stamp` tells this profile's id and folder from every other one's.
    pub(crate) fn create(
        &mut self,
        name: &str,
        kind: ProfileKind,
        source: Option<String>,
        stamp: u64,
    ) -> Result<BrowserProfile, String> {
        let count = self.saved.len() + self.incognito.len() + 1;
        let name = match (name.trim(), kind) {
            ("", ProfileKind::Persistent) => format!("Profile {count}"),
            ("", ProfileKind::Incognito) => "Incognito".to_owned(),
            (name, _) => name.to_owned(),
        };
        let profile = BrowserProfile {
            id: format!("p{stamp}"),
            name,
            kind,
            partition: format!("p{stamp}"),
            source,
        };
        match kind {
            ProfileKind::Persistent => {
                self.saved.push(profile.clone());
                if let Err(error) = self.save() {
                    self.saved.pop();
                    return Err(error);
                }
            }
            ProfileKind::Incognito => self.incognito.push(profile.clone()),
        }
        Ok(profile)
    }

    /// Where a saved profile keeps its data; an incognito one has no folder of its own.
    pub(crate) fn folder(&self, profile: &BrowserProfile) -> Option<PathBuf> {
        (profile.kind == ProfileKind::Persistent && profile.id != DEFAULT_PROFILE_ID)
            .then(|| self.profiles_dir().join(&profile.partition))
    }

    pub(crate) fn find(&self, id: &str) -> Option<BrowserProfile> {
        self.list().into_iter().find(|profile| profile.id == id)
    }

    /// Forget the profile and delete what it stored.
    pub(crate) fn remove(&mut self, id: &str) -> Result<(), String> {
        if let Some(at) = self.incognito.iter().position(|profile| profile.id == id) {
            self.incognito.remove(at);
            return Ok(());
        }
        let at = self
            .saved
            .iter()
            .position(|profile| profile.id == id)
            .ok_or("no such profile")?;
        let folder = self.profiles_dir().join(&self.saved[at].partition);
        if is_open(&folder) {
            return Err("close the profile's window first".to_owned());
        }
        let removed = self.saved.remove(at);
        if let Err(error) = self.save() {
            self.saved.insert(at, removed);
            return Err(error);
        }
        let _ = std::fs::remove_dir_all(folder);
        Ok(())
    }
}

/// The launcher's mark for a process of this number that started at `at`.
#[cfg(test)]
fn mark(folder: &Path, pid: u32, at: &str) {
    std::fs::write(folder.join(OWNER_FILE), format!("{pid} {at}\n")).unwrap();
}

/// The mark of a launcher that is there: this process stands in for it.
#[cfg(test)]
pub(crate) fn mark_open(folder: &Path) {
    let pid = std::process::id();
    mark(folder, pid, &started(&pid.to_string()).unwrap());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy(scheme: ProxyScheme, user: Option<&str>, password: Option<&str>) -> ProxyConfig {
        ProxyConfig {
            enabled: true,
            scheme,
            host: "10.0.0.5".to_owned(),
            port: 8080,
            username: user.map(str::to_owned),
            password: password.map(str::to_owned),
        }
    }

    /// A folder of this test's own, under the build's temp directory.
    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rever-windows-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The mark of a launcher that has ended.
    fn mark_ended(folder: &Path) {
        let mut child = Command::new("sleep").arg("60").spawn().unwrap();
        let at = started(&child.id().to_string()).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        mark(folder, child.id(), &at);
    }

    #[test]
    fn converts_http_proxy_to_address_engine_accepts() {
        assert_eq!(
            proxy_uri(&proxy(ProxyScheme::Http, None, None)).unwrap(),
            "http://10.0.0.5:8080"
        );
    }

    #[test]
    fn puts_username_and_password_safely_in_address_and_reads_them_back() {
        let with_auth = proxy(ProxyScheme::Http, Some("me@corp"), Some("p:w/d"));
        let uri = proxy_uri(&with_auth).unwrap();
        assert_eq!(uri, "http://me%40corp:p%3Aw%2Fd@10.0.0.5:8080");
        assert_eq!(proxy_from_uri(&uri), Some(with_auth));
    }

    #[test]
    fn rejects_non_http_proxy_and_non_address_host() {
        assert!(proxy_uri(&proxy(ProxyScheme::Socks5, None, None)).is_err());
        assert!(proxy_uri(&proxy(ProxyScheme::Https, None, None)).is_err());
        let mut bad = proxy(ProxyScheme::Http, None, None);
        bad.host = "not a host".to_owned();
        assert!(proxy_uri(&bad).is_err());
    }

    #[test]
    fn persistent_profile_is_saved_and_reloaded_but_incognito_is_not() {
        let base = scratch("profiles");
        let mut profiles = Profiles::load(&base);
        let work = profiles
            .create("Work", ProfileKind::Persistent, None, 1)
            .unwrap();
        profiles
            .create("", ProfileKind::Incognito, None, 2)
            .unwrap();
        let names = |profiles: &Profiles| -> Vec<String> {
            profiles.list().into_iter().map(|p| p.name).collect()
        };
        assert_eq!(names(&profiles), ["Default", "Work", "Incognito"]);
        assert_eq!(
            profiles.folder(&work),
            Some(base.join("profiles").join("p1"))
        );

        assert_eq!(names(&Profiles::load(&base)), ["Default", "Work"]);
        std::fs::remove_dir_all(base).unwrap();
    }

    // The next new profile once wrote over the whole list, and the folders of the others
    // with their logins had no entry any more.
    /// One profile of a newer version once took every other one out of the menu.
    #[test]
    fn a_profile_that_cannot_be_read_stays_in_the_list_and_the_others_open() {
        let base = scratch("kept-profile");
        let work = Profiles::load(&base)
            .create("Work", ProfileKind::Persistent, None, 1)
            .unwrap();
        let file = base.join(PROFILES_FILE);
        let list = |file: &Path| -> serde_json::Value {
            serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap()
        };
        let newer = serde_json::json!({ "id": "p9", "name": "Tor", "kind": "onion" });
        let mut saved = list(&file);
        saved.as_array_mut().unwrap().insert(0, newer.clone());
        std::fs::write(&file, saved.to_string()).unwrap();

        let mut profiles = Profiles::load(&base);
        assert_eq!(profiles.take_untold(), None);
        assert!(profiles.list().contains(&work));
        profiles
            .create("Home", ProfileKind::Persistent, None, 2)
            .unwrap();
        profiles.remove(&work.id).unwrap();
        let left = list(&file);
        assert_eq!(
            (&left[0], &left[1]["name"]),
            (&newer, &serde_json::json!("Home"))
        );
        assert_eq!(left.as_array().map(Vec::len), Some(2));
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_broken_profile_list_gets_another_name_before_the_first_save() {
        const BROKEN: &str = r#"[{"id":"p1","name":"Work","kind":"persi"#;
        let base = scratch("broken-list");
        std::fs::write(base.join(PROFILES_FILE), BROKEN).unwrap();
        let mut profiles = Profiles::load(&base);
        assert_eq!(profiles.take_untold().as_deref(), Some(PROFILES_FILE));
        assert_eq!(profiles.take_untold(), None);
        // An incognito profile is not saved, so the list stays where it is.
        profiles
            .create("", ProfileKind::Incognito, None, 2)
            .unwrap();
        let list = || std::fs::read_to_string(base.join(PROFILES_FILE)).unwrap();
        assert_eq!(list(), BROKEN);

        profiles
            .create("Home", ProfileKind::Persistent, None, 3)
            .unwrap();
        let aside = profiles.take_untold().unwrap();
        assert!(aside.starts_with("profiles.json.broken-"), "{aside}");
        assert_eq!(std::fs::read_to_string(base.join(aside)).unwrap(), BROKEN);
        profiles
            .create("Shop", ProfileKind::Persistent, None, 4)
            .unwrap();
        assert_eq!(profiles.take_untold(), None);
        let names: Vec<String> = Profiles::load(&base)
            .list()
            .into_iter()
            .map(|p| p.name)
            .collect();
        assert_eq!(names, ["Default", "Home", "Shop"]);
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_profile_list_that_cannot_be_written_says_so_and_keeps_the_old_one() {
        let base = scratch("unwritable-list");
        let mut profiles = Profiles::load(&base);
        std::fs::remove_dir(&base).unwrap();
        std::fs::write(&base, "").unwrap();
        let error = profiles
            .create("Work", ProfileKind::Persistent, None, 1)
            .unwrap_err();
        assert!(
            error.starts_with("the profile list was not saved: "),
            "{error}"
        );
        assert_eq!(profiles.list().len(), 1);
        std::fs::remove_file(base).unwrap();
    }

    #[test]
    fn removing_profile_drops_list_entry_and_data_folder() {
        let base = scratch("remove");
        let mut profiles = Profiles::load(&base);
        let work = profiles
            .create("Work", ProfileKind::Persistent, None, 7)
            .unwrap();
        let folder = profiles.folder(&work).unwrap();
        std::fs::create_dir_all(&folder).unwrap();

        profiles.remove(&work.id).unwrap();

        assert!(!folder.exists());
        assert_eq!(Profiles::load(&base).list().len(), 1);
        assert!(profiles.remove(DEFAULT_PROFILE_ID).is_err());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn does_not_remove_profile_with_open_window() {
        let base = scratch("busy");
        let mut profiles = Profiles::load(&base);
        let work = profiles
            .create("Work", ProfileKind::Persistent, None, 3)
            .unwrap();
        let folder = profiles.folder(&work).unwrap();
        std::fs::create_dir_all(&folder).unwrap();
        mark_open(&folder);

        assert!(profiles.remove(&work.id).is_err());
        assert!(folder.exists());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn folder_counts_as_open_only_while_its_launcher_is_there() {
        let folder = scratch("open");
        assert!(!is_open(&folder));
        mark_open(&folder);
        assert!(is_open(&folder));
        mark_ended(&folder);
        assert!(!is_open(&folder));
        // The number of the launcher belongs to another process now: this one.
        mark(&folder, std::process::id(), "Thu Jan  1 00:00:00 1970");
        assert!(!is_open(&folder));
        // The mark of an earlier version says only the number.
        let pid = std::process::id().to_string();
        std::fs::write(folder.join(OWNER_FILE), pid).unwrap();
        assert!(!is_open(&folder));
        std::fs::remove_dir_all(folder).unwrap();
    }

    // Somebody ended the launcher, and the window is still there: a second one, or deleting
    // the profile, would take the folder away under it.
    #[test]
    fn folder_counts_as_open_while_an_app_holds_its_lock() {
        let base = scratch("locked");
        let mut profiles = Profiles::load(&base);
        let work = profiles
            .create("Work", ProfileKind::Persistent, None, 1)
            .unwrap();
        let folder = profiles.folder(&work).unwrap();
        let lock = crate::lock_data_dir(&folder).unwrap().unwrap();
        assert!(is_open(&folder));
        assert!(profiles.remove(&work.id).is_err());
        // Without a launcher nothing would open the window again.
        assert!(restart_with_proxy(&folder, None).is_err());
        lock.unlock().unwrap();
        assert!(!is_open(&folder));
        std::fs::remove_dir_all(base).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn the_launcher_leaves_a_mark_that_is_known_again() {
        let dir = scratch("mark");
        let (folder, known) = (dir.join("p1"), dir.join("known"));
        std::fs::create_dir_all(&folder).unwrap();
        let app = fake_app(&dir, &dir.join("runs.log"));
        // It stays until the test has looked at the mark.
        let script = format!(
            "#!/bin/sh\nuntil [ -f '{}' ]; do sleep 0.05; done\n",
            known.display()
        );
        std::fs::write(&app, script).unwrap();
        let spec = WindowSpec {
            folder: folder.clone(),
            url: NEW_TAB_URL.to_owned(),
            proxy: None,
            ephemeral: false,
            label: "Work".to_owned(),
        };
        let mut launcher = launch(&app, &spec).spawn().unwrap();
        let waited = std::time::Instant::now();
        while !is_open(&folder) && waited.elapsed() < std::time::Duration::from_secs(10) {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let open = is_open(&folder);
        std::fs::write(&known, "").unwrap();
        assert!(launcher.wait().unwrap().success());
        assert!(open);
        assert!(!is_open(&folder));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sweeps_only_ownerless_ephemeral_folders() {
        let dir = scratch("sweep");
        let (stale, live, saved) = (
            ephemeral_folder(&dir, 1),
            ephemeral_folder(&dir, 2),
            dir.join("p9"),
        );
        for folder in [&stale, &live, &saved] {
            std::fs::create_dir_all(folder).unwrap();
        }
        mark_ended(&stale);
        mark_open(&live);

        sweep_ephemeral(&dir);

        assert!(!stale.exists());
        assert!(live.exists());
        assert!(saved.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A stand-in for the app: logs its proxy and arguments, and on its first run
    /// asks to start again with another proxy.
    #[cfg(unix)]
    fn fake_app(dir: &Path, log: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let app = dir.join("fake-app.sh");
        let script = format!(
            "#!/bin/sh\necho \"$REVER_PROXY|$*\" >> '{log}'\n\
             if [ ! -f '{log}.again' ]; then touch '{log}.again'; \
             printf 'http://second:2' > \"$REVER_USER_DATA_DIR/next-proxy\"; fi\n",
            log = log.display()
        );
        std::fs::write(&app, script).unwrap();
        std::fs::set_permissions(&app, std::fs::Permissions::from_mode(0o755)).unwrap();
        app
    }

    #[cfg(unix)]
    #[test]
    fn launcher_relaunches_with_new_proxy_and_removes_ephemeral_folder() {
        let dir = scratch("launcher");
        let log = dir.join("runs.log");
        let app = fake_app(&dir, &log);
        let spec = WindowSpec {
            folder: ephemeral_folder(&dir, 5),
            url: "https://a.test/".to_owned(),
            proxy: Some("http://first:1".to_owned()),
            ephemeral: true,
            label: "Proxy".to_owned(),
        };

        assert!(launch(&app, &spec).status().unwrap().success());

        // 두 번째 실행은 새 프록시로, 주소 없이(자기 탭을 되살리도록) 뜬다.
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "http://first:1|https://a.test/\nhttp://second:2|\n"
        );
        assert!(!spec.folder.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn launcher_keeps_persistent_profile_folder_and_removes_only_owner_mark() {
        let dir = scratch("keep");
        let log = dir.join("runs.log");
        std::fs::write(format!("{}.again", log.display()), "").unwrap();
        let app = fake_app(&dir, &log);
        let spec = WindowSpec {
            folder: dir.join("p1"),
            url: "https://a.test/".to_owned(),
            proxy: None,
            ephemeral: false,
            label: "Work".to_owned(),
        };

        assert!(launch(&app, &spec).status().unwrap().success());

        assert_eq!(std::fs::read_to_string(&log).unwrap(), "|https://a.test/\n");
        assert!(spec.folder.exists());
        assert!(!spec.folder.join(OWNER_FILE).exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    // A profile's window got `about:blank` as its address. It opened that alone and saved it
    // over the tabs it had left open.
    #[cfg(unix)]
    #[test]
    fn a_window_that_is_to_open_a_blank_tab_gets_no_address() {
        let dir = scratch("no-address");
        let log = dir.join("runs.log");
        std::fs::write(format!("{}.again", log.display()), "").unwrap();
        let app = fake_app(&dir, &log);
        let spec = WindowSpec {
            folder: dir.join("p1"),
            url: NEW_TAB_URL.to_owned(),
            proxy: None,
            ephemeral: false,
            label: "Work".to_owned(),
        };

        assert!(launch(&app, &spec).status().unwrap().success());

        assert_eq!(std::fs::read_to_string(&log).unwrap(), "|\n");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn handed_off_cookies_are_there_until_the_jar_is_written() {
        let folder = scratch("handoff");
        let cookie = |name: &str, same_site: Option<&str>| Cookie {
            name: name.to_owned(),
            value: "a=b; \"quoted\"".to_owned(),
            domain: ".a.test".to_owned(),
            path: "/".to_owned(),
            expires: Some(1_900_000_000.5),
            http_only: true,
            secure: true,
            same_site: same_site.map(str::to_owned),
        };
        let cookies = [cookie("sid", Some("Strict")), cookie("theme", None)];
        let jar = folder.join("servo-profile").join("cookie_jar.json");
        std::fs::create_dir_all(jar.parent().unwrap()).unwrap();
        std::fs::write(&jar, "{}").unwrap();
        let day = std::time::Duration::from_secs(24 * 60 * 60);
        let date = |at| {
            let file = std::fs::File::options().write(true).open(&jar);
            file.unwrap().set_modified(at).unwrap();
        };
        leave_cookies(&folder, &cookies).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let left = folder.join(HANDOFF_FILE).metadata().unwrap();
            assert_eq!(left.permissions().mode() & 0o777, 0o600);
        }

        let now = SystemTime::now();
        // The window crashed, or the disk was full when it ended: the next one needs them.
        assert_eq!(left_cookies(&folder), cookies);
        date(now - day);
        jar_is_written(&jar, now);
        assert_eq!(left_cookies(&folder), cookies);
        // The window was open before they were there: it never read them.
        date(now + day);
        jar_is_written(&jar, now - day);
        assert_eq!(left_cookies(&folder), cookies);

        jar_is_written(&jar, now);
        assert!(!folder.join(HANDOFF_FILE).exists());
        assert!(left_cookies(&folder).is_empty());
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn window_launched_outside_launcher_cannot_restart_with_new_proxy() {
        let folder = scratch("norestart");
        assert!(restart_with_proxy(&folder, Some("http://a:1")).is_err());
        mark_open(&folder);
        restart_with_proxy(&folder, None).unwrap();
        assert_eq!(
            std::fs::read_to_string(folder.join(NEXT_PROXY_FILE)).unwrap(),
            ""
        );
        std::fs::remove_dir_all(folder).unwrap();
    }
}
