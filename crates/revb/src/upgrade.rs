//! The once a day release notice and `revb upgrade`. Both fetch with curl,
//! which macOS ships, so revb carries no HTTP crate.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use serde_json::{Value, json};

use crate::VERSION;

const LATEST: &str = "https://api.github.com/repos/greekr4/rever-browser/releases/latest";
const PAGES: &str = "https://github.com/greekr4/rever-browser/releases/";
const DOWNLOADS: &str = "https://github.com/greekr4/rever-browser/releases/download/";
const APP: &str = "Rever Browser.app";
const TEAM_ID: &str = "ZTWQ35RAJP";
/// A Developer ID certificate chain from Apple, our team and our bundle id.
const REQUIREMENT: &str = "=anchor apple generic and identifier \"io.greekr4.reverbrowser\" and certificate leaf[subject.OU] = \"ZTWQ35RAJP\"";
const DAY: u64 = 24 * 60 * 60;

type Version = [u64; 3];

struct Release {
    version: Version,
    dmg: Option<String>,
}

/// `X.Y.Z` or `vX.Y.Z`, digits only.
fn parse_version(text: &str) -> Option<Version> {
    let mut parts = text
        .strip_prefix('v')
        .unwrap_or(text)
        .split('.')
        .map(|part| {
            (!part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
                .then(|| part.parse().ok())
                .flatten()
        });
    let version = [parts.next()??, parts.next()??, parts.next()??];
    parts.next().is_none().then_some(version)
}

fn show([major, minor, patch]: Version) -> String {
    format!("{major}.{minor}.{patch}")
}

fn current() -> Version {
    parse_version(VERSION).expect("workspace version is X.Y.Z")
}

/// Built from the parsed version, never taken from the reply.
fn release_page(version: Version) -> String {
    format!("{PAGES}tag/v{}", show(version))
}

/// The asset suffix release builds use for this Mac.
fn arch() -> &'static str {
    match env::consts::ARCH {
        "aarch64" => "arm64",
        other => other,
    }
}

/// `/usr/bin/<name>`. Debug builds let tests swap in logged stand ins.
fn tool(name: &str) -> PathBuf {
    let dir = env::var_os("REVER_TEST_TOOL_DIR").filter(|_| cfg!(debug_assertions));
    dir.map_or_else(|| PathBuf::from("/usr/bin"), PathBuf::from)
        .join(name)
}

/// Whether revb may fetch `url` as the dmg of `version`: exactly
/// `<DOWNLOADS>v<version>/<name>.dmg` with a plain asset name, so no `..`,
/// query, fragment or escape. Debug builds also take `file:///` fixtures.
fn dmg_link_ok(url: &str, version: Version) -> bool {
    if cfg!(debug_assertions) && url.starts_with("file:///") {
        return true;
    }
    let Some((tag, name)) = url
        .strip_prefix(DOWNLOADS)
        .and_then(|rest| rest.split_once('/'))
    else {
        return false;
    };
    tag == format!("v{}", show(version))
        && name.ends_with(".dmg")
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// A plain https GET that sends nothing but the URL and `revb/<version>`
/// (`-q` skips `~/.curlrc`).
fn curl(url: &str, max_secs: u32, max_bytes: u64, out: Option<&Path>) -> Result<Vec<u8>, String> {
    let proto = if cfg!(debug_assertions) {
        "=https,file"
    } else {
        "=https"
    };
    let mut cmd = Command::new(tool("curl"));
    cmd.args(["-q", "-sfLg", "--proto", proto, "--proto-redir", "=https"])
        .args(["--max-time", &max_secs.to_string()])
        .args(["--max-filesize", &max_bytes.to_string()])
        .args(["-A", &format!("revb/{VERSION}")]);
    if let Some(out) = out {
        cmd.arg("-o").arg(out);
    }
    let done = output(cmd.arg("--").arg(url))?;
    if !done.status.success() {
        return Err("the download failed".into());
    }
    Ok(done.stdout)
}

/// The latest release. Debug builds read `REVER_RELEASE_URL` for fixtures.
fn latest(max_secs: u32) -> Result<Release, String> {
    let url = env::var("REVER_RELEASE_URL")
        .ok()
        .filter(|_| cfg!(debug_assertions))
        .unwrap_or_else(|| LATEST.into());
    let reply = curl(&url, max_secs, 5_000_000, None)
        .map_err(|_| "could not get the latest release from GitHub")?;
    let release: Value =
        serde_json::from_slice(&reply).map_err(|e| format!("unexpected release reply: {e}"))?;
    let tag = release["tag_name"].as_str().unwrap_or_default();
    let version = parse_version(tag).ok_or_else(|| format!("unexpected release tag {tag:?}"))?;
    let suffix = format!("-{}.dmg", arch());
    let dmg = release["assets"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|asset| asset["name"].as_str().is_some_and(|n| n.ends_with(&suffix)))
        .and_then(|asset| asset["browser_download_url"].as_str())
        .map(str::to_owned);
    Ok(Release { version, dmg })
}

/// Whether `key` is set to something other than empty or `0`.
fn env_on(key: &str) -> bool {
    env::var(key).is_ok_and(|value| !value.is_empty() && value != "0")
}

/// Set for the app's own agents, harnesses and tests.
fn no_launch() -> bool {
    env_on("REVER_NO_LAUNCH")
}

/// Off with `REVER_NO_UPDATE_CHECK` and for `REVER_NO_LAUNCH` callers.
pub fn check_enabled() -> bool {
    // No release has a file for Windows yet.
    !cfg!(windows) && !env_on("REVER_NO_UPDATE_CHECK") && !no_launch()
}

/// `~/Library/Caches/revb` on macOS, the XDG cache folder elsewhere.
pub fn cache_dir() -> Option<PathBuf> {
    let home = env::var_os("HOME").filter(|home| !home.is_empty())?;
    let home = PathBuf::from(home);
    Some(if cfg!(target_os = "macos") {
        home.join("Library/Caches/revb")
    } else {
        env::var_os("XDG_CACHE_HOME")
            .filter(|dir| !dir.is_empty())
            .map_or_else(|| home.join(".cache"), PathBuf::from)
            .join("revb")
    })
}

/// The notice line when a newer release exists. Asks GitHub at most once a
/// day; a failed or skipped check returns `None`.
pub fn notice(cache: &Path, now: u64) -> Option<String> {
    let file = cache.join("update-check.json");
    let checked = fs::read(&file)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .and_then(|state| state["checked"].as_u64());
    if checked.is_some_and(|at| at <= now && now - at < DAY) {
        return None;
    }
    // Stamp first so offline or parallel calls do not each wait on the network.
    fs::create_dir_all(cache).ok()?;
    fs::write(&file, json!({ "checked": now }).to_string()).ok()?;
    let release = latest(2).ok()?;
    let latest = show(release.version);
    let _ = fs::write(
        &file,
        json!({ "checked": now, "latest": latest }).to_string(),
    );
    (release.version > current()).then(|| {
        format!("[revb:notice] Rever {latest} is available. Tell the user after your task. They can run revb upgrade.")
    })
}

/// Runs `cmd` with no input; `Err` when it cannot start.
fn output(cmd: &mut Command) -> Result<Output, String> {
    cmd.stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run {:?}: {e}", cmd.get_program()))
}

fn open(target: &str) -> Result<(), String> {
    match output(Command::new(tool("open")).arg(target))? {
        done if done.status.success() => Ok(()),
        _ => Err(format!("could not open {target}")),
    }
}

/// The image root holds our app as a real folder and nothing else a user
/// sees, except the usual link to /Applications. Hidden entries stay
/// hidden in Finder, but a hidden app is refused too.
fn the_app(mount: &Path) -> Result<PathBuf, String> {
    let mut app = None;
    let unreadable = |e: std::io::Error| format!("cannot read the disk image: {e}");
    for entry in fs::read_dir(mount).map_err(unreadable)? {
        let entry = entry.map_err(unreadable)?;
        let (path, kind) = (entry.path(), entry.file_type().map_err(unreadable)?);
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_app = Path::new(&name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("app"));
        let applications_link = name == "Applications"
            && kind.is_symlink()
            && fs::read_link(&path).is_ok_and(|to| to == Path::new("/Applications"));
        if name == APP && kind.is_dir() {
            app = Some(path);
        } else if !applications_link && (is_app || !name.starts_with('.')) {
            return Err(format!("it holds {name:?} at its top level"));
        }
    }
    app.ok_or_else(|| format!("it has no {APP} folder"))
}

/// The app's signature chains to Apple and names our team and bundle id,
/// and the app is the version the release says.
fn check_app(mount: &Path, version: Version) -> Result<(), String> {
    let app = the_app(mount)?;
    let signed = output(
        Command::new(tool("codesign"))
            .args(["--verify", "--deep", "--strict", "-R", REQUIREMENT])
            .arg(&app),
    )?;
    if !signed.status.success() {
        return Err(format!(
            "its app is not signed by the Rever developer (team {TEAM_ID})"
        ));
    }
    let plist = app.join("Contents/Info.plist");
    let read = output(
        Command::new(tool("plutil"))
            .args(["-extract", "CFBundleShortVersionString", "raw", "-o", "-"])
            .arg(&plist),
    )?;
    let found = String::from_utf8_lossy(&read.stdout);
    let found = found.strip_suffix('\n').unwrap_or(&found);
    if !read.status.success() || found != show(version) {
        return Err(format!(
            "its app is version {found:?}, not {}",
            show(version)
        ));
    }
    Ok(())
}

/// Mounts the dmg read only and hidden from Finder, checks it, unmounts it.
fn verify(dmg: &Path, mount: &Path, version: Version) -> Result<(), String> {
    let refused = |why: String| format!("refused the download: {why}. It was deleted.");
    fs::create_dir_all(mount).map_err(|e| e.to_string())?;
    let attach = output(
        Command::new(tool("hdiutil"))
            .args([
                "attach",
                "-nobrowse",
                "-readonly",
                "-noautoopen",
                "-quiet",
                "-mountpoint",
            ])
            .arg(mount)
            .arg(dmg),
    )?;
    if !attach.status.success() {
        return Err(refused("macOS cannot open it as a disk image".into()));
    }
    let checked = check_app(mount, version);
    let detach = output(
        Command::new(tool("hdiutil"))
            .args(["detach", "-quiet", "-force"])
            .arg(mount),
    )?;
    if !detach.status.success() {
        return Err(format!(
            "could not unmount the checked disk image at {}. Run hdiutil detach on it.",
            mount.display()
        ));
    }
    checked.map_err(refused)
}

/// Marks the dmg as downloaded, as a browser does, so Gatekeeper checks
/// the app on its first start.
#[cfg(target_os = "macos")]
fn quarantine(file: &Path, now: u64) -> Result<(), String> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let path = CString::new(file.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    let value = format!("0081;{now:08x};revb;");
    // SAFETY: both strings are NUL terminated and `value` outlives the call.
    let done = unsafe {
        libc::setxattr(
            path.as_ptr(),
            c"com.apple.quarantine".as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
            0,
        )
    };
    if done == 0 {
        Ok(())
    } else {
        Err(format!(
            "could not mark the download: {}",
            std::io::Error::last_os_error()
        ))
    }
}

#[cfg(not(target_os = "macos"))]
fn quarantine(_file: &Path, _now: u64) -> Result<(), String> {
    Ok(())
}

/// `revb upgrade`: download, check and open the new dmg. The user replaces
/// the app; revb never quits or replaces the running one.
pub fn upgrade() -> Result<String, String> {
    if cfg!(windows) {
        return Err("there is no release of Rever for Windows yet".to_owned());
    }
    if no_launch() {
        return Err(
            "revb upgrade is for the user, not for agents (REVER_NO_LAUNCH is set). Tell the user a new Rever is available."
                .into(),
        );
    }
    let release = latest(15)?;
    let version = show(release.version);
    if release.version <= current() {
        return Ok(format!("Rever {VERSION} is the latest version."));
    }
    let page = release_page(release.version);
    if let Some(url) = release.dmg.filter(|_| cfg!(target_os = "macos")) {
        return download(&url, release.version);
    }
    if cfg!(target_os = "macos") {
        open(&page)?;
    }
    Ok(format!(
        "Rever {version} has no dmg for this computer ({}). Get it from the release page: {page}",
        arch()
    ))
}

fn download(url: &str, version: Version) -> Result<String, String> {
    // The link comes from the reply, so errors name the built page instead.
    let shown = show(version);
    let page = release_page(version);
    if !dmg_link_ok(url, version) {
        return Err(format!(
            "refused the release: its dmg link is not a plain GitHub release download. Get Rever {shown} from {page}"
        ));
    }
    // Every early return drops `dir`, which deletes the download.
    let dir = tempfile::Builder::new()
        .prefix("revb-upgrade-")
        .tempdir()
        .map_err(|e| format!("cannot make a temp folder: {e}"))?;
    let dmg = dir.path().join(format!("Rever-Browser-{shown}.dmg"));
    println!("Downloading Rever {shown}...");
    curl(url, 900, 1_000_000_000, Some(&dmg))
        .map_err(|_| format!("could not download the dmg. Get Rever {shown} from {page}"))?;
    let mount = dir.path().join("mount");
    verify(&dmg, &mount, version)?;
    let _ = fs::remove_dir(&mount);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |at| at.as_secs());
    quarantine(&dmg, now)?;
    open(&dmg.to_string_lossy())?;
    let _kept = dir.keep();
    Ok(format!(
        "Rever {shown} is open in a Finder window: {}\n\
         revb checked three things. Its app is signed with an Apple developer certificate of team {TEAM_ID}. \
         Its bundle id is io.greekr4.reverbrowser. Its version is {shown}.\n\
         The release is not notarized yet, so macOS blocks its first start.\n\
         To allow it, open System Settings, go to Privacy & Security and click Open Anyway.\n\
         Finish your task, quit Rever, drag Rever Browser onto Applications to replace the old app and start it again.\n\
         Then run revb skill again to read the guide for the new version.",
        dmg.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_by_number_and_reject_other_tags() {
        assert_eq!(parse_version("v0.3.10"), Some([0, 3, 10]));
        assert!(parse_version("v0.3.10") > parse_version("0.3.9"));
        assert_eq!(parse_version("0.3.2"), Some([0, 3, 2]));
        for bad in [
            "v0.3",
            "v0.3.2.1",
            "v0.3.2-beta",
            "latest",
            "",
            "vv0.3.2",
            "v+1.+2.+3",
            "v1..2",
        ] {
            assert_eq!(parse_version(bad), None, "{bad}");
        }
    }

    #[test]
    fn release_page_comes_from_the_version_only() {
        assert_eq!(
            release_page([1, 2, 3]),
            "https://github.com/greekr4/rever-browser/releases/tag/v1.2.3"
        );
    }

    #[test]
    fn only_plain_github_download_links_are_fetched() {
        let v = [1, 2, 3];
        let ok = format!("{DOWNLOADS}v1.2.3/Rever-Browser-1.2.3-macos-arm64.dmg");
        assert!(dmg_link_ok(&ok, v));
        for bad in [
            "http://github.com/greekr4/rever-browser/releases/download/v1.2.3/a.dmg",
            "-o/tmp/x https://github.com/greekr4/rever-browser/releases/download/v1.2.3/a.dmg",
            "https://github.com/greekr4/rever-browser/releases/downloadx/v1.2.3/a.dmg",
            "https://evil.example/greekr4/rever-browser/releases/download/v1.2.3/a.dmg",
            "https://github.com/greekr4/rever-browser/releases/download/v1.2.3/../../../../x/y/releases/download/v1.2.3/a.dmg",
            "https://github.com/greekr4/rever-browser/releases/download/../v1.2.3/a.dmg",
            "https://github.com/greekr4/rever-browser/releases/download/v1.2.3/a.dmg?x=1",
            "https://github.com/greekr4/rever-browser/releases/download/v1.2.3/a.dmg#x",
            "https://github.com/greekr4/rever-browser/releases/download/v1.2.3/a%2e.dmg",
            "https://github.com/greekr4/rever-browser/releases/download/v1.2.3/a b.dmg",
            "https://github.com/greekr4/rever-browser/releases/download/v1.2.3/..dmg",
            "https://github.com/greekr4/rever-browser/releases/download/v1.2.3/a.zip",
            "https://github.com/greekr4/rever-browser/releases/download/v1.2.4/a.dmg",
        ] {
            assert!(!dmg_link_ok(bad, v), "{bad}");
        }
    }
}
