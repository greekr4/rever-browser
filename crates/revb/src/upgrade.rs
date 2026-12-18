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
const TEAM_ID: &str = "ZTWQ35RAJP";
const DAY: u64 = 24 * 60 * 60;

type Version = [u64; 3];

struct Release {
    version: Version,
    page: String,
    dmg: Option<String>,
}

fn parse_version(text: &str) -> Option<Version> {
    let mut parts = text.trim_start_matches('v').split('.').map(str::parse);
    let version = [
        parts.next()?.ok()?,
        parts.next()?.ok()?,
        parts.next()?.ok()?,
    ];
    parts.next().is_none().then_some(version)
}

fn show([major, minor, patch]: Version) -> String {
    format!("{major}.{minor}.{patch}")
}

fn current() -> Version {
    parse_version(VERSION).expect("workspace version is X.Y.Z")
}

/// The asset suffix release builds use for this Mac.
fn arch() -> &'static str {
    match env::consts::ARCH {
        "aarch64" => "arm64",
        other => other,
    }
}

/// A plain GET that sends nothing but the URL and `revb/<version>`.
fn curl(url: &str, max_secs: u32, out: Option<&Path>) -> Result<Vec<u8>, String> {
    let mut cmd = Command::new("curl");
    cmd.args(["-sfL", "--max-time", &max_secs.to_string()])
        .args(["-A", &format!("revb/{VERSION}")]);
    if let Some(out) = out {
        cmd.arg("-o").arg(out);
    }
    let done = cmd
        .arg(url)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run curl: {e}"))?;
    if !done.status.success() {
        return Err(format!("could not download {url}"));
    }
    Ok(done.stdout)
}

/// The latest release. `REVER_RELEASE_URL` points tests at a fixture file.
fn latest(max_secs: u32) -> Result<Release, String> {
    let url = env::var("REVER_RELEASE_URL").unwrap_or_else(|_| LATEST.into());
    let release: Value = serde_json::from_slice(&curl(&url, max_secs, None)?)
        .map_err(|e| format!("unexpected release reply: {e}"))?;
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
    // Only this repo's page is ever handed to `open`.
    let page = release["html_url"]
        .as_str()
        .filter(|url| url.starts_with(PAGES))
        .map_or_else(|| format!("{PAGES}latest"), str::to_owned);
    Ok(Release { version, page, dmg })
}

/// Whether `key` is set to something other than empty or `0`.
fn env_on(key: &str) -> bool {
    env::var(key).is_ok_and(|value| !value.is_empty() && value != "0")
}

/// Off for the app's own agents, harnesses and tests (`REVER_NO_LAUNCH`).
pub fn check_enabled() -> bool {
    !env_on("REVER_NO_UPDATE_CHECK") && !env_on("REVER_NO_LAUNCH")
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
    if checked.is_some_and(|at| now.saturating_sub(at) < DAY) {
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
        format!("[revb:notice] Rever {latest} is available. Run revb upgrade after your task.")
    })
}

/// Runs `cmd` with no input; `Err` when it cannot start.
fn output(cmd: &mut Command) -> Result<Output, String> {
    cmd.stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run {:?}: {e}", cmd.get_program()))
}

fn open(target: &Path) -> Result<(), String> {
    match output(Command::new("open").arg(target))? {
        done if done.status.success() => Ok(()),
        _ => Err(format!("could not open {}", target.display())),
    }
}

/// `TeamIdentifier=` from `codesign -dv`; an ad hoc signature says `not set`.
fn team_id(info: &str) -> Option<&str> {
    info.lines()
        .find_map(|line| line.strip_prefix("TeamIdentifier="))
        .filter(|team| *team != "not set")
}

/// The one app in the mounted image carries a valid signature from our team.
fn check_app(mount: &Path) -> Result<(), String> {
    let apps: Vec<_> = fs::read_dir(mount)
        .map_err(|e| format!("cannot read the disk image: {e}"))?
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|path| path.extension().is_some_and(|ext| ext == "app"))
        .collect();
    let [app] = apps.as_slice() else {
        return Err(format!("it holds {} apps instead of one", apps.len()));
    };
    let strict = output(
        Command::new("codesign")
            .args(["--verify", "--deep", "--strict"])
            .arg(app),
    )?;
    if !strict.status.success() {
        return Err("its app has no valid code signature".into());
    }
    let info = output(Command::new("codesign").arg("-dv").arg(app))?;
    match team_id(&String::from_utf8_lossy(&info.stderr)) {
        Some(TEAM_ID) => Ok(()),
        team => Err(format!(
            "its app is signed by team {}, not {TEAM_ID}",
            team.unwrap_or("none")
        )),
    }
}

/// Mounts the dmg read only and hidden from Finder, checks it, unmounts it.
fn verify(dmg: &Path, mount: &Path) -> Result<(), String> {
    fs::create_dir_all(mount).map_err(|e| e.to_string())?;
    let attach = output(
        Command::new("hdiutil")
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
        return Err("macOS cannot open it as a disk image".into());
    }
    let checked = check_app(mount);
    let _ = output(
        Command::new("hdiutil")
            .args(["detach", "-quiet", "-force"])
            .arg(mount),
    );
    checked
}

/// `revb upgrade`: download, check and open the new dmg. The user replaces
/// the app; revb never quits or replaces the running one.
pub fn upgrade() -> Result<String, String> {
    let release = latest(15)?;
    let version = show(release.version);
    if release.version <= current() {
        return Ok(format!("Rever {VERSION} is the latest version."));
    }
    let Some(url) = release.dmg.filter(|_| cfg!(target_os = "macos")) else {
        let page = &release.page;
        if cfg!(target_os = "macos") {
            open(Path::new(page))?;
        }
        return Ok(format!(
            "Rever {version} has no dmg for this computer ({}). Get it from the release page: {page}",
            arch()
        ));
    };
    let dir = tempfile::Builder::new()
        .prefix("revb-upgrade-")
        .tempdir()
        .map_err(|e| format!("cannot make a temp folder: {e}"))?;
    let dmg = dir.path().join(format!("Rever-Browser-{version}.dmg"));
    println!("Downloading Rever {version}...");
    curl(&url, 900, Some(&dmg))?;
    // Returning early drops `dir`, which deletes the refused download.
    verify(&dmg, &dir.path().join("mount"))
        .map_err(|why| format!("refused the download: {why}. It was deleted."))?;
    let _kept = dir.keep();
    open(&dmg)?;
    Ok(format!(
        "Rever {version} is signed by team {TEAM_ID} and open in Finder: {}\n\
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
        for bad in ["v0.3", "v0.3.2.1", "v0.3.2-beta", "latest", ""] {
            assert_eq!(parse_version(bad), None, "{bad}");
        }
    }

    #[test]
    fn team_id_ignores_ad_hoc_signatures() {
        let signed = "Executable=/x\nIdentifier=dev.rever\nTeamIdentifier=ZTWQ35RAJP\n";
        assert_eq!(team_id(signed), Some(TEAM_ID));
        assert_eq!(team_id("Signature=adhoc\nTeamIdentifier=not set\n"), None);
        assert_eq!(team_id("code object is not signed at all\n"), None);
    }
}
