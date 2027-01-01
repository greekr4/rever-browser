//! `browser_file_upload` for an outside caller. A page that gets a file can send it
//! anywhere, so every upload waits for the user's Allow on the pill of that tab, and
//! a guard refuses hidden, system, app and secret files before the user is asked.
//! The file is copied from one open handle into a folder of the app before the
//! question, and the engine gets that copy, only for a picker of the tab and the site
//! the pill named. A process of the same macOS user can still change the copy until
//! the page reads it, so against such a process the bytes sent may differ.

use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use rever_core::approval::SITE_LIMIT;
use rever_core::paths::is_on_a_drive;
use rever_tools_api::handoff::{Approval, ApprovalDetail, user_control_refusal};
use rever_tools_api::tool::ToolContext;

use crate::gestures::{entry, snapshotter, upload_to_ref};

/// Bytes one call may attach: 200 MB.
pub const MAX_BYTES: u64 = 200 * 1024 * 1024;
/// How long the pill waits for the user. Below the control client's 600 second limit.
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(120);
/// How long an attached copy stays for the page to read: the engine opens the file
/// only when the page reads or sends it.
pub const COPY_KEEP: Duration = Duration::from_secs(30 * 60);
/// What an agent reads when the user did not press Allow.
pub const NOT_ALLOWED: &str = "the user did not allow this upload";

/// File names that hold keys, passwords or sessions, compared without case.
const SECRET_NAMES: &[&str] = &[
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "credentials.json",
    "auth.json",
    "wallet.dat",
    // Browser profiles: cookies, saved logins and their keys.
    "cookies",
    "cookies.sqlite",
    "cookies.binarycookies",
    "login data",
    "login data for account",
    "web data",
    "logins.json",
    "key3.db",
    "key4.db",
    "cert9.db",
    "credentials",
    "kubeconfig",
];

/// Extensions of key, certificate, password store and secret files.
const SECRET_EXTENSIONS: &[&str] = &[
    "pem",
    "key",
    "p12",
    "pfx",
    "kdbx",
    "keychain",
    "keychain-db",
    "ovpn",
    "env",
    "ppk",
    "jks",
    "gpg",
    "asc",
];

/// Folder names refused on an external disk: another system's or user's data.
const DISK_REFUSED: &[&str] = &["Library", "Users", "Backups.backupdb", "System", "private"];

/// Where a file may come from: the user's home folder or an external disk, never a
/// hidden, system or app folder.
pub struct Guard {
    /// `None` refuses every path.
    home: Option<PathBuf>,
    data_dir: PathBuf,
}

/// A file the guard let through: its real path and what it was when it was checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    pub real: PathBuf,
    stamp: Stamp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stamp {
    dev: u64,
    ino: u64,
    len: u64,
    modified: Option<SystemTime>,
}

/// A file as it lies on its disk, and how many names it has there.
struct Found {
    meta: std::fs::Metadata,
    stamp: Stamp,
    links: u64,
}

#[cfg(unix)]
impl Found {
    fn of(file: &std::fs::File) -> std::io::Result<Self> {
        file.metadata().map(Self::new)
    }

    /// The link itself, when `path` is one.
    fn at(path: &Path) -> std::io::Result<Self> {
        std::fs::symlink_metadata(path).map(Self::new)
    }

    fn new(meta: std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            stamp: Stamp {
                dev: meta.dev(),
                ino: meta.ino(),
                len: meta.len(),
                modified: meta.modified().ok(),
            },
            links: meta.nlink(),
            meta,
        }
    }
}

#[cfg(windows)]
impl Found {
    fn of(file: &std::fs::File) -> std::io::Result<Self> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
        };
        let mut found = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the file is open, and the answer goes into a value of ours.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut found) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let meta = file.metadata()?;
        Ok(Self {
            stamp: Stamp {
                dev: found.dwVolumeSerialNumber.into(),
                ino: u64::from(found.nFileIndexHigh) << 32 | u64::from(found.nFileIndexLow),
                len: meta.len(),
                modified: meta.modified().ok(),
            },
            links: found.nNumberOfLinks.into(),
            meta,
        })
    }

    /// The link itself, when `path` is one.
    fn at(path: &Path) -> std::io::Result<Self> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        };
        let file = std::fs::File::options()
            // To ask about it, not to read it. The first flag is for folders.
            .access_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        Self::of(&file)
    }
}

fn real_or_same(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

/// How many names `path` has. The drive of Windows is none.
fn names(path: &Path) -> usize {
    let is_name = |part: &Component| matches!(part, Component::Normal(_));
    path.components().filter(is_name).count()
}

/// The one refusal for a path, so nobody learns whether the file exists.
fn refusal(raw: &str) -> String {
    format!(
        "cannot upload {raw}: pass the absolute path of a regular file in your home folder or on an external disk, not a hidden, system, app or secret file"
    )
}

impl Guard {
    pub fn new(home: Option<&Path>, data_dir: &Path) -> Self {
        Self {
            // A home of `/` or `/Users` would open the whole disk, and so would `C:\Users`.
            home: home
                .filter(|home| home.is_absolute() && names(home) >= 2)
                .map(real_or_same),
            data_dir: real_or_same(data_dir),
        }
    }

    /// The guard of this process: `$HOME` and the app's data folder.
    pub fn of_process(data_dir: &Path) -> Self {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        Self::new(home.as_deref(), data_dir)
    }

    /// The file at `raw`, or the one refusal.
    pub fn check(&self, raw: &str) -> Result<Checked, String> {
        let path = Path::new(raw);
        if !path.is_absolute() || !is_on_a_drive(path) {
            return Err(refusal(raw));
        }
        // Symlinks and `..` are resolved first, so the real path is judged.
        let real = path.canonicalize().map_err(|_| refusal(raw))?;
        if real.to_str().is_none() || !self.allows(&real) || is_secret_name(&real) {
            return Err(refusal(raw));
        }
        let found = Found::at(&real).map_err(|_| refusal(raw))?;
        // A second link may be a copy of a refused file under a harmless name.
        if !found.meta.is_file() || found.links >= 2 {
            return Err(refusal(raw));
        }
        Ok(Checked {
            stamp: found.stamp,
            real,
        })
    }

    /// Whether `file` is still the very file that was checked.
    fn unchanged(&self, file: &Checked) -> bool {
        let Ok(real) = file.real.canonicalize() else {
            return false;
        };
        real == file.real && Found::at(&real).is_ok_and(|found| found.stamp == file.stamp)
    }

    fn allows(&self, real: &Path) -> bool {
        let Some(home) = &self.home else {
            return false;
        };
        if real.starts_with(&self.data_dir) || has_hidden_part(real) {
            return false;
        }
        if let Ok(below) = real.strip_prefix(home) {
            // Where programs keep their data, logins among it.
            return !below.starts_with("Library")
                && !(cfg!(windows) && below.starts_with("AppData"));
        }
        // Outside the home folder only an external disk, without another system's or
        // user's data. A /Volumes path that leads back into the system disk was
        // resolved above and fails here.
        let Ok(on_disk) = real.strip_prefix("/Volumes") else {
            return false;
        };
        on_disk.components().count() >= 2
            && !on_disk.components().any(|part| {
                let name = part.as_os_str().to_string_lossy();
                DISK_REFUSED
                    .iter()
                    .any(|refused| name.eq_ignore_ascii_case(refused))
            })
    }
}

fn has_hidden_part(path: &Path) -> bool {
    path.components().any(|part| match part {
        Component::Normal(name) => name.to_string_lossy().starts_with('.'),
        _ => false,
    })
}

fn is_secret_name(path: &Path) -> bool {
    let in_keychains = path.components().any(|part| {
        part.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case("keychains")
    });
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let extension = name.rsplit_once('.').map_or("", |(_, ext)| ext);
    in_keychains || SECRET_NAMES.contains(&name.as_str()) || SECRET_EXTENSIONS.contains(&extension)
}

/// A copy of an allowed file in a folder only the app writes to. Removed when the
/// call fails; kept for [`COPY_KEEP`] after an upload so the page can read it.
struct Staged {
    dir: PathBuf,
    path: PathBuf,
    stamp: Stamp,
    keep: bool,
}

impl Drop for Staged {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

impl Staged {
    fn unchanged(&self) -> bool {
        Found::at(&self.path).is_ok_and(|found| found.meta.is_file() && found.stamp == self.stamp)
    }

    /// Keep the copy for the page, and remove it after [`COPY_KEEP`].
    fn keep(mut self) {
        self.keep = true;
        let dir = self.dir.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                tokio::time::sleep(COPY_KEEP).await;
                let _ = std::fs::remove_dir_all(dir);
            });
        }
    }
}

/// The app's folder for upload copies, inside its data folder.
fn copies_root(data_dir: &Path) -> PathBuf {
    data_dir.join("upload-copies")
}

/// Remove every copy left by an earlier run: no page of this run can read them.
/// The app calls it at start.
pub fn clear_copies(data_dir: &Path) {
    let _ = std::fs::remove_dir_all(copies_root(data_dir));
}

/// Remove copies older than [`COPY_KEEP`], also those of an earlier run.
fn sweep(root: &Path) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let old = entry
            .metadata()
            .and_then(|meta| meta.modified())
            .ok()
            .and_then(|at| at.elapsed().ok())
            .is_some_and(|age| age > COPY_KEEP);
        if old {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

fn private_dir(path: &Path, recursive: bool) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(recursive);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// Copy `file` from one handle opened without following a link. The handle must
/// still be the checked file, and a key file is refused by its first line.
fn copy_out(raw: &str, file: &Checked, root: &Path) -> Result<Staged, String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // No link, and a pipe swapped in does not block the open.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut source = options.open(&file.real).map_err(|_| refusal(raw))?;
    let found = Found::of(&source).map_err(|_| refusal(raw))?;
    if !found.meta.is_file() || found.links >= 2 || found.stamp != file.stamp {
        return Err(refusal(raw));
    }
    let mut head = Vec::new();
    (&mut source)
        .take(10)
        .read_to_end(&mut head)
        .map_err(|_| refusal(raw))?;
    if head.starts_with(b"-----BEGIN") {
        return Err(refusal(raw));
    }
    let failed = |_| "could not copy the file for the upload".to_owned();
    sweep(root);
    private_dir(root, true).map_err(failed)?;
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = root.join(format!(
        "{}-{}-{}",
        std::process::id(),
        crate::now_ms(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    private_dir(&dir, false).map_err(failed)?;
    let name = file.real.file_name().ok_or_else(|| refusal(raw))?;
    let mut copy = Staged {
        path: dir.join(name),
        dir,
        stamp: file.stamp,
        keep: false,
    };
    let mut out = std::fs::OpenOptions::new();
    out.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        out.mode(0o600);
    }
    let mut target = out.open(&copy.path).map_err(failed)?;
    target.write_all(&head).map_err(failed)?;
    let rest = std::io::copy(&mut source.take(file.stamp.len), &mut target).map_err(failed)?;
    drop(target);
    // A file that grew or shrank while it was copied is not the file the user sees.
    if head.len() as u64 + rest != file.stamp.len {
        return Err(refusal(raw));
    }
    copy.stamp = Found::at(&copy.path).map_err(failed)?.stamp;
    Ok(copy)
}

/// Characters that hide, reorder or fake blank space, so text reads as something else.
fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{17B4}'
                | '\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
        )
}

/// One plain line: hidden characters become spaces and runs of space one space, as
/// the pill cleans it.
fn plain(text: &str) -> String {
    let spaced: String = text
        .chars()
        .map(|c| if is_hidden(c) { ' ' } else { c })
        .collect();
    spaced.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn chars(text: &str) -> usize {
    text.chars().count()
}

/// The folder of `real` with the home folder written as `~`.
fn short_folder(real: &Path, home: Option<&Path>) -> String {
    let folder = real.parent().unwrap_or(real);
    match home.and_then(|home| folder.strip_prefix(home).ok()) {
        Some(below) if below.as_os_str().is_empty() => "~".to_owned(),
        Some(below) => format!("~/{}", below.display()),
        None => folder.display().to_string(),
    }
}

/// The pill's facts, taken by the tool and never from page text: the file name and
/// size, its folder, and the site that gets it, each one plain line. The pill words
/// and fits them.
pub fn approval_detail(file: &Checked, home: Option<&Path>, site: &str) -> ApprovalDetail {
    let name = file
        .real
        .file_name()
        .map(|name| plain(&name.to_string_lossy()))
        .unwrap_or_default();
    ApprovalDetail::UploadFile {
        name,
        bytes: file.stamp.len,
        folder: plain(&short_folder(&file.real, home)),
        site: plain(site),
    }
}

/// The selected tab's number and the site it shows, from the app's own tab list and
/// never from the page: a tuple origin in its ASCII form.
async fn selected_site(ctx: &ToolContext) -> Result<(u32, String), String> {
    let tabs = ctx.browser.tabs().await?;
    let tab = tabs
        .iter()
        .find(|tab| tab.active)
        .ok_or("no tab is selected")?;
    if let Some(state) = tab.control.as_ref().filter(|state| state.user_has_it()) {
        return Err(user_control_refusal(tab.number, state));
    }
    let origin = url::Url::parse(&tab.url)
        .ok()
        .map(|url| url.origin())
        .filter(url::Origin::is_tuple)
        .ok_or("this tab shows no site that could take a file")?;
    Ok((tab.number, origin.ascii_serialization()))
}

/// Attach the file at `path` to the file input `r` for an outside caller, after the
/// user allowed it on the pill of the selected tab.
pub(crate) async fn upload_for_outside(
    ctx: &ToolContext,
    r: &str,
    paths: &[&str],
    guard: &Guard,
) -> Result<crate::gestures::Attached, String> {
    let [path] = paths else {
        return Err("pass one file per call. Ask again for the next one".to_owned());
    };
    entry(ctx, r).await?;
    if snapshotter(ctx).in_other_origin_frame(r) {
        return Err(
            "this file input sits in an embedded frame of another site. Uploads into embedded frames need the user: ask them to choose the file in Rever"
                .to_owned(),
        );
    }
    let file = guard.check(path)?;
    if file.stamp.len > MAX_BYTES {
        return Err("the file is over the limit of 200 MB per call".to_owned());
    }
    let (number, site) = selected_site(ctx).await?;
    // Cutting a host could hide the name that matters, so a site too long for its
    // line is never shown at all.
    if chars(&site) > SITE_LIMIT {
        return Err(
            "this site's address is too long to show to the user. Ask the user to choose the file in Rever"
                .to_owned(),
        );
    }
    let copy = copy_out(path, &file, &copies_root(&ctx.data_dir))?;
    let detail = approval_detail(&file, guard.home.as_deref(), &site);
    let answer = ctx
        .browser
        .request_user_approval(number, detail, APPROVAL_TIMEOUT)
        .await?;
    match answer {
        Approval::Allowed => {}
        Approval::Denied => return Err(NOT_ALLOWED.to_owned()),
        Approval::TimedOut => return Err(format!("{NOT_ALLOWED}: no answer in 2 minutes")),
    }
    // The page or the file may have moved on while the user read the question.
    if selected_site(ctx).await? != (number, site.clone()) {
        return Err(format!(
            "{NOT_ALLOWED}: the page changed while the user answered. Ask again"
        ));
    }
    if !guard.unchanged(&file) || !copy.unchanged() {
        return Err(format!(
            "{NOT_ALLOWED}: {path} changed after the user was asked. Ask again"
        ));
    }
    // The app gives the copy only to a picker of tab `number` and origin `site`, so a
    // tab switch or another frame after this point gets nothing.
    // shortcut: the copy sits in a folder of the same macOS user, so a process of that
    // user can still change it until the page reads it (up to COPY_KEEP); hand the
    // engine an open descriptor if it ever takes one.
    let copied = copy.path.to_str().ok_or_else(|| refusal(path))?.to_owned();
    // Only the attach is a gesture under its time limit; the wait for Allow above is not.
    let attached =
        crate::gestures::bounded(ctx, upload_to_ref(ctx, r, &[&copied], Some((number, site))))
            .await?;
    copy.keep();
    Ok(attached)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;

    use rever_tools_api::caller::as_external;
    use rever_tools_api::handoff::ControlState;
    use rever_tools_api::tool::{TabInfo, TabOwner};
    use serde_json::json;

    use super::*;

    /// How many files were attached.
    async fn upload(
        ctx: &ToolContext,
        r: &str,
        paths: &[&str],
        guard: &Guard,
    ) -> Result<usize, String> {
        let attached = upload_for_outside(ctx, r, paths, guard).await;
        attached.map(|attached| attached.count)
    }
    use crate::browser::BrowserFileUpload;
    use crate::test_support::{FakeBrowser, call, context};
    use rever_ui_kit::i18n::Lang;
    use rever_ui_menus::handoff_pill::detail_lines;

    /// A home folder in the temp dir, removed on drop. No test reads a real file of
    /// the user.
    struct Home(PathBuf);

    impl Home {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "rever-upload-home-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir.canonicalize().unwrap())
        }

        fn file(&self, relative: &str, body: &str) -> String {
            let path = self.0.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, body).unwrap();
            path.to_str().unwrap().to_owned()
        }

        fn path(&self, relative: &str) -> String {
            self.0.join(relative).to_str().unwrap().to_owned()
        }

        fn guard(&self) -> Guard {
            Guard::new(Some(&self.0), &self.0.join("data"))
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_guard_judges_the_real_path() {
        let home = Home::new();
        let normal = home.file("Downloads/report.pdf", "pdf");
        home.file(".ssh/id_ed25519", "key");
        home.file("Library/Cookies/c.txt", "c");
        home.file("data/settings.json", "{}");
        home.file("Downloads/.hidden.txt", "x");
        std::fs::create_dir_all(home.0.join("Downloads/folder")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(home.0.join(".ssh"), home.0.join("Downloads/keys")).unwrap();
            symlink(home.0.join("Library"), home.0.join("Downloads/lib")).unwrap();
            symlink(&normal, home.0.join("Downloads/alias.pdf")).unwrap();
        }
        std::fs::hard_link(
            home.0.join("Library/Cookies/c.txt"),
            home.0.join("Downloads/hard.txt"),
        )
        .unwrap();
        let guard = home.guard();
        let refused = [
            // A dot folder and a dot file.
            home.path(".ssh/id_ed25519"),
            home.path("Downloads/.hidden.txt"),
            // Symlinks into refused folders, and a hard link to a refused file.
            home.path("Downloads/keys/id_ed25519"),
            home.path("Downloads/lib/Cookies/c.txt"),
            home.path("Downloads/hard.txt"),
            // `..` out of an allowed folder.
            home.path("Downloads/../.ssh/id_ed25519"),
            // Relative paths.
            "Downloads/report.pdf".to_owned(),
            "~/Downloads/report.pdf".to_owned(),
            // A folder, not a file.
            home.path("Downloads/folder"),
            // Under ~/Library, and the app's own data folder.
            home.path("Library/Cookies/c.txt"),
            home.path("data/settings.json"),
            // System folders and a missing file.
            "/etc/hosts".to_owned(),
            "/dev/null".to_owned(),
            "/private/etc/hosts".to_owned(),
            home.path("Downloads/missing.pdf"),
        ];
        for path in &refused {
            assert_eq!(guard.check(path), Err(refusal(path)), "{path}");
        }
        assert_eq!(guard.check(&normal).unwrap().real, PathBuf::from(&normal));
        // What the Library is on macOS. There it is a folder like any other.
        let app_data = home.file("AppData/Local/c.txt", "c");
        assert_eq!(guard.check(&app_data).is_err(), cfg!(windows));
        #[cfg(unix)]
        assert_eq!(
            guard.check(&home.path("Downloads/alias.pdf")).unwrap().real,
            PathBuf::from(&normal)
        );
    }

    #[test]
    fn secret_names_are_refused_anywhere() {
        let home = Home::new();
        let guard = home.guard();
        for name in [
            "id_rsa",
            "ID_ED25519",
            "server.pem",
            "tls.key",
            "me.p12",
            "me.pfx",
            "vault.kdbx",
            "login.keychain",
            "login.keychain-db",
            "work.ovpn",
            "prod.env",
            "credentials.json",
            "auth.json",
            "wallet.dat",
            "Cookies",
            "Login Data",
            "logins.json",
            "key4.db",
            "putty.ppk",
            "store.jks",
            "secret.gpg",
            "private.asc",
            "credentials",
            "kubeconfig",
        ] {
            let path = home.file(&format!("Desktop/{name}"), "x");
            assert_eq!(guard.check(&path), Err(refusal(&path)), "{name}");
        }
        let in_keychains = home.file("Desktop/Keychains/list.txt", "x");
        assert!(guard.check(&in_keychains).is_err());
        assert!(
            guard
                .check(&home.file("Desktop/id_rsa.pub.txt", "x"))
                .is_ok()
        );
    }

    #[test]
    fn a_home_of_too_few_parts_and_no_home_refuse_everything() {
        let home = Home::new();
        let normal = home.file("Downloads/report.pdf", "pdf");
        assert!(Guard::new(None, &home.0).check(&normal).is_err());
        let disk = if cfg!(windows) { "C:" } else { "" };
        for (folder, is_home) in [("/", false), ("/Users", false), ("/Users/me", true)] {
            let guard = Guard::new(Some(Path::new(&format!("{disk}{folder}"))), &home.0);
            assert_eq!(guard.home.is_some(), is_home, "{folder}");
        }
    }

    #[test]
    fn an_external_disk_keeps_the_same_rules() {
        let home = Home::new();
        let guard = home.guard();
        for path in ["/Volumes/USB/photo.jpg", "/Volumes/USB/work/report.pdf"] {
            assert!(guard.allows(Path::new(path)), "{path}");
        }
        for path in [
            "/Volumes/USB",
            "/Volumes/USB/.Trashes/a.pdf",
            "/Volumes/Old Mac/Users/bob/Desktop/a.pdf",
            "/Volumes/USB/Library/Cookies/c.txt",
            "/Volumes/TM/Backups.backupdb/mac/latest/a.pdf",
            "/Volumes/Old Mac/System/Library/a.plist",
            "/Volumes/Old Mac/private/etc/hosts",
            "/Users/bob/Desktop/a.pdf",
            "/Users/Shared/a.pdf",
            "/opt/a.pdf",
        ] {
            assert!(!guard.allows(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn a_key_file_is_refused_by_its_first_line() {
        let home = Home::new();
        let guard = home.guard();
        let key = home.file(
            "Desktop/notes.txt",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nabc",
        );
        let checked = guard.check(&key).unwrap();
        let root = home.0.join("copies");
        assert!(matches!(copy_out(&key, &checked, &root), Err(e) if e == refusal(&key)));
        let plain = home.file("Desktop/plain.txt", "hello world, a longer text");
        let checked = guard.check(&plain).unwrap();
        let copy = copy_out(&plain, &checked, &root).unwrap();
        assert_eq!(
            std::fs::read_to_string(&copy.path).unwrap(),
            "hello world, a longer text"
        );
        assert_eq!(copy.path.file_name().unwrap(), "plain.txt");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&copy.dir).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        let dir = copy.dir.clone();
        drop(copy);
        assert!(!dir.exists(), "a copy no upload used is removed");
    }

    #[test]
    fn a_file_swapped_for_a_link_after_the_check_is_not_copied() {
        let home = Home::new();
        let guard = home.guard();
        let file = home.file("Desktop/report.pdf", "pdf");
        let checked = guard.check(&file).unwrap();
        home.file(".ssh/id_ed25519", "key");
        std::fs::remove_file(&file).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(home.0.join(".ssh/id_ed25519"), &file).unwrap();
        let root = home.0.join("copies");
        assert!(copy_out(&file, &checked, &root).is_err());
    }

    #[test]
    fn another_file_of_the_same_size_and_time_is_not_the_checked_one() {
        let home = Home::new();
        let guard = home.guard();
        let file = home.file("Desktop/report.txt", "one");
        let checked = guard.check(&file).unwrap();
        let other = home.file("Desktop/other.txt", "two");
        let written = std::fs::metadata(&file).unwrap().modified().unwrap();
        let handle = std::fs::File::options().write(true).open(&other).unwrap();
        handle.set_modified(written).unwrap();
        drop(handle);
        std::fs::rename(&other, &file).unwrap();
        assert!(!guard.unchanged(&checked));
        assert!(copy_out(&file, &checked, &home.0.join("copies")).is_err());
    }

    #[test]
    #[cfg_attr(windows, ignore = "Windows takes no such name")]
    fn the_detail_names_the_checked_file_in_plain_text() {
        let home = Home::new();
        let guard = home.guard();
        let one = guard
            .check(&home.file("Downloads/report.pdf", &"x".repeat(2048)))
            .unwrap();
        assert_eq!(
            approval_detail(&one, Some(&home.0), "https://shop.test"),
            ApprovalDetail::UploadFile {
                name: "report.pdf".into(),
                bytes: 2048,
                folder: "~/Downloads".into(),
                site: "https://shop.test".into(),
            }
        );
        let deep = "Downloads/a very deep folder name that goes on and on/and on and on";
        let odd = guard
            .check(&home.file(
                &format!(
                    "{deep}/a\u{202E}fdp.exe\u{7}and\na\u{3164}\u{2800}very very long name that keeps going on.pdf"
                ),
                "x",
            ))
            .unwrap();
        let ApprovalDetail::UploadFile {
            name,
            bytes,
            folder,
            ..
        } = approval_detail(&odd, Some(&home.0), "https://shop.test")
        else {
            panic!("not an upload");
        };
        assert_eq!(
            name,
            "a fdp.exe and a very very long name that keeps going on.pdf"
        );
        assert_eq!(bytes, 1);
        assert_eq!(folder, format!("~/{deep}"));
        // The pill words it whole in both languages: no line is cut in the middle.
        for lang in [Lang::En, Lang::Ko] {
            let lines = detail_lines(
                lang,
                &approval_detail(&odd, Some(&home.0), "https://shop.test"),
            );
            assert_eq!(lines.len(), 3, "{lines:?}");
            assert!(
                lines.iter().all(|line| !line.chars().any(is_hidden)),
                "{lines:?}"
            );
            let size = match lang {
                Lang::En => "on.pdf (1 byte)",
                Lang::Ko => "on.pdf (1바이트)",
            };
            assert!(lines[0].ends_with(size), "{lines:?}");
            assert!(lines[1].ends_with("/and on and on"), "{lines:?}");
            assert!(lines[2].ends_with(" https://shop.test"), "{lines:?}");
        }
    }

    /// A page with the button `r1` in tab t3 of https://a.test, and a home folder.
    async fn page() -> (Arc<FakeBrowser>, ToolContext, Home) {
        let browser = FakeBrowser {
            accepts_files: true,
            ..FakeBrowser::new()
        };
        *browser.tabs.lock().unwrap() = vec![TabInfo {
            url: "https://a.test/form".into(),
            active: true,
            number: 3,
            opened_by: TabOwner::Agent,
            control: Some(ControlState::Agent),
            ..TabInfo::default()
        }];
        let (browser, ctx) = context(browser);
        snapshotter(&ctx)
            .take_snapshot(ctx.browser.as_ref(), Default::default())
            .await
            .unwrap();
        browser.calls.lock().unwrap().clear();
        (browser, ctx, Home::new())
    }

    fn approvals(browser: &FakeBrowser) -> Vec<String> {
        browser
            .calls()
            .into_iter()
            .filter(|call| call.starts_with("approve:"))
            .collect()
    }

    fn arms(browser: &FakeBrowser) -> Vec<String> {
        browser
            .calls()
            .into_iter()
            .filter(|call| call.starts_with("arm:"))
            .collect()
    }

    fn answer(browser: &FakeBrowser, approval: Approval) {
        browser.approvals.lock().unwrap().push_back(approval);
    }

    fn copies(ctx: &ToolContext) -> usize {
        std::fs::read_dir(copies_root(&ctx.data_dir)).map_or(0, |dir| dir.count())
    }

    #[tokio::test(start_paused = true)]
    async fn an_allowed_upload_sends_a_copy_to_that_tab_and_site_only() {
        let (browser, ctx, home) = page().await;
        let file = home.file("Downloads/report.pdf", "pdf");
        answer(&browser, Approval::Allowed);
        // The file inputs before and after the click: the picker took the file.
        *browser.evaluations.lock().unwrap() =
            [Ok(json!("[[]]")), Ok(json!("[[[\"report.pdf\",3,1]]]"))].into();
        let result = upload(&ctx, "r1", &[&file], &home.guard()).await;
        assert_eq!(result, Ok(1));
        assert_eq!(
            approvals(&browser),
            [format!(
                "approve:t3:{:?}",
                ApprovalDetail::UploadFile {
                    name: "report.pdf".into(),
                    bytes: 3,
                    folder: "~/Downloads".into(),
                    site: "https://a.test".into(),
                }
            )]
        );
        let arms = arms(&browser);
        assert_eq!(arms.len(), 2, "{arms:?}");
        let copy = copies_root(&ctx.data_dir);
        assert!(
            arms[0].starts_with(&format!("arm:t3:https://a.test:{}", copy.display())),
            "{arms:?}"
        );
        assert!(
            arms[0].ends_with(&format!("{}report.pdf", std::path::MAIN_SEPARATOR)),
            "{arms:?}"
        );
        assert_eq!(arms[1], "arm:t3:https://a.test:");
        // The copy stays for the page to read.
        assert_eq!(copies(&ctx), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_copy_stays_for_a_page_that_keeps_the_file_in_no_input() {
        let (browser, ctx, home) = page().await;
        let file = home.file("Downloads/report.pdf", "pdf");
        answer(&browser, Approval::Allowed);
        // No file input in the document, before and after the click.
        *browser.evaluations.lock().unwrap() = [Ok(json!("[]"))].into();
        let result = upload(&ctx, "r1", &[&file], &home.guard()).await;
        assert_eq!(result, Ok(1));
        assert_eq!(copies(&ctx), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_users_answer_may_take_longer_than_the_gesture_limit() {
        let (browser, ctx, home) = page().await;
        // The fake is behind an Arc: rebuild it with a slow answer.
        drop((browser, ctx));
        let slow = FakeBrowser {
            accepts_files: true,
            approval_delay: Duration::from_secs(90),
            ..FakeBrowser::new()
        };
        *slow.tabs.lock().unwrap() = vec![TabInfo {
            url: "https://a.test/form".into(),
            active: true,
            number: 3,
            opened_by: TabOwner::Agent,
            control: Some(ControlState::Agent),
            ..TabInfo::default()
        }];
        let (browser, ctx) = context(slow);
        let snapshotter = snapshotter(&ctx);
        let look = snapshotter.take_snapshot(ctx.browser.as_ref(), Default::default());
        as_external(look).await.unwrap();
        let file = home.file("Downloads/report.pdf", "pdf");
        answer(&browser, Approval::Allowed);
        *browser.evaluations.lock().unwrap() =
            [Ok(json!("[[]]")), Ok(json!("[[[\"report.pdf\",3,1]]]"))].into();
        // From outside a gesture stops after 30 s; the user answered after 90 s.
        let result = as_external(upload(&ctx, "r1", &[&file], &home.guard())).await;
        assert_eq!(result, Ok(1));
        assert_eq!(approvals(&browser).len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_pick_disarms_and_removes_the_copy() {
        let (browser, ctx, home) = page().await;
        let file = home.file("Downloads/report.pdf", "pdf");
        answer(&browser, Approval::Allowed);
        *browser.evaluations.lock().unwrap() = [Err("page is gone".to_owned())].into();
        let result = upload(&ctx, "r1", &[&file], &home.guard()).await;
        assert_eq!(result, Err("page is gone".to_owned()));
        assert_eq!(
            arms(&browser).last().map(String::as_str),
            Some("arm:t3:https://a.test:")
        );
        assert_eq!(copies(&ctx), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_denied_or_unanswered_upload_attaches_nothing() {
        for (approval, error) in [
            (Approval::Denied, NOT_ALLOWED.to_owned()),
            (
                Approval::TimedOut,
                format!("{NOT_ALLOWED}: no answer in 2 minutes"),
            ),
        ] {
            let (browser, ctx, home) = page().await;
            let file = home.file("Downloads/report.pdf", "pdf");
            answer(&browser, approval);
            let result = upload(&ctx, "r1", &[&file], &home.guard()).await;
            assert_eq!(result, Err(error));
            assert_eq!(approvals(&browser).len(), 1);
            assert!(arms(&browser).is_empty());
            assert_eq!(copies(&ctx), 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_site_or_tab_change_before_the_answer_refuses() {
        let changes: [fn(&FakeBrowser); 2] = [
            |browser| browser.tabs.lock().unwrap()[0].url = "https://evil.test/".into(),
            |browser| {
                let mut tabs = browser.tabs.lock().unwrap();
                tabs[0].active = false;
                tabs.push(TabInfo {
                    url: "https://a.test/other".into(),
                    active: true,
                    number: 4,
                    ..TabInfo::default()
                });
            },
        ];
        for change in changes {
            let (browser, ctx, home) = page().await;
            let file = home.file("Downloads/report.pdf", "pdf");
            answer(&browser, Approval::Allowed);
            *browser.on_approval.lock().unwrap() = Some(Box::new(change));
            let error = upload(&ctx, "r1", &[&file], &home.guard())
                .await
                .unwrap_err();
            assert!(error.contains("the page changed"), "{error}");
            assert!(arms(&browser).is_empty());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_file_changed_after_the_question_is_refused() {
        let (browser, ctx, home) = page().await;
        let file = home.file("Downloads/report.pdf", "pdf");
        answer(&browser, Approval::Allowed);
        let swapped = file.clone();
        *browser.on_approval.lock().unwrap() = Some(Box::new(move |_: &FakeBrowser| {
            std::fs::write(&swapped, "something else").unwrap();
        }));
        let error = upload(&ctx, "r1", &[&file], &home.guard())
            .await
            .unwrap_err();
        assert!(
            error.contains("changed after the user was asked"),
            "{error}"
        );
        assert!(arms(&browser).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn the_copy_changed_after_the_question_is_refused() {
        let (browser, ctx, home) = page().await;
        let file = home.file("Downloads/report.pdf", "pdf");
        answer(&browser, Approval::Allowed);
        let root = copies_root(&ctx.data_dir);
        *browser.on_approval.lock().unwrap() = Some(Box::new(move |_: &FakeBrowser| {
            let dir = std::fs::read_dir(&root).unwrap().next().unwrap().unwrap();
            std::fs::write(dir.path().join("report.pdf"), "other bytes").unwrap();
        }));
        let error = upload(&ctx, "r1", &[&file], &home.guard())
            .await
            .unwrap_err();
        assert!(
            error.contains("changed after the user was asked"),
            "{error}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn several_big_or_secret_files_never_reach_the_user() {
        let (browser, ctx, home) = page().await;
        let file = home.file("Downloads/report.pdf", "pdf");
        let other = home.file("Downloads/other.pdf", "pdf");
        assert_eq!(
            upload(&ctx, "r1", &[&file, &other], &home.guard()).await,
            Err("pass one file per call. Ask again for the next one".to_owned())
        );
        assert!(upload(&ctx, "r1", &[], &home.guard()).await.is_err());
        let big = home.file("Downloads/big.bin", "");
        std::fs::File::options()
            .write(true)
            .open(&big)
            .unwrap()
            .set_len(MAX_BYTES + 1)
            .unwrap();
        assert_eq!(
            upload(&ctx, "r1", &[&big], &home.guard()).await,
            Err("the file is over the limit of 200 MB per call".to_owned())
        );
        for secret in [
            home.file(".ssh/id_ed25519", "key"),
            home.file("Desktop/id_rsa", "key"),
            home.file("Desktop/a.txt", "-----BEGIN RSA PRIVATE KEY-----"),
        ] {
            assert_eq!(
                upload(&ctx, "r1", &[&secret], &home.guard()).await,
                Err(refusal(&secret))
            );
        }
        assert!(approvals(&browser).is_empty());
        assert_eq!(copies(&ctx), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_site_too_long_to_show_whole_is_refused_without_a_question() {
        let long = "a".repeat(52);
        for url in [
            // A shared hosting suffix: cutting would leave only vercel.app.
            format!("https://{long}.vercel.app/upload"),
            // Two labels: cutting would lose the front of the registered name.
            format!("https://{long}-google.com/upload"),
        ] {
            let (browser, ctx, home) = page().await;
            browser.tabs.lock().unwrap()[0].url = url.clone();
            let file = home.file("Downloads/report.pdf", "pdf");
            let error = upload(&ctx, "r1", &[&file], &home.guard())
                .await
                .unwrap_err();
            assert!(error.contains("address is too long"), "{url}: {error}");
            assert!(approvals(&browser).is_empty());
            assert_eq!(copies(&ctx), 0);
        }
        // SITE_LIMIT characters still fit on the line whole.
        let (browser, ctx, home) = page().await;
        let host = format!(
            "{}.vercel.app",
            "b".repeat(SITE_LIMIT - "https://.vercel.app".len())
        );
        browser.tabs.lock().unwrap()[0].url = format!("https://{host}/");
        answer(&browser, Approval::Denied);
        let file = home.file("Downloads/report.pdf", "pdf");
        let _ = upload(&ctx, "r1", &[&file], &home.guard()).await;
        let asked = approvals(&browser);
        assert!(
            asked[0].contains(&format!("site: \"https://{host}\"")),
            "{asked:?}"
        );
    }

    #[test]
    fn copies_of_an_earlier_run_are_cleared() {
        let home = Home::new();
        let root = copies_root(&home.0);
        std::fs::create_dir_all(root.join("1-2-3")).unwrap();
        std::fs::write(root.join("1-2-3/report.pdf"), "x").unwrap();
        clear_copies(&home.0);
        assert!(!root.exists());
    }

    #[tokio::test(start_paused = true)]
    async fn a_tab_the_user_holds_is_refused_without_a_question() {
        let (browser, ctx, home) = page().await;
        browser.tabs.lock().unwrap()[0].control = Some(ControlState::UserTookOver);
        let file = home.file("Downloads/report.pdf", "pdf");
        let error = upload(&ctx, "r1", &[&file], &home.guard())
            .await
            .unwrap_err();
        assert!(error.contains("the user has control"), "{error}");
        assert!(approvals(&browser).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn the_tool_asks_an_outside_caller_and_not_an_in_app_one() {
        let (browser, ctx, home) = page().await;
        let file = home.file("Downloads/report.pdf", "pdf");
        let args = json!({ "ref": "r1", "paths": [file] });
        // In the app: no question. The files are for the selected tab, in any frame of it.
        let _ = call(&BrowserFileUpload, &ctx, args.clone()).await;
        assert!(approvals(&browser).is_empty());
        assert!(
            arms(&browser)[0].starts_with("arm:t3:-:"),
            "{:?}",
            arms(&browser)
        );
        // From outside the process guard judges the path; whether it lets the temp
        // folder through depends on where TMPDIR is, and nothing is armed unasked.
        browser.calls.lock().unwrap().clear();
        let _ = as_external(call(&BrowserFileUpload, &ctx, args)).await;
        assert_eq!(arms(&browser).is_empty(), approvals(&browser).is_empty());
    }
}
