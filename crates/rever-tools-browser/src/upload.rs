//! `browser_file_upload` for an outside caller. A page that gets a file can send it
//! anywhere, so every upload waits for the user's Allow on the pill of that tab, and
//! a path guard refuses hidden, system and app files before the user is asked.
//! The file the user allowed is the file that is sent: it is checked again right
//! before the upload, and the upload stops when the file or the site changed.

use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

use rever_tools_api::handoff::{Approval, ApprovalKind, user_control_refusal};
use rever_tools_api::tool::ToolContext;
use serde_json::Value;

use crate::gestures::{entry, ref_element, upload_to_ref};

/// Files one call may attach.
pub const MAX_FILES: usize = 10;
/// Bytes one call may attach in total: 200 MB.
pub const MAX_TOTAL_BYTES: u64 = 200 * 1024 * 1024;
/// How long the pill waits for the user. Below the control client's 600 second limit.
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(120);
/// What an agent reads when the user did not press Allow.
pub const NOT_ALLOWED: &str = "the user did not allow this upload";

/// Where a file may come from: the user's home folder or an external disk, never a
/// hidden, system or app folder.
pub struct Guard {
    /// `None` refuses every path.
    home: Option<PathBuf>,
    data_dir: PathBuf,
}

/// A file the guard let through: its real path and what it was when the user was asked.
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

impl Stamp {
    fn of(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        let (dev, ino) = {
            use std::os::unix::fs::MetadataExt;
            (meta.dev(), meta.ino())
        };
        #[cfg(not(unix))]
        let (dev, ino) = (0, 0);
        Self {
            dev,
            ino,
            len: meta.len(),
            modified: meta.modified().ok(),
        }
    }
}

fn real_or_same(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

impl Guard {
    pub fn new(home: Option<&Path>, data_dir: &Path) -> Self {
        Self {
            home: home.filter(|home| home.is_absolute()).map(real_or_same),
            data_dir: real_or_same(data_dir),
        }
    }

    /// The guard of this process: `$HOME` and the app's data folder.
    pub fn of_process(data_dir: &Path) -> Self {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        Self::new(home.as_deref(), data_dir)
    }

    /// The file at `raw`, or one refusal that never says whether the file exists.
    pub fn check(&self, raw: &str) -> Result<Checked, String> {
        let refused = || {
            format!(
                "cannot upload {raw}: pass the absolute path of a regular file in your home folder, outside hidden, system and app folders"
            )
        };
        let path = Path::new(raw);
        if !path.is_absolute() {
            return Err(refused());
        }
        // Symlinks and `..` are resolved first, so the real path is judged.
        let real = path.canonicalize().map_err(|_| refused())?;
        if real.to_str().is_none() || !self.allows(&real) {
            return Err(refused());
        }
        let meta = std::fs::metadata(&real).map_err(|_| refused())?;
        if !meta.is_file() {
            return Err(refused());
        }
        Ok(Checked {
            stamp: Stamp::of(&meta),
            real,
        })
    }

    /// Whether `file` is still the very file the user allowed.
    fn unchanged(&self, file: &Checked) -> bool {
        let Ok(real) = file.real.canonicalize() else {
            return false;
        };
        real == file.real
            && std::fs::metadata(&real).is_ok_and(|meta| Stamp::of(&meta) == file.stamp)
    }

    fn allows(&self, real: &Path) -> bool {
        let Some(home) = &self.home else {
            return false;
        };
        if real.starts_with(&self.data_dir) || is_keychain(real) {
            return false;
        }
        if let Ok(below) = real.strip_prefix(home) {
            return !below.starts_with("Library") && !has_hidden_part(below);
        }
        // Outside the home folder only an external disk. A /Volumes path that leads
        // back into the system disk was resolved above and fails here.
        real.starts_with("/Volumes") && real.components().count() > 3 && !has_hidden_part(real)
    }
}

fn has_hidden_part(path: &Path) -> bool {
    path.components().any(|part| match part {
        Component::Normal(name) => name.to_string_lossy().starts_with('.'),
        _ => false,
    })
}

fn is_keychain(path: &Path) -> bool {
    path.components().any(|part| {
        let name = part.as_os_str().to_string_lossy().to_ascii_lowercase();
        name.ends_with(".keychain") || name.ends_with(".keychain-db") || name == "keychains"
    })
}

/// `1.2 MB`: a size the user reads at a glance.
fn size_text(bytes: u64) -> String {
    const UNITS: [&str; 3] = ["KB", "MB", "GB"];
    if bytes < 1024 {
        return format!("{bytes} bytes");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

/// One plain line of at most `max` characters: control and reordering characters
/// become spaces. `keep_end` cuts from the front, for a folder or a host.
fn plain(text: &str, max: usize, keep_end: bool) -> String {
    let clean: String = text
        .chars()
        .map(|c| {
            let hidden = matches!(
                c,
                '\u{00AD}'
                    | '\u{061C}'
                    | '\u{180E}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2069}'
                    | '\u{FEFF}'
            );
            if c.is_control() || hidden { ' ' } else { c }
        })
        .collect();
    let count = clean.chars().count();
    if count <= max {
        return clean;
    }
    if keep_end {
        let tail: String = clean.chars().skip(count - (max - 1)).collect();
        format!("…{tail}")
    } else {
        let head: String = clean.chars().take(max - 1).collect();
        format!("{}…", head.trim_end())
    }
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

/// The pill's detail line, built by the tool and never by the page: the site that
/// gets the files first, so a cut never hides it, then name, size and folder.
pub fn approval_detail(
    files: &[Checked],
    home: Option<&Path>,
    site: &str,
    frame: Option<&str>,
) -> String {
    let site = plain(site, 40, true);
    let to = match frame {
        Some(frame) => format!("To {} in a frame of {site}", plain(frame, 40, true)),
        None => format!("To {site}"),
    };
    let Some(first) = files.first() else {
        return to;
    };
    let name = first
        .real
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let name = plain(&name, 32, false);
    let folder = plain(&short_folder(&first.real, home), 24, true);
    let total: u64 = files.iter().map(|file| file.stamp.len).sum();
    match files.len() {
        1 => format!("{to}: {name} ({}) in {folder}", size_text(total)),
        n => format!(
            "{to}: {name} in {folder} and {} more ({} in all)",
            n - 1,
            size_text(total)
        ),
    }
}

/// The selected tab's number and the site it shows, as the app lists it.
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

/// The origin of the document the ref sits in, when it reads.
async fn frame_origin(ctx: &ToolContext, r: &str) -> Option<String> {
    let expression = format!(
        "(() => {{ const el = {}; return el ? el.ownerDocument.defaultView.location.origin : null; }})()",
        ref_element(r)
    );
    match ctx.browser.evaluate(&expression).await {
        Ok(Value::String(origin)) => Some(origin),
        _ => None,
    }
}

/// Attach `paths` to the file input `r` for an outside caller, after the user allowed
/// it on the pill of the selected tab.
pub async fn upload_for_outside(
    ctx: &ToolContext,
    r: &str,
    paths: &[&str],
    guard: &Guard,
) -> Result<usize, String> {
    if paths.is_empty() || paths.len() > MAX_FILES {
        return Err(format!("pass 1 to {MAX_FILES} files per call"));
    }
    entry(ctx, r)?;
    let files = paths
        .iter()
        .map(|path| guard.check(path))
        .collect::<Result<Vec<_>, _>>()?;
    let total: u64 = files.iter().map(|file| file.stamp.len).sum();
    if total > MAX_TOTAL_BYTES {
        return Err(format!(
            "the files come to {}. The limit is 200 MB per call",
            size_text(total)
        ));
    }
    let (number, site) = selected_site(ctx).await?;
    let frame = frame_origin(ctx, r).await;
    let other_frame = frame.as_deref().filter(|frame| *frame != site);
    let detail = approval_detail(&files, guard.home.as_deref(), &site, other_frame);
    let answer = ctx
        .browser
        .request_user_approval(number, ApprovalKind::UploadFile, detail, APPROVAL_TIMEOUT)
        .await?;
    match answer {
        Approval::Allowed => {}
        Approval::Denied => return Err(NOT_ALLOWED.to_owned()),
        Approval::TimedOut => return Err(format!("{NOT_ALLOWED}: no answer in 2 minutes")),
    }
    // The page or the file may have moved on while the user read the question.
    if selected_site(ctx).await? != (number, site) || frame_origin(ctx, r).await != frame {
        return Err(format!(
            "{NOT_ALLOWED}: the page changed while the user answered. Ask again"
        ));
    }
    if let Some(file) = files.iter().find(|file| !guard.unchanged(file)) {
        return Err(format!(
            "{NOT_ALLOWED}: {} changed after the user was asked. Ask again",
            file.real.display()
        ));
    }
    // shortcut: the engine opens the file by path a moment later; hand it an open
    // descriptor instead if the engine ever takes one.
    let real: Vec<&str> = files.iter().filter_map(|file| file.real.to_str()).collect();
    upload_to_ref(ctx, r, &real).await
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use rever_tools_api::caller::as_external;
    use rever_tools_api::handoff::ControlState;
    use rever_tools_api::tool::{TabInfo, TabOwner, unsupported};
    use serde_json::json;

    use super::*;
    use crate::browser::BrowserFileUpload;
    use crate::gestures::snapshotter;
    use crate::test_support::{FakeBrowser, call, context};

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
        home.file("Library/Keychains/login.keychain-db", "kc");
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
        let guard = home.guard();
        let refused = [
            // A dot folder and a dot file.
            home.path(".ssh/id_ed25519"),
            home.path("Downloads/.hidden.txt"),
            // Symlinks into refused folders.
            home.path("Downloads/keys/id_ed25519"),
            home.path("Downloads/lib/Keychains/login.keychain-db"),
            // `..` out of an allowed folder.
            home.path("Downloads/../.ssh/id_ed25519"),
            // Relative paths.
            "Downloads/report.pdf".to_owned(),
            "~/Downloads/report.pdf".to_owned(),
            // A folder, not a file.
            home.path("Downloads/folder"),
            // Under ~/Library, and the app's own data folder.
            home.path("Library/Keychains/login.keychain-db"),
            home.path("data/settings.json"),
            // System folders and a missing file.
            "/etc/hosts".to_owned(),
            "/dev/null".to_owned(),
            "/private/etc/hosts".to_owned(),
            home.path("Downloads/missing.pdf"),
        ];
        for path in &refused {
            let error = guard.check(path).expect_err(path);
            assert!(
                error.starts_with(&format!("cannot upload {path}: ")),
                "{error}"
            );
            // The same words for every refusal, so nobody learns whether it exists.
            assert!(
                !error.contains("not found") && !error.contains("exist"),
                "{error}"
            );
        }
        assert_eq!(guard.check(&normal).unwrap().real, PathBuf::from(&normal));
        #[cfg(unix)]
        assert_eq!(
            guard.check(&home.path("Downloads/alias.pdf")).unwrap().real,
            PathBuf::from(&normal)
        );
    }

    #[test]
    fn without_a_home_folder_nothing_passes() {
        let home = Home::new();
        let normal = home.file("Downloads/report.pdf", "pdf");
        assert!(Guard::new(None, &home.0).check(&normal).is_err());
    }

    #[test]
    fn the_detail_names_site_file_size_and_folder_in_plain_text() {
        let home = Home::new();
        let guard = home.guard();
        let one = guard
            .check(&home.file("Downloads/report.pdf", &"x".repeat(2048)))
            .unwrap();
        assert_eq!(
            approval_detail(
                std::slice::from_ref(&one),
                Some(&home.0),
                "https://shop.test",
                None
            ),
            "To https://shop.test: report.pdf (2.0 KB) in ~/Downloads"
        );
        let odd = guard
            .check(&home.file(
                "Downloads/a\u{202E}fdp.exe\u{7}and a very very long name.pdf",
                "x",
            ))
            .unwrap();
        let detail = approval_detail(
            &[odd, one],
            Some(&home.0),
            "https://shop.test",
            Some("https://pay.test"),
        );
        assert_eq!(
            detail,
            "To https://pay.test in a frame of https://shop.test: a fdp.exe and a very very long… in ~/Downloads and 1 more (2.0 KB in all)"
        );
        assert!(!detail.chars().any(|c| c.is_control() || c == '\u{202E}'));
    }

    #[test]
    fn sizes_read_at_a_glance() {
        assert_eq!(size_text(12), "12 bytes");
        assert_eq!(size_text(1536), "1.5 KB");
        assert_eq!(size_text(200 * 1024 * 1024), "200.0 MB");
    }

    /// A page with the button `r1` in tab t3 of https://a.test, and a home folder.
    async fn page() -> (Arc<FakeBrowser>, ToolContext, Home) {
        let browser = FakeBrowser::new();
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

    fn answer(browser: &FakeBrowser, approval: Approval) {
        browser.approvals.lock().unwrap().push_back(approval);
    }

    /// The fake has no file chooser, so an upload that got past the user's Allow
    /// ends at the engine's "unsupported".
    fn uploaded() -> Result<usize, String> {
        Err(unsupported("attaching files to a file input"))
    }

    #[tokio::test(start_paused = true)]
    async fn an_allowed_upload_asks_once_then_attaches() {
        let (browser, ctx, home) = page().await;
        let file = home.file("Downloads/report.pdf", "pdf");
        answer(&browser, Approval::Allowed);
        let result = upload_for_outside(&ctx, "r1", &[&file], &home.guard()).await;
        assert_eq!(result, uploaded());
        assert_eq!(
            approvals(&browser),
            ["approve:t3:UploadFile:To https://a.test: report.pdf (3 bytes) in ~/Downloads"]
        );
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
            let result = upload_for_outside(&ctx, "r1", &[&file], &home.guard()).await;
            assert_eq!(result, Err(error));
            assert_eq!(approvals(&browser).len(), 1);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_site_change_before_the_answer_refuses() {
        let (browser, ctx, home) = page().await;
        let file = home.file("Downloads/report.pdf", "pdf");
        answer(&browser, Approval::Allowed);
        *browser.on_approval.lock().unwrap() = Some(Box::new(|browser: &FakeBrowser| {
            browser.tabs.lock().unwrap()[0].url = "https://evil.test/".into();
        }));
        let error = upload_for_outside(&ctx, "r1", &[&file], &home.guard())
            .await
            .unwrap_err();
        assert!(error.contains("the page changed"), "{error}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_frame_of_another_site_is_named_and_must_stay() {
        let (browser, ctx, home) = page().await;
        let file = home.file("Downloads/report.pdf", "pdf");
        answer(&browser, Approval::Allowed);
        *browser.evaluations.lock().unwrap() = [
            Ok(json!("https://pay.test")),
            Ok(json!("https://other.test")),
        ]
        .into();
        let error = upload_for_outside(&ctx, "r1", &[&file], &home.guard())
            .await
            .unwrap_err();
        assert!(error.contains("the page changed"), "{error}");
        assert_eq!(
            approvals(&browser),
            [
                "approve:t3:UploadFile:To https://pay.test in a frame of https://a.test: report.pdf (3 bytes) in ~/Downloads"
            ]
        );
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
        let error = upload_for_outside(&ctx, "r1", &[&file], &home.guard())
            .await
            .unwrap_err();
        assert!(
            error.contains("changed after the user was asked"),
            "{error}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn too_many_or_too_big_files_never_reach_the_user() {
        let (browser, ctx, home) = page().await;
        let file = home.file("Downloads/report.pdf", "pdf");
        let eleven = vec![file.as_str(); MAX_FILES + 1];
        assert_eq!(
            upload_for_outside(&ctx, "r1", &eleven, &home.guard()).await,
            Err("pass 1 to 10 files per call".to_owned())
        );
        let big = home.file("Downloads/big.bin", "");
        std::fs::File::options()
            .write(true)
            .open(&big)
            .unwrap()
            .set_len(MAX_TOTAL_BYTES + 1)
            .unwrap();
        let error = upload_for_outside(&ctx, "r1", &[&big], &home.guard())
            .await
            .unwrap_err();
        assert!(error.contains("limit is 200 MB"), "{error}");
        let hidden = home.file(".ssh/id_ed25519", "key");
        assert!(
            upload_for_outside(&ctx, "r1", &[&hidden], &home.guard())
                .await
                .is_err()
        );
        assert!(approvals(&browser).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_tab_the_user_holds_is_refused_without_a_question() {
        let (browser, ctx, home) = page().await;
        browser.tabs.lock().unwrap()[0].control = Some(ControlState::UserTookOver);
        let file = home.file("Downloads/report.pdf", "pdf");
        let error = upload_for_outside(&ctx, "r1", &[&file], &home.guard())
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
        // In the app: today's path, no question.
        assert_eq!(
            call(&BrowserFileUpload, &ctx, args.clone()).await,
            Err(unsupported("attaching files to a file input"))
        );
        assert!(approvals(&browser).is_empty());
        // From outside, the process guard refuses a temp file and nobody is asked;
        // an allowed path then asks (see the tests above).
        let outside = as_external(call(&BrowserFileUpload, &ctx, args)).await;
        assert!(outside.unwrap_err().starts_with("cannot upload "));
        assert!(approvals(&browser).is_empty());
    }
}
