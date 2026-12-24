//! Files an agent hands to the next file picker. An outside agent's files are bound to
//! the tab and the origin the user allowed, and every arm runs out after a few seconds,
//! so a picker another page opens later never gets them.

use std::path::PathBuf;
use std::time::{Duration, Instant};

/// How long armed files wait for their picker: the click and a second of polling.
const ARM_TTL: Duration = Duration::from_secs(10);

pub(crate) struct UploadArm {
    /// The number of the upload the files are for.
    upload: u64,
    paths: Vec<PathBuf>,
    /// The tab number and origin a picker must have; `None` for the app's own agents.
    target: Option<(u32, String)>,
    until: Instant,
}

/// Arm the `paths` of the upload `upload`. An empty list ends it: its files are taken
/// back when no picker asked for them, those another upload armed since stay, and the
/// answer is whether a picker took them (`taken` holds the uploads it is true for).
/// shortcut: one place for the whole app, so a second upload replaces files no picker
/// asked for yet; keep one per tab when two tabs upload at the same time.
pub(crate) fn arm(
    armed: &mut Option<UploadArm>,
    taken: &mut Vec<u64>,
    upload: u64,
    paths: Vec<String>,
    target: Option<(u32, String)>,
    now: Instant,
) -> bool {
    if !paths.is_empty() {
        *armed = Some(UploadArm {
            upload,
            paths: paths.into_iter().map(PathBuf::from).collect(),
            target,
            until: now + ARM_TTL,
        });
    } else if armed.as_ref().is_some_and(|armed| armed.upload == upload) {
        *armed = None;
    }
    let before = taken.len();
    taken.retain(|done| *done != upload);
    taken.len() < before
}

/// The files for a picker of tab `number` opened by a document of `origin`, with the
/// number of their upload. A picker of another tab or origin gets nothing and the files
/// stay for theirs; an arm past its time is dropped, and so is one that meets a tab the
/// user holds (`held`).
pub(crate) fn take_for(
    arm: &mut Option<UploadArm>,
    number: u32,
    origin: &str,
    held: bool,
    now: Instant,
) -> Option<(u64, Vec<PathBuf>)> {
    if held || arm.as_ref().is_some_and(|armed| now >= armed.until) {
        *arm = None;
    }
    let fits = arm.as_ref().is_some_and(|armed| {
        armed
            .target
            .as_ref()
            .is_none_or(|(tab, from)| *tab == number && from == origin)
    });
    if fits {
        arm.take().map(|armed| (armed.upload, armed.paths))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn armed(target: Option<(u32, String)>, now: Instant) -> Option<UploadArm> {
        let mut armed = None;
        let paths = vec!["/copy/report.pdf".into()];
        assert!(!arm(&mut armed, &mut Vec::new(), 1, paths, target, now));
        armed
    }

    #[test]
    fn each_upload_hears_of_its_own_files_only() {
        let now = Instant::now();
        let (mut armed, mut taken) = (None, Vec::new());
        let arm = |armed: &mut _, taken: &mut _, upload, paths: &[&str]| {
            let paths = paths.iter().map(|path| (*path).to_owned()).collect();
            super::arm(armed, taken, upload, paths, None, now)
        };
        // A second upload starts before the first one asks, and a picker takes its file.
        arm(&mut armed, &mut taken, 1, &["/a.pdf"]);
        arm(&mut armed, &mut taken, 2, &["/b.pdf"]);
        let (upload, paths) = take_for(&mut armed, 9, "https://any.test", false, now).unwrap();
        assert_eq!((upload, paths), (2, vec![PathBuf::from("/b.pdf")]));
        taken.push(upload);
        assert!(!arm(&mut armed, &mut taken, 1, &[]));
        assert!(arm(&mut armed, &mut taken, 2, &[]));
        // Told once.
        assert!(!arm(&mut armed, &mut taken, 2, &[]));
        // The end of one upload leaves the files of the next one armed.
        arm(&mut armed, &mut taken, 3, &["/c.pdf"]);
        arm(&mut armed, &mut taken, 2, &[]);
        assert!(armed.is_some());
        arm(&mut armed, &mut taken, 3, &[]);
        assert!(armed.is_none());
    }

    #[test]
    fn only_the_allowed_tab_and_origin_get_the_files() {
        let now = Instant::now();
        let mut arm = armed(Some((3, "https://a.test".into())), now);
        assert_eq!(take_for(&mut arm, 4, "https://a.test", false, now), None);
        assert_eq!(take_for(&mut arm, 3, "https://ads.test", false, now), None);
        assert_eq!(take_for(&mut arm, 3, "null", false, now), None);
        assert_eq!(
            take_for(&mut arm, 3, "https://a.test", false, now),
            Some((1, vec![PathBuf::from("/copy/report.pdf")]))
        );
        // Taken once.
        assert_eq!(take_for(&mut arm, 3, "https://a.test", false, now), None);
    }

    #[test]
    fn a_tab_the_user_holds_or_stopped_never_gets_armed_files() {
        let now = Instant::now();
        let mut arm = armed(Some((3, "https://a.test".into())), now);
        assert_eq!(take_for(&mut arm, 3, "https://a.test", true, now), None);
        // The files are gone, also for the agent's next try.
        assert!(arm.is_none());
        let mut arm = armed(None, now);
        assert_eq!(take_for(&mut arm, 3, "https://a.test", true, now), None);
    }

    #[test]
    fn an_arm_runs_out() {
        let now = Instant::now();
        let mut arm = armed(None, now);
        assert_eq!(
            take_for(&mut arm, 9, "https://any.test", false, now + ARM_TTL),
            None
        );
        assert!(arm.is_none());
        // The app's own agents: any picker within the time.
        let mut arm = armed(None, now);
        assert!(take_for(&mut arm, 9, "https://any.test", false, now).is_some());
    }
}
