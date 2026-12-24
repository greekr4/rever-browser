//! Files an agent hands to the next file picker of one tab. An outside agent's files are
//! bound to the origin the user allowed too, and every arm runs out after a few seconds,
//! so a picker another page opens later never gets them.

use std::path::PathBuf;
use std::time::{Duration, Instant};

/// How long armed files wait for their picker: the click and a second of polling.
const ARM_TTL: Duration = Duration::from_secs(10);

/// The files of one upload. A tab has one arm at most.
pub(crate) struct UploadArm {
    /// The number of the upload the files are for.
    upload: u64,
    paths: Vec<PathBuf>,
    /// The number of the tab whose picker gets them.
    tab: u32,
    /// The origin that picker must have; `None` for the app's own agents.
    origin: Option<String>,
    until: Instant,
}

/// Arm the `paths` of the upload `upload` for a picker of its tab (`target`: the tab's
/// number, and the origin the picker must have). An empty list ends the upload: its files
/// are taken back when no picker asked for them, and the answer is whether one took them
/// (`taken` holds the uploads it is true for).
pub(crate) fn arm(
    armed: &mut Vec<UploadArm>,
    taken: &mut Vec<u64>,
    upload: u64,
    paths: Vec<String>,
    (tab, origin): (u32, Option<String>),
    now: Instant,
) -> bool {
    armed.retain(|armed| armed.upload != upload && now < armed.until);
    if !paths.is_empty() {
        disarm(armed, tab);
        armed.push(UploadArm {
            upload,
            paths: paths.into_iter().map(PathBuf::from).collect(),
            tab,
            origin,
            until: now + ARM_TTL,
        });
    }
    let before = taken.len();
    taken.retain(|done| *done != upload);
    taken.len() < before
}

/// Take back the files armed for the tab `number`: the user holds it now.
pub(crate) fn disarm(armed: &mut Vec<UploadArm>, number: u32) {
    armed.retain(|armed| armed.tab != number);
}

/// The files for a picker of tab `number` opened by a document of `origin`, with the
/// number of their upload. A picker of another tab or origin gets nothing and the files
/// stay for theirs; an arm past its time is dropped, and so is the one of a tab the user
/// holds (`held`).
pub(crate) fn take_for(
    armed: &mut Vec<UploadArm>,
    number: u32,
    origin: &str,
    held: bool,
    now: Instant,
) -> Option<(u64, Vec<PathBuf>)> {
    armed.retain(|armed| now < armed.until);
    if held {
        disarm(armed, number);
    }
    let at = armed.iter().position(|armed| {
        armed.tab == number && armed.origin.as_deref().is_none_or(|from| from == origin)
    })?;
    let armed = armed.swap_remove(at);
    Some((armed.upload, armed.paths))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANY: &str = "https://any.test";

    /// Arm `path` for a picker of the tab `tab`, or end the upload without one.
    fn upload(
        armed: &mut Vec<UploadArm>,
        taken: &mut Vec<u64>,
        upload: u64,
        tab: u32,
        path: Option<&str>,
        now: Instant,
    ) -> bool {
        let paths = path.map(str::to_owned).into_iter().collect();
        arm(armed, taken, upload, paths, (tab, None), now)
    }

    /// The files of upload 1 for tab 3, from the `origin` the user allowed.
    fn armed(origin: Option<&str>, now: Instant) -> Vec<UploadArm> {
        let mut armed = Vec::new();
        let paths = vec!["/copy/report.pdf".into()];
        let target = (3, origin.map(str::to_owned));
        assert!(!arm(&mut armed, &mut Vec::new(), 1, paths, target, now));
        armed
    }

    #[test]
    fn two_uploads_at_once_each_get_their_own_files() {
        let now = Instant::now();
        let (mut armed, mut taken) = (Vec::new(), Vec::new());
        upload(&mut armed, &mut taken, 1, 4, Some("/a.pdf"), now);
        upload(&mut armed, &mut taken, 2, 5, Some("/b.pdf"), now);
        // The picker of the first tab opens after the second upload began.
        assert_eq!(
            take_for(&mut armed, 4, ANY, false, now),
            Some((1, vec![PathBuf::from("/a.pdf")]))
        );
        taken.push(1);
        // The page of the second upload opened no picker: only the first one hears yes.
        assert!(!upload(&mut armed, &mut taken, 2, 5, None, now));
        assert!(upload(&mut armed, &mut taken, 1, 4, None, now));
        assert!(armed.is_empty());
    }

    #[test]
    fn each_upload_hears_of_its_own_files_only() {
        let now = Instant::now();
        let (mut armed, mut taken) = (Vec::new(), Vec::new());
        // A second upload into the same tab starts before the first one asks, and a
        // picker takes its file.
        upload(&mut armed, &mut taken, 1, 9, Some("/a.pdf"), now);
        upload(&mut armed, &mut taken, 2, 9, Some("/b.pdf"), now);
        let (asked, paths) = take_for(&mut armed, 9, ANY, false, now).unwrap();
        assert_eq!((asked, paths), (2, vec![PathBuf::from("/b.pdf")]));
        taken.push(asked);
        assert!(!upload(&mut armed, &mut taken, 1, 9, None, now));
        assert!(upload(&mut armed, &mut taken, 2, 9, None, now));
        // Told once.
        assert!(!upload(&mut armed, &mut taken, 2, 9, None, now));
        // The end of one upload leaves the files of the next one armed.
        upload(&mut armed, &mut taken, 3, 9, Some("/c.pdf"), now);
        upload(&mut armed, &mut taken, 2, 9, None, now);
        assert_eq!(armed.len(), 1);
        upload(&mut armed, &mut taken, 3, 9, None, now);
        assert!(armed.is_empty());
    }

    #[test]
    fn only_the_allowed_tab_and_origin_get_the_files() {
        let now = Instant::now();
        let mut arm = armed(Some("https://a.test"), now);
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
        for origin in [Some("https://a.test"), None] {
            let mut arm = armed(origin, now);
            // A picker of another tab the user holds leaves them.
            assert_eq!(take_for(&mut arm, 4, "https://a.test", true, now), None);
            assert_eq!(arm.len(), 1);
            assert_eq!(take_for(&mut arm, 3, "https://a.test", true, now), None);
            // The files are gone, also for the agent's next try.
            assert!(arm.is_empty());
        }
    }

    #[test]
    fn an_arm_runs_out() {
        let now = Instant::now();
        let mut arm = armed(None, now);
        assert_eq!(take_for(&mut arm, 3, ANY, false, now + ARM_TTL), None);
        assert!(arm.is_empty());
        // The app's own agents: a picker of any origin in that tab, within the time.
        let mut arm = armed(None, now);
        assert!(take_for(&mut arm, 3, ANY, false, now).is_some());
    }
}
