//! Files an agent hands to the next file picker. An outside agent's files are bound to
//! the tab and the origin the user allowed, and every arm runs out after a few seconds,
//! so a picker another page opens later never gets them.

use std::path::PathBuf;
use std::time::{Duration, Instant};

/// How long armed files wait for their picker: the click and a second of polling.
const ARM_TTL: Duration = Duration::from_secs(10);

pub(crate) struct UploadArm {
    paths: Vec<PathBuf>,
    /// The tab number and origin a picker must have; `None` for the app's own agents.
    target: Option<(u32, String)>,
    until: Instant,
}

impl UploadArm {
    /// `None` for an empty list, which takes back files no picker asked for.
    pub(crate) fn new(
        paths: Vec<String>,
        target: Option<(u32, String)>,
        now: Instant,
    ) -> Option<Self> {
        (!paths.is_empty()).then(|| Self {
            paths: paths.into_iter().map(PathBuf::from).collect(),
            target,
            until: now + ARM_TTL,
        })
    }
}

/// The files for a picker of tab `number` opened by a document of `origin`. A picker
/// of another tab or origin gets nothing and the files stay for theirs; an arm past
/// its time is dropped.
pub(crate) fn take_for(
    arm: &mut Option<UploadArm>,
    number: u32,
    origin: &str,
    now: Instant,
) -> Option<Vec<PathBuf>> {
    if arm.as_ref().is_some_and(|armed| now >= armed.until) {
        *arm = None;
    }
    let fits = arm.as_ref().is_some_and(|armed| {
        armed
            .target
            .as_ref()
            .is_none_or(|(tab, from)| *tab == number && from == origin)
    });
    if fits {
        arm.take().map(|armed| armed.paths)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn armed(target: Option<(u32, String)>, now: Instant) -> Option<UploadArm> {
        UploadArm::new(vec!["/copy/report.pdf".into()], target, now)
    }

    #[test]
    fn only_the_allowed_tab_and_origin_get_the_files() {
        let now = Instant::now();
        let mut arm = armed(Some((3, "https://a.test".into())), now);
        assert_eq!(take_for(&mut arm, 4, "https://a.test", now), None);
        assert_eq!(take_for(&mut arm, 3, "https://ads.test", now), None);
        assert_eq!(take_for(&mut arm, 3, "null", now), None);
        assert_eq!(
            take_for(&mut arm, 3, "https://a.test", now),
            Some(vec![PathBuf::from("/copy/report.pdf")])
        );
        // Taken once.
        assert_eq!(take_for(&mut arm, 3, "https://a.test", now), None);
    }

    #[test]
    fn an_arm_runs_out_and_an_empty_list_disarms() {
        let now = Instant::now();
        let mut arm = armed(None, now);
        assert_eq!(
            take_for(&mut arm, 9, "https://any.test", now + ARM_TTL),
            None
        );
        assert!(arm.is_none());
        assert!(UploadArm::new(Vec::new(), None, now).is_none());
        // The app's own agents: any picker within the time.
        let mut arm = armed(None, now);
        assert!(take_for(&mut arm, 9, "https://any.test", now).is_some());
    }
}
