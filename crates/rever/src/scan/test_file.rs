//! The file an exploring API scan gives a page that asks for one: one of its own, so that no
//! file of the user leaves the machine.

use std::path::{Path, PathBuf};

use rever_tools_browser::test_files::{CSV, JPG, JSON, PDF, PNG, TXT};

use super::ScanRun;

/// What a file of each kind holds. A page that takes any file gets the first one, since
/// most of those ask for a picture.
const KINDS: [(&str, &[u8]); 7] = [
    ("png", PNG),
    ("jpg", JPG),
    ("jpeg", JPG),
    ("pdf", PDF),
    ("csv", CSV),
    ("json", JSON),
    ("txt", TXT),
];

/// The ending and the content for a page that takes files with one of the endings `kinds`.
fn content(kinds: &[&str]) -> (String, &'static [u8]) {
    let kinds: Vec<String> = kinds.iter().map(|kind| kind.to_lowercase()).collect();
    let known = KINDS
        .iter()
        .find(|(kind, _)| kinds.is_empty() || kinds.iter().any(|k| k == kind));
    match (known, kinds.first()) {
        (Some((kind, bytes)), _) => ((*kind).to_owned(), bytes),
        // Nobody here can write a file of that kind. Its name is right at least.
        (None, Some(kind)) => {
            let kind = kind
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .take(8)
                .collect();
            (kind, TXT)
        }
        (None, None) => ("txt".to_owned(), TXT),
    }
}

impl ScanRun {
    /// What such a file is called, without its ending.
    pub(crate) fn file_name(&self) -> &str {
        self.own_mark.as_deref().unwrap_or("rever test")
    }

    /// Whether the page in the scan's tab `tab` gets a file of the scan. On the user's own site a
    /// page can take one at once in place of theirs, so a walk without a model gives none there.
    pub(crate) fn gives_files(&self, tab: Option<usize>) -> bool {
        let of_presser = |tab: usize| {
            let pressers = self.pool.iter().filter(|turn| turn.presser.is_some());
            pressers
                .filter_map(|turn| self.tab_of_turn(turn))
                .any(|at| at == tab)
        };
        !self.has_own_yes() || tab.is_some_and(|tab| !of_presser(tab))
    }

    /// A file for a page that takes the endings `kinds`, written below the app's `data`
    /// folder. On the user's own site its name has the mark of the scan.
    pub(crate) fn file_for(&self, kinds: &[&str], data: &Path) -> Option<PathBuf> {
        let (kind, bytes) = content(kinds);
        let folder = data.join("scan-files");
        std::fs::create_dir_all(&folder).ok()?;
        let name = self.file_name();
        let file = folder.join(format!("{name}.{kind}"));
        std::fs::write(&file, bytes).ok()?;
        Some(file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_gets_a_file_of_a_kind_it_takes() {
        for (kinds, kind, starts) in [
            (&[][..], "png", &PNG[..4]),
            (&["pdf", "PNG"], "png", &PNG[..4]),
            (&["pdf"], "pdf", b"%PDF"),
            (&["csv", "xlsx"], "csv", b"name"),
            (&["xlsx"], "xlsx", b"This"),
        ] {
            let (ending, bytes) = content(kinds);
            assert_eq!((&*ending, &bytes[..4]), (kind, starts), "{kinds:?}");
        }
    }

    #[test]
    fn the_file_is_the_scans_own_and_has_its_mark() {
        let data = std::env::temp_dir().join(format!("rever-scan-file-{}", std::process::id()));
        let mut scan = ScanRun::api_scan("http://127.0.0.1:8099/", None);
        let named = |scan: &ScanRun| {
            let file = scan.file_for(&["txt"], &data).unwrap();
            assert_eq!(std::fs::read(&file).unwrap(), TXT);
            file.file_name().unwrap().to_string_lossy().into_owned()
        };
        assert_eq!(named(&scan), "rever test.txt");
        scan.own_mark = Some("rever test 7f3a".to_owned());
        assert_eq!(named(&scan), "rever test 7f3a.txt");
        std::fs::remove_dir_all(data).unwrap();
    }
}
