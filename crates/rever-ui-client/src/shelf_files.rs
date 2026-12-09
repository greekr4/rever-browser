//! The shelf on disk: one JSON file per site in a folder of the data dir.
//!
//! A saved request can hold a `Cookie` or an `Authorization` header, so the folder is
//! the user's alone (0o700) and so is every file (0o600).

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use rever_cli_spec::shelf::{SHELF_VERSION, ShelfSite};

/// The file of a site: its origin with everything but letters, digits, `.` and `-`
/// turned into `_`, e.g. `https_api.example.com.json`.
pub fn file_name(base_url: &str) -> String {
    let mut slug = String::with_capacity(base_url.len());
    for c in base_url.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '-') {
            slug.push(c);
        } else if !slug.ends_with('_') {
            slug.push('_');
        }
    }
    format!("{slug}.json")
}

#[derive(Debug)]
pub struct ShelfFiles {
    dir: PathBuf,
    /// Files that exist but did not read as a site. They are left as they are: writing
    /// the site again would replace whatever the user had saved in them.
    unreadable: BTreeSet<PathBuf>,
}

impl ShelfFiles {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            unreadable: BTreeSet::new(),
        }
    }

    /// Every site file that reads, in base URL order. A missing folder is an empty shelf.
    pub fn load(&mut self) -> Vec<ShelfSite> {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut sites = Vec::new();
        for path in entries.flatten().map(|entry| entry.path()) {
            if path.extension().is_none_or(|extension| extension != "json") {
                continue;
            }
            match read_site(&path) {
                Ok(site) => sites.push(site),
                Err(error) => {
                    eprintln!(
                        "rever: {}: {error}; the file is left as it is",
                        path.display()
                    );
                    self.unreadable.insert(path);
                }
            }
        }
        sites.sort_by(|a, b| a.base_url.cmp(&b.base_url));
        sites
    }

    /// Writes the site's file through a temporary file and a rename, so a crash
    /// mid-write leaves the previous file whole.
    pub fn save(&self, site: &ShelfSite) -> io::Result<()> {
        let path = self.dir.join(file_name(&site.base_url));
        if self.unreadable.contains(&path) {
            return Err(io::Error::other(
                "the file of this site did not read and is kept as it is",
            ));
        }
        create_private_dir(&self.dir)?;
        let temporary = path.with_extension("json.tmp");
        write_private(&temporary, &serde_json::to_string(site)?)?;
        fs::rename(&temporary, &path)
    }

    /// Deletes the site's file. A file that is not there is not an error.
    pub fn remove(&self, base_url: &str) -> io::Result<()> {
        match fs::remove_file(self.dir.join(file_name(base_url))) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }
}

fn read_site(path: &Path) -> io::Result<ShelfSite> {
    let site: ShelfSite = serde_json::from_str(&fs::read_to_string(path)?)?;
    if site.version > SHELF_VERSION {
        return Err(io::Error::other("written by a newer version of the app"));
    }
    Ok(site)
}

fn create_private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

fn write_private(path: &Path, text: &str) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    // `mode` applies to a file this call creates: a temporary file a crash left behind
    // keeps the bits it had.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(text.as_bytes())
}

#[cfg(test)]
mod tests {
    use rever_cli_spec::cli_spec::CapturedCall;
    use rever_cli_spec::shelf::Shelf;

    use super::*;

    /// A fresh folder per test under the system temp dir; no tempfile crate.
    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rever-ui-client-test-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn site(url: &str) -> ShelfSite {
        let mut shelf = Shelf::default();
        shelf.ingest(
            &[CapturedCall {
                request_id: "1".to_owned(),
                method: "GET".to_owned(),
                url: url.to_owned(),
                status: Some(200),
                ..CapturedCall::default()
            }],
            1_000,
        );
        shelf.sites()[0].clone()
    }

    #[test]
    fn file_name_is_the_origin_without_path_characters() {
        assert_eq!(
            [
                file_name("https://api.example.com"),
                file_name("http://localhost:8099"),
                file_name("http://[::1]:3000"),
            ],
            [
                "https_api.example.com.json",
                "http_localhost_8099.json",
                "http_1_3000.json",
            ]
        );
    }

    #[test]
    fn missing_folder_loads_as_an_empty_shelf() {
        assert!(ShelfFiles::new(temp_dir("missing")).load().is_empty());
    }

    #[test]
    fn saved_sites_load_back_in_base_url_order() {
        let dir = temp_dir("roundtrip");
        let files = ShelfFiles::new(&dir);
        let (b, a) = (site("https://b.test/x"), site("https://a.test/users/7"));
        files.save(&b).unwrap();
        files.save(&a).unwrap();
        assert_eq!(ShelfFiles::new(&dir).load(), [a, b]);
        assert!(!dir.join("https_a.test.json.tmp").exists());
    }

    #[cfg(unix)]
    #[test]
    fn folder_and_files_are_readable_by_the_user_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("private");
        let files = ShelfFiles::new(&dir);
        // A temporary file left by a crash, readable by everyone.
        fs::create_dir_all(&dir).unwrap();
        let stale = dir.join("https_a.test.json.tmp");
        fs::write(&stale, "x").unwrap();
        fs::set_permissions(&stale, fs::Permissions::from_mode(0o644)).unwrap();
        files.save(&site("https://a.test/x")).unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir.join("https_a.test.json")), 0o600);

        let fresh = temp_dir("private-fresh");
        ShelfFiles::new(&fresh)
            .save(&site("https://a.test/x"))
            .unwrap();
        assert_eq!(mode(&fresh), 0o700);
    }

    #[test]
    fn unreadable_file_is_skipped_and_never_written_over() {
        let dir = temp_dir("corrupt");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("https_a.test.json");
        fs::write(&path, "{ not json").unwrap();
        fs::write(dir.join("notes.txt"), "not a site").unwrap();
        let mut files = ShelfFiles::new(&dir);
        assert!(files.load().is_empty());
        assert!(files.save(&site("https://a.test/x")).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "{ not json");
        // Another site still saves.
        files.save(&site("https://b.test/x")).unwrap();
    }

    #[test]
    fn file_of_a_newer_version_is_left_alone() {
        let dir = temp_dir("newer");
        let mut newer = site("https://a.test/x");
        newer.version = SHELF_VERSION + 1;
        ShelfFiles::new(&dir).save(&newer).unwrap();
        let mut files = ShelfFiles::new(&dir);
        assert!(files.load().is_empty());
        assert!(files.save(&site("https://a.test/x")).is_err());
    }

    #[test]
    fn removing_a_site_deletes_its_file_and_a_missing_file_is_fine() {
        let dir = temp_dir("remove");
        let files = ShelfFiles::new(&dir);
        files.save(&site("https://a.test/x")).unwrap();
        files.remove("https://a.test").unwrap();
        files.remove("https://a.test").unwrap();
        assert!(ShelfFiles::new(&dir).load().is_empty());
    }
}
