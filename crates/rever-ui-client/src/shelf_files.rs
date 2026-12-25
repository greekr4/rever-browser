//! The shelf on disk: one JSON file per site in a folder of the data dir.
//!
//! A saved request can hold a `Cookie` or an `Authorization` header, so the folder is
//! the user's alone (0o700) and so is every file (0o600).

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use rever_api_export::capture;
use rever_cli_spec::shelf::{SHELF_VERSION, SavedRequest, ShelfEndpoint, ShelfSite};
use rever_core::kept_file;
use rever_core::kept_list::KeptList;
use serde_json::Value;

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

pub struct ShelfFiles {
    dir: PathBuf,
    /// Files that did not read as a site when the shelf was loaded, and were not saved
    /// since. The shelf is without what they hold, also when they read again by now.
    unreadable: RefCell<BTreeSet<PathBuf>>,
    /// What the endpoints and the saved requests of a file hold that cannot be read. Every
    /// save of the file has it.
    kept: HashMap<PathBuf, [KeptList; 2]>,
    on_set_aside: Box<dyn Fn(String)>,
}

impl ShelfFiles {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            unreadable: RefCell::default(),
            kept: HashMap::new(),
            on_set_aside: Box::new(|_| {}),
        }
    }

    /// `tell` gets the new name of a file that did not read, when a save gives it one.
    pub fn on_set_aside(mut self, tell: impl Fn(String) + 'static) -> Self {
        self.on_set_aside = Box::new(tell);
        self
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
            match capture::read_site_keeping(&path) {
                Ok((site, kept)) => {
                    let unread = kept.iter().flat_map(KeptList::unread);
                    for name in unread {
                        eprintln!("rever: {}: {name} cannot be read", path.display());
                    }
                    sites.push(site);
                    self.kept.insert(path, kept);
                }
                Err(error) => {
                    eprintln!("rever: {}: {error}", path.display());
                    self.unreadable.get_mut().insert(path);
                }
            }
        }
        sites.sort_by(|a, b| a.base_url.cmp(&b.base_url));
        sites
    }

    /// Writes the site's file. One that did not read gets another name first, so that
    /// what the user had saved in it stays. One of a newer version of the app is good,
    /// and is not replaced.
    pub fn save(&self, site: &ShelfSite) -> io::Result<()> {
        let path = self.dir.join(file_name(&site.base_url));
        let unreadable = self.unreadable.borrow().contains(&path);
        if unreadable && is_newer(&path) {
            return Err(io::Error::other(
                "a newer version of the app wrote the file of this site, so it is kept as it is",
            ));
        }
        create_private_dir(&self.dir)?;
        let kept = self.kept.get(&path);
        let text = match kept.filter(|kept| kept.iter().any(|kept| !kept.is_empty())) {
            None => serde_json::to_vec(site)?,
            Some([endpoints, saved]) => {
                let mut file = serde_json::to_value(site)?;
                file["endpoints"] = Value::Array(endpoints.write(&site.endpoints)?);
                file["saved"] = Value::Array(saved.write(&site.saved)?);
                serde_json::to_vec(&file)?
            }
        };
        if let Some(aside) = kept_file::save_private(&path, &text, unreadable)? {
            eprintln!("rever: {} is kept as {aside}", path.display());
            (self.on_set_aside)(aside);
        }
        self.unreadable.borrow_mut().remove(&path);
        Ok(())
    }

    /// The names of what the site's file holds and this version cannot read.
    pub fn unread(&self, base_url: &str) -> Vec<String> {
        let kept = self.kept.get(&self.dir.join(file_name(base_url)));
        kept.into_iter()
            .flatten()
            .flat_map(KeptList::unread)
            .collect()
    }

    /// Deletes the site's file. A file that is not there is not an error, and one that did
    /// not read holds more than the site that is removed. Of one with entries that did not
    /// read those are left.
    pub fn remove(&self, base_url: &str) -> io::Result<()> {
        let path = self.dir.join(file_name(base_url));
        if self.unreadable.borrow().contains(&path) {
            return Ok(());
        }
        if !self.unread(base_url).is_empty()
            && let Some([endpoints, saved]) = self.kept.get(&path)
            && let Some(mut file) = kept_file::read_json::<Value>(&path)?
        {
            file["endpoints"] = Value::Array(endpoints.write::<ShelfEndpoint>(&[])?);
            file["saved"] = Value::Array(saved.write::<SavedRequest>(&[])?);
            return kept_file::save_private(&path, &serde_json::to_vec(&file)?, false).map(drop);
        }
        match fs::remove_file(path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }
}

fn is_newer(path: &Path) -> bool {
    let site = kept_file::read_json::<serde_json::Value>(path);
    let version = site
        .ok()
        .flatten()
        .and_then(|site| site["version"].as_u64());
    version.is_some_and(|version| version > u64::from(SHELF_VERSION))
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

#[cfg(test)]
mod tests {
    use rever_cli_spec::cli_spec::CapturedCall;
    use rever_cli_spec::shelf::{SHELF_VERSION, Shelf};

    use super::*;

    /// `rever api export` reads the same file.
    fn read_site(path: &Path) -> io::Result<ShelfSite> {
        capture::read_site(path).map_err(io::Error::other)
    }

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
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
    }

    /// The site file of 0.3.7 that `rever-api-export` tests its exports with.
    #[test]
    fn the_shelf_of_0_3_7_loads_and_is_saved_with_every_command_and_effect() {
        const OLD: &str = include_str!("../../rever-api-export/fixtures/v0.3.7/site.json");
        let dir = temp_dir("old-shelf");
        let path = dir.join("https_shop.test.json");
        fs::create_dir_all(&dir).unwrap();
        fs::write(&path, OLD).unwrap();
        // The ids of its captured calls are of a session that is over.
        let read = |text: &str| -> serde_json::Value {
            let mut site: serde_json::Value = serde_json::from_str(text).unwrap();
            for endpoint in site["endpoints"].as_array_mut().unwrap() {
                endpoint["command"]["evidenceRequestIds"] = serde_json::json!([]);
            }
            site
        };
        let mut files = ShelfFiles::new(&dir);
        let mut shelf = Shelf::from_saved(files.load());
        assert_eq!(shelf.sites()[0].endpoints.len(), 17);
        files.save(&shelf.sites()[0]).unwrap();
        assert_eq!(read(&fs::read_to_string(&path).unwrap()), read(OLD));

        // The router of the site fetches its login page once more: still the write it was.
        let page = CapturedCall {
            request_id: "9".to_owned(),
            method: "GET".to_owned(),
            url: "https://shop.test/login?_rsc=9f8e7".to_owned(),
            resource_type: Some("Fetch".to_owned()),
            status: Some(200),
            ..CapturedCall::default()
        };
        shelf.ingest(&[page], 1_798_100_000_000);
        let endpoints = &shelf.sites()[0].endpoints;
        let login = endpoints.iter().find(|e| e.command.name == "get-login");
        let login = login.expect("the command is there");
        assert_eq!(login.calls, 5);
        assert_eq!(login.command.effect.to_string(), "write");
    }

    #[cfg(unix)]
    #[test]
    fn folder_and_files_are_readable_by_the_user_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("private");
        // An unreadable file that everyone can read.
        fs::create_dir_all(&dir).unwrap();
        let broken = dir.join("https_a.test.json");
        fs::write(&broken, "x").unwrap();
        fs::set_permissions(&broken, fs::Permissions::from_mode(0o644)).unwrap();
        let mut files = ShelfFiles::new(&dir);
        files.load();
        files.save(&site("https://a.test/x")).unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir.join("https_a.test.json")), 0o600);

        let fresh = temp_dir("private-fresh");
        ShelfFiles::new(&fresh)
            .save(&site("https://a.test/x"))
            .unwrap();
        assert_eq!(mode(&fresh), 0o700);
    }

    // Every save of the site was once refused, in this run and in all later ones.
    #[test]
    fn an_unreadable_file_gets_another_name_before_the_first_save() {
        let dir = temp_dir("corrupt");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("https_a.test.json");
        fs::write(&path, "{ not json").unwrap();
        fs::write(dir.join("notes.txt"), "not a site").unwrap();
        let mut files = ShelfFiles::new(&dir);
        assert!(files.load().is_empty());
        // Neither another site nor a removal touches it.
        files.save(&site("https://b.test/x")).unwrap();
        files.remove("https://a.test").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "{ not json");

        for url in ["https://a.test/x", "https://a.test/y"] {
            files.save(&site(url)).unwrap();
            assert_eq!(read_site(&path).unwrap(), site(url));
        }
        let entries = fs::read_dir(&dir).unwrap();
        let names = entries.map(|entry| entry.unwrap().file_name().into_string().unwrap());
        let asides: Vec<String> = names.filter(|name| name.contains(".broken-")).collect();
        let [aside] = asides.as_slice() else {
            panic!("{asides:?}");
        };
        assert!(aside.starts_with("https_a.test.json.broken-"), "{aside}");
        assert_eq!(fs::read_to_string(dir.join(aside)).unwrap(), "{ not json");
        assert_eq!(ShelfFiles::new(&dir).load().len(), 2);
        files.remove("https://a.test").unwrap();
        assert!(!path.exists());
    }

    /// One endpoint of a newer version once took the whole site out of the shelf.
    #[test]
    fn an_endpoint_and_a_saved_request_that_cannot_be_read_stay_in_the_file() {
        let dir = temp_dir("kept-entries");
        let path = dir.join("https_a.test.json");
        ShelfFiles::new(&dir)
            .save(&site("https://a.test/x"))
            .unwrap();
        let json = |path: &Path| -> Value {
            serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
        };
        let mut file = json(&path);
        let newer = serde_json::json!({ "command": { "name": "stream-all", "effect": "maybe" } });
        let request = serde_json::json!({ "id": 7, "name": "my request", "steps": [1] });
        file["endpoints"]
            .as_array_mut()
            .unwrap()
            .insert(0, newer.clone());
        file["saved"] = serde_json::json!([request]);
        fs::write(&path, file.to_string()).unwrap();

        let mut files = ShelfFiles::new(&dir);
        let sites = files.load();
        assert_eq!(sites[0].endpoints.len(), 1);
        assert_eq!(files.unread("https://a.test"), ["stream-all", "my request"]);
        assert!(files.unread("https://b.test").is_empty());
        for _ in 0..2 {
            files.save(&sites[0]).unwrap();
            let saved = json(&path);
            assert_eq!(saved["endpoints"][0], newer);
            assert_eq!(saved["endpoints"].as_array().map(Vec::len), Some(2));
            assert_eq!(saved["saved"], file["saved"]);
        }
        // The user removes what they see of the site.
        files.remove("https://a.test").unwrap();
        let left = json(&path);
        assert_eq!(
            (&left["endpoints"], &left["saved"]),
            (&serde_json::json!([newer]), &file["saved"])
        );
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    }

    // The shelf has nothing of it, so a save would lose what is in it.
    #[cfg(unix)]
    #[test]
    fn a_file_that_reads_again_after_the_load_is_kept_too() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("reads-again");
        let old = site("https://a.test/old");
        ShelfFiles::new(&dir).save(&old).unwrap();
        let path = dir.join("https_a.test.json");
        let set = |mode| fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        set(0o000);
        let mut files = ShelfFiles::new(&dir);
        assert!(files.load().is_empty());
        set(0o600);
        files.remove("https://a.test").unwrap();
        files.save(&site("https://a.test/new")).unwrap();
        let entries = fs::read_dir(&dir).unwrap();
        let mut paths = entries.map(|entry| entry.unwrap().path());
        let aside = paths.find(|kept| *kept != path).unwrap();
        assert_eq!(read_site(&aside).unwrap(), old);
        assert_eq!(read_site(&path).unwrap(), site("https://a.test/new"));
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
        files.remove("https://a.test").unwrap();
        let kept = fs::read_to_string(dir.join("https_a.test.json")).unwrap();
        assert_eq!(kept, serde_json::to_string(&newer).unwrap());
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
