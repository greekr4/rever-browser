//! Verified-owned hosts: an externally hosted site the user has PROVEN they own,
//! promoted to the same trust tier the fence already gives loopback and lab hosts.
//!
//! A host joins this set only by passing an ownership-verification challenge: the
//! app shows a random token and the user publishes it on the target, either as a
//! file at [`WELL_KNOWN_PATH`] or as a DNS TXT record (`rever-verify=<token>`).
//! The app does a plain read-only GET / DNS lookup and, on a match, adds that
//! EXACT host here. The token round-trip is the authorization: there is no
//! self-asserted checkbox, and verification is per host (a different host, or a
//! different port, needs its own proof).
//!
//! The set is persisted in one JSON file in the app's data folder and loaded into
//! the fence's in-memory list at startup, so [`crate::fence::is_lab_host`] (and
//! every probe that gates on it) steps aside for a verified host exactly as it
//! does for a lab host. Unlike a lab/scope entry, a verified host matches the
//! exact hostname only — it is NOT widened to the registrable domain, so proving
//! `staging.example.com` does not trust `example.com` or its other subdomains.
//!
//! The store never holds a credential, a token or any captured value: only the
//! host, when it was verified, and which method proved it.

use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use rever_core::kept_file;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::fence::set_owned_hosts;
use crate::scope::typed_host;

/// The well-known path the file method publishes the token at.
pub const WELL_KNOWN_PATH: &str = "/.well-known/rever-verify.txt";
/// The DNS TXT record prefix the TXT method uses (`rever-verify=<token>`).
pub const TXT_PREFIX: &str = "rever-verify=";
/// The file's name in the app's data folder.
pub const FILE: &str = "trusted-hosts.json";
/// Hosts the file keeps. A verified set this large is already unusual.
const MAX_ENTRIES: usize = 500;
/// Bytes the file may take; a larger file is not read (reads as empty).
const MAX_BYTES: usize = 256 * 1024;
const LOCK_WAIT: Duration = Duration::from_secs(2);
const LOCK_STALE: Duration = Duration::from_secs(10);

/// How a host was proven, for the record and the report.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VerifyMethod {
    /// A file at [`WELL_KNOWN_PATH`].
    WellKnown,
    /// A DNS TXT record (`rever-verify=<token>`).
    DnsTxt,
}

/// One verified-owned host as the file keeps it. `host` is the exact-host key
/// ([`owned_key`]): a lowercased hostname with its port when one was given.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnedHost {
    pub host: String,
    /// When ownership was verified, in ms since the epoch.
    pub verified_ms: u64,
    pub method: VerifyMethod,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Book {
    hosts: Vec<OwnedHost>,
}

/// The verified-owned-host store in one data folder.
#[derive(Clone, Debug)]
pub struct OwnedHostStore {
    path: PathBuf,
    /// The new name of a file that could not be read, until somebody asked for it.
    set_aside: Arc<Mutex<Option<String>>>,
}

impl OwnedHostStore {
    pub fn new(dir: &Path) -> Self {
        Self {
            path: dir.join(FILE),
            set_aside: Arc::default(),
        }
    }

    /// The name that a change gave to the old file because not all of it could be read.
    /// Told once.
    pub fn take_set_aside(&self) -> Option<String> {
        self.set_aside
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// Read the file and push its hosts into the fence's in-memory list, so the
    /// fence steps aside for them. Call once at startup. A missing or corrupt
    /// file loads nothing. One that could not be read, or not all of it, gets another
    /// name here and not at the next change: that may never come, and the user would
    /// hear of the same file at every start.
    pub fn load_into_fence(&self) -> std::io::Result<()> {
        let (book, whole) = self.read();
        self.sync_fence(&book);
        if whole {
            return Ok(());
        }
        let _lock = Lock::take(&self.path)?;
        let (book, whole) = self.read();
        self.write(&book, whole)
    }

    /// The verified hosts, newest first.
    pub fn list(&self) -> Vec<OwnedHost> {
        self.read().0.hosts
    }

    /// Whether `host_or_url`'s exact host is already verified.
    pub fn contains(&self, host_or_url: &str) -> bool {
        owned_key(host_or_url).is_some_and(|key| self.list().iter().any(|h| h.host == key))
    }

    /// Add (or refresh) `host_or_url` as verified at `now_ms` by `method`, and
    /// sync the fence. Returns the stored key, or `None` when the input has no
    /// parseable host.
    pub fn add(
        &self,
        host_or_url: &str,
        method: VerifyMethod,
        now_ms: u64,
    ) -> std::io::Result<Option<String>> {
        let Some(key) = owned_key(host_or_url) else {
            return Ok(None);
        };
        let _lock = Lock::take(&self.path)?;
        let (mut book, whole) = self.read();
        book.hosts.retain(|h| h.host != key);
        book.hosts.insert(
            0,
            OwnedHost {
                host: key.clone(),
                verified_ms: now_ms,
                method,
            },
        );
        book.hosts.truncate(MAX_ENTRIES);
        self.write(&book, whole)?;
        self.sync_fence(&book);
        Ok(Some(key))
    }

    /// Remove `host_or_url` from the verified set and sync the fence. Returns
    /// whether a host was removed.
    pub fn remove(&self, host_or_url: &str) -> std::io::Result<bool> {
        let Some(key) = owned_key(host_or_url) else {
            return Ok(false);
        };
        if !self.path.exists() {
            return Ok(false);
        }
        let _lock = Lock::take(&self.path)?;
        let (mut book, whole) = self.read();
        let before = book.hosts.len();
        book.hosts.retain(|h| h.host != key);
        let removed = book.hosts.len() != before;
        if removed {
            self.write(&book, whole)?;
            self.sync_fence(&book);
        }
        Ok(removed)
    }

    fn sync_fence(&self, book: &Book) {
        set_owned_hosts(
            &book
                .hosts
                .iter()
                .map(|h| h.host.clone())
                .collect::<Vec<_>>(),
        );
    }

    /// `whole`: the book has all that the file holds, so the file is not needed any more.
    fn write(&self, book: &Book, whole: bool) -> std::io::Result<()> {
        if let Some(aside) = kept_file::save(&self.path, &serde_json::to_vec(book)?, !whole)? {
            eprintln!("rever: {FILE} could not be read. It is kept as {aside}");
            let mut set_aside = self
                .set_aside
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *set_aside = Some(aside);
        }
        Ok(())
    }

    /// The hosts that read, and whether that is all the file holds.
    fn read(&self) -> (Book, bool) {
        #[derive(Deserialize)]
        struct Raw {
            hosts: Vec<serde_json::Value>,
        }
        let meta = std::fs::metadata(&self.path);
        if meta.is_ok_and(|meta| meta.len() > MAX_BYTES as u64) {
            return (Book::default(), false);
        }
        let entries = match kept_file::read_json::<Raw>(&self.path) {
            Ok(Some(raw)) => raw.hosts,
            Ok(None) => return (Book::default(), true),
            Err(_) => return (Book::default(), false),
        };
        let hosts = entries
            .iter()
            .filter_map(|host| OwnedHost::deserialize(host).ok());
        let hosts: Vec<OwnedHost> = hosts.collect();
        let whole = hosts.len() == entries.len();
        (Book { hosts }, whole)
    }
}

/// The exact-host key for a verified-owned host: a lowercased hostname, plus its
/// port when the input carried one. Unlike [`crate::scope::scope_key`] this does
/// NOT fold to the registrable domain, so each host (and port) stands alone.
/// `None` when there is no parseable host.
pub fn owned_key(input: &str) -> Option<String> {
    let s = input.trim().to_lowercase();
    if s.is_empty() {
        return None;
    }
    let (host, port) = if s.contains("://") {
        let url = Url::parse(&s).ok()?;
        let host = url.host_str().filter(|h| !h.is_empty())?.to_string();
        (host, url.port().map(|p| p.to_string()).unwrap_or_default())
    } else {
        let rest = s.strip_prefix("*.").unwrap_or(&s);
        let hp = rest.split('/').next().unwrap_or("");
        let (host, port) = split_host_port(hp)?;
        // An address has another spelling of a name that is not ASCII.
        let host = if host.is_ascii() {
            host
        } else {
            typed_host(&host)?
        };
        (host, port)
    };
    // `example.com.` is `example.com`, written out to the root.
    let host = host.trim_end_matches('.');
    if !is_valid_host(host) {
        return None;
    }
    Some(if port.is_empty() {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    })
}

/// The HTTPS URL of the well-known verification file for `host_or_url`. `None`
/// when there is no parseable host.
pub fn well_known_url(host_or_url: &str) -> Option<String> {
    owned_key(host_or_url).map(|key| format!("https://{key}{WELL_KNOWN_PATH}"))
}

/// A fresh, unguessable challenge token (32 hex characters). The user publishes
/// it; an attacker cannot pre-publish a token they cannot predict.
pub fn new_challenge_token() -> String {
    let mut bytes = [0u8; 16];
    // getrandom never fails on the platforms this ships to; a fallback keeps the
    // token unique even if it ever did, so verification still works.
    if getrandom::fill(&mut bytes).is_err() {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        bytes = (now ^ u128::from(std::process::id())).to_le_bytes();
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether the body of the well-known file carries `token` (on its own line).
pub fn body_proves_token(body: &str, token: &str) -> bool {
    !token.is_empty() && body.lines().any(|line| line.trim() == token)
}

/// Whether any DNS TXT record carries `token`, bare or as `rever-verify=<token>`.
pub fn txt_proves_token<S: AsRef<str>>(records: &[S], token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    records.iter().any(|record| {
        let value = record.as_ref().trim();
        value == token || value.strip_prefix(TXT_PREFIX).map(str::trim) == Some(token)
    })
}

/// `/^(.+?):(\d+)$/` on a bare `host[:port]`, mirroring scope_key's split. IPv6
/// without brackets is not a verified-owned host case, so a plain rsplit is fine.
fn split_host_port(hp: &str) -> Option<(String, String)> {
    match hp.rsplit_once(':') {
        Some((host, port))
            if !host.is_empty() && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) =>
        {
            Some((host.to_string(), port.to_string()))
        }
        _ => Some((hp.to_string(), String::new())),
    }
}

/// A hostname of label characters (letters, digits, `-`, `.`) with no empty
/// label: rejects spaces, empty input and obvious garbage. Bracketed IPv6 is
/// allowed through so an explicit `[::1]`-style literal is not dropped.
fn is_valid_host(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    if host.starts_with('[') && host.ends_with(']') {
        return true;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn stale(meta: std::io::Result<std::fs::Metadata>) -> bool {
    meta.and_then(|meta| meta.modified())
        .ok()
        .and_then(|at| SystemTime::now().duration_since(at).ok())
        .is_some_and(|age| age > LOCK_STALE)
}

struct Lock(PathBuf);

impl Lock {
    fn take(store: &Path) -> std::io::Result<Self> {
        let path = store.with_extension("json.lock");
        let start = std::time::Instant::now();
        loop {
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(_) => return Ok(Self(path)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    if stale(std::fs::metadata(&path)) {
                        let _ = std::fs::remove_file(&path);
                        continue;
                    }
                    if start.elapsed() > LOCK_WAIT {
                        return Err(error);
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => return Err(error),
            }
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fence::{clear_owned_hosts, is_verified_owned_host};

    /// A temp data folder plus the crate's serial guard: the fence's owned-host
    /// list is process-wide, so every test touching it runs one at a time and
    /// starts from a cleared list (the guard clears on entry and exit).
    struct Dir {
        path: PathBuf,
        _serial: crate::Isolated,
    }

    impl Dir {
        fn new(name: &str) -> Self {
            let serial = crate::isolated(clear_owned_hosts);
            let path = std::env::temp_dir().join(format!(
                "rever-owned-store-{name}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self {
                path,
                _serial: serial,
            }
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn owned_key_keeps_the_exact_host_and_does_not_fold_to_the_domain() {
        assert_eq!(
            owned_key("https://staging.example.com/app"),
            Some("staging.example.com".into())
        );
        // A port is kept; a default port is dropped like URL.port.
        assert_eq!(
            owned_key("https://staging.example.com:8443/"),
            Some("staging.example.com:8443".into())
        );
        assert_eq!(
            owned_key("https://host.example.com:443/"),
            Some("host.example.com".into())
        );
        assert_eq!(
            owned_key("staging.example.com:8443"),
            Some("staging.example.com:8443".into())
        );
        assert_eq!(
            owned_key("STAGING.Example.COM"),
            Some("staging.example.com".into())
        );
        for dotted in ["https://staging.example.com./app", "staging.example.com."] {
            assert_eq!(owned_key(dotted).as_deref(), Some("staging.example.com"));
        }
        assert_eq!(
            owned_key("https://staging.example.com.:8443/").as_deref(),
            Some("staging.example.com:8443")
        );
        assert_eq!(owned_key("https://./"), None);
        // An address has the ASCII spelling of such a name.
        assert_eq!(
            owned_key("\u{d55c}\u{ae00}.kr:8443").as_deref(),
            Some("xn--bj0bj06e.kr:8443")
        );
        assert_eq!(owned_key("  "), None);
        assert_eq!(owned_key("bad host"), None);
    }

    #[test]
    fn well_known_url_is_https_at_the_fixed_path() {
        assert_eq!(
            well_known_url("staging.example.com"),
            Some("https://staging.example.com/.well-known/rever-verify.txt".into())
        );
        assert_eq!(well_known_url("!!!"), None);
    }

    #[test]
    fn a_token_is_32_hex_and_differs_each_time() {
        let a = new_challenge_token();
        let b = new_challenge_token();
        assert_eq!(a.len(), 32);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn body_proves_the_token_only_on_an_exact_line() {
        let token = "deadbeef";
        assert!(body_proves_token("deadbeef", token));
        assert!(body_proves_token("  deadbeef  \n", token));
        assert!(body_proves_token("# rever\ndeadbeef\n", token));
        assert!(!body_proves_token("deadbeef00", token));
        assert!(!body_proves_token("nope", token));
        assert!(!body_proves_token("deadbeef", ""));
    }

    #[test]
    fn txt_proves_the_token_bare_or_prefixed() {
        let token = "cafef00d";
        assert!(txt_proves_token(&["cafef00d"], token));
        assert!(txt_proves_token(&["rever-verify=cafef00d"], token));
        assert!(txt_proves_token(
            &["v=spf1 ...", "rever-verify=cafef00d"],
            token
        ));
        assert!(!txt_proves_token(&["rever-verify=other"], token));
        assert!(!txt_proves_token(&["cafef00d"], ""));
        assert!(!txt_proves_token::<&str>(&[], token));
    }

    #[test]
    fn add_persists_the_host_and_opens_the_fence_for_the_exact_host_only() {
        let dir = Dir::new("add");
        let store = OwnedHostStore::new(&dir.path);
        assert!(!is_verified_owned_host("https://staging.example.com/"));
        let key = store
            .add(
                "https://staging.example.com/app",
                VerifyMethod::WellKnown,
                5,
            )
            .unwrap();
        assert_eq!(key, Some("staging.example.com".into()));
        // The exact host (and its subpaths/ports via the bare fallback) is trusted.
        assert!(is_verified_owned_host("https://staging.example.com/api"));
        assert!(is_verified_owned_host(
            "https://staging.example.com:8443/api"
        ));
        // The registrable domain and sibling subdomains are NOT trusted.
        assert!(!is_verified_owned_host("https://example.com/"));
        assert!(!is_verified_owned_host("https://other.example.com/"));
    }

    #[test]
    fn a_verified_host_makes_the_fence_step_aside_like_a_lab_host() {
        let dir = Dir::new("fence");
        let store = OwnedHostStore::new(&dir.path);
        store
            .add("staging.example.com", VerifyMethod::DnsTxt, 7)
            .unwrap();
        // is_lab_host folds in verified hosts, so every probe that gates on it runs.
        assert!(crate::fence::is_lab_host("https://staging.example.com/api"));
        assert_eq!(
            crate::fence::fence_reason("POST", "https://staging.example.com/api"),
            None
        );
        // An unverified sibling stays fenced.
        assert_eq!(
            crate::fence::fence_reason("POST", "https://other.example.com/api"),
            Some(crate::fence::FenceReason::Mutation)
        );
    }

    #[test]
    fn load_into_fence_restores_the_set_from_disk() {
        let dir = Dir::new("load");
        OwnedHostStore::new(&dir.path)
            .add("staging.example.com", VerifyMethod::WellKnown, 1)
            .unwrap();
        clear_owned_hosts();
        assert!(!is_verified_owned_host("https://staging.example.com/"));
        OwnedHostStore::new(&dir.path).load_into_fence().unwrap();
        assert!(is_verified_owned_host("https://staging.example.com/"));
    }

    #[test]
    fn remove_drops_the_host_and_refences_it() {
        let dir = Dir::new("remove");
        let store = OwnedHostStore::new(&dir.path);
        store
            .add("staging.example.com", VerifyMethod::WellKnown, 1)
            .unwrap();
        assert!(store.contains("https://staging.example.com/"));
        assert!(store.remove("staging.example.com").unwrap());
        assert!(!store.contains("staging.example.com"));
        assert!(!is_verified_owned_host("https://staging.example.com/"));
        // Removing one that is not there is not an error.
        assert!(!store.remove("staging.example.com").unwrap());
    }

    #[test]
    fn add_replaces_an_existing_entry_and_lists_newest_first() {
        let dir = Dir::new("replace");
        let store = OwnedHostStore::new(&dir.path);
        store
            .add("a.example.com", VerifyMethod::WellKnown, 1)
            .unwrap();
        store.add("b.example.com", VerifyMethod::DnsTxt, 2).unwrap();
        store.add("a.example.com", VerifyMethod::DnsTxt, 3).unwrap();
        let list = store.list();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].host, "a.example.com");
        assert_eq!(list[0].verified_ms, 3);
        assert_eq!(list[0].method, VerifyMethod::DnsTxt);
    }

    #[test]
    fn a_corrupt_or_missing_file_reads_as_empty() {
        let dir = Dir::new("corrupt");
        let store = OwnedHostStore::new(&dir.path);
        assert!(store.list().is_empty());
        store.load_into_fence().unwrap();
        assert!(!dir.path.join(FILE).exists());
        std::fs::write(dir.path.join(FILE), "{ broken").unwrap();
        assert!(store.list().is_empty());
        store.load_into_fence().unwrap();
        assert!(!is_verified_owned_host("https://staging.example.com/"));
    }

    /// The user hears of a file at the start that finds it, with the name it has then.
    #[test]
    fn a_start_keeps_a_broken_file_under_another_name_and_the_next_one_is_quiet() {
        const HOST: &str = r#"{"host":"a.example.com","verified_ms":1,"method":"dns-txt"}"#;
        for (broken, left) in [
            ("{ broken".to_owned(), 0),
            (
                format!(r#"{{"hosts":[{HOST},{{"host":"b.test","method":"new"}}]}}"#),
                1,
            ),
        ] {
            let dir = Dir::new("start");
            std::fs::write(dir.path.join(FILE), &broken).unwrap();
            let store = OwnedHostStore::new(&dir.path);
            store.load_into_fence().unwrap();
            let aside = store.take_set_aside().expect("told");
            assert_ne!(aside, FILE);
            assert_eq!(
                std::fs::read_to_string(dir.path.join(aside)).unwrap(),
                broken
            );
            let next = OwnedHostStore::new(&dir.path);
            next.load_into_fence().unwrap();
            assert_eq!(next.take_set_aside(), None, "told again");
            assert_eq!(next.list().len(), left);
            assert_eq!(is_verified_owned_host("https://a.example.com/"), left == 1);
        }
    }

    // The next verified host once took the place of all the others.
    #[test]
    fn a_broken_file_gets_another_name_before_the_first_save() {
        const HOST: &str = r#"{"host":"a.example.com","verified_ms":1,"method":"dns-txt"}"#;
        let large = format!("{{\"hosts\":[{HOST}],\"x\":\"{}\"}}", "x".repeat(MAX_BYTES));
        for (broken, left) in [
            (format!("{{\"hosts\":[{HOST}"), 0),
            (large, 0),
            // One entry of a later version: the other one still reads.
            (
                format!(r#"{{"hosts":[{HOST},{{"host":"b.test","method":"new"}}]}}"#),
                1,
            ),
        ] {
            let dir = Dir::new("aside");
            let store = OwnedHostStore::new(&dir.path);
            std::fs::write(dir.path.join(FILE), &broken).unwrap();
            assert_eq!(store.list().len(), left);
            assert!(!store.remove("c.example.com").unwrap());
            assert_eq!(store.take_set_aside(), None);
            assert_eq!(
                std::fs::read_to_string(dir.path.join(FILE)).unwrap(),
                broken
            );

            for host in ["c.example.com", "d.example.com"] {
                store.add(host, VerifyMethod::WellKnown, 2).unwrap();
            }
            assert_eq!(store.list().len(), left + 2);
            let entries = std::fs::read_dir(&dir.path).unwrap();
            let names = entries.map(|entry| entry.unwrap().file_name().into_string().unwrap());
            let mut names: Vec<String> = names.collect();
            names.sort();
            let [file, aside] = names.as_slice() else {
                panic!("{names:?}");
            };
            assert_eq!(file, FILE);
            assert!(aside.starts_with("trusted-hosts.json.broken-"), "{aside}");
            assert_eq!(store.take_set_aside().as_ref(), Some(aside));
            assert_eq!(store.take_set_aside(), None);
            assert_eq!(
                std::fs::read_to_string(dir.path.join(aside)).unwrap(),
                broken
            );
        }
    }
}
