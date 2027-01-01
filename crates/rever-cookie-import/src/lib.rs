//! Import cookies from a locally installed Chromium browser (Chrome, Edge, Brave,
//! Arc, Chromium, Vivaldi) on macOS, for the "Import from your browser" action.
//! The decryption is the correctness-critical part: a wrong key or padding fails
//! silently. So [`derive_key`] and [`decrypt_value`] are pure and locked by
//! round-trip tests. The cookies DB is copied by this process into a private
//! temp folder and read there through `sqlite3`; the keychain is read through
//! `security` behind [`KeySource`], so the tests never touch the keychain.
//!
//! macOS only for now. Linux (Secret Service) and Windows (DPAPI) later.

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use aes::Aes128;
use aes::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use sha1::Sha1;
use sha2::{Digest, Sha256};

type Decryptor = cbc::Decryptor<Aes128>;

/// Chrome's AES-128-CBC IV is 16 spaces.
const IV: [u8; 16] = [0x20; 16];

/// The cookies DB schema that put SHA-256(host_key) in front of every value.
const HOST_HASH_SCHEMA: u32 = 24;

/// The newest DB layout this reader knows. A DB whose `last_compatible_version`
/// is newer cannot be read by code that knows only this one.
const NEWEST_KNOWN_SCHEMA: u32 = 24;

/// 11,644,473,600 seconds between 1601-01-01 and 1970-01-01.
const WINDOWS_TO_UNIX_SECONDS: f64 = 11_644_473_600.0;

/// A Chromium browser whose cookies can be read on macOS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Browser {
    Chrome,
    Edge,
    Brave,
    Arc,
    Chromium,
    Vivaldi,
}

impl Browser {
    pub const ALL: [Browser; 6] = [
        Browser::Chrome,
        Browser::Edge,
        Browser::Brave,
        Browser::Arc,
        Browser::Chromium,
        Browser::Vivaldi,
    ];

    /// The id the setup UI passes back (`chrome`, `edge`, ...).
    pub fn id(self) -> &'static str {
        match self {
            Browser::Chrome => "chrome",
            Browser::Edge => "edge",
            Browser::Brave => "brave",
            Browser::Arc => "arc",
            Browser::Chromium => "chromium",
            Browser::Vivaldi => "vivaldi",
        }
    }

    pub fn from_id(id: &str) -> Option<Browser> {
        Browser::ALL.into_iter().find(|browser| browser.id() == id)
    }

    pub fn name(self) -> &'static str {
        match self {
            Browser::Chrome => "Chrome",
            Browser::Edge => "Microsoft Edge",
            Browser::Brave => "Brave",
            Browser::Arc => "Arc",
            Browser::Chromium => "Chromium",
            Browser::Vivaldi => "Vivaldi",
        }
    }

    /// The user data folder, under `~/Library/Application Support`.
    fn root(self) -> &'static str {
        match self {
            Browser::Chrome => "Google/Chrome",
            Browser::Edge => "Microsoft Edge",
            Browser::Brave => "BraveSoftware/Brave-Browser",
            Browser::Arc => "Arc/User Data",
            Browser::Chromium => "Chromium",
            Browser::Vivaldi => "Vivaldi",
        }
    }

    /// The keychain item (service, account) that holds the cookie key.
    pub fn keychain(self) -> (&'static str, &'static str) {
        match self {
            Browser::Chrome => ("Chrome Safe Storage", "Chrome"),
            Browser::Edge => ("Microsoft Edge Safe Storage", "Microsoft Edge"),
            Browser::Brave => ("Brave Safe Storage", "Brave"),
            Browser::Arc => ("Arc Safe Storage", "Arc"),
            Browser::Chromium => ("Chromium Safe Storage", "Chromium"),
            Browser::Vivaldi => ("Vivaldi Safe Storage", "Vivaldi"),
        }
    }

    /// The user data folder of this browser for the user whose home is `home`.
    pub fn root_in(self, home: &Path) -> PathBuf {
        home.join("Library/Application Support").join(self.root())
    }
}

/// One profile folder of a browser (`Default`, `Profile 1`, ...) and its name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    pub dir: String,
    pub name: String,
}

/// A browser found on this Mac with the profiles that have a cookies DB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installed {
    pub browser: Browser,
    pub profiles: Vec<Profile>,
}

/// Why an import could not run. [`ImportError::code`] is the stable key the
/// UI turns into a sentence in the user's language.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportError {
    /// The browser's user data folder is not there.
    NotInstalled(Browser),
    /// The profile folder has no cookies DB.
    NoProfile(String),
    /// The keychain has no key item for this browser.
    KeyNotFound(Browser),
    /// The keychain refused the key (the user clicked Deny, or it is locked).
    KeychainDenied(Browser),
    /// The DB could not be copied or read.
    DbUnreadable(String),
    /// macOS privacy protection refused this app access to the cookies DB.
    PrivacyDenied,
    /// The DB was written by a newer browser in a layout this reader does not know.
    UnsupportedDb(u32),
}

impl ImportError {
    pub fn code(&self) -> &'static str {
        match self {
            ImportError::NotInstalled(_) => "import.notInstalled",
            ImportError::NoProfile(_) => "import.noProfile",
            ImportError::KeyNotFound(_) => "import.keyNotFound",
            ImportError::KeychainDenied(_) => "import.keychainDenied",
            ImportError::DbUnreadable(_) => "import.dbUnreadable",
            ImportError::PrivacyDenied => "import.privacyDenied",
            ImportError::UnsupportedDb(_) => "import.unsupportedDb",
        }
    }
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ImportError::NotInstalled(browser) => write!(f, "{} is not installed", browser.name()),
            ImportError::NoProfile(profile) => write!(f, "no cookies DB in profile {profile}"),
            ImportError::KeyNotFound(browser) => {
                let (service, _) = browser.keychain();
                write!(f, "no \"{service}\" item in the keychain")
            }
            ImportError::KeychainDenied(browser) => {
                let (service, _) = browser.keychain();
                write!(f, "the keychain did not give \"{service}\"")
            }
            ImportError::DbUnreadable(detail) => write!(f, "cannot read the cookies DB: {detail}"),
            ImportError::PrivacyDenied => write!(f, "macOS refused access to the cookies DB"),
            ImportError::UnsupportedDb(version) => {
                write!(f, "cookies DB needs reader version {version}")
            }
        }
    }
}

impl std::error::Error for ImportError {}

/// Where the cookie key comes from. The real one is [`Keychain`]; tests pass
/// a fixed password.
pub trait KeySource {
    /// The password of `browser`'s keychain item (see [`Browser::keychain`]).
    fn password(&self, browser: Browser) -> Result<Vec<u8>, ImportError>;
}

/// The macOS login keychain, read through `/usr/bin/security`. Reading it makes
/// macOS ask the user.
pub struct Keychain;

/// `security` exits with this when the item does not exist (errSecItemNotFound).
const SECURITY_ITEM_NOT_FOUND: i32 = 44;

impl KeySource for Keychain {
    fn password(&self, browser: Browser) -> Result<Vec<u8>, ImportError> {
        let (service, account) = browser.keychain();
        let out = Command::new("/usr/bin/security")
            .args(["find-generic-password", "-s", service, "-a", account, "-w"])
            .output()
            .map_err(|_| ImportError::KeychainDenied(browser))?;
        match out.status.code() {
            Some(0) => {}
            Some(SECURITY_ITEM_NOT_FOUND) => return Err(ImportError::KeyNotFound(browser)),
            _ => return Err(ImportError::KeychainDenied(browser)),
        }
        // `-w` prints the password then a trailing newline.
        let mut password = out.stdout;
        if password.last() == Some(&b'\n') {
            password.pop();
        }
        Ok(password)
    }
}

/// A decrypted cookie ready to inject via the engine's `set_cookie`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ImportedCookie {
    /// The DB's `host_key`: a leading dot marks a domain cookie, none a host-only one.
    pub host: String,
    pub name: String,
    pub value: String,
    pub path: String,
    /// Unix epoch seconds; `None` for a session cookie.
    pub expires: Option<f64>,
    pub secure: bool,
    pub http_only: bool,
    /// `Strict`, `Lax` or `None`; `None` here when the browser left it unspecified.
    pub same_site: Option<&'static str>,
}

/// The outcome of an import: the cookies that decrypted, plus counts.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ImportSummary {
    pub cookies: Vec<ImportedCookie>,
    pub undecryptable: u64,
    /// Rows that had already expired; they are left out.
    pub expired: u64,
    pub total: u64,
    /// The `host_key` of every row left out (undecryptable or expired), one
    /// entry per row, so a caller can count them per site.
    pub left_out: Vec<String>,
}

/// Derive the AES-128 key from the keychain "<Browser> Safe Storage" password:
/// PBKDF2-HMAC-SHA1, salt `saltysalt`, 1003 rounds, 16-byte key.
pub fn derive_key(keychain_password: &[u8]) -> [u8; 16] {
    let mut key = [0u8; 16];
    pbkdf2::pbkdf2_hmac::<Sha1>(keychain_password, b"saltysalt", 1003, &mut key);
    key
}

/// Decrypt one `encrypted_value` of a DB with meta `version` `schema` (`None`
/// when the DB has no readable version). `v10`/`v11` values are AES-128-CBC.
/// From schema 24 the plaintext starts with SHA-256(`host`); a value whose
/// prefix does not match was decrypted with the wrong key and is refused, as
/// Chromium does. Without that proof a value must be valid UTF-8.
pub fn decrypt_value(
    encrypted: &[u8],
    key: &[u8; 16],
    host: &str,
    schema: Option<u32>,
) -> Result<String, String> {
    let body = match encrypted.get(..3) {
        Some(b"v10") | Some(b"v11") => &encrypted[3..],
        _ => return Err("not a v10 or v11 value".to_owned()),
    };
    let plain = Decryptor::new(key.into(), &IV.into())
        .decrypt_padded_vec_mut::<Pkcs7>(body)
        .map_err(|e| format!("AES decrypt failed: {e}"))?;
    let hash = Sha256::digest(host.as_bytes());
    let hashed = schema.is_none_or(|version| version >= HOST_HASH_SCHEMA);
    let (value, proven) = match plain.strip_prefix(&hash[..]) {
        Some(rest) if hashed => (rest, true),
        _ if schema.is_some_and(|version| version >= HOST_HASH_SCHEMA) => {
            return Err("host hash does not match".to_owned());
        }
        _ => (&plain[..], false),
    };
    match std::str::from_utf8(value) {
        Ok(text) => Ok(text.to_owned()),
        // A proven key makes raw octets a real value.
        Err(_) if proven => Ok(value.iter().map(|&byte| byte as char).collect()),
        Err(_) => Err("value is not UTF-8".to_owned()),
    }
}

/// Chrome stores `expires_utc` as microseconds since 1601-01-01; convert to
/// Unix epoch seconds. 0 (session cookie) gives `None`.
fn chrome_time_to_unix(expires_utc: i64) -> Option<f64> {
    if expires_utc == 0 {
        return None;
    }
    Some(expires_utc as f64 / 1_000_000.0 - WINDOWS_TO_UNIX_SECONDS)
}

/// Chromium's `samesite` column: -1 unspecified, 0 none, 1 lax, 2 strict.
fn same_site(column: i64) -> Option<&'static str> {
    match column {
        0 => Some("None"),
        1 => Some("Lax"),
        2 => Some("Strict"),
        _ => None,
    }
}

/// A profile folder name taken from `Local State` becomes a path segment.
fn is_safe_dir(dir: &str) -> bool {
    !dir.is_empty() && dir != "." && !dir.contains(['/', '\\', '\0']) && !dir.contains("..")
}

/// The cookies DB of a profile folder: `Network/Cookies` (Chromium 96 and later
/// on some platforms), else `Cookies`.
fn cookies_db(profile_dir: &Path) -> Option<PathBuf> {
    [
        profile_dir.join("Network/Cookies"),
        profile_dir.join("Cookies"),
    ]
    .into_iter()
    .find(|path| path.is_file())
}

/// The profiles of a browser whose user data folder is `root`, `Default` first.
/// Names come from `Local State` (with the signed-in account when there is one);
/// without it every `Default` or `Profile N` folder with a cookies DB counts.
pub fn profiles(root: &Path) -> Vec<Profile> {
    let named: Vec<Profile> = std::fs::read_to_string(root.join("Local State"))
        .ok()
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        .and_then(|state| state["profile"]["info_cache"].as_object().cloned())
        .map(|cache| {
            cache
                .iter()
                .filter(|(dir, _)| is_safe_dir(dir))
                .map(|(dir, info)| {
                    let field = |key: &str| {
                        info[key]
                            .as_str()
                            .map(str::trim)
                            .filter(|text| !text.is_empty())
                    };
                    let name = field("name").unwrap_or(dir);
                    let name = match field("user_name") {
                        Some(account) => format!("{name} ({account})"),
                        None => name.to_owned(),
                    };
                    Profile {
                        dir: dir.clone(),
                        name,
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let mut found: Vec<Profile> = if named.is_empty() {
        std::fs::read_dir(root)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|dir| dir == "Default" || dir.starts_with("Profile "))
            .map(|dir| Profile {
                name: dir.clone(),
                dir,
            })
            .collect()
    } else {
        named
    };
    found.retain(|profile| cookies_db(&root.join(&profile.dir)).is_some());
    found.sort_by(|a, b| {
        (a.dir != "Default", a.dir.as_str()).cmp(&(b.dir != "Default", b.dir.as_str()))
    });
    found
}

/// Every supported browser installed for the user whose home is `home`, each
/// with at least one profile that has cookies.
pub fn installed(home: &Path) -> Vec<Installed> {
    Browser::ALL
        .into_iter()
        .map(|browser| Installed {
            browser,
            profiles: profiles(&browser.root_in(home)),
        })
        .filter(|installed| !installed.profiles.is_empty())
        .collect()
}

/// One raw cookie row read from the DB, before decryption.
struct Row {
    host: String,
    name: String,
    plain: Vec<u8>,
    encrypted: Vec<u8>,
    path: String,
    expires_utc: i64,
    secure: bool,
    http_only: bool,
    same_site: i64,
}

/// Run one query through the `sqlite3` CLI on a [`Snapshot`] copy. Unit
/// separator between columns, record separator between rows: neither appears
/// in a cookie field, and binary columns come out hex-encoded.
fn query(db: &Path, sql: &str) -> Result<Vec<Vec<String>>, ImportError> {
    let out = Command::new("sqlite3")
        // In the place of the user's own ~/.sqliterc: a `.mode` in there prints other rows.
        .args(["-init", "/dev/null"])
        .args(["-separator", "\x1f", "-newline", "\x1e"])
        .arg(db)
        .arg(sql)
        .output()
        .map_err(|e| ImportError::DbUnreadable(format!("could not run sqlite3: {e}")))?;
    if !out.status.success() {
        return Err(sqlite_error(String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .split('\x1e')
        .filter(|record| !record.is_empty())
        .map(|record| record.split('\x1f').map(str::to_owned).collect())
        .collect())
}

/// `errno` EPERM. macOS privacy protection refuses a process it has not let in
/// this way; a plain file mode refusal is EACCES instead.
const EPERM: i32 = 1;

fn copy_error(err: &std::io::Error) -> ImportError {
    if err.raw_os_error() == Some(EPERM) {
        ImportError::PrivacyDenied
    } else {
        ImportError::DbUnreadable(err.to_string())
    }
}

/// `sqlite3` turns a macOS privacy refusal into "authorization denied".
fn sqlite_error(stderr: &str) -> ImportError {
    if stderr.contains("authorization denied") || stderr.contains("Operation not permitted") {
        ImportError::PrivacyDenied
    } else {
        ImportError::DbUnreadable(stderr.to_owned())
    }
}

/// A private copy of a cookies DB with its journal or WAL. This process reads
/// the browser's files itself, so macOS checks this app's access and not a
/// helper tool's, and `sqlite3` only ever opens the copy: the browser's lock
/// does not matter and a hot journal or WAL is applied to the copy. Removed on
/// drop.
struct Snapshot {
    dir: PathBuf,
    db: PathBuf,
}

impl Snapshot {
    fn of(db: &Path) -> Result<Self, ImportError> {
        let name = db
            .file_name()
            .ok_or_else(|| ImportError::NoProfile(db.display().to_string()))?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0);
        // The clock counts in microseconds here, and two imports can read the same time.
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rever-cookies-{}-{nanos}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        #[cfg_attr(not(unix), expect(unused_mut))]
        let mut private = std::fs::DirBuilder::new();
        // 0700: the copy holds the user's (still encrypted) cookies.
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut private, 0o700);
        private
            .create(&dir)
            .map_err(|err| ImportError::DbUnreadable(err.to_string()))?;
        let snapshot = Self {
            db: dir.join(name),
            dir,
        };
        std::fs::copy(db, &snapshot.db).map_err(|err| copy_error(&err))?;
        for suffix in ["-journal", "-wal"] {
            let with = |path: &Path| {
                let mut side = path.as_os_str().to_owned();
                side.push(suffix);
                PathBuf::from(side)
            };
            match std::fs::copy(with(db), with(&snapshot.db)) {
                Ok(_) => {}
                // Most of the time there is no side file.
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(copy_error(&err)),
            }
        }
        Ok(snapshot)
    }
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// `meta.version` and `meta.last_compatible_version` of a cookies DB.
fn schema(db: &Path) -> Result<(Option<u32>, Option<u32>), ImportError> {
    let rows = query(
        db,
        "SELECT key, value FROM meta WHERE key IN ('version', 'last_compatible_version')",
    )
    .unwrap_or_default();
    let read = |key: &str| {
        rows.iter()
            .find(|row| row.first().map(String::as_str) == Some(key))
            .and_then(|row| row.get(1)?.trim().parse().ok())
    };
    Ok((read("version"), read("last_compatible_version")))
}

fn read_rows(db: &Path, hosts: Option<&[String]>) -> Result<Vec<Row>, ImportError> {
    let sql = "SELECT host_key, name, hex(value), hex(encrypted_value), path, expires_utc, \
               is_secure, is_httponly, samesite FROM cookies";
    let mut rows = Vec::new();
    for cols in query(db, sql)? {
        let [
            host,
            name,
            plain,
            encrypted,
            path,
            expires,
            secure,
            http_only,
            same_site,
        ] = &cols[..]
        else {
            continue; // malformed row
        };
        if let Some(hosts) = hosts
            && !hosts.iter().any(|h| host.contains(h.as_str()))
        {
            continue;
        }
        let number = |text: &str| text.trim().parse::<i64>().unwrap_or(0);
        rows.push(Row {
            host: host.clone(),
            name: name.clone(),
            plain: decode_hex(plain),
            encrypted: decode_hex(encrypted),
            path: path.clone(),
            expires_utc: number(expires),
            secure: number(secure) != 0,
            http_only: number(http_only) != 0,
            same_site: same_site.trim().parse().unwrap_or(-1),
        });
    }
    Ok(rows)
}

fn decode_hex(hex: &str) -> Vec<u8> {
    let bytes = hex.trim().as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        if let (Some(hi), Some(lo)) = (
            (bytes[i] as char).to_digit(16),
            (bytes[i + 1] as char).to_digit(16),
        ) {
            out.push((hi * 16 + lo) as u8);
        }
        i += 2;
    }
    out
}

fn unix_now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs_f64())
        .unwrap_or(0.0)
}

/// Import a browser's cookies for the user whose home is `home`, from
/// `profile` (`Default` when `None`), optionally only for hosts containing one
/// of `hosts`. The key is asked for only when a row is encrypted. Rows that do
/// not decrypt are counted, not fatal; expired rows are left out.
pub fn import(
    home: &Path,
    browser: Browser,
    profile: Option<&str>,
    hosts: Option<&[String]>,
    keys: &dyn KeySource,
) -> Result<ImportSummary, ImportError> {
    let root = browser.root_in(home);
    if !root.is_dir() {
        return Err(ImportError::NotInstalled(browser));
    }
    let profile = profile.filter(|dir| !dir.is_empty()).unwrap_or("Default");
    let db = is_safe_dir(profile)
        .then(|| cookies_db(&root.join(profile)))
        .flatten()
        .ok_or_else(|| ImportError::NoProfile(profile.to_owned()))?;
    let snapshot = Snapshot::of(&db)?;
    let db = &snapshot.db;
    let (version, compatible) = schema(db)?;
    if let Some(needed) = compatible.filter(|&needed| needed > NEWEST_KNOWN_SCHEMA) {
        return Err(ImportError::UnsupportedDb(needed));
    }
    let rows = read_rows(db, hosts)?;
    let key = if rows.iter().any(|row| !row.encrypted.is_empty()) {
        Some(derive_key(&keys.password(browser)?))
    } else {
        None
    };
    let now = unix_now();
    let mut summary = ImportSummary {
        total: rows.len() as u64,
        ..ImportSummary::default()
    };
    for row in rows {
        let value = match (&key, row.encrypted.is_empty()) {
            (Some(key), false) => decrypt_value(&row.encrypted, key, &row.host, version),
            _ => Ok(String::from_utf8_lossy(&row.plain).into_owned()),
        };
        let Ok(value) = value else {
            summary.undecryptable += 1;
            summary.left_out.push(row.host);
            continue;
        };
        let expires = chrome_time_to_unix(row.expires_utc);
        if expires.is_some_and(|at| at <= now) {
            summary.expired += 1;
            summary.left_out.push(row.host);
            continue;
        }
        summary.cookies.push(ImportedCookie {
            host: row.host,
            name: row.name,
            value,
            path: row.path,
            expires,
            secure: row.secure,
            http_only: row.http_only,
            same_site: same_site(row.same_site),
        });
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::{BlockEncryptMut, block_padding::Pkcs7};
    use std::cell::Cell;
    use std::process::{Child, Stdio};

    type Encryptor = cbc::Encryptor<Aes128>;

    const PASSWORD: &[u8] = b"test-safe-storage-password";
    /// 2100-01-01 in microseconds since 1601: far in the future.
    const FUTURE: i64 = (4_102_444_800 + 11_644_473_600) * 1_000_000;
    /// 2001-01-01 in microseconds since 1601: long expired.
    const PAST: i64 = (978_307_200 + 11_644_473_600) * 1_000_000;

    /// Encrypt with Chrome's scheme and prepend `prefix`, as the browser stores it.
    fn seal(plaintext: &[u8], key: &[u8; 16], prefix: &[u8]) -> Vec<u8> {
        let ct = Encryptor::new(key.into(), &IV.into()).encrypt_padded_vec_mut::<Pkcs7>(plaintext);
        [prefix, &ct].concat()
    }

    /// A key source with a fixed answer that counts how often it was asked.
    struct FixedKey {
        answer: Result<Vec<u8>, ImportError>,
        asked: Cell<u32>,
    }

    impl FixedKey {
        fn ok() -> Self {
            Self::answering(Ok(PASSWORD.to_vec()))
        }
        fn answering(answer: Result<Vec<u8>, ImportError>) -> Self {
            Self {
                answer,
                asked: Cell::new(0),
            }
        }
    }

    impl KeySource for FixedKey {
        fn password(&self, _: Browser) -> Result<Vec<u8>, ImportError> {
            self.asked.set(self.asked.get() + 1);
            self.answer.clone()
        }
    }

    /// A throwaway home folder, removed on drop.
    struct Home(PathBuf);

    impl Home {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "rever-cookie-import-{tag}-{}-{:?}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            let path = std::env::temp_dir().join(unique);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn root(&self, browser: Browser) -> PathBuf {
            browser.root_in(&self.0)
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// One row to write into a test cookies DB.
    struct Fake<'a> {
        host: &'a str,
        name: &'a str,
        plain: &'a str,
        encrypted: Vec<u8>,
        expires: i64,
        same_site: i64,
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn sqlite(db: &Path, sql: &str) {
        let out = Command::new("sqlite3").arg(db).arg(sql).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// A cookies DB in Chromium's layout with `meta.version` = `version`.
    fn write_db(db: &Path, version: u32, compatible: u32, rows: &[Fake]) {
        std::fs::create_dir_all(db.parent().unwrap()).unwrap();
        let mut sql = format!(
            "CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);\
             INSERT INTO meta VALUES('version','{version}'),('last_compatible_version','{compatible}');\
             CREATE TABLE cookies(creation_utc INTEGER, host_key TEXT, top_frame_site_key TEXT, \
             name TEXT, value TEXT, encrypted_value BLOB, path TEXT, expires_utc INTEGER, \
             is_secure INTEGER, is_httponly INTEGER, last_access_utc INTEGER, has_expires INTEGER, \
             is_persistent INTEGER, priority INTEGER, samesite INTEGER, source_scheme INTEGER, \
             source_port INTEGER, last_update_utc INTEGER, source_type INTEGER, \
             has_cross_site_ancestor INTEGER);"
        );
        for row in rows {
            sql.push_str(&format!(
                "INSERT INTO cookies(host_key, name, value, encrypted_value, path, expires_utc, \
                 is_secure, is_httponly, samesite) VALUES('{}', '{}', '{}', x'{}', '/', {}, 1, 1, {});",
                row.host,
                row.name,
                row.plain,
                hex(&row.encrypted),
                row.expires,
                row.same_site
            ));
        }
        sqlite(db, &sql);
    }

    /// An encrypted row as schema 24 and later write it.
    fn hashed_row<'a>(host: &'a str, name: &'a str, value: &str) -> Fake<'a> {
        let key = derive_key(PASSWORD);
        let plain = [&Sha256::digest(host.as_bytes())[..], value.as_bytes()].concat();
        Fake {
            host,
            name,
            plain: "",
            encrypted: seal(&plain, &key, b"v10"),
            expires: FUTURE,
            same_site: 1,
        }
    }

    fn chrome_db(home: &Home, profile: &str) -> PathBuf {
        home.root(Browser::Chrome).join(profile).join("Cookies")
    }

    #[test]
    fn decrypts_v10_ciphertext_round_trip() {
        let key = derive_key(b"s3cr3t-keychain-pw");
        let blob = seal(b"session=abc123; theme=dark", &key, b"v10");
        assert_eq!(
            decrypt_value(&blob, &key, "a.test", Some(23)).unwrap(),
            "session=abc123; theme=dark"
        );
        // v11 prefix decrypts the same way.
        let blob = seal(b"x=1", &key, b"v11");
        assert_eq!(
            decrypt_value(&blob, &key, "a.test", Some(23)).unwrap(),
            "x=1"
        );
    }

    #[test]
    fn strips_host_hash_prefix_from_value() {
        let key = derive_key(b"pw");
        let plain = [&Sha256::digest(b".a.test")[..], b"token=xyz"].concat();
        let blob = seal(&plain, &key, b"v10");
        assert_eq!(
            decrypt_value(&blob, &key, ".a.test", Some(24)).unwrap(),
            "token=xyz"
        );
        // A DB without a readable version still strips an exact match.
        assert_eq!(
            decrypt_value(&blob, &key, ".a.test", None).unwrap(),
            "token=xyz"
        );
    }

    #[test]
    fn refuses_a_schema_24_value_whose_host_hash_does_not_match() {
        let key = derive_key(b"pw");
        let plain = [&Sha256::digest(b".other.test")[..], b"token=xyz"].concat();
        let blob = seal(&plain, &key, b"v10");
        assert!(decrypt_value(&blob, &key, ".a.test", Some(24)).is_err());
    }

    #[test]
    fn keeps_an_old_schema_value_that_starts_like_a_hash() {
        let key = derive_key(b"pw");
        let plain = [&Sha256::digest(b".a.test")[..], b"x"].concat();
        let blob = seal(&plain, &key, b"v10");
        // Before schema 24 nothing was prepended, so nothing is taken off.
        let value = decrypt_value(&blob, &key, ".a.test", Some(23));
        assert_ne!(value.as_deref(), Ok("x"));
    }

    #[test]
    fn wrong_key_never_yields_the_plaintext() {
        let key = derive_key(b"right");
        let blob = seal(b"secret=42", &key, b"v10");
        let wrong = derive_key(b"wrong");
        for schema in [None, Some(23), Some(24)] {
            assert_ne!(
                decrypt_value(&blob, &wrong, "a.test", schema)
                    .ok()
                    .as_deref(),
                Some("secret=42")
            );
        }
    }

    #[test]
    fn refuses_a_value_without_a_known_prefix() {
        let key = derive_key(b"k");
        assert!(decrypt_value(b"v20abcdefabcdefab", &key, "a.test", Some(24)).is_err());
        assert!(decrypt_value(b"plainvalue", &key, "a.test", Some(24)).is_err());
    }

    #[test]
    fn derive_key_is_deterministic_16_bytes() {
        let a = derive_key(b"pw");
        assert_eq!(a, derive_key(b"pw"));
        assert_eq!(a.len(), 16);
        assert_ne!(derive_key(b"pw"), derive_key(b"other"));
    }

    #[test]
    fn converts_chrome_time_to_unix_seconds() {
        assert_eq!(chrome_time_to_unix(0), None);
        // 13_000_000_000_000_000 µs since 1601 ≈ 2012-12-14 in Unix seconds.
        let secs = chrome_time_to_unix(13_000_000_000_000_000).unwrap();
        assert!((secs - 1_355_526_400.0).abs() < 1.0, "got {secs}");
    }

    #[test]
    fn decodes_hex_to_bytes() {
        assert_eq!(
            decode_hex("76313061ff00"),
            vec![0x76, 0x31, 0x30, 0x61, 0xff, 0x00]
        );
        assert_eq!(decode_hex(""), Vec::<u8>::new());
    }

    #[test]
    fn imports_a_current_schema_db_with_host_hashed_values() {
        let home = Home::new("current");
        write_db(
            &chrome_db(&home, "Default"),
            24,
            24,
            &[
                hashed_row(".a.test", "sid", "abc"),
                hashed_row("b.test", "__Host-session", "xyz"),
            ],
        );
        let keys = FixedKey::ok();
        let summary = import(&home.0, Browser::Chrome, None, None, &keys).unwrap();
        assert_eq!(summary.total, 2);
        assert_eq!(summary.undecryptable, 0);
        let values: Vec<(&str, &str, &str)> = summary
            .cookies
            .iter()
            .map(|c| (c.host.as_str(), c.name.as_str(), c.value.as_str()))
            .collect();
        assert_eq!(
            values,
            [
                (".a.test", "sid", "abc"),
                ("b.test", "__Host-session", "xyz")
            ]
        );
        assert_eq!(summary.cookies[0].same_site, Some("Lax"));
        assert!(summary.cookies[0].expires.is_some());
        assert_eq!(keys.asked.get(), 1);
    }

    #[test]
    fn imports_an_old_schema_db_without_host_hash() {
        let home = Home::new("old");
        let key = derive_key(PASSWORD);
        write_db(
            &chrome_db(&home, "Default"),
            21,
            18,
            &[Fake {
                host: ".old.test",
                name: "k",
                plain: "",
                encrypted: seal(b"v", &key, b"v10"),
                expires: 0,
                same_site: -1,
            }],
        );
        let summary = import(&home.0, Browser::Chrome, None, None, &FixedKey::ok()).unwrap();
        assert_eq!(summary.cookies.len(), 1);
        assert_eq!(summary.cookies[0].value, "v");
        assert_eq!(summary.cookies[0].expires, None);
        assert_eq!(summary.cookies[0].same_site, None);
    }

    #[test]
    fn plaintext_rows_keep_their_value_and_need_no_key() {
        let home = Home::new("plain");
        write_db(
            &chrome_db(&home, "Default"),
            24,
            24,
            &[Fake {
                host: "p.test",
                name: "theme",
                plain: "dark",
                encrypted: Vec::new(),
                expires: FUTURE,
                same_site: 2,
            }],
        );
        let keys = FixedKey::answering(Err(ImportError::KeychainDenied(Browser::Chrome)));
        let summary = import(&home.0, Browser::Chrome, None, None, &keys).unwrap();
        assert_eq!(summary.cookies[0].value, "dark");
        assert_eq!(summary.cookies[0].same_site, Some("Strict"));
        assert_eq!(keys.asked.get(), 0);
    }

    #[test]
    fn expired_rows_are_counted_and_left_out() {
        let home = Home::new("expired");
        let mut old = hashed_row(".a.test", "gone", "1");
        old.expires = PAST;
        write_db(
            &chrome_db(&home, "Default"),
            24,
            24,
            &[old, hashed_row(".a.test", "kept", "2")],
        );
        let summary = import(&home.0, Browser::Chrome, None, None, &FixedKey::ok()).unwrap();
        assert_eq!(summary.expired, 1);
        assert_eq!(summary.left_out, [".a.test"]);
        assert_eq!(summary.cookies.len(), 1);
        assert_eq!(summary.cookies[0].name, "kept");
    }

    #[test]
    fn a_denied_keychain_is_reported_as_such() {
        let home = Home::new("denied");
        write_db(
            &chrome_db(&home, "Default"),
            24,
            24,
            &[hashed_row(".a.test", "sid", "abc")],
        );
        for error in [
            ImportError::KeychainDenied(Browser::Chrome),
            ImportError::KeyNotFound(Browser::Chrome),
        ] {
            let keys = FixedKey::answering(Err(error.clone()));
            assert_eq!(
                import(&home.0, Browser::Chrome, None, None, &keys),
                Err(error)
            );
        }
    }

    #[test]
    fn a_wrong_key_counts_every_row_as_undecryptable() {
        let home = Home::new("wrongkey");
        write_db(
            &chrome_db(&home, "Default"),
            24,
            24,
            &[
                hashed_row(".a.test", "a", "1"),
                hashed_row(".b.test", "b", "2"),
            ],
        );
        let keys = FixedKey::answering(Ok(b"not the password".to_vec()));
        let summary = import(&home.0, Browser::Chrome, None, None, &keys).unwrap();
        assert_eq!((summary.total, summary.undecryptable), (2, 2));
        assert_eq!(summary.left_out, [".a.test", ".b.test"]);
        assert!(summary.cookies.is_empty());
    }

    #[test]
    fn a_newer_incompatible_db_is_refused() {
        let home = Home::new("newer");
        write_db(
            &chrome_db(&home, "Default"),
            30,
            30,
            &[hashed_row(".a.test", "a", "1")],
        );
        assert_eq!(
            import(&home.0, Browser::Chrome, None, None, &FixedKey::ok()),
            Err(ImportError::UnsupportedDb(30))
        );
    }

    #[test]
    fn reads_a_db_locked_by_a_running_browser() {
        let home = Home::new("locked");
        let db = chrome_db(&home, "Default");
        write_db(&db, 24, 24, &[hashed_row(".a.test", "sid", "abc")]);
        // A second process holds an exclusive lock, as a running browser does.
        let mut holder: Child = Command::new("sqlite3")
            .arg(&db)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        {
            use std::io::{BufRead, BufReader, Write};
            let stdin = holder.stdin.as_mut().unwrap();
            stdin
                .write_all(
                    b"PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE; \
                      UPDATE cookies SET name = name; SELECT 1;\n",
                )
                .unwrap();
            stdin.flush().unwrap();
            // The lock is there once the last statement answers. The first one names the mode.
            let stdout = BufReader::new(holder.stdout.as_mut().unwrap());
            assert_eq!(stdout.lines().nth(1).unwrap().unwrap(), "1");
        }
        let locked = Command::new("sqlite3")
            .arg(&db)
            .arg("SELECT count(*) FROM cookies")
            .output()
            .unwrap();
        let summary = import(&home.0, Browser::Chrome, None, None, &FixedKey::ok());
        let _ = holder.kill();
        let _ = holder.wait();
        // The lock is real: a plain read is refused.
        assert!(!locked.status.success());
        assert_eq!(summary.unwrap().cookies.len(), 1);
    }

    #[test]
    fn a_macos_privacy_refusal_on_copy_is_reported_as_such() {
        // EPERM is how macOS privacy protection refuses a process it has not let in.
        let refused = std::io::Error::from_raw_os_error(1);
        assert_eq!(copy_error(&refused), ImportError::PrivacyDenied);
    }

    #[test]
    fn other_copy_failures_are_unreadable_not_a_privacy_refusal() {
        // EACCES is a plain file mode refusal; NotFound a file that went away.
        for err in [
            std::io::Error::from_raw_os_error(13),
            std::io::Error::from(std::io::ErrorKind::NotFound),
        ] {
            assert!(
                matches!(copy_error(&err), ImportError::DbUnreadable(_)),
                "{err}"
            );
        }
    }

    #[test]
    fn sqlite_authorization_denied_is_a_privacy_refusal() {
        let seen = "Error: unable to open database \"file:~/Library/Application Support/\
                    Google/Chrome/Default/Cookies?mode=ro&immutable=1\": authorization denied";
        assert_eq!(sqlite_error(seen), ImportError::PrivacyDenied);
        assert_eq!(
            sqlite_error("Error: database is locked"),
            ImportError::DbUnreadable("Error: database is locked".to_owned())
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_db_file_the_user_cannot_read_is_unreadable() {
        use std::os::unix::fs::PermissionsExt;
        let home = Home::new("mode000");
        let db = chrome_db(&home, "Default");
        write_db(&db, 24, 24, &[hashed_row(".a.test", "sid", "abc")]);
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o000)).unwrap();
        let result = import(&home.0, Browser::Chrome, None, None, &FixedKey::ok());
        assert!(
            matches!(result, Err(ImportError::DbUnreadable(_))),
            "{result:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_snapshot_is_private_holds_the_side_files_and_is_removed() {
        use std::os::unix::fs::PermissionsExt;
        let home = Home::new("snapshot");
        let db = chrome_db(&home, "Default");
        write_db(&db, 24, 24, &[]);
        std::fs::write(db.with_file_name("Cookies-journal"), b"").unwrap();
        let snapshot = Snapshot::of(&db).unwrap();
        let dir = snapshot.dir.clone();
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        assert!(dir.join("Cookies").is_file());
        assert!(dir.join("Cookies-journal").is_file());
        assert!(!dir.join("Cookies-wal").exists());
        drop(snapshot);
        assert!(!dir.exists());
    }

    #[test]
    fn imports_from_the_chosen_profile_and_lists_all_profiles() {
        let home = Home::new("profiles");
        let root = home.root(Browser::Chrome);
        write_db(
            &chrome_db(&home, "Default"),
            24,
            24,
            &[hashed_row(".home.test", "a", "1")],
        );
        write_db(
            &root.join("Profile 2/Cookies"),
            24,
            24,
            &[hashed_row(".work.test", "b", "2")],
        );
        // A newer layout keeps the DB under Network/.
        write_db(
            &root.join("Profile 4/Network/Cookies"),
            24,
            24,
            &[hashed_row(".net.test", "c", "3")],
        );
        // A profile folder without a cookies DB is not offered.
        std::fs::create_dir_all(root.join("Profile 9")).unwrap();
        std::fs::write(
            root.join("Local State"),
            r#"{"profile":{"info_cache":{
                "Profile 2":{"name":"Work","user_name":"me@work.test"},
                "Default":{"name":"Personal"},
                "Profile 4":{"name":""},
                "Profile 9":{"name":"Empty"},
                "../escape":{"name":"Bad"}}}}"#,
        )
        .unwrap();
        let listed = profiles(&root);
        assert_eq!(
            listed,
            [
                Profile {
                    dir: "Default".into(),
                    name: "Personal".into()
                },
                Profile {
                    dir: "Profile 2".into(),
                    name: "Work (me@work.test)".into()
                },
                Profile {
                    dir: "Profile 4".into(),
                    name: "Profile 4".into()
                },
            ]
        );
        let keys = FixedKey::ok();
        let work = import(&home.0, Browser::Chrome, Some("Profile 2"), None, &keys).unwrap();
        assert_eq!(work.cookies[0].host, ".work.test");
        let net = import(&home.0, Browser::Chrome, Some("Profile 4"), None, &keys).unwrap();
        assert_eq!(net.cookies[0].host, ".net.test");
        assert_eq!(
            import(&home.0, Browser::Chrome, Some("Profile 9"), None, &keys),
            Err(ImportError::NoProfile("Profile 9".into()))
        );
        assert_eq!(
            import(&home.0, Browser::Chrome, Some("../Default"), None, &keys),
            Err(ImportError::NoProfile("../Default".into()))
        );
    }

    // `.mode column` in there made the import find no cookie, and nothing said why.
    #[test]
    fn the_users_own_sqlite3_settings_change_nothing() {
        let home = Home::new("settings");
        if std::env::var_os("REVER_TEST_SETTINGS").is_none() {
            // The folder sqlite3 looks in beside the home folder. Only for a process of its
            // own: the tests that run beside this one call sqlite3 too.
            std::fs::create_dir_all(home.0.join("sqlite3")).unwrap();
            let settings = home.0.join("sqlite3/sqliterc");
            std::fs::write(settings, ".headers on\n.mode column\n").unwrap();
            let run = Command::new(std::env::current_exe().unwrap())
                .arg("the_users_own_sqlite3_settings_change_nothing")
                .env("REVER_TEST_SETTINGS", "1")
                .env("XDG_CONFIG_HOME", &home.0)
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&run.stdout);
            assert!(run.status.success() && said.contains("1 passed"), "{said}");
            return;
        }
        let rows = [hashed_row(".own.test", "a", "1")];
        write_db(&chrome_db(&home, "Default"), 24, 24, &rows);
        let keys = FixedKey::ok();
        let summary = import(&home.0, Browser::Chrome, None, None, &keys).unwrap();
        assert_eq!((summary.total, summary.cookies.len()), (1, 1));
    }

    #[test]
    fn profiles_without_local_state_are_found_by_folder_name() {
        let home = Home::new("nostate");
        let root = home.root(Browser::Brave);
        write_db(&root.join("Profile 3/Cookies"), 24, 24, &[]);
        write_db(&root.join("Default/Cookies"), 24, 24, &[]);
        write_db(&root.join("System Profile/Cookies"), 24, 24, &[]);
        let dirs: Vec<String> = profiles(&root).into_iter().map(|p| p.dir).collect();
        assert_eq!(dirs, ["Default", "Profile 3"]);
    }

    #[test]
    fn installed_lists_only_browsers_with_a_cookies_db() {
        let home = Home::new("installed");
        write_db(&chrome_db(&home, "Default"), 24, 24, &[]);
        write_db(
            &home.root(Browser::Edge).join("Default/Cookies"),
            24,
            24,
            &[],
        );
        // Arc's folder exists but holds no profile.
        std::fs::create_dir_all(home.root(Browser::Arc)).unwrap();
        let browsers: Vec<Browser> = installed(&home.0).into_iter().map(|i| i.browser).collect();
        assert_eq!(browsers, [Browser::Chrome, Browser::Edge]);
    }

    #[test]
    fn a_missing_browser_is_not_installed() {
        let home = Home::new("missing");
        assert_eq!(
            import(&home.0, Browser::Vivaldi, None, None, &FixedKey::ok()),
            Err(ImportError::NotInstalled(Browser::Vivaldi))
        );
    }

    #[test]
    fn each_browser_reads_its_own_keychain_item() {
        assert_eq!(
            Browser::Chrome.keychain(),
            ("Chrome Safe Storage", "Chrome")
        );
        assert_eq!(Browser::Brave.keychain(), ("Brave Safe Storage", "Brave"));
        for browser in Browser::ALL {
            assert_eq!(Browser::from_id(browser.id()), Some(browser));
        }
        assert_eq!(Browser::from_id("firefox"), None);
    }

    #[test]
    fn host_filter_keeps_matching_rows_only() {
        let home = Home::new("filter");
        write_db(
            &chrome_db(&home, "Default"),
            24,
            24,
            &[
                hashed_row(".keep.test", "a", "1"),
                hashed_row(".drop.test", "b", "2"),
            ],
        );
        let hosts = ["keep".to_owned()];
        let summary = import(
            &home.0,
            Browser::Chrome,
            None,
            Some(&hosts),
            &FixedKey::ok(),
        )
        .unwrap();
        assert_eq!(summary.total, 1);
        assert_eq!(summary.cookies[0].host, ".keep.test");
    }
}
