//! `import_browser_cookies`: an agent outside Rever asks it to copy the user's
//! login cookies for a few sites from another browser on this Mac into Rever's
//! jar, with the same importer as the storage panel's "Import from your browser".
//! Cookie names and values stay in Rever: the result gives the browser, the
//! profile and counts per site only. Rever's own agents may not call it, since
//! they can read the jar back with `cookie_list`.

use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};

use regex::Regex;
use rever_cookie_import::{Browser as Source, ImportError, ImportSummary, KeySource};
use rever_core::traffic::{ConsoleEntry, Headers, StoredRequest};
use rever_tools_api::caller::is_external;
use rever_tools_api::tool::{BoxFuture, Browser, Cookie, Tool, ToolContext, ToolDef};
use rever_tools_api::utils::{ToolResult, err, ok};
use rever_ui_menus::page_event_toast::PageEvent;
use serde_json::{Value, json};

use crate::storage_host::{engine_cookie, import_target};

/// The one line an agent passes on when macOS kept Rever out of the browser's files.
const FDA_HINT: &str = "Turn on Rever Browser in System Settings > Privacy & Security > Full Disk Access, then try again.";

/// Why cookies stayed as they were. Said beside a `keptNewer` that is not 0.
const KEPT_NOTE: &str = "keptNewer counts cookies that were not imported: Rever holds its own, which ends later, and nothing shows that the user was signed out when it was set. If the tab is still signed out, clear_site_data takes them away (Rever asks the user first), and then a second import brings all of them.";

/// What one of Rever's own agents gets back.
const IN_APP_REFUSAL: &str = "import_browser_cookies is for agents outside Rever. Ask the user to use Import from your browser in Rever.";

/// The most sites one call may import.
const MAX_SITES: usize = 3;

pub(crate) struct ImportBrowserCookies;

/// Where an import is announced in Rever's window. The app connects it at start;
/// without it (tests) nothing is shown.
#[derive(Default)]
pub(crate) struct Notices(Mutex<Option<ShowNotice>>);

type ShowNotice = Box<dyn Fn(PageEvent) + Send + Sync>;

impl Notices {
    pub(crate) fn connect(&self, show: impl Fn(PageEvent) + Send + Sync + 'static) {
        *self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Box::new(show));
    }

    fn show(&self, event: PageEvent) {
        if let Some(show) = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
        {
            show(event);
        }
    }
}

/// What the caller asked for, checked.
#[derive(Clone, Debug, PartialEq)]
struct Request {
    source: Source,
    profile: Option<String>,
    /// Sites (registrable domains), lowercase, each once.
    domains: Vec<String>,
}

/// Imported and skipped cookies of one requested site.
#[derive(Debug, PartialEq)]
struct Count {
    domain: String,
    imported: u64,
    /// Expired, undecryptable, refused by the engine or kept newer.
    skipped: u64,
    /// Of `skipped`: the ones [`apply`] left to Rever's own cookie.
    kept_newer: u64,
}

#[derive(Debug, PartialEq)]
struct Report {
    counts: Vec<Count>,
    fda_missing: bool,
}

fn parse(args: &Value) -> Result<Request, String> {
    let source = match args.get("browser") {
        None | Some(Value::Null) => Source::Chrome,
        Some(Value::String(id)) => Source::from_id(&id.to_ascii_lowercase()).ok_or_else(|| {
            let ids: Vec<&str> = Source::ALL.iter().map(|source| source.id()).collect();
            format!("browser must be one of: {}", ids.join(" "))
        })?,
        Some(_) => return Err("browser must be a string".to_owned()),
    };
    let profile = match args.get("profile") {
        None | Some(Value::Null) => None,
        Some(Value::String(dir)) => Some(dir.clone()).filter(|dir| !dir.is_empty()),
        Some(_) => return Err("profile must be a string".to_owned()),
    };
    let names: Vec<&Value> = match args.get("domains") {
        Some(Value::Array(items)) => items.iter().collect(),
        Some(one @ Value::String(_)) => vec![one],
        _ => Vec::new(),
    };
    if names.is_empty() {
        return Err("domains needs one or more sites like naver.com".to_owned());
    }
    let mut domains: Vec<String> = Vec::new();
    for name in names {
        let site = check_domain(name.as_str().ok_or("domains must be strings")?)?;
        if !domains.contains(&site) {
            domains.push(site);
        }
    }
    if domains.len() > MAX_SITES {
        return Err(format!("at most {MAX_SITES} sites per call"));
    }
    Ok(Request {
        source,
        profile,
        domains,
    })
}

/// The registrable domain of `host` by the full public suffix list, its private
/// section included (vercel.app, up.railway.app). `None` for a public suffix
/// itself and for a name under no known suffix.
fn site_of(host: &str) -> Option<&str> {
    let domain = psl::domain(host.as_bytes())?;
    if !domain.suffix().is_known() {
        return None;
    }
    std::str::from_utf8(domain.as_bytes()).ok()
}

/// The site `domain` names, or why it may not be imported. A wildcard, a public
/// suffix (com, co.kr) or a shared hosting suffix (up.railway.app) would take
/// every site under it, and an IP address or a numeric top label (0.1) would
/// match devices on the network, so each is refused.
fn check_domain(domain: &str) -> Result<String, String> {
    let host = domain.trim().trim_matches('.').to_ascii_lowercase();
    let is_name = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_');
    if host.is_empty() || !host.bytes().all(is_name) {
        return Err(format!(
            "{domain:?} is not a site: name each site like naver.com without wildcards"
        ));
    }
    // No top level domain is all digits, so this also refuses every IPv4 address.
    let top = host.rsplit('.').next().unwrap_or_default();
    if top.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!(
            "{domain:?} is an address and not a site: name a site like naver.com"
        ));
    }
    site_of(&host).map(str::to_owned).ok_or_else(|| {
        format!("{domain:?} is a public suffix and not one site: name a site like naver.com")
    })
}

/// Whether a cookie of `host` (a `host_key`, a leading dot for a domain
/// cookie) belongs to the site `domain`: its own site must be that one, so a
/// tenant of a shared host never counts for the host's site.
fn in_domain(host: &str, domain: &str) -> bool {
    let host = host.trim_start_matches('.').to_ascii_lowercase();
    host.parse::<IpAddr>().is_err() && site_of(&host) == Some(domain)
}

/// Read the cookies of the requested sites from the browser's store under `home`.
/// A profile must be one the browser lists, so the name is never a path.
fn read(
    home: &Path,
    request: &Request,
    keys: &dyn KeySource,
) -> Result<ImportSummary, ImportError> {
    if let Some(dir) = request.profile.as_deref() {
        let known = rever_cookie_import::profiles(&request.source.root_in(home));
        if !known.iter().any(|profile| profile.dir == dir) {
            return Err(ImportError::NoProfile(String::new()));
        }
    }
    rever_cookie_import::import(
        home,
        request.source,
        request.profile.as_deref(),
        Some(&request.domains),
        keys,
    )
}

/// The cookie Rever holds in the place of `cookie`: same name, path and domain.
async fn held_for(engine: &dyn Browser, url: &str, cookie: &Cookie) -> Option<Cookie> {
    let url_host = url::Url::parse(url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_default();
    let domain_of = |cookie: &Cookie| {
        let domain = cookie.domain.trim_start_matches('.').to_ascii_lowercase();
        if domain.is_empty() {
            url_host.clone()
        } else {
            domain
        }
    };
    let held = engine.cookies(url).await.ok()?;
    held.into_iter().find(|stored| {
        stored.name == cookie.name
            && stored.path == cookie.path
            && domain_of(stored) == domain_of(cookie)
    })
}

/// Whether Rever's cookie is known to be newer. A session cookie has no date that says so.
// shortcut: the engine gives no creation time, so the end date stands in for age;
// compare creation times once Servo's jar exposes them.
fn is_newer(held: &Cookie, cookie: &Cookie) -> bool {
    matches!((held.expires, cookie.expires), (Some(held), Some(theirs)) if held > theirs)
}

/// Whether `visit` signs a user in: it sends a password, or comes back from the site where
/// the user has the account.
fn signs_in(visit: &StoredRequest) -> bool {
    static PASSWORD: LazyLock<Regex> = LazyLock::new(|| {
        // The name of a field, before what ends it in JSON, in a form and in a form of parts.
        Regex::new(r#"(?i)(?:passw(?:or)?d|pass|pwd|pw|otp)(?:"|\]?=|%5D=)"#)
            .expect("constant pattern")
    });
    let sent = visit.request_text();
    let has = |key: &str| {
        ["?", "&"]
            .iter()
            .any(|at| visit.url.contains(&format!("{at}{key}=")))
    };
    visit.status.is_none_or(|status| status < 400)
        && (sent.is_some_and(|sent| PASSWORD.is_match(&sent))
            || (has("code") && has("state"))
            || has("ticket"))
}

/// Whether the user was signed in when `site` gave Rever its cookie `held`, as far as the
/// traffic of this run tells. `visits` are the newest first: the cookie is followed back from
/// value to value, to a sign-in or to the visit that got it without sending one.
fn set_signed_in(visits: &[Arc<StoredRequest>], site: &str, held: &Cookie) -> Option<bool> {
    let value = |headers: &Option<Headers>, header: &str| -> Option<String> {
        let mut lines = headers.iter().flatten();
        let (_, lines) = lines.find(|(key, _)| key.eq_ignore_ascii_case(header))?;
        // A line for each cookie that is set, and all that are sent in one.
        let mut pairs = lines.lines().flat_map(|line| {
            let all = if header == "cookie" { usize::MAX } else { 1 };
            line.split(';').take(all)
        });
        pairs.find_map(|pair| {
            let (name, value) = pair.split_once('=')?;
            (name.trim() == held.name).then(|| value.trim().to_owned())
        })
    };
    let mut current = held.value.clone();
    for visit in visits {
        let host = visit.host.split(':').next().unwrap_or_default();
        // A row of the hook alone has no cookies, also when some were sent.
        if visit.seen_by_the_hook_only() || !in_domain(host, site) {
            continue;
        }
        let sent = value(&visit.request_headers, "cookie");
        let gave = value(&visit.response_headers, "set-cookie").as_ref() == Some(&current);
        if (gave || sent.as_ref() == Some(&current)) && signs_in(visit) {
            return Some(true);
        }
        if gave {
            current = match sent {
                Some(before) => before,
                None => return Some(false),
            };
        }
    }
    None
}

/// Put the cookies of the requested sites into Rever's jar and count them per site. The user
/// asked for the login of the other browser, so a cookie of Rever stays only when it is known
/// to be newer and nothing says that the user was signed out when it was set. `visits` is the
/// traffic of this run, the newest first.
async fn apply(
    engine: &dyn Browser,
    visits: &[Arc<StoredRequest>],
    request: &Request,
    read: Result<ImportSummary, ImportError>,
) -> Result<Report, ImportError> {
    let mut counts: Vec<Count> = request
        .domains
        .iter()
        .map(|domain| Count {
            domain: domain.clone(),
            imported: 0,
            skipped: 0,
            kept_newer: 0,
        })
        .collect();
    let summary = match read {
        Ok(summary) => summary,
        Err(ImportError::PrivacyDenied) => {
            return Ok(Report {
                counts,
                fda_missing: true,
            });
        }
        Err(error) => return Err(error),
    };
    for host in &summary.left_out {
        if let Some(count) = counts
            .iter_mut()
            .find(|count| in_domain(host, &count.domain))
        {
            count.skipped += 1;
        }
    }
    for count in &mut counts {
        let mut cookies = Vec::new();
        // The reader filters by substring, so a lookalike site can come back.
        for cookie in summary.cookies.iter().cloned() {
            if in_domain(&cookie.host, &count.domain) {
                let host = cookie.host.trim_start_matches('.').to_ascii_lowercase();
                let (url, cookie) = import_target(&engine_cookie(cookie));
                let held = held_for(engine, &url, &cookie).await;
                cookies.push((host, url, cookie, held));
            }
        }
        // A sign-in brings a cookie that scripts cannot read. A host that gets such a one from
        // the other browser and has none from Rever does not know the user here.
        let lacking = cookies
            .iter()
            .filter(|(.., cookie, held)| cookie.http_only && held.is_none());
        let lacking: Vec<String> = lacking.map(|(host, ..)| host.clone()).collect();
        let lacks = |host: &str| {
            let sent_to = |from: &String| host == from || host.ends_with(&format!(".{from}"));
            lacking.iter().any(sent_to)
        };
        for (host, url, cookie, held) in cookies {
            let stays = held
                .filter(|held| is_newer(held, &cookie))
                .is_some_and(|held| {
                    set_signed_in(visits, &count.domain, &held).unwrap_or_else(|| !lacks(&host))
                });
            if stays {
                count.skipped += 1;
                count.kept_newer += 1;
            } else if engine.set_cookie(&url, cookie).await.is_ok() {
                count.imported += 1;
            } else {
                count.skipped += 1;
            }
        }
    }
    Ok(Report {
        counts,
        fda_missing: false,
    })
}

/// The error an agent reads. A missing profile is not named back.
fn error_text(error: &ImportError) -> String {
    match error {
        ImportError::NoProfile(_) => {
            format!("{}: the browser has no such profile", error.code())
        }
        _ => format!("{}: {error}", error.code()),
    }
}

/// The result an agent reads: counts and names of sites, never a cookie.
fn report_json(request: &Request, report: &Report) -> Value {
    let domains: Vec<Value> = report
        .counts
        .iter()
        .map(|count| {
            json!({
                "domain": count.domain,
                "imported": count.imported,
                "skipped": count.skipped,
                "keptNewer": count.kept_newer,
            })
        })
        .collect();
    let mut out = json!({
        "browser": request.source.id(),
        "profile": request.profile.as_deref().unwrap_or("Default"),
        "domains": domains,
        "fullDiskAccessMissing": report.fda_missing,
    });
    if report.fda_missing {
        out["hint"] = json!(FDA_HINT);
    }
    if report.counts.iter().any(|count| count.kept_newer > 0) {
        out["note"] = json!(KEPT_NOTE);
    }
    out
}

/// The lines Rever's console shows for an agent's import. They name sites,
/// counts and error codes only: nothing the caller typed besides checked sites.
fn log_lines(request: &Request, outcome: &Result<Report, ImportError>) -> Vec<String> {
    let from = request.source.name();
    let by = "(requested by an agent)";
    match outcome {
        Ok(report) if report.fda_missing => vec![format!(
            "Could not import cookies from {from} because Rever has no Full Disk Access {by}"
        )],
        Ok(report) => report
            .counts
            .iter()
            .map(|count| {
                let noun = if count.imported == 1 {
                    "cookie"
                } else {
                    "cookies"
                };
                let kept = match count.kept_newer {
                    0 => String::new(),
                    kept => format!(", kept {kept} that Rever has newer"),
                };
                format!(
                    "Imported {} {noun} for {} from {from}{kept} {by}",
                    count.imported, count.domain
                )
            })
            .collect(),
        Err(error) => vec![format!(
            "Could not import cookies from {from} ({}) {by}",
            error.code()
        )],
    }
}

/// The notice in Rever's window for an import that ran.
fn toast(request: &Request, outcome: &Result<Report, ImportError>) -> Option<PageEvent> {
    let report = outcome.as_ref().ok().filter(|report| !report.fda_missing)?;
    Some(PageEvent::CookiesImported {
        browser: request.source.name().to_owned(),
        domains: request.domains.clone(),
        count: report.counts.iter().map(|count| count.imported).sum(),
    })
}

impl Tool for ImportBrowserCookies {
    fn def(&self) -> ToolDef {
        let browsers: Vec<&str> = Source::ALL.iter().map(|source| source.id()).collect();
        ToolDef::new(
            "import_browser_cookies",
            "For agents outside Rever: import the user's login cookies for up to 3 sites from another browser on this Mac (Chrome by default) into Rever, so its tabs are signed in. Reload the tab afterwards. Cookie names and values stay in Rever: the result gives counts per site only. Rever shows the user a notice, and macOS may ask them to allow Keychain access.",
            json!({
                "type": "object",
                "properties": {
                    "domains": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Up to 3 sites like naver.com. Subdomains are included; a host such as mail.naver.com means its whole site. No wildcards, public suffixes or IP addresses."
                    },
                    "browser": {
                        "type": "string",
                        "enum": browsers,
                        "description": "The browser to import from (default chrome)"
                    },
                    "profile": {
                        "type": "string",
                        "description": "Profile folder such as Default or Profile 1 (default Default)"
                    }
                },
                "required": ["domains"]
            }),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            // Rever's own agents could read the imported values back with cookie_list.
            if !is_external() {
                return err(IN_APP_REFUSAL);
            }
            let request = match parse(&args) {
                Ok(request) => request,
                Err(message) => return err(message),
            };
            let Some(home) = std::env::var_os("HOME") else {
                return err("HOME is not set");
            };
            let job = request.clone();
            // Reading the key can wait on the user's answer to a Keychain prompt.
            let read = tokio::task::spawn_blocking(move || {
                read(Path::new(&home), &job, &rever_cookie_import::Keychain)
            })
            .await
            .unwrap_or_else(|error| Err(ImportError::DbUnreadable(error.to_string())));
            let visits = ctx
                .traffic
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .live_snapshot();
            let outcome = apply(ctx.browser.as_ref(), &visits, &request, read).await;
            let ts = crate::app::now_ms();
            {
                let mut traffic = ctx
                    .traffic
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                for text in log_lines(&request, &outcome) {
                    eprintln!("rever: {text}");
                    traffic.append_console(ConsoleEntry {
                        ts,
                        kind: "info".to_owned(),
                        text,
                        ..ConsoleEntry::default()
                    });
                }
            }
            if let Some(event) = toast(&request, &outcome) {
                ctx.state::<Notices>().show(event);
            }
            match outcome {
                Ok(report) => ok(
                    serde_json::to_string_pretty(&report_json(&request, &report))
                        .unwrap_or_default(),
                ),
                Err(error) => err(error_text(&error)),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rever_core::traffic::{RequestPatch, TrafficStore};
    use rever_tools_api::caller::as_external;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::Arc;

    /// Known values the fixture store holds; none may reach a result or a log line.
    const SECRET_VALUES: [&str; 4] = [
        "nid-aut-secret-7c1f",
        "nid-ses-secret-93ab",
        "lookalike-secret-55d0",
        "daum-secret-1e2f",
    ];
    const SECRET_NAMES: [&str; 5] = ["NID_AUT", "NID_SES", "LOOKALIKE_SID", "DAUM_SID", "BROKEN"];
    /// 2100-01-01 in seconds and in microseconds since 1601: far in the future.
    const FUTURE_SECONDS: f64 = 4_102_444_800.0;
    const FUTURE: i64 = (4_102_444_800 + 11_644_473_600) * 1_000_000;
    /// 2001-01-01 in microseconds since 1601: long expired.
    const PAST: i64 = (978_307_200 + 11_644_473_600) * 1_000_000;

    /// A key source that must never be asked: the fixture rows are not encrypted.
    struct NoKey;

    impl KeySource for NoKey {
        fn password(&self, browser: Source) -> Result<Vec<u8>, ImportError> {
            Err(ImportError::KeyNotFound(browser))
        }
    }

    /// A key that decrypts nothing the fixture holds.
    struct WrongKey;

    impl KeySource for WrongKey {
        fn password(&self, _: Source) -> Result<Vec<u8>, ImportError> {
            Ok(b"not the key".to_vec())
        }
    }

    /// An engine that records every cookie it is given and holds `held`.
    #[derive(Default)]
    struct Jar {
        set: Mutex<Vec<(String, Cookie)>>,
        held: Vec<Cookie>,
        refuse_name: Option<&'static str>,
    }

    impl Browser for Jar {
        fn cookies<'a>(&'a self, _url: &'a str) -> BoxFuture<'a, Result<Vec<Cookie>, String>> {
            Box::pin(async move { Ok(self.held.clone()) })
        }

        fn set_cookie<'a>(
            &'a self,
            url: &'a str,
            cookie: Cookie,
        ) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async move {
                if self.refuse_name == Some(cookie.name.as_str()) {
                    return Err("refused".to_owned());
                }
                self.set.lock().unwrap().push((url.to_owned(), cookie));
                Ok(())
            })
        }
    }

    /// A throwaway home folder with a Chrome cookies store, removed on drop.
    struct Home(PathBuf);

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn temp_home(tag: &str) -> Home {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        Home(std::env::temp_dir().join(format!(
            "rever-cookie-tool-{tag}-{}-{nanos}",
            std::process::id()
        )))
    }

    /// A home whose Chrome `Default` profile holds `rows` of (host_key, name,
    /// plain value, encrypted value as hex, expires_utc) in Chromium's layout.
    fn chrome_home(tag: &str, rows: &[(&str, &str, &str, &str, i64)]) -> Home {
        let home = temp_home(tag);
        let profile = Source::Chrome.root_in(&home.0).join("Default");
        std::fs::create_dir_all(&profile).unwrap();
        let mut sql = String::from(
            "CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);\
             INSERT INTO meta VALUES('version','24'),('last_compatible_version','24');\
             CREATE TABLE cookies(host_key TEXT, name TEXT, value TEXT, encrypted_value BLOB, \
             path TEXT, expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER, samesite INTEGER);",
        );
        for (host, name, value, encrypted, expires) in rows {
            sql.push_str(&format!(
                "INSERT INTO cookies VALUES('{host}', '{name}', '{value}', x'{encrypted}', '/', {expires}, 1, 1, 1);"
            ));
        }
        let out = Command::new("sqlite3")
            .arg(profile.join("Cookies"))
            .arg(&sql)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        home
    }

    fn naver_home(tag: &str) -> Home {
        chrome_home(
            tag,
            &[
                (".naver.com", "NID_AUT", SECRET_VALUES[0], "", FUTURE),
                ("nid.naver.com", "NID_SES", SECRET_VALUES[1], "", FUTURE),
                (".naver.com", "OLD", "gone", "", PAST),
                // Holds "naver.com" as a substring but is another site.
                (
                    ".notnaver.com",
                    "LOOKALIKE_SID",
                    SECRET_VALUES[2],
                    "",
                    FUTURE,
                ),
                (".daum.net", "DAUM_SID", SECRET_VALUES[3], "", FUTURE),
            ],
        )
    }

    fn request(domains: &[&str]) -> Request {
        parse(&json!({ "domains": domains })).unwrap()
    }

    async fn run(home: &Home, request: &Request, jar: &Jar) -> Result<Report, ImportError> {
        apply(jar, &[], request, read(&home.0, request, &NoKey)).await
    }

    /// Every text a call leaves behind: the result or its error, and the console lines.
    fn everything_shown(request: &Request, outcome: &Result<Report, ImportError>) -> String {
        let result = match outcome {
            Ok(report) => report_json(request, report).to_string(),
            Err(error) => error_text(error),
        };
        format!("{result}\n{}", log_lines(request, outcome).join("\n"))
    }

    fn assert_no_secret(text: &str) {
        for secret in SECRET_VALUES.iter().chain(&SECRET_NAMES) {
            assert!(!text.contains(secret), "{secret} leaked: {text}");
        }
    }

    fn held(name: &str, domain: &str, expires: Option<f64>) -> Cookie {
        Cookie {
            name: name.to_owned(),
            value: "rever-value".to_owned(),
            domain: domain.to_owned(),
            path: "/".to_owned(),
            expires,
            ..Cookie::default()
        }
    }

    #[test]
    fn a_site_or_a_host_under_it_names_the_site() {
        for (input, site) in [
            ("naver.com", "naver.com"),
            ("NAVER.com", "naver.com"),
            (".naver.com", "naver.com"),
            ("mail.naver.com", "naver.com"),
            ("shop.example.co.kr", "example.co.kr"),
            ("myapp.vercel.app", "myapp.vercel.app"),
            ("api.myapp.up.railway.app", "myapp.up.railway.app"),
            ("user.github.io", "user.github.io"),
            ("163.com", "163.com"),
            // Chrome keeps an internationalized host as punycode.
            ("www.xn--bcher-kva.com", "xn--bcher-kva.com"),
        ] {
            assert_eq!(check_domain(input).as_deref(), Ok(site), "{input}");
        }
    }

    #[test]
    fn wildcards_public_suffixes_addresses_and_blanks_are_refused() {
        for input in [
            "",
            " ",
            ".",
            "*",
            "*.naver.com",
            "naver.*",
            "com",
            "co.kr",
            "kr",
            "vercel.app",
            "up.railway.app",
            "github.io",
            "localhost",
            "example.invalidtld",
            "127.0.0.1",
            "192.168.0.1",
            "0.1",
            "168.0.1",
            "1",
            "naver.com/login",
            "https://naver.com",
            "[::1]",
            "네이버.com",
        ] {
            assert!(check_domain(input).is_err(), "{input:?} was accepted");
        }
    }

    #[test]
    fn the_domain_list_is_required_not_empty_and_short() {
        for args in [
            json!({}),
            json!({ "domains": [] }),
            json!({ "domains": null }),
            json!({ "domains": [""] }),
            json!({ "domains": ["naver.com", "com"] }),
            json!({ "domains": [1] }),
            json!({ "domains": ["a.com", "b.com", "c.com", "d.com"] }),
        ] {
            assert!(parse(&args).is_err(), "{args} was accepted");
        }
        // Three sites pass, and a repeated site counts once.
        let three = json!({ "domains": ["a.com", "b.com", "c.com", "www.a.com"] });
        assert_eq!(parse(&three).unwrap().domains, ["a.com", "b.com", "c.com"]);
    }

    #[test]
    fn chrome_and_the_default_profile_unless_named() {
        assert_eq!(
            parse(&json!({ "domains": "naver.com" })),
            Ok(Request {
                source: Source::Chrome,
                profile: None,
                domains: vec!["naver.com".to_owned()],
            })
        );
        let named = parse(&json!({
            "domains": ["naver.com", "mail.naver.com", "daum.net"],
            "browser": "edge",
            "profile": "Profile 1"
        }))
        .unwrap();
        assert_eq!(named.source, Source::Edge);
        assert_eq!(named.profile.as_deref(), Some("Profile 1"));
        assert_eq!(named.domains, ["naver.com", "daum.net"]);
        assert!(parse(&json!({ "domains": ["naver.com"], "browser": "safari" })).is_err());
    }

    #[test]
    fn a_host_belongs_to_its_site_only() {
        assert!(in_domain(".naver.com", "naver.com"));
        assert!(in_domain("naver.com", "naver.com"));
        assert!(in_domain("nid.naver.com", "naver.com"));
        assert!(in_domain(".M.Naver.com", "naver.com"));
        assert!(!in_domain(".notnaver.com", "naver.com"));
        assert!(!in_domain("naver.com.evil.net", "naver.com"));
        assert!(!in_domain(".com", "naver.com"));
        // A tenant of a shared host is its own site.
        assert!(!in_domain("other.up.railway.app", "railway.app"));
        assert!(in_domain(
            "api.myapp.up.railway.app",
            "myapp.up.railway.app"
        ));
        // An address never belongs to a site.
        assert!(!in_domain("192.168.0.1", "0.1"));
        assert!(!in_domain("10.0.0.1", "0.1"));
    }

    #[tokio::test]
    async fn rever_own_agents_are_refused() {
        let ctx = ToolContext::for_tests();
        let args = json!({ "domains": ["naver.com"] });
        let result = ImportBrowserCookies.call(&ctx, args).await;
        assert_eq!(result, err(IN_APP_REFUSAL));
        // An outside caller gets past the gate: here to the check of its arguments,
        // so the test never reads a real browser.
        let outside = as_external(ImportBrowserCookies.call(&ctx, json!({ "domains": [] }))).await;
        assert_eq!(
            outside,
            err("domains needs one or more sites like naver.com")
        );
    }

    #[test]
    fn an_external_agent_may_call_it() {
        use rever_tool_profile::external_access::{READ_TOOLS, external_may_call};
        assert!(READ_TOOLS.contains(&"import_browser_cookies"));
        assert!(external_may_call("import_browser_cookies"));
    }

    #[tokio::test]
    async fn imports_only_the_requested_sites_with_subdomains() {
        let home = naver_home("filter");
        let jar = Jar::default();
        let report = run(&home, &request(&["naver.com"]), &jar).await.unwrap();
        assert_eq!(
            report,
            Report {
                counts: vec![Count {
                    domain: "naver.com".to_owned(),
                    imported: 2,
                    skipped: 1,
                    kept_newer: 0,
                }],
                fda_missing: false,
            }
        );
        let set = jar.set.lock().unwrap();
        let names: Vec<&str> = set.iter().map(|(_, cookie)| cookie.name.as_str()).collect();
        assert_eq!(names, ["NID_AUT", "NID_SES"]);
        // The host-only cookie stays host-only, as the import dialog sets it.
        assert_eq!(set[1].0, "https://nid.naver.com/");
        assert_eq!(set[1].1.domain, "");
    }

    #[tokio::test]
    async fn counts_each_site_and_a_refused_cookie_as_skipped() {
        let home = naver_home("sites");
        let jar = Jar {
            refuse_name: Some("NID_SES"),
            ..Jar::default()
        };
        let report = run(&home, &request(&["naver.com", "daum.net"]), &jar)
            .await
            .unwrap();
        let counts: Vec<(&str, u64, u64)> = report
            .counts
            .iter()
            .map(|count| (count.domain.as_str(), count.imported, count.skipped))
            .collect();
        assert_eq!(counts, [("naver.com", 1, 2), ("daum.net", 1, 0)]);
    }

    #[tokio::test]
    async fn a_newer_rever_cookie_is_kept() {
        let home = naver_home("newer");
        let jar = Jar {
            held: vec![
                // Expires after the imported one: Rever's is newer and stays.
                held("NID_AUT", "naver.com", Some(FUTURE_SECONDS + 3600.0)),
                // Expires before it: the import replaces it.
                held("NID_SES", "nid.naver.com", Some(2_000_000_000.0)),
                // Same name on another site: not the same cookie.
                held("NID_AUT", "other.naver.com", Some(FUTURE_SECONDS + 3600.0)),
            ],
            ..Jar::default()
        };
        let report = run(&home, &request(&["naver.com"]), &jar).await.unwrap();
        assert_eq!(
            report.counts,
            [Count {
                domain: "naver.com".to_owned(),
                imported: 1,
                skipped: 2,
                kept_newer: 1,
            }]
        );
        let set = jar.set.lock().unwrap();
        let names: Vec<&str> = set.iter().map(|(_, cookie)| cookie.name.as_str()).collect();
        assert_eq!(names, ["NID_SES"]);
        let told = report_json(&request(&["naver.com"]), &report);
        assert_eq!(told["domains"][0]["keptNewer"], 1);
        assert_eq!(told["note"], KEPT_NOTE);
        assert_eq!(
            log_lines(&request(&["naver.com"]), &Ok(report)),
            [
                "Imported 1 cookie for naver.com from Chrome, kept 1 that Rever has newer (requested by an agent)"
            ]
        );
    }

    /// A request of this run: method and address, the cookies it sends, its body, and the
    /// cookies the answer sets.
    type Visit = (&'static str, &'static str, &'static str, &'static str);

    /// What the traffic of a run holds after these visits.
    fn traffic(visits: &[Visit]) -> Vec<Arc<StoredRequest>> {
        let header = |name: &str, value: &str| {
            let headers = [(name.to_owned(), value.to_owned())];
            (!value.is_empty()).then(|| headers.into_iter().collect())
        };
        let mut store = TrafficStore::default();
        for (at, (asked, sends, body, sets)) in (1..).zip(visits) {
            let (method, url) = asked.split_once(' ').unwrap();
            let visit = RequestPatch {
                request_id: format!("r{at}"),
                url: Some(url.to_owned()),
                method: Some(method.to_owned()),
                started_at: Some(at),
                status: Some(if sets.contains("wrong") { 401 } else { 200 }),
                request_headers: header("cookie", sends),
                request_post_data: Some((*body).to_owned()),
                response_headers: header("Set-Cookie", sets),
                ..RequestPatch::default()
            };
            store.upsert(visit, at);
        }
        store.live_snapshot()
    }

    /// Import `.example.com` with the cookie `sid` of the site itself and one of its shop over
    /// what Rever holds. How many cookies were written and how many kept.
    async fn import_over(tag: &str, held: Vec<Cookie>, visits: &[Visit]) -> (u64, u64) {
        let site = [
            (".example.com", "sid", "chrome", "", FUTURE),
            ("shop.example.com", "cart", "chrome", "", FUTURE),
        ];
        let home = chrome_home(tag, &site);
        let jar = Jar {
            held,
            ..Jar::default()
        };
        let request = request(&["example.com"]);
        let read = read(&home.0, &request, &NoKey);
        let report = apply(&jar, &traffic(visits), &request, read).await.unwrap();
        (report.counts[0].imported, report.counts[0].kept_newer)
    }

    /// Rever's `sid`, with an end that is an hour later than the one of the other browser.
    fn later(value: &str) -> Cookie {
        Cookie {
            value: value.to_owned(),
            ..held("sid", ".example.com", Some(FUTURE_SECONDS + 3600.0))
        }
    }

    // The tab showed a login button, so the agent imported the login, and the session cookie
    // of that signed-out visit kept it out.
    #[tokio::test]
    async fn a_session_cookie_of_rever_never_keeps_the_login_out() {
        let sid = |expires| vec![held("sid", ".example.com", expires)];
        assert_eq!(import_over("session", sid(None), &[]).await, (2, 0));
        let same = sid(Some(FUTURE_SECONDS));
        assert_eq!(import_over("same", same, &[]).await, (2, 0));
        assert_eq!(import_over("later", vec![later("x")], &[]).await, (1, 1));
    }

    // Laravel and Express give everybody a cookie of the name that the sign-in has too, and
    // put its end off with every page.
    #[tokio::test]
    async fn the_cookie_of_a_signed_out_visit_keeps_no_login_out() {
        const FIRST: Visit = (
            "GET https://example.com:8443/",
            "lang=ko",
            "",
            "theme=; Path=/\nsid=anon; HttpOnly",
        );
        const NEXT: Visit = (
            "GET https://example.com/a",
            "a=1; sid=anon",
            "",
            "sid=again",
        );
        const SEARCH: Visit = (
            "POST https://example.com/q",
            "sid=again",
            "q=pass",
            "sid=again",
        );
        const LOGIN: Visit = (
            "POST https://example.com/login",
            "sid=again",
            r#"{"id":"kim","userPw":"x"}"#,
            "sid=kim; HttpOnly",
        );
        const WRONG: Visit = (
            "POST https://example.com/login",
            "sid=again",
            "id=kim&password=x",
            "sid=again; Comment=wrong",
        );
        const PAGE: Visit = ("GET https://example.com/me", "sid=kim", "", "sid=kim2");
        const CALLBACK: Visit = (
            "GET https://example.com/cb?code=1&state=2",
            "state=2",
            "",
            "sid=kim",
        );
        const ELSEWHERE: Visit = ("GET https://example.org/", "", "", "sid=kim");
        let (written, kept) = ((2, 0), (1, 1));
        for (tag, value, visits, expected) in [
            ("first", "anon", &[FIRST][..], written),
            ("again", "again", &[FIRST, NEXT, SEARCH, WRONG], written),
            ("login", "kim2", &[FIRST, NEXT, LOGIN, PAGE], kept),
            ("callback", "kim", &[FIRST, CALLBACK], kept),
            // The user signed in, signed out and came back.
            ("back", "anon", &[LOGIN, PAGE, FIRST], written),
            // Nothing tells: the cookie is of an earlier run, or of another site.
            ("earlier", "again", &[NEXT], kept),
            ("elsewhere", "kim", &[ELSEWHERE], kept),
        ] {
            let got = import_over(tag, vec![later(value)], visits).await;
            assert_eq!(got, expected, "{tag}");
        }
    }

    // GitHub: `logged_in=no` of a signed-out visit ends later than `logged_in=yes`, and
    // `user_session` is there only after a sign-in.
    #[tokio::test]
    async fn a_host_that_lacks_a_sign_in_cookie_keeps_no_login_out() {
        let site = [
            (".example.com", "logged_in", "yes", "", FUTURE),
            ("example.com", "user_session", "chrome", "", FUTURE),
        ];
        let home = chrome_home("lacks", &site);
        let jar = Jar {
            held: vec![held("logged_in", "example.com", Some(FUTURE_SECONDS + 9.0))],
            ..Jar::default()
        };
        let report = run(&home, &request(&["example.com"]), &jar).await.unwrap();
        assert_eq!(report.counts[0].imported, 2);
    }

    #[tokio::test]
    async fn the_result_and_the_log_never_hold_a_cookie_name_or_value() {
        let home = naver_home("secret");
        let request = request(&["naver.com", "daum.net", "notnaver.com"]);
        let outcome = run(&home, &request, &Jar::default()).await;
        assert_no_secret(&everything_shown(&request, &outcome));
        assert_eq!(
            report_json(&request, outcome.as_ref().unwrap()),
            json!({
                "browser": "chrome",
                "profile": "Default",
                "domains": [
                    { "domain": "naver.com", "imported": 2, "skipped": 1, "keptNewer": 0 },
                    { "domain": "daum.net", "imported": 1, "skipped": 0, "keptNewer": 0 },
                    { "domain": "notnaver.com", "imported": 1, "skipped": 0, "keptNewer": 0 }
                ],
                "fullDiskAccessMissing": false
            })
        );
    }

    #[tokio::test]
    async fn undecryptable_rows_are_counted_and_never_shown() {
        // "v10" and one block that no key turns into a value with the host's hash.
        let blob = format!("763130{}", "ab".repeat(16));
        let home = chrome_home(
            "undecryptable",
            &[
                (".naver.com", "BROKEN", "", blob.as_str(), FUTURE),
                (".naver.com", "NID_AUT", SECRET_VALUES[0], "", FUTURE),
            ],
        );
        let request = request(&["naver.com"]);
        let read = read(&home.0, &request, &WrongKey);
        let outcome = apply(&Jar::default(), &[], &request, read).await;
        let counts = &outcome.as_ref().unwrap().counts[0];
        assert_eq!((counts.imported, counts.skipped), (1, 1));
        let shown = everything_shown(&request, &outcome);
        assert_no_secret(&shown);
        assert!(!shown.contains(&blob), "{shown}");
    }

    #[tokio::test]
    async fn an_unreadable_store_reports_its_code_and_no_content() {
        let home = temp_home("unreadable");
        let profile = Source::Chrome.root_in(&home.0).join("Default");
        std::fs::create_dir_all(&profile).unwrap();
        std::fs::write(profile.join("Cookies"), SECRET_VALUES.join("\n")).unwrap();
        let request = request(&["naver.com"]);
        let outcome = run(&home, &request, &Jar::default()).await;
        assert!(
            matches!(outcome, Err(ImportError::DbUnreadable(_))),
            "{outcome:?}"
        );
        let shown = everything_shown(&request, &outcome);
        assert_no_secret(&shown);
        assert!(shown.contains("import.dbUnreadable"), "{shown}");
    }

    #[tokio::test]
    async fn a_profile_the_browser_does_not_list_is_refused_and_never_echoed() {
        let home = naver_home("profile");
        for profile in [
            "Profile 9",
            "Default\nImported 99 cookies for evil.com",
            "../Default",
        ] {
            let request = Request {
                profile: Some(profile.to_owned()),
                ..request(&["naver.com"])
            };
            let outcome = run(&home, &request, &Jar::default()).await;
            assert!(
                matches!(outcome, Err(ImportError::NoProfile(_))),
                "{outcome:?}"
            );
            let shown = everything_shown(&request, &outcome);
            for part in profile.split(['\n', '/']).filter(|part| part.len() > 2) {
                assert!(!shown.contains(part), "{part:?} echoed: {shown}");
            }
        }
        // The profile the browser lists is read.
        let listed = Request {
            profile: Some("Default".to_owned()),
            ..request(&["naver.com"])
        };
        assert!(run(&home, &listed, &Jar::default()).await.is_ok());
    }

    #[tokio::test]
    async fn missing_full_disk_access_returns_the_hint() {
        let request = request(&["naver.com"]);
        let jar = Jar::default();
        let outcome = apply(&jar, &[], &request, Err(ImportError::PrivacyDenied)).await;
        let report = outcome.as_ref().unwrap();
        assert!(report.fda_missing);
        assert!(jar.set.lock().unwrap().is_empty());
        let result = report_json(&request, report);
        assert_eq!(result["fullDiskAccessMissing"], true);
        assert_eq!(result["hint"], FDA_HINT);
        assert_eq!(result["domains"][0]["imported"], 0);
        assert_eq!(
            log_lines(&request, &outcome),
            [
                "Could not import cookies from Chrome because Rever has no Full Disk Access (requested by an agent)"
            ]
        );
        assert_eq!(toast(&request, &outcome), None);
    }

    #[tokio::test]
    async fn other_import_errors_name_their_code() {
        let request = request(&["naver.com"]);
        let outcome = apply(
            &Jar::default(),
            &[],
            &request,
            Err(ImportError::NotInstalled(Source::Chrome)),
        )
        .await;
        let error = outcome.as_ref().unwrap_err();
        assert_eq!(
            error_text(error),
            "import.notInstalled: Chrome is not installed"
        );
        assert_eq!(
            log_lines(&request, &outcome),
            ["Could not import cookies from Chrome (import.notInstalled) (requested by an agent)"]
        );
    }

    #[tokio::test]
    async fn the_user_sees_what_an_agent_imported() {
        let home = naver_home("log");
        let request = request(&["naver.com", "daum.net"]);
        let outcome = run(&home, &request, &Jar::default()).await;
        assert_eq!(
            log_lines(&request, &outcome),
            [
                "Imported 2 cookies for naver.com from Chrome (requested by an agent)",
                "Imported 1 cookie for daum.net from Chrome (requested by an agent)",
            ]
        );
        assert_eq!(
            toast(&request, &outcome),
            Some(PageEvent::CookiesImported {
                browser: "Chrome".to_owned(),
                domains: vec!["naver.com".to_owned(), "daum.net".to_owned()],
                count: 3,
            })
        );
    }

    #[test]
    fn a_connected_window_receives_the_notice() {
        let notices = Notices::default();
        // Not connected: nothing to show it on, and nothing fails.
        notices.show(PageEvent::CookiesImported {
            browser: "Chrome".to_owned(),
            domains: vec![],
            count: 0,
        });
        let shown = Arc::new(Mutex::new(Vec::new()));
        let sink = shown.clone();
        notices.connect(move |event| sink.lock().unwrap().push(event));
        let event = PageEvent::CookiesImported {
            browser: "Chrome".to_owned(),
            domains: vec!["naver.com".to_owned()],
            count: 2,
        };
        notices.show(event.clone());
        assert_eq!(*shown.lock().unwrap(), [event]);
    }
}
