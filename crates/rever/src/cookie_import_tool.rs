//! `import_browser_cookies`: an agent asks Rever to copy the user's login
//! cookies for a few sites from another browser on this Mac into Rever's jar,
//! with the same importer as the storage panel's "Import from your browser".
//! Cookie names and values stay in Rever: the result gives the browser, the
//! profile and counts per site only.

use std::path::Path;

use rever_cookie_import::{Browser as Source, ImportError, ImportSummary, KeySource};
use rever_core::traffic::ConsoleEntry;
use rever_tools_api::tool::{BoxFuture, Browser, Tool, ToolContext, ToolDef};
use rever_tools_api::utils::{ToolResult, err, ok};
use serde_json::{Value, json};

use crate::scan_report::{SHARED_HOSTING, site_of_host};
use crate::storage_host::{engine_cookie, import_target};

/// The one line an agent passes on when macOS kept Rever out of the browser's files.
const FDA_HINT: &str = "Turn on Rever Browser in System Settings > Privacy & Security > Full Disk Access, then try again.";

pub(crate) struct ImportBrowserCookies;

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
    skipped: u64,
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
    Ok(Request {
        source,
        profile,
        domains,
    })
}

/// The site `domain` names, or why it may not be imported.
/// A wildcard, a public suffix (com, co.kr) or a shared hosting suffix
/// (vercel.app) would take every site under it, so each is refused.
fn check_domain(domain: &str) -> Result<String, String> {
    let host = domain.trim().trim_matches('.').to_ascii_lowercase();
    let is_name = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_');
    if host.is_empty() || !host.bytes().all(is_name) {
        return Err(format!(
            "{domain:?} is not a site: name each site like naver.com without wildcards"
        ));
    }
    let site = site_of_host(&host);
    let tenant = SHARED_HOSTING
        .iter()
        .any(|suffix| site.ends_with(&format!(".{suffix}")));
    if !tenant && (SHARED_HOSTING.contains(&site.as_str()) || !servo::is_reg_domain(&site)) {
        return Err(format!(
            "{domain:?} is a public suffix and not one site: name a site like naver.com"
        ));
    }
    Ok(site)
}

/// Whether a cookie of `host` (a `host_key`, a leading dot for a domain
/// cookie) belongs to the site `domain` or a host under it.
fn in_domain(host: &str, domain: &str) -> bool {
    let host = host.trim_start_matches('.').to_ascii_lowercase();
    host == domain || host.ends_with(&format!(".{domain}"))
}

/// Read the cookies of the requested sites from the browser's store under `home`.
fn read(
    home: &Path,
    request: &Request,
    keys: &dyn KeySource,
) -> Result<ImportSummary, ImportError> {
    rever_cookie_import::import(
        home,
        request.source,
        request.profile.as_deref(),
        Some(&request.domains),
        keys,
    )
}

/// Put the cookies of the requested sites into Rever's jar and count them per site.
async fn apply(
    engine: &dyn Browser,
    request: &Request,
    read: Result<ImportSummary, ImportError>,
) -> Result<Report, String> {
    let mut counts: Vec<Count> = request
        .domains
        .iter()
        .map(|domain| Count {
            domain: domain.clone(),
            imported: 0,
            skipped: 0,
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
        Err(error) => return Err(format!("{}: {error}", error.code())),
    };
    for host in &summary.left_out {
        if let Some(count) = counts
            .iter_mut()
            .find(|count| in_domain(host, &count.domain))
        {
            count.skipped += 1;
        }
    }
    for cookie in summary.cookies {
        // The reader filters by substring, so a lookalike site can come back.
        let Some(count) = counts
            .iter_mut()
            .find(|count| in_domain(&cookie.host, &count.domain))
        else {
            continue;
        };
        let (url, cookie) = import_target(&engine_cookie(cookie));
        if engine.set_cookie(&url, cookie).await.is_ok() {
            count.imported += 1;
        } else {
            count.skipped += 1;
        }
    }
    Ok(Report {
        counts,
        fda_missing: false,
    })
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
    out
}

/// The lines the user sees in Rever's console that an agent imported cookies.
fn log_lines(request: &Request, outcome: &Result<Report, String>) -> Vec<String> {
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
                format!(
                    "Imported {} {noun} for {} from {from} {by}",
                    count.imported, count.domain
                )
            })
            .collect(),
        Err(message) => vec![format!(
            "Could not import cookies from {from}: {message} {by}"
        )],
    }
}

impl Tool for ImportBrowserCookies {
    fn def(&self) -> ToolDef {
        let browsers: Vec<&str> = Source::ALL.iter().map(|source| source.id()).collect();
        ToolDef::new(
            "import_browser_cookies",
            "Import the user's login cookies for the given sites from another browser on this Mac (Chrome by default) into Rever, so its tabs are signed in. Reload the tab afterwards. Cookie names and values stay in Rever: the result gives counts per site only. macOS may ask the user to allow Keychain access.",
            json!({
                "type": "object",
                "properties": {
                    "domains": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Sites like naver.com. Subdomains are included; a host such as mail.naver.com means its whole site. No wildcards or public suffixes."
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
            let outcome = apply(ctx.browser.as_ref(), &request, read).await;
            let ts = crate::app::now_ms();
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
            match outcome {
                Ok(report) => ok(
                    serde_json::to_string_pretty(&report_json(&request, &report))
                        .unwrap_or_default(),
                ),
                Err(message) => err(message),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rever_tools_api::tool::Cookie;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::Mutex;

    /// Known values the fixture store holds; none may reach a result or a log line.
    const SECRET_VALUES: [&str; 4] = [
        "nid-aut-secret-7c1f",
        "nid-ses-secret-93ab",
        "lookalike-secret-55d0",
        "daum-secret-1e2f",
    ];
    const SECRET_NAMES: [&str; 3] = ["NID_AUT", "NID_SES", "LOOKALIKE_SID"];
    /// 2100-01-01 in microseconds since 1601: far in the future.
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

    /// An engine that records every cookie it is given.
    #[derive(Default)]
    struct Jar {
        set: Mutex<Vec<(String, Cookie)>>,
        refuse_name: Option<&'static str>,
    }

    impl Browser for Jar {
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

    /// A home whose Chrome `Default` profile holds `rows` of
    /// (host_key, name, plain value, expires_utc) in Chromium's layout.
    fn chrome_home(tag: &str, rows: &[(&str, &str, &str, i64)]) -> Home {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let home = Home(std::env::temp_dir().join(format!(
            "rever-cookie-tool-{tag}-{}-{nanos}",
            std::process::id()
        )));
        let profile = Source::Chrome.root_in(&home.0).join("Default");
        std::fs::create_dir_all(&profile).unwrap();
        let mut sql = String::from(
            "CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);\
             INSERT INTO meta VALUES('version','24'),('last_compatible_version','24');\
             CREATE TABLE cookies(host_key TEXT, name TEXT, value TEXT, encrypted_value BLOB, \
             path TEXT, expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER, samesite INTEGER);",
        );
        for (host, name, value, expires) in rows {
            sql.push_str(&format!(
                "INSERT INTO cookies VALUES('{host}', '{name}', '{value}', x'', '/', {expires}, 1, 1, 1);"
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
                (".naver.com", "NID_AUT", SECRET_VALUES[0], FUTURE),
                ("nid.naver.com", "NID_SES", SECRET_VALUES[1], FUTURE),
                (".naver.com", "OLD", "gone", PAST),
                // Holds "naver.com" as a substring but is another site.
                (".notnaver.com", "LOOKALIKE_SID", SECRET_VALUES[2], FUTURE),
                (".daum.net", "DAUM_SID", SECRET_VALUES[3], FUTURE),
            ],
        )
    }

    fn request(domains: &[&str]) -> Request {
        parse(&json!({ "domains": domains })).unwrap()
    }

    async fn run(home: &Home, request: &Request, jar: &Jar) -> Result<Report, String> {
        apply(jar, request, read(&home.0, request, &NoKey)).await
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
        ] {
            assert_eq!(check_domain(input).as_deref(), Ok(site), "{input}");
        }
    }

    #[test]
    fn wildcards_public_suffixes_and_blanks_are_refused() {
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
            "github.io",
            "localhost",
            "127.0.0.1",
            "naver.com/login",
            "https://naver.com",
        ] {
            assert!(check_domain(input).is_err(), "{input:?} was accepted");
        }
    }

    #[test]
    fn the_domain_list_is_required_and_not_empty() {
        for args in [
            json!({}),
            json!({ "domains": [] }),
            json!({ "domains": null }),
            json!({ "domains": [""] }),
            json!({ "domains": ["naver.com", "com"] }),
            json!({ "domains": [1] }),
        ] {
            assert!(parse(&args).is_err(), "{args} was accepted");
        }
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
    async fn the_result_and_the_log_never_hold_a_cookie_name_or_value() {
        let home = naver_home("secret");
        let request = request(&["naver.com", "daum.net", "notnaver.com"]);
        let outcome = run(&home, &request, &Jar::default()).await;
        let report = outcome.as_ref().unwrap();
        let text = format!(
            "{}\n{}",
            report_json(&request, report),
            log_lines(&request, &outcome).join("\n")
        );
        for secret in SECRET_VALUES.iter().chain(&SECRET_NAMES) {
            assert!(!text.contains(secret), "{secret} leaked: {text}");
        }
        assert_eq!(
            report_json(&request, report),
            json!({
                "browser": "chrome",
                "profile": "Default",
                "domains": [
                    { "domain": "naver.com", "imported": 2, "skipped": 1 },
                    { "domain": "daum.net", "imported": 1, "skipped": 0 },
                    { "domain": "notnaver.com", "imported": 1, "skipped": 0 }
                ],
                "fullDiskAccessMissing": false
            })
        );
    }

    #[tokio::test]
    async fn missing_full_disk_access_returns_the_hint() {
        let request = request(&["naver.com"]);
        let jar = Jar::default();
        let outcome = apply(&jar, &request, Err(ImportError::PrivacyDenied)).await;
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
    }

    #[tokio::test]
    async fn other_import_errors_name_their_code() {
        let request = request(&["naver.com"]);
        let outcome = apply(
            &Jar::default(),
            &request,
            Err(ImportError::NotInstalled(Source::Chrome)),
        )
        .await;
        assert_eq!(
            outcome,
            Err("import.notInstalled: Chrome is not installed".to_owned())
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
    }

    #[test]
    fn an_external_agent_may_call_it() {
        use rever_tool_profile::external_access::{READ_TOOLS, external_may_call};
        assert!(READ_TOOLS.contains(&"import_browser_cookies"));
        assert!(external_may_call(
            "import_browser_cookies",
            &json!({ "domains": ["naver.com"] })
        ));
    }
}
