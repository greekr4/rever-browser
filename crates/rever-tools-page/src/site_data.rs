//! `clear_site_data`: clear the cookies and web storage of one origin, never the
//! profile. An outside caller gets it only after the owner presses Allow on the
//! pill, each time; the app's own agents run it without a question.
//!
//! Which cookies go: every cookie the engine sends to the origin's root page or
//! to a page of that origin open in a tab. That is the host's own cookies and the
//! parent domain cookies the host reads (`.example.com` for `www.example.com`).
//! The engine does not split cookies by port, so every port of the host loses
//! them; an http origin does not reach Secure cookies. Cookies of a sub-domain or
//! a sibling (`api.example.com`) stay, except a shared parent domain cookie, which
//! they lose too. A cookie scoped to a deeper path no open tab is on stays. Web
//! storage is cleared for that exact origin only.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rever_core::approval::ORIGIN_LIMIT;
use rever_tools_api::caller::is_external;
use rever_tools_api::handoff::{Approval, ApprovalDetail, ControlState};
use rever_tools_api::tool::{Cookie, OriginStorage, TabInfo, ToolContext, ToolDef};
use serde_json::json;
use url::Url;

use crate::{Args, schema};

/// How long the owner has to answer the pill.
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(120);

/// How long a Deny keeps the tool from asking again about the same site.
const DENY_HOLD: Duration = Duration::from_secs(300);

/// How long an unanswered question does: the owner may have been away.
const TIMEOUT_HOLD: Duration = Duration::from_secs(120);

const TYPES: [&str; 3] = ["cookies", "localStorage", "sessionStorage"];

/// Sites an outside caller may not ask about now, by [`hold_key`]: until when, and
/// whether the owner denied (else the question went unanswered).
#[derive(Default)]
struct Holds(Mutex<HashMap<String, (Instant, bool)>>);

impl Holds {
    /// Why `key` may not be asked about now, if it is held.
    fn refusal(&self, key: &str) -> Option<String> {
        let holds = self.0.lock().unwrap();
        let (_, denied) = holds
            .get(key)
            .filter(|(until, _)| Instant::now() < *until)?;
        Some(if *denied {
            format!(
                "The owner denied clearing site data of {key} less than 5 minutes ago. Nothing was asked or cleared."
            )
        } else {
            format!(
                "The owner did not answer about {key} less than 2 minutes ago. Nothing was asked or cleared."
            )
        })
    }

    fn hold(&self, key: &str, denied: bool) {
        let span = if denied { DENY_HOLD } else { TIMEOUT_HOLD };
        self.0
            .lock()
            .unwrap()
            .insert(key.to_owned(), (Instant::now() + span, denied));
    }
}

/// What a hold covers: the registrable domain, so another port, scheme or
/// sub-domain (`api.example.com` after `mail.example.com:8443`) does not ask about
/// the same shared cookies again. An IP address or a one-label host stands alone.
fn hold_key(host: &str) -> String {
    if host.starts_with('[') || host.parse::<std::net::Ipv4Addr>().is_ok() {
        return host.to_owned();
    }
    psl::domain_str(host).unwrap_or(host).to_owned()
}

/// The origin the agent named, checked: exactly one http or https origin.
/// Answers its serialization (`https://example.com`) and its host.
pub(crate) fn parse_origin(text: &str) -> Result<(String, String), String> {
    const HINT: &str = "Give one origin like https://example.com";
    if text.is_empty() {
        return Err(format!("origin is empty. {HINT}."));
    }
    if text.contains(['*', ',', ' ', '\t', '\n']) {
        return Err(format!(
            "origin must be one origin: no wildcard and no list. {HINT}."
        ));
    }
    let url = Url::parse(text).map_err(|_| format!("origin is not a URL. {HINT}."))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!(
            "origin must start with http:// or https://, not {}:. {HINT}.",
            url.scheme()
        ));
    }
    let bare = url.username().is_empty()
        && url.password().is_none()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none();
    if !bare {
        return Err(format!(
            "origin must be scheme, host and port only, with no path. {HINT}."
        ));
    }
    let host = url.host_str().unwrap_or_default().to_owned();
    if host.ends_with('.') {
        return Err(format!("write the host without a trailing dot. {HINT}."));
    }
    // A public suffix (com, co.kr) is many sites, never one.
    let suffix = psl::suffix(host.as_bytes());
    if suffix.is_some_and(|suffix| suffix.is_known() && suffix.as_bytes() == host.as_bytes()) {
        return Err(format!("{host} is a public suffix, not one site. {HINT}."));
    }
    Ok((url.origin().ascii_serialization(), host))
}

/// Whether the cookie domain is the host or a parent domain of it. A guard: the
/// engine already lists only such cookies for a URL of the host.
fn host_reads(host: &str, domain: &str) -> bool {
    let domain = domain.trim_start_matches('.').to_ascii_lowercase();
    !domain.is_empty()
        && (host == domain
            || host
                .strip_suffix(&domain)
                .is_some_and(|rest| rest.ends_with('.')))
}

/// A cookie's domain when it is a parent domain of `host`, shared with its siblings.
fn parent_domain<'a>(host: &str, cookie: &'a Cookie) -> Option<&'a str> {
    let domain = cookie.domain.trim_start_matches('.');
    (!domain.eq_ignore_ascii_case(host)).then_some(domain)
}

/// The tab the owner is asked on: the one they are looking at. The question names
/// the site below it, so any visible tab will do; a background tab never shows the
/// pill. Not a tab the owner stopped the agent in.
fn approval_tab(tabs: &[TabInfo]) -> Option<u32> {
    tabs.iter()
        .find(|tab| tab.active)
        .filter(|tab| tab.control != Some(ControlState::Stopped))
        .map(|tab| tab.number)
}

fn count(count: usize, one: &str, many: &str) -> String {
    match count {
        1 => format!("1 {one}"),
        count => format!("{count} {many}"),
    }
}

/// The facts under the pill's fixed question: the cookies of the host on every
/// port, how many of them its parent domain shares, and the storage of the exact
/// origin. Both names come from a parsed origin, so no line holds a newline or a
/// control character. The pill words them.
pub fn approval_detail(
    origin: &str,
    host: &str,
    cookies: Option<&[Cookie]>,
    storage: OriginStorage,
) -> ApprovalDetail {
    let shared = cookies.and_then(|cookies| {
        let shared: Vec<&str> = cookies
            .iter()
            .filter_map(|cookie| parent_domain(host, cookie))
            .collect();
        // The widest parent names everything that shares them.
        let widest = shared.iter().min_by_key(|domain| domain.len())?;
        Some((shared.len(), (*widest).to_owned()))
    });
    ApprovalDetail::ClearSiteData {
        origin: origin.to_owned(),
        host: host.to_owned(),
        cookies: cookies.map(<[Cookie]>::len),
        shared,
        local: storage.local,
        session: storage.session,
    }
}

/// Every cookie the origin's pages receive: at the root and at each open tab of
/// that origin. One entry per name, domain and path.
async fn origin_cookies(
    ctx: &ToolContext,
    origin: &str,
    host: &str,
    tabs: &[TabInfo],
) -> Result<Vec<Cookie>, String> {
    let mut urls = vec![format!("{origin}/")];
    for tab in tabs {
        if Url::parse(&tab.url).is_ok_and(|url| url.origin().ascii_serialization() == origin) {
            urls.push(tab.url.clone());
        }
    }
    let mut found: Vec<Cookie> = Vec::new();
    for url in &urls {
        for cookie in ctx.browser.cookies(url).await? {
            let same = |seen: &Cookie| {
                seen.name == cookie.name && seen.domain == cookie.domain && seen.path == cookie.path
            };
            if host_reads(host, &cookie.domain) && !found.iter().any(same) {
                found.push(cookie);
            }
        }
    }
    Ok(found)
}

/// The path to set it from and the cookie that deletes `cookie`: same name, domain
/// and path, already expired. A cookie whose domain is the host goes without a
/// Domain attribute, so a `__Host-` cookie is accepted; the engine matches it by
/// its domain all the same.
pub fn expiry(host: &str, cookie: &Cookie) -> (String, Cookie) {
    let domain = cookie.domain.trim_start_matches('.');
    let path = if cookie.path.starts_with('/') {
        cookie.path.clone()
    } else {
        "/".to_owned()
    };
    let expired = Cookie {
        name: cookie.name.clone(),
        domain: if domain.eq_ignore_ascii_case(host) {
            String::new()
        } else {
            domain.to_owned()
        },
        path: path.clone(),
        secure: cookie.secure,
        expires: Some(0.0),
        ..Cookie::default()
    };
    (path, expired)
}

tool!(
    ClearSiteData,
    ToolDef::new(
        "clear_site_data",
        "Clear the cookies, localStorage or sessionStorage of ONE origin, never the whole profile. \
         Use it when the user wants that one site signed out or reset. A sign-in wall alone is no \
         reason: hand the tab to the user with browser_hand_off instead. For an outside agent the \
         owner is asked on the pill every time, and nothing is cleared unless they press Allow. \
         Cookies cleared: every cookie that pages of the origin receive, which is the host's own \
         cookies and the parent domain cookies it reads (.example.com for www.example.com). \
         Cookies are not split by port, so every port of the host loses them; an http origin \
         does not reach Secure cookies. Cookies of sub-domains and sibling hosts stay, but they \
         lose a shared parent domain cookie too. A cookie scoped to a deeper path may stay. \
         Storage is cleared for that exact origin only. After a Deny the whole site (every port, \
         scheme and sub-domain of example.com) is refused for 5 minutes without asking, and for \
         2 minutes after a question nobody answered. The reply gives counts, never cookie names, values or \
         storage keys. Open tabs keep their page state: reload them to see the signed-out state.",
        schema(
            json!({
                "origin": {
                    "type": "string",
                    "description": "Exactly one origin: scheme, host and port, like https://example.com. No wildcard, list or path."
                },
                "types": {
                    "type": "array",
                    "items": { "type": "string", "enum": TYPES },
                    "minItems": 1,
                    "description": "What to clear: cookies, localStorage, sessionStorage (at least one)"
                }
            }),
            &["origin", "types"]
        )
    ),
    |ctx, args| { run(ctx, args).await }
);

async fn run(ctx: &ToolContext, args: &Args) -> Result<String, String> {
    let (origin, host) = parse_origin(args.str("origin"))?;
    let types = args.opt_strings("types").unwrap_or_default();
    if types.is_empty() {
        return Err(
            "types is empty. Name at least one of cookies, localStorage, sessionStorage."
                .to_owned(),
        );
    }
    let cookies = types.contains(&"cookies");
    let storage = OriginStorage {
        local: types.contains(&"localStorage"),
        session: types.contains(&"sessionStorage"),
    };

    let external = is_external();
    // The pill would cut a longer origin, and the owner must see the whole name.
    if external && origin.chars().count() > ORIGIN_LIMIT {
        return Err(format!(
            "{origin} is too long to show to the owner whole. Nothing was asked or cleared. Ask the owner to clear it in Rever."
        ));
    }
    let holds = ctx.state::<Holds>();
    let site = hold_key(&host);
    // Only outside callers are held: the owner's own clears in the app never are.
    if external && let Some(refusal) = holds.refusal(&site) {
        return Err(refusal);
    }
    let tabs = match ctx.browser.tabs().await {
        Ok(tabs) => tabs,
        Err(error) if external => return Err(error),
        Err(_) => Vec::new(),
    };
    let found = if cookies {
        origin_cookies(ctx, &origin, &host, &tabs).await?
    } else {
        Vec::new()
    };

    if external {
        let number = approval_tab(&tabs).ok_or(
            "No visible tab can show the owner the question. Nothing was asked or cleared.",
        )?;
        let detail = approval_detail(&origin, &host, cookies.then_some(&found), storage);
        let answer = ctx
            .browser
            .request_user_approval(number, detail, APPROVAL_TIMEOUT)
            .await?;
        match answer {
            Approval::Allowed => {}
            Approval::Denied => {
                holds.hold(&site, true);
                return Err(format!(
                    "The owner denied clearing {origin}. Nothing was cleared. Do not ask again for this task."
                ));
            }
            Approval::TimedOut => {
                holds.hold(&site, false);
                return Err(format!(
                    "The owner did not answer in 2 minutes. Nothing was cleared for {origin}."
                ));
            }
        }
    }

    for cookie in &found {
        let (path, expired) = expiry(&host, cookie);
        // A failure shows in the count read back below.
        let _ = ctx
            .browser
            .set_cookie(&format!("{origin}{path}"), expired)
            .await;
    }
    let left = if cookies {
        origin_cookies(ctx, &origin, &host, &tabs).await?.len()
    } else {
        0
    };
    let cleared = found.len().saturating_sub(left);
    let mut lines = vec![format!("Cleared for {origin}:")];
    if cookies {
        lines.push(format!(
            "{} of {host} on every port.",
            count(cleared, "cookie", "cookies")
        ));
        if left > 0 {
            lines.push(format!(
                "{} could not be removed.",
                count(left, "cookie", "cookies")
            ));
        }
        lines.push("Cookies scoped to a deeper path may remain.".to_owned());
    }
    if storage.local || storage.session {
        let held = ctx
            .browser
            .clear_origin_storage(&origin, storage)
            .await
            .map_err(|error| {
                let done = if cookies {
                    "The cookies were cleared, but "
                } else {
                    ""
                };
                format!("{done}clearing the storage of {origin} failed: {error}")
            })?;
        for (asked, had, name) in [
            (storage.local, held.local, "local storage"),
            (storage.session, held.session, "session storage"),
        ] {
            if asked {
                lines.push(if had {
                    format!("{name} cleared.")
                } else {
                    format!("{name} had nothing stored.")
                });
            }
        }
    }
    lines.push(
        "Open tabs on this origin keep their page state. Reload them to see the signed-out state."
            .to_owned(),
    );
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, VecDeque};
    use std::sync::{Arc, Mutex};

    use rever_tools_api::caller::as_external;
    use rever_tools_api::tool::{BoxFuture, Browser, TabOwner, ToolContext};
    use serde_json::{Value, json};

    use super::*;
    use crate::test_support::call;

    /// A cookie jar and web storage keyed by origin, with the engine's matching: a
    /// URL receives a cookie when its host is the cookie's domain or a sub-domain
    /// of it, and its path starts with the cookie's path. A `__Host-` cookie is
    /// host-only: only its own host receives it. Like the engine it ignores the
    /// port, and an http URL does not receive a Secure cookie.
    #[derive(Default)]
    struct Jar {
        cookies: Mutex<Vec<Cookie>>,
        /// Origin to (has local, has session).
        storage: Mutex<HashMap<String, (bool, bool)>>,
        tabs: Vec<TabInfo>,
        /// Set: the storage clear fails, as when the storage thread does not answer.
        storage_fails: bool,
        approvals: Mutex<VecDeque<Approval>>,
        /// Set: the app refuses to show the question, as on a Client or Scan tab.
        approval_refusal: Option<String>,
        asked: Mutex<Vec<(u32, ApprovalDetail)>>,
    }

    fn cookie(name: &str, domain: &str, path: &str) -> Cookie {
        Cookie {
            name: name.to_owned(),
            value: format!("secret-{name}"),
            domain: domain.to_owned(),
            path: path.to_owned(),
            secure: true,
            http_only: true,
            ..Cookie::default()
        }
    }

    fn agent_tab(number: u32, url: &str, active: bool) -> TabInfo {
        TabInfo {
            number,
            url: url.to_owned(),
            active,
            opened_by: TabOwner::Agent,
            control: Some(ControlState::Agent),
            ..TabInfo::default()
        }
    }

    impl Jar {
        /// Cookies on example.com, its sub-domains, siblings and look-alikes, and
        /// storage on several origins.
        fn site() -> Self {
            let jar = Jar::default();
            *jar.cookies.lock().unwrap() = vec![
                cookie("sid", "example.com", "/"),
                cookie("pref", "example.com", "/"),
                cookie("__Host-csrf", "example.com", "/"),
                cookie("app", "example.com", "/app"),
                cookie("deep", "example.com", "/admin"),
                cookie("mail", "mail.example.com", "/"),
                cookie("api", "api.example.com", "/"),
                cookie("evil", "example.com.evil.test", "/"),
                cookie("notex", "notexample.com", "/"),
            ];
            *jar.storage.lock().unwrap() = HashMap::from([
                ("https://example.com".to_owned(), (true, true)),
                ("https://api.example.com".to_owned(), (true, true)),
                ("https://example.com.evil.test".to_owned(), (true, false)),
                ("https://notexample.com".to_owned(), (true, false)),
                ("http://example.com".to_owned(), (true, false)),
            ]);
            jar
        }

        fn names(&self) -> Vec<String> {
            let cookies = self.cookies.lock().unwrap();
            cookies.iter().map(|cookie| cookie.name.clone()).collect()
        }

        fn storage(&self, origin: &str) -> (bool, bool) {
            self.storage.lock().unwrap()[origin]
        }
    }

    impl Browser for Jar {
        fn tabs(&self) -> BoxFuture<'_, Result<Vec<TabInfo>, String>> {
            Box::pin(async { Ok(self.tabs.clone()) })
        }

        fn cookies<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<Vec<Cookie>, String>> {
            Box::pin(async move {
                let url = Url::parse(url).map_err(|error| error.to_string())?;
                let host = url.host_str().unwrap_or_default();
                let cookies = self.cookies.lock().unwrap();
                Ok(cookies
                    .iter()
                    .filter(|cookie| {
                        let host_only = cookie.name.starts_with("__Host-");
                        (host == cookie.domain || !host_only && host_reads(host, &cookie.domain))
                            && url.path().starts_with(&cookie.path)
                            && (url.scheme() == "https" || !cookie.secure)
                    })
                    .cloned()
                    .collect())
            })
        }

        fn set_cookie<'a>(
            &'a self,
            url: &'a str,
            cookie: Cookie,
        ) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async move {
                assert_eq!(cookie.expires, Some(0.0), "only deletes reach the jar");
                if cookie.name == "stuck" {
                    // The engine refuses some deletes without an error.
                    return Ok(());
                }
                let host = Url::parse(url).unwrap().host_str().unwrap().to_owned();
                // No Domain attribute: the URL's host, as the engine does.
                let domain = if cookie.domain.is_empty() {
                    host
                } else {
                    cookie.domain.clone()
                };
                self.cookies.lock().unwrap().retain(|kept| {
                    !(kept.name == cookie.name && kept.domain == domain && kept.path == cookie.path)
                });
                Ok(())
            })
        }

        fn clear_origin_storage<'a>(
            &'a self,
            origin: &'a str,
            which: OriginStorage,
        ) -> BoxFuture<'a, Result<OriginStorage, String>> {
            Box::pin(async move {
                if self.storage_fails {
                    return Err("the storage did not answer".to_owned());
                }
                let mut storage = self.storage.lock().unwrap();
                let Some((local, session)) = storage.get_mut(origin) else {
                    return Ok(OriginStorage::default());
                };
                let held = OriginStorage {
                    local: which.local && *local,
                    session: which.session && *session,
                };
                *local &= !which.local;
                *session &= !which.session;
                Ok(held)
            })
        }

        fn request_user_approval(
            &self,
            number: u32,
            detail: ApprovalDetail,
            _timeout: Duration,
        ) -> BoxFuture<'_, Result<Approval, String>> {
            Box::pin(async move {
                if let Some(refusal) = &self.approval_refusal {
                    return Err(refusal.clone());
                }
                self.asked.lock().unwrap().push((number, detail));
                let next = self.approvals.lock().unwrap().pop_front();
                Ok(next.unwrap_or(Approval::TimedOut))
            })
        }
    }

    /// The facts a clear of cookies (and of both storages when `storage`) asks about.
    fn asked(
        origin: &str,
        host: &str,
        cookies: usize,
        shared: Option<(usize, &str)>,
        storage: bool,
    ) -> ApprovalDetail {
        ApprovalDetail::ClearSiteData {
            origin: origin.into(),
            host: host.into(),
            cookies: Some(cookies),
            shared: shared.map(|(count, widest)| (count, widest.into())),
            local: storage,
            session: storage,
        }
    }

    fn context(jar: Jar) -> (Arc<Jar>, ToolContext) {
        let jar = Arc::new(jar);
        let ctx = ToolContext::new(Arc::default(), jar.clone(), std::env::temp_dir());
        (jar, ctx)
    }

    fn all_types(origin: &str) -> Value {
        json!({ "origin": origin, "types": ["cookies", "localStorage", "sessionStorage"] })
    }

    const KEPT_ELSEWHERE: [&str; 5] = ["deep", "mail", "api", "evil", "notex"];

    #[test]
    fn exact_origins_are_accepted() {
        for (text, origin, host) in [
            ("https://example.com", "https://example.com", "example.com"),
            ("https://example.com/", "https://example.com", "example.com"),
            (
                "https://Shop.Example.com:8443",
                "https://shop.example.com:8443",
                "shop.example.com",
            ),
            (
                "http://127.0.0.1:8099",
                "http://127.0.0.1:8099",
                "127.0.0.1",
            ),
            (
                "http://localhost:3000",
                "http://localhost:3000",
                "localhost",
            ),
            // The default port drops out; a Unicode host is shown as punycode.
            (
                "https://example.com:443",
                "https://example.com",
                "example.com",
            ),
            (
                "https://b\u{fc}cher.example",
                "https://xn--bcher-kva.example",
                "xn--bcher-kva.example",
            ),
            ("http://[::1]:8080", "http://[::1]:8080", "[::1]"),
        ] {
            assert_eq!(
                parse_origin(text),
                Ok((origin.to_owned(), host.to_owned())),
                "{text}"
            );
        }
    }

    #[test]
    fn anything_but_one_web_origin_is_refused() {
        for text in [
            "",
            "*",
            "https://*.example.com",
            "*.example.com",
            "com",
            "co.kr",
            "https://com",
            "https://co.kr",
            "example.com",
            "https://a.test,https://b.test",
            "https://a.test https://b.test",
            "https://example.com/path",
            "https://example.com/?q=1",
            "https://example.com/#top",
            "https://user:pw@example.com",
            "file:///etc/passwd",
            "about:blank",
            "data:text/html,hi",
            "javascript:alert(1)",
            "ftp://example.com",
            // A trailing dot is another origin of the same host.
            "https://example.com.",
            "https://co.kr.",
        ] {
            assert!(parse_origin(text).is_err(), "{text:?} was accepted");
        }
    }

    #[tokio::test]
    async fn allowed_clears_only_that_origin() {
        let jar = Jar {
            tabs: vec![agent_tab(3, "https://example.com/app/cart", true)],
            approvals: Mutex::new(VecDeque::from([Approval::Allowed])),
            ..Jar::site()
        };
        let (jar, ctx) = context(jar);
        let reply = as_external(call(&ClearSiteData, &ctx, all_types("https://example.com")))
            .await
            .unwrap();
        // The /app cookie goes because a tab of the origin is on /app.
        assert_eq!(jar.names(), KEPT_ELSEWHERE);
        assert_eq!(jar.storage("https://example.com"), (false, false));
        for kept in [
            "https://api.example.com",
            "https://example.com.evil.test",
            "https://notexample.com",
            "http://example.com",
        ] {
            assert!(jar.storage(kept).0, "{kept} lost its storage");
        }
        assert_eq!(
            *jar.asked.lock().unwrap(),
            [(
                3,
                asked("https://example.com", "example.com", 4, None, true)
            )]
        );
        assert!(
            reply.contains("4 cookies of example.com on every port."),
            "{reply}"
        );
        assert!(reply.contains("deeper path may remain"), "{reply}");
        assert!(reply.contains("local storage cleared."), "{reply}");
        assert!(reply.contains("Reload them"), "{reply}");
    }

    #[tokio::test]
    async fn a_sub_domain_reads_the_parent_cookies_but_not_a_sibling() {
        let jar = Jar {
            tabs: vec![agent_tab(1, "https://other.test/", true)],
            approvals: Mutex::new(VecDeque::from([Approval::Allowed])),
            ..Jar::site()
        };
        let (jar, ctx) = context(jar);
        let args = json!({ "origin": "https://mail.example.com", "types": ["cookies"] });
        as_external(call(&ClearSiteData, &ctx, args)).await.unwrap();
        // The owner is told the parent domain cookies reach every sibling.
        assert_eq!(
            *jar.asked.lock().unwrap(),
            [(
                1,
                asked(
                    "https://mail.example.com",
                    "mail.example.com",
                    3,
                    Some((2, "example.com")),
                    false
                )
            )]
        );
        // The parent domain cookies go with it. The host-only cookie of example.com
        // and the sibling api host's own cookie stay.
        assert_eq!(
            jar.names(),
            ["__Host-csrf", "app", "deep", "api", "evil", "notex"]
        );
        assert!(jar.storage("https://example.com").0);
    }

    #[tokio::test]
    async fn denied_and_timed_out_clear_nothing() {
        for (answer, words) in [
            (Some(Approval::Denied), "denied"),
            (Some(Approval::TimedOut), "did not answer"),
            // No answer queued: the fake times out.
            (None, "did not answer"),
        ] {
            let jar = Jar {
                tabs: vec![agent_tab(2, "https://example.com/", true)],
                approvals: Mutex::new(answer.into_iter().collect()),
                ..Jar::site()
            };
            let (jar, ctx) = context(jar);
            let before = jar.names();
            let error = as_external(call(&ClearSiteData, &ctx, all_types("https://example.com")))
                .await
                .unwrap_err();
            assert!(
                error.contains(words) && error.contains("Nothing was cleared"),
                "{error}"
            );
            assert_eq!(jar.names(), before);
            assert_eq!(jar.storage("https://example.com"), (true, true));
        }
    }

    #[tokio::test]
    async fn the_reply_and_the_question_name_no_cookie_and_no_value() {
        let jar = Jar {
            tabs: vec![agent_tab(4, "https://example.com/app", true)],
            approvals: Mutex::new(VecDeque::from([Approval::Allowed])),
            ..Jar::site()
        };
        let (jar, ctx) = context(jar);
        let reply = as_external(call(&ClearSiteData, &ctx, all_types("https://example.com")))
            .await
            .unwrap();
        let asked = format!("{:?}", jar.asked.lock().unwrap());
        for secret in ["sid", "pref", "csrf", "secret-", "app"] {
            assert!(!reply.contains(secret), "{secret} in {reply}");
            assert!(!asked.contains(secret), "{secret} in {asked}");
        }
    }

    #[test]
    fn the_owner_is_asked_on_the_tab_they_are_looking_at() {
        let user_tab = TabInfo {
            number: 1,
            url: "https://github.com/".to_owned(),
            active: true,
            ..TabInfo::default()
        };
        // Never a background tab, even one on the origin: it would not show the pill.
        let tabs = vec![
            user_tab.clone(),
            agent_tab(6, "https://example.com/", false),
        ];
        assert_eq!(approval_tab(&tabs), Some(1));
        assert_eq!(
            approval_tab(&[user_tab.clone(), agent_tab(7, "https://a.test/", true)]),
            Some(1)
        );
        let mut stopped = agent_tab(7, "https://example.com/", true);
        assert_eq!(approval_tab(&[stopped.clone()]), Some(7));
        // Not a tab the owner stopped the agent in, and nothing without a visible tab.
        stopped.control = Some(ControlState::Stopped);
        assert_eq!(approval_tab(&[stopped]), None);
        assert_eq!(
            approval_tab(&[agent_tab(6, "https://example.com/", false)]),
            None
        );
    }

    #[tokio::test]
    async fn an_outside_caller_without_a_tab_is_refused_before_anything_clears() {
        let (jar, ctx) = context(Jar::site());
        let error = as_external(call(&ClearSiteData, &ctx, all_types("https://example.com")))
            .await
            .unwrap_err();
        assert!(error.contains("No visible tab"), "{error}");
        assert!(jar.asked.lock().unwrap().is_empty());
        assert_eq!(jar.storage("https://example.com"), (true, true));
    }

    #[tokio::test]
    async fn an_origin_too_long_to_show_whole_is_refused_before_asking() {
        let jar = Jar {
            tabs: vec![agent_tab(1, "https://other.test/", true)],
            approvals: Mutex::new(VecDeque::from([Approval::Denied])),
            ..Jar::site()
        };
        let (jar, ctx) = context(jar);
        let fits = format!("https://{}.test", "a".repeat(ORIGIN_LIMIT - 13));
        let long = format!("https://{}.test", "a".repeat(ORIGIN_LIMIT - 12));
        assert_eq!(fits.len(), ORIGIN_LIMIT);
        let error = as_external(call(&ClearSiteData, &ctx, all_types(&long)))
            .await
            .unwrap_err();
        assert!(error.contains("too long to show"), "{error}");
        assert!(jar.asked.lock().unwrap().is_empty());
        as_external(call(&ClearSiteData, &ctx, all_types(&fits)))
            .await
            .unwrap_err();
        assert_eq!(
            jar.asked.lock().unwrap().len(),
            1,
            "an origin that fits is asked"
        );
        // The owner's own clear in the app is never asked, so it has no limit.
        call(&ClearSiteData, &ctx, all_types(&long)).await.unwrap();
    }

    #[tokio::test]
    async fn a_cookie_the_engine_keeps_is_reported_and_not_counted() {
        let jar = Jar::site();
        jar.cookies
            .lock()
            .unwrap()
            .push(cookie("stuck", "example.com", "/"));
        let (_, ctx) = context(jar);
        let args = json!({ "origin": "https://example.com", "types": ["cookies"] });
        let reply = call(&ClearSiteData, &ctx, args).await.unwrap();
        assert!(
            reply.contains(
                "3 cookies of example.com on every port.\n1 cookie could not be removed."
            ),
            "{reply}"
        );
    }

    #[tokio::test]
    async fn an_in_app_caller_is_not_asked() {
        let (jar, ctx) = context(Jar::site());
        let args = json!({ "origin": "https://example.com", "types": ["localStorage"] });
        let reply = call(&ClearSiteData, &ctx, args).await.unwrap();
        assert!(jar.asked.lock().unwrap().is_empty());
        assert_eq!(jar.storage("https://example.com"), (false, true));
        assert!(!reply.contains("cookie"), "{reply}");
        assert_eq!(jar.names().len(), 9, "cookies were not asked for");
    }

    #[tokio::test]
    async fn bad_arguments_clear_nothing() {
        let (jar, ctx) = context(Jar::site());
        for args in [
            json!({ "origin": "https://example.com", "types": [] }),
            json!({ "origin": "https://example.com", "types": ["indexedDB"] }),
            json!({ "origin": "https://example.com", "types": ["Cookies"] }),
            json!({ "origin": "https://example.com", "types": ["LOCALSTORAGE"] }),
            json!({ "origin": "*", "types": ["cookies"] }),
            json!({ "types": ["cookies"] }),
        ] {
            assert!(
                call(&ClearSiteData, &ctx, args.clone()).await.is_err(),
                "{args}"
            );
        }
        assert_eq!(jar.names().len(), 9);
        assert_eq!(jar.storage("https://example.com"), (true, true));
    }

    #[tokio::test]
    async fn a_deny_holds_the_whole_site_and_asks_nothing() {
        let jar = Jar {
            tabs: vec![agent_tab(2, "https://example.com/", true)],
            approvals: Mutex::new(VecDeque::from([Approval::Denied, Approval::Allowed])),
            ..Jar::site()
        };
        let (jar, ctx) = context(jar);
        let ask = |origin: &str| as_external(call(&ClearSiteData, &ctx, all_types(origin)));
        assert!(ask("https://mail.example.com").await.is_err());
        // Another port, scheme or sub-domain of the site reaches the same cookies.
        for origin in [
            "https://mail.example.com",
            "https://mail.example.com:444",
            "http://mail.example.com",
            "https://a.mail.example.com",
            "https://api.example.com",
            "https://example.com",
        ] {
            let again = ask(origin).await.unwrap_err();
            assert!(
                again.contains("denied clearing site data of example.com less than 5 minutes ago"),
                "{origin}: {again}"
            );
        }
        assert_eq!(jar.asked.lock().unwrap().len(), 1, "asked again");
        assert_eq!(jar.names().len(), 9);
        assert_eq!(jar.storage("https://example.com"), (true, true));
        // The owner's own clear in the app is never held.
        let in_app = json!({ "origin": "https://example.com", "types": ["localStorage"] });
        call(&ClearSiteData, &ctx, in_app).await.unwrap();
        assert_eq!(jar.storage("https://example.com"), (false, true));
        // Another site is still asked, and the next answer allows it.
        ask("https://notexample.com").await.unwrap();
        assert_eq!(jar.asked.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn no_answer_holds_the_site_for_a_shorter_time() {
        let jar = Jar {
            tabs: vec![agent_tab(2, "https://example.com/", true)],
            approvals: Mutex::new(VecDeque::from([Approval::TimedOut, Approval::Allowed])),
            ..Jar::site()
        };
        let (jar, ctx) = context(jar);
        let ask = |origin: &str| as_external(call(&ClearSiteData, &ctx, all_types(origin)));
        assert!(ask("https://example.com").await.is_err());
        let again = ask("https://www.example.com:8443").await.unwrap_err();
        assert!(
            again.contains("did not answer about example.com less than 2 minutes ago"),
            "{again}"
        );
        assert_eq!(jar.asked.lock().unwrap().len(), 1, "asked again");
        // The owner's own clear in the app is not held.
        let in_app = json!({ "origin": "https://example.com", "types": ["sessionStorage"] });
        call(&ClearSiteData, &ctx, in_app).await.unwrap();
        assert_eq!(jar.storage("https://example.com"), (true, false));
    }

    #[test]
    fn a_hold_covers_the_registrable_domain_and_an_address_alone() {
        for (host, key) in [
            ("mail.example.com", "example.com"),
            ("example.com", "example.com"),
            ("a.b.example.co.kr", "example.co.kr"),
            ("shop.test", "shop.test"),
            ("localhost", "localhost"),
            ("127.0.0.1", "127.0.0.1"),
            ("10.0.0.1", "10.0.0.1"),
            ("[::1]", "[::1]"),
        ] {
            assert_eq!(hold_key(host), key, "{host}");
        }
    }

    /// The app refuses an approval at once where no pill can draw (a Client or Scan
    /// tab on screen): that refusal reaches the caller, nothing clears and nothing
    /// is held.
    #[tokio::test]
    async fn a_refused_approval_clears_nothing_and_holds_nothing() {
        let jar = Jar {
            tabs: vec![agent_tab(2, "", true)],
            approval_refusal: Some("t2 is not a web page, so no approval can show there.".into()),
            ..Jar::site()
        };
        let (jar, ctx) = context(jar);
        let ask = || as_external(call(&ClearSiteData, &ctx, all_types("https://example.com")));
        for _ in 0..2 {
            let error = ask().await.unwrap_err();
            assert!(error.contains("not a web page"), "{error}");
        }
        assert_eq!(jar.names().len(), 9);
        assert_eq!(jar.storage("https://example.com"), (true, true));
    }

    /// The engine does not split cookies by port: clearing one port takes the
    /// cookies of every port. An http origin does not reach a Secure cookie.
    #[tokio::test]
    async fn cookies_follow_the_host_on_every_port_and_secure_follows_the_scheme() {
        let jar = Jar::default();
        *jar.cookies.lock().unwrap() = vec![
            Cookie {
                secure: false,
                ..cookie("plain", "example.com", "/")
            },
            cookie("secure", "example.com", "/"),
            Cookie {
                secure: false,
                ..cookie("other", "other.test", "/")
            },
        ];
        let jar = Jar {
            tabs: vec![agent_tab(1, "http://example.com:8080/", true)],
            approvals: Mutex::new(VecDeque::from([Approval::Allowed, Approval::Allowed])),
            ..jar
        };
        let (jar, ctx) = context(jar);
        let cookies = |origin: &str| json!({ "origin": origin, "types": ["cookies"] });
        as_external(call(
            &ClearSiteData,
            &ctx,
            cookies("http://example.com:8080"),
        ))
        .await
        .unwrap();
        assert_eq!(jar.names(), ["secure", "other"]);
        as_external(call(
            &ClearSiteData,
            &ctx,
            cookies("https://example.com:8443"),
        ))
        .await
        .unwrap();
        assert_eq!(jar.names(), ["other"]);
        assert_eq!(
            *jar.asked.lock().unwrap(),
            [
                (
                    1,
                    asked("http://example.com:8080", "example.com", 1, None, false)
                ),
                (
                    1,
                    asked("https://example.com:8443", "example.com", 1, None, false)
                )
            ]
        );
    }

    #[tokio::test]
    async fn a_failed_storage_clear_is_an_error_and_not_already_empty() {
        let (jar, ctx) = context(Jar {
            storage_fails: true,
            ..Jar::site()
        });
        let error = call(&ClearSiteData, &ctx, all_types("https://example.com"))
            .await
            .unwrap_err();
        assert!(
            error.starts_with("The cookies were cleared, but clearing the storage"),
            "{error}"
        );
        assert!(!error.contains("nothing stored"), "{error}");
        // No tab is open on /app, so only the root cookies went.
        assert_eq!(jar.names(), ["app", "deep", "mail", "api", "evil", "notex"]);
    }

    #[test]
    fn the_detail_counts_every_cookie_and_the_widest_shared_parent() {
        let host = "accounts.example.co.kr";
        let origin = "https://accounts.example.co.kr:8443";
        let jar: Vec<Cookie> = (0..12_345)
            .map(|i| {
                cookie(
                    &format!("c{i}"),
                    match i % 3 {
                        0 => host,
                        1 => "example.co.kr",
                        _ => ".example.co.kr",
                    },
                    "/",
                )
            })
            .collect();
        let all = OriginStorage {
            local: true,
            session: true,
        };
        assert_eq!(
            approval_detail(origin, host, Some(&jar), all),
            ApprovalDetail::ClearSiteData {
                origin: origin.into(),
                host: host.into(),
                cookies: Some(12_345),
                shared: Some((8_230, "example.co.kr".into())),
                local: true,
                session: true,
            }
        );
        let storage_only = OriginStorage {
            local: false,
            session: true,
        };
        assert_eq!(
            approval_detail(origin, host, None, storage_only),
            ApprovalDetail::ClearSiteData {
                origin: origin.into(),
                host: host.into(),
                cookies: None,
                shared: None,
                local: false,
                session: true,
            }
        );
    }
}
