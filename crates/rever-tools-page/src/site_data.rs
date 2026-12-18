//! `clear_site_data`: clear the cookies and web storage of one origin, never the
//! profile. An outside caller gets it only after the owner presses Allow on the
//! pill, each time; the app's own agents run it without a question.
//!
//! Which cookies go: every cookie the engine sends to the origin's root page or
//! to a page of that origin open in a tab. That is the host's own cookies and the
//! parent domain cookies the host reads (`.example.com` for `www.example.com`).
//! Cookies of a sub-domain or a sibling (`api.example.com`) stay, except a shared
//! parent domain cookie, which they lose too. A cookie scoped to a deeper path no
//! open tab is on stays. Web storage is cleared for that exact origin only.

use std::time::Duration;

use rever_tools_api::caller::is_external;
use rever_tools_api::handoff::{Approval, ApprovalKind, ControlState};
use rever_tools_api::tool::{Cookie, OriginStorage, TabInfo, TabOwner, ToolContext, ToolDef};
use serde_json::json;
use url::Url;

use crate::{Args, schema};

/// How long the owner has to answer the pill.
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(120);

const TYPES: [&str; 3] = ["cookies", "localStorage", "sessionStorage"];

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

/// The tab the owner is asked on: the agent's tab on that origin, else the active
/// tab when it is the agent's, else the agent's first tab. Never a tab the owner
/// stopped the agent in.
fn approval_tab(tabs: &[TabInfo], origin: &str) -> Option<u32> {
    let agent = |tab: &&TabInfo| {
        tab.opened_by == TabOwner::Agent && tab.control != Some(ControlState::Stopped)
    };
    let on_origin = |tab: &&TabInfo| {
        Url::parse(&tab.url).is_ok_and(|url| url.origin().ascii_serialization() == origin)
    };
    let tabs = || tabs.iter().filter(agent);
    tabs()
        .find(on_origin)
        .or_else(|| tabs().find(|tab| tab.active))
        .or_else(|| tabs().next())
        .map(|tab| tab.number)
}

/// The kinds as the reply and the pill name them, joined with "and".
fn kinds_text(cookies: Option<usize>, which: OriginStorage) -> String {
    let mut kinds = Vec::new();
    if let Some(count) = cookies {
        kinds.push(match count {
            1 => "1 cookie".to_owned(),
            count => format!("{count} cookies"),
        });
    }
    if which.local {
        kinds.push("local storage".to_owned());
    }
    if which.session {
        kinds.push("session storage".to_owned());
    }
    kinds.join(" and ")
}

/// The facts under the pill's fixed question, one per line: the origin, then what
/// goes. The origin is a parsed origin's serialization, so neither line holds a
/// newline or a control character, and the second stays within 64 characters.
pub fn approval_detail(origin: &str, cookies: Option<usize>, storage: OriginStorage) -> String {
    format!("{origin}\n{}", kinds_text(cookies, storage))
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

/// Expire one cookie: same name, domain and path, set from a page of the origin.
/// A cookie whose domain is the host goes without a Domain attribute, so a
/// `__Host-` cookie is accepted; the engine matches it by its domain all the same.
async fn expire(
    ctx: &ToolContext,
    origin: &str,
    host: &str,
    cookie: &Cookie,
) -> Result<(), String> {
    let domain = cookie.domain.trim_start_matches('.');
    let path = if cookie.path.starts_with('/') {
        cookie.path.as_str()
    } else {
        "/"
    };
    let expired = Cookie {
        name: cookie.name.clone(),
        domain: if domain.eq_ignore_ascii_case(host) {
            String::new()
        } else {
            domain.to_owned()
        },
        path: path.to_owned(),
        secure: cookie.secure,
        expires: Some(0.0),
        ..Cookie::default()
    };
    ctx.browser
        .set_cookie(&format!("{origin}{path}"), expired)
        .await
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
         Cookies of sub-domains and sibling hosts stay, but they lose a shared parent domain \
         cookie too. Storage is cleared for that exact origin only. The reply gives counts, never \
         cookie names, values or storage keys. Open tabs keep their page state: reload them to \
         see the signed-out state.",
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
        let number = approval_tab(&tabs, &origin).ok_or(
            "Open a page in your own tab with browser_navigate first: the owner is asked on one of your tabs.",
        )?;
        let detail = approval_detail(&origin, cookies.then_some(found.len()), storage);
        let answer = ctx
            .browser
            .request_user_approval(
                number,
                ApprovalKind::ClearSiteData,
                detail,
                APPROVAL_TIMEOUT,
            )
            .await?;
        match answer {
            Approval::Allowed => {}
            Approval::Denied => {
                return Err(format!(
                    "The owner denied clearing {origin}. Nothing was cleared. Do not ask again for this task."
                ));
            }
            Approval::TimedOut => {
                return Err(format!(
                    "The owner did not answer in 2 minutes. Nothing was cleared for {origin}."
                ));
            }
        }
    }

    for cookie in &found {
        // A failure shows in the count read back below.
        let _ = expire(ctx, &origin, &host, cookie).await;
    }
    let left = if cookies {
        origin_cookies(ctx, &origin, &host, &tabs).await?.len()
    } else {
        0
    };
    let cleared = found.len().saturating_sub(left);
    let held = if storage.local || storage.session {
        ctx.browser.clear_origin_storage(&origin, storage).await?
    } else {
        OriginStorage::default()
    };

    let mut lines = vec![format!("Cleared for {origin}:")];
    if cookies {
        lines.push(format!(
            "{}{}.",
            kinds_text(Some(cleared), OriginStorage::default()),
            if left > 0 {
                format!(" ({left} could not be removed)")
            } else {
                String::new()
            }
        ));
    }
    for (asked, had, name) in [
        (storage.local, held.local, "local storage"),
        (storage.session, held.session, "session storage"),
    ] {
        if asked {
            lines.push(if had {
                format!("{name} cleared.")
            } else {
                format!("{name} was already empty.")
            });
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
    use rever_tools_api::tool::{BoxFuture, Browser, ToolContext};
    use serde_json::{Value, json};

    use super::*;
    use crate::test_support::call;

    /// A cookie jar and web storage keyed by origin, with the engine's matching: a
    /// URL receives a cookie when its host is the cookie's domain or a sub-domain
    /// of it, and its path starts with the cookie's path. A `__Host-` cookie is
    /// host-only: only its own host receives it.
    #[derive(Default)]
    struct Jar {
        cookies: Mutex<Vec<Cookie>>,
        /// Origin to (has local, has session).
        storage: Mutex<HashMap<String, (bool, bool)>>,
        tabs: Vec<TabInfo>,
        approvals: Mutex<VecDeque<Approval>>,
        asked: Mutex<Vec<String>>,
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
            kind: ApprovalKind,
            detail: String,
            _timeout: Duration,
        ) -> BoxFuture<'_, Result<Approval, String>> {
            Box::pin(async move {
                self.asked
                    .lock()
                    .unwrap()
                    .push(format!("t{number}:{kind:?}:{detail}"));
                let next = self.approvals.lock().unwrap().pop_front();
                Ok(next.unwrap_or(Approval::TimedOut))
            })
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
            [
                "t3:ClearSiteData:https://example.com\n4 cookies and local storage and session storage"
            ]
        );
        assert!(reply.contains("4 cookies."), "{reply}");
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
        let asked = jar.asked.lock().unwrap().join("\n");
        for secret in ["sid", "pref", "csrf", "secret-", "app"] {
            assert!(!reply.contains(secret), "{secret} in {reply}");
            assert!(!asked.contains(secret), "{secret} in {asked}");
        }
    }

    #[tokio::test]
    async fn the_owner_is_asked_on_the_agent_tab_of_that_origin() {
        let user_tab = TabInfo {
            number: 1,
            url: "https://example.com/".to_owned(),
            active: true,
            ..TabInfo::default()
        };
        let tabs = vec![
            user_tab.clone(),
            agent_tab(5, "https://other.test/", false),
            agent_tab(6, "https://example.com/", false),
        ];
        assert_eq!(approval_tab(&tabs, "https://example.com"), Some(6));
        // No agent tab on the origin: the active agent tab, else the first.
        let mut active = agent_tab(7, "https://third.test/", true);
        assert_eq!(
            approval_tab(
                &[agent_tab(5, "https://other.test/", false), active.clone()],
                "https://example.com"
            ),
            Some(7)
        );
        assert_eq!(
            approval_tab(
                &[user_tab.clone(), agent_tab(5, "https://other.test/", false)],
                "https://example.com"
            ),
            Some(5)
        );
        // Never a tab the owner stopped the agent in, never a user tab.
        active.control = Some(ControlState::Stopped);
        assert_eq!(
            approval_tab(&[user_tab, active], "https://example.com"),
            None
        );
    }

    #[tokio::test]
    async fn an_outside_caller_without_a_tab_is_refused_before_anything_clears() {
        let (jar, ctx) = context(Jar::site());
        let error = as_external(call(&ClearSiteData, &ctx, all_types("https://example.com")))
            .await
            .unwrap_err();
        assert!(error.contains("browser_navigate"), "{error}");
        assert!(jar.asked.lock().unwrap().is_empty());
        assert_eq!(jar.storage("https://example.com"), (true, true));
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
            reply.contains("3 cookies (1 could not be removed)."),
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
}
