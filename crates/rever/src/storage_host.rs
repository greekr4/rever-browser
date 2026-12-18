//! The storage panel's [`StorageHost`], backed by the engine. Only the cookie
//! surface (list/set/delete) and the browser cookie import are wired — that is
//! the ported feature; the localStorage / persistence / downloads / dialog tabs
//! of the panel are not plumbed yet and return defaults or "not yet".
//!
//! Engine calls go through the same `Arc<dyn Browser>` bridge the tools use,
//! driven from `cx.background_spawn` (the bridge future is `Send`).

use std::sync::Arc;

use gpui::{App, Task, prelude::*};
use rever_tools_api::tool::{Browser, Cookie};
use rever_ui_storage::cookies_panel::{
    BrowserImportOptions, BrowserImportResult, BrowserInfo, BrowserProfileInfo, Call,
    CookieDeleteParams, CookieList, CookieRow, CookieSetParams, DialogSettings, Persistence,
    StorageArea, StorageHost,
};

const NOT_YET: &str = "not available yet (localStorage / persistence / downloads / dialogs aren't wired into the storage panel)";

pub(crate) struct StorageBridge {
    browser: Arc<dyn Browser>,
}

impl StorageBridge {
    pub(crate) fn new(browser: Arc<dyn Browser>) -> Self {
        Self { browser }
    }
}

fn cookie_to_row(c: &Cookie) -> CookieRow {
    CookieRow {
        name: c.name.clone(),
        value: c.value.clone(),
        domain: c.domain.clone(),
        path: c.path.clone(),
        expires: c.expires,
        secure: Some(c.secure),
        http_only: Some(c.http_only),
        same_site: c.same_site.clone(),
    }
}

/// `https://<host><path>` for a cookie's domain (leading dot stripped).
fn cookie_url(domain: &str, path: &str) -> String {
    let host = domain.trim_start_matches('.');
    let path = if path.is_empty() { "/" } else { path };
    format!("https://{host}{path}")
}

/// The browsers on this Mac whose cookies can be read, each with its profiles.
pub(crate) fn installed_browsers() -> Vec<rever_cookie_import::Installed> {
    std::env::var_os("HOME")
        .map(|home| rever_cookie_import::installed(std::path::Path::new(&home)))
        .unwrap_or_default()
}

/// The UI's profile entries for one installed browser.
pub(crate) fn profile_infos(installed: &rever_cookie_import::Installed) -> Vec<BrowserProfileInfo> {
    installed
        .profiles
        .iter()
        .map(|profile| BrowserProfileInfo {
            id: profile.dir.clone(),
            name: profile.name.clone(),
        })
        .collect()
}

/// The browser the UI asked for by id, or the error line it shows.
pub(crate) fn browser_by_id(id: &str) -> Result<rever_cookie_import::Browser, String> {
    rever_cookie_import::Browser::from_id(id).ok_or_else(|| UNSUPPORTED_BROWSER.to_owned())
}

/// The error line the import views show for a browser that cannot be read yet.
pub(crate) const UNSUPPORTED_BROWSER: &str = "import.unsupportedBrowser";

/// Copy a browser's cookies into the engine's jar. Reading its key makes macOS
/// ask for the Keychain.
pub(crate) async fn import_browser(
    page: Arc<dyn Browser>,
    browser: rever_cookie_import::Browser,
    profile: Option<String>,
    hosts: Option<Vec<String>>,
) -> Result<BrowserImportResult, String> {
    let (cookies, mut result) = read_browser(browser, profile.as_deref(), hosts.as_deref())?;
    result.imported = store_cookies(page.as_ref(), &cookies).await;
    result.skipped += cookies.len() as u64 - result.imported;
    Ok(result)
}

/// A browser's cookies, decrypted, and the counts an import reports; `imported` is
/// for whoever stores them to fill in. An error's first line is the code the UI
/// translates, the second the detail.
pub(crate) fn read_browser(
    browser: rever_cookie_import::Browser,
    profile: Option<&str>,
    hosts: Option<&[String]>,
) -> Result<(Vec<Cookie>, BrowserImportResult), String> {
    let home = std::env::var_os("HOME").ok_or("HOME is not set")?;
    let summary = rever_cookie_import::import(
        std::path::Path::new(&home),
        browser,
        profile,
        hosts,
        &rever_cookie_import::Keychain,
    )
    .map_err(|error| format!("{}\n{error}", error.code()))?;
    let cookies = summary.cookies.into_iter().map(engine_cookie).collect();
    let result = BrowserImportResult {
        ok: true,
        imported: 0,
        skipped: summary.expired,
        undecryptable: summary.undecryptable,
        total: summary.total,
        error: None,
    };
    Ok((cookies, result))
}

/// A decrypted browser cookie in the engine's shape.
pub(crate) fn engine_cookie(c: rever_cookie_import::ImportedCookie) -> Cookie {
    Cookie {
        name: c.name,
        value: c.value,
        domain: c.host,
        path: c.path,
        expires: c.expires,
        http_only: c.http_only,
        secure: c.secure,
        same_site: c.same_site.map(str::to_owned),
    }
}

/// The cookie as `set_cookie` takes it for an import, and the URL it is set from.
/// A browser's `host_key` without a leading dot is a host-only cookie: it must
/// reach the engine without a Domain attribute, or the engine widens it to every
/// subdomain and drops `__Host-` cookies outright.
pub(crate) fn import_target(cookie: &Cookie) -> (String, Cookie) {
    let url = cookie_url(&cookie.domain, &cookie.path);
    let mut cookie = cookie.clone();
    if !cookie.domain.starts_with('.') {
        cookie.domain.clear();
    }
    (url, cookie)
}

/// Put imported cookies in the engine's jar; returns how many it took.
pub(crate) async fn store_cookies(browser: &dyn Browser, cookies: &[Cookie]) -> u64 {
    let mut stored = 0;
    for cookie in cookies {
        let (url, cookie) = import_target(cookie);
        if browser.set_cookie(&url, cookie).await.is_ok() {
            stored += 1;
        }
    }
    stored
}

impl StorageHost for StorageBridge {
    fn cookies(&self, cx: &mut App) -> Call<CookieList> {
        let browser = self.browser.clone();
        cx.background_spawn(async move {
            let url = browser.page().await?.url;
            let origin = url::Url::parse(&url)
                .ok()
                .map(|u| u.origin().ascii_serialization());
            let cookies = browser.cookies(&url).await?;
            Ok(CookieList {
                cookies: cookies.iter().map(cookie_to_row).collect(),
                origin: origin.or(Some(url)),
            })
        })
    }

    fn cookie_set(&self, params: CookieSetParams, cx: &mut App) -> Call<bool> {
        let browser = self.browser.clone();
        cx.background_spawn(async move {
            let host = |u: &str| url::Url::parse(u).ok()?.host_str().map(str::to_owned);
            let domain = params
                .domain
                .clone()
                .or_else(|| params.url.as_deref().and_then(host))
                .ok_or("a cookie needs a domain or url")?;
            let path = params.path.clone().unwrap_or_else(|| "/".to_owned());
            let url = params
                .url
                .clone()
                .unwrap_or_else(|| cookie_url(&domain, &path));
            let cookie = Cookie {
                name: params.name,
                value: params.value,
                domain,
                path,
                expires: params.expires,
                http_only: params.http_only.unwrap_or(false),
                secure: params.secure.unwrap_or(false),
                same_site: params.same_site,
            };
            browser.set_cookie(&url, cookie).await?;
            Ok(true)
        })
    }

    fn cookie_delete(&self, params: CookieDeleteParams, cx: &mut App) -> Call<bool> {
        let browser = self.browser.clone();
        cx.background_spawn(async move {
            let url = match (&params.url, &params.domain) {
                (Some(url), _) => url.clone(),
                (None, Some(domain)) => cookie_url(domain, params.path.as_deref().unwrap_or("/")),
                (None, None) => return Err("a cookie delete needs a url or domain".to_owned()),
            };
            browser.delete_cookie(&url, &params.name).await?;
            Ok(true)
        })
    }

    fn storage_get(&self, _: StorageArea, _: &mut App) -> Call<Vec<(String, String)>> {
        // shortcut: localStorage/sessionStorage via Browser::evaluate not wired;
        // the cookie tab + import are the ported feature. Upgrade when the port
        // reaches the storage tabs.
        Task::ready(Ok(Vec::new()))
    }

    fn storage_set(&self, _: StorageArea, _: String, _: String, _: &mut App) -> Call<bool> {
        Task::ready(Err(NOT_YET.to_owned()))
    }

    fn storage_delete(&self, _: StorageArea, _: String, _: &mut App) -> Call<bool> {
        Task::ready(Err(NOT_YET.to_owned()))
    }

    fn storage_clear(&self, _: StorageArea, _: &mut App) -> Call<bool> {
        Task::ready(Err(NOT_YET.to_owned()))
    }

    fn persistence_get(&self, _: &mut App) -> Call<Persistence> {
        Task::ready(Ok(Persistence::default()))
    }

    fn persistence_set(&self, _: bool, _: &mut App) -> Call<bool> {
        Task::ready(Err(NOT_YET.to_owned()))
    }

    fn persistence_snapshot(&self, _: &mut App) -> Call<u64> {
        Task::ready(Err(NOT_YET.to_owned()))
    }

    fn browsers(&self, _: &mut App) -> Call<Vec<BrowserInfo>> {
        let browsers = installed_browsers()
            .iter()
            .map(|installed| BrowserInfo {
                id: installed.browser.id().to_owned(),
                name: installed.browser.name().to_owned(),
                profiles: profile_infos(installed),
            })
            .collect();
        Task::ready(Ok(browsers))
    }

    fn browser_import(
        &self,
        options: BrowserImportOptions,
        cx: &mut App,
    ) -> Call<BrowserImportResult> {
        let browser = match browser_by_id(&options.browser) {
            Ok(browser) => browser,
            Err(error) => return Task::ready(Err(error)),
        };
        cx.background_spawn(import_browser(
            self.browser.clone(),
            browser,
            options.profile,
            options.hosts,
        ))
    }

    fn download_ask(&self, _: &mut App) -> Call<bool> {
        Task::ready(Ok(false))
    }

    fn set_download_ask(&self, _: bool, _: &mut App) -> Call<bool> {
        Task::ready(Err(NOT_YET.to_owned()))
    }

    fn dialog_settings(&self, _: &mut App) -> Call<DialogSettings> {
        Task::ready(Ok(DialogSettings::default()))
    }

    fn set_dialog_auto_dismiss(&self, _: bool, _: &mut App) -> Call<bool> {
        Task::ready(Err(NOT_YET.to_owned()))
    }

    fn clear_dialog_history(&self, _: &mut App) -> Call<bool> {
        Task::ready(Err(NOT_YET.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn imported(domain: &str, name: &str) -> Cookie {
        Cookie {
            name: name.to_owned(),
            value: "v".to_owned(),
            domain: domain.to_owned(),
            path: "/".to_owned(),
            secure: true,
            ..Cookie::default()
        }
    }

    #[test]
    fn host_only_cookies_reach_the_engine_without_a_domain() {
        let (url, cookie) = import_target(&imported("github.com", "__Host-user_session"));
        assert_eq!(url, "https://github.com/");
        assert_eq!(cookie.domain, "");
        assert_eq!(cookie.name, "__Host-user_session");
    }

    #[test]
    fn domain_cookies_keep_their_domain() {
        let (url, cookie) = import_target(&imported(".example.test", "sid"));
        assert_eq!(url, "https://example.test/");
        assert_eq!(cookie.domain, ".example.test");
    }

    #[test]
    fn unknown_browser_ids_get_the_unsupported_code() {
        assert_eq!(
            browser_by_id("firefox"),
            Err(UNSUPPORTED_BROWSER.to_owned())
        );
        assert_eq!(
            browser_by_id("brave"),
            Ok(rever_cookie_import::Browser::Brave)
        );
    }
}
