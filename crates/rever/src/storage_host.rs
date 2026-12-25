//! The storage panel's [`StorageHost`], backed by the engine: the cookies of the active
//! page, its localStorage and sessionStorage, and the browser cookie import.
//!
//! Engine calls go through the same `Arc<dyn Browser>` bridge the tools use,
//! driven from `cx.background_spawn` (the bridge future is `Send`).

use std::sync::Arc;
use std::time::Duration;

use futures::future::{Either, select};
use gpui::{App, Task, prelude::*};
use rever_tools_api::tool::{Browser, Cookie, TabInfo};
use rever_ui_storage::cookies_panel::{
    BrowserImportOptions, BrowserImportResult, BrowserInfo, BrowserProfileInfo, Call,
    CookieDeleteParams, CookieList, CookieRow, CookieSetParams, PAGE_CHANGED, PageRef, StorageArea,
    StorageHost,
};
use serde_json::json;

pub(crate) struct StorageBridge {
    browser: Arc<dyn Browser>,
}

impl StorageBridge {
    pub(crate) fn new(browser: Arc<dyn Browser>) -> Self {
        Self { browser }
    }

    /// Run statements that change a `storage` of `page`.
    fn change(&self, page: PageRef, area: StorageArea, run: String, cx: &mut App) -> Call<bool> {
        let browser = self.browser.clone();
        cx.background_spawn(async move {
            let answer = in_storage(browser.as_ref(), &page, area, &run).await?;
            answer.error.map_or(Ok(true), Err)
        })
    }
}

/// How long [`page_url`] waits for a page. Shorter than the panel's timer, so the answer
/// about a tab that hangs never comes after the one about the next tab.
const PAGE_URL_WAIT: Duration = Duration::from_millis(500);

/// The address of the page in `tab`. A popup that its opener fills with `document.write`
/// takes over the opener's address and storages. The engine does not report that, so the
/// tab still says `about:blank` and only the page knows. A page that says nothing until
/// `wait` is over stays at the address of its tab.
async fn page_url(
    browser: &dyn Browser,
    tab: &TabInfo,
    wait: impl Future<Output = ()> + Unpin,
) -> String {
    if tab.url == "about:blank" {
        let page = browser.for_tab_number(tab.number);
        let page = page.as_deref().unwrap_or(browser);
        let asked = page.evaluate("location.href");
        if let Either::Left((Ok(address), _)) = select(asked, wait).await
            && let Some(address) = address.as_str()
        {
            return address.to_owned();
        }
    }
    tab.url.clone()
}

/// What a script answers about a storage, as JSON text.
#[derive(Default, serde::Deserialize)]
#[serde(default)]
struct StorageAnswer {
    entries: Vec<(String, String)>,
    /// What the storage threw.
    error: Option<String>,
    /// The page has another origin by now.
    moved: bool,
}

/// Run statements with `storage` as one of the storages of `page`, in its tab and only
/// while it is that page. What they throw is caught in the page: thrown out of it, it
/// would be an error in the console and an `error` event for the page.
async fn in_storage(
    browser: &dyn Browser,
    page: &PageRef,
    area: StorageArea,
    run: &str,
) -> Result<StorageAnswer, String> {
    let tab = page.tab.and_then(|number| browser.for_tab_number(number));
    let script = format!(
        "(() => {{\n\
         if (location.origin !== {}) return '{{\"moved\":true}}';\n\
         try {{ const storage = {}; {run} }}\n\
         catch (error) {{ return JSON.stringify({{ error: String(error) }}); }}\n\
         return '{{}}';\n}})()",
        json!(page.origin),
        area.name()
    );
    let answer = tab.as_deref().unwrap_or(browser).evaluate(&script).await?;
    let answer: StorageAnswer = serde_json::from_str(answer.as_str().unwrap_or_default())
        .map_err(|error| format!("the page gave no answer about its storage: {error}"))?;
    if answer.moved {
        return Err(PAGE_CHANGED.to_owned());
    }
    Ok(answer)
}

/// The entries of a storage. A page without one (a `data:` URL, a sandboxed page) throws
/// at its name and has no entries. Read by index: Servo's list of the names, which
/// `Object.entries` takes, garbles every key that is not ASCII.
async fn read_storage(
    browser: &dyn Browser,
    page: &PageRef,
    area: StorageArea,
) -> Result<Vec<(String, String)>, String> {
    const RUN: &str = "return JSON.stringify({ entries: Array.from({ length: storage.length }, \
        (_, at) => [storage.key(at), storage.getItem(storage.key(at))]) });";
    Ok(in_storage(browser, page, area, RUN).await?.entries)
}

/// The statement that sets an entry. Key and value are text of the page or the user, so
/// each goes in as a JSON string, which is a JavaScript string too.
fn set_statement(key: &str, value: &str) -> String {
    format!("storage.setItem({}, {});", json!(key), json!(value))
}

/// The statement that removes an entry.
fn delete_statement(key: &str) -> String {
    format!("storage.removeItem({});", json!(key))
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

/// The host of a page's address.
fn host_of(url: &str) -> Option<String> {
    url::Url::parse(url).ok()?.host_str().map(str::to_owned)
}

/// What the editor of the cookies section saves.
async fn set_cookie(browser: &dyn Browser, params: CookieSetParams) -> Result<bool, String> {
    let page = params.url.as_deref().and_then(host_of);
    let domain = params.domain.or_else(|| page.clone());
    let mut domain = domain.ok_or("a cookie needs a domain or url")?;
    let path = params.path.unwrap_or_else(|| "/".to_owned());
    let url = params.url.unwrap_or_else(|| cookie_url(&domain, &path));
    // With a Domain the engine gives a cookie of this one host to every subdomain, and
    // refuses a `__Host-` one. Whether the cookie had one, only a subdomain tells.
    if page.as_ref() == Some(&domain) {
        let below = format!("https://any.{domain}{path}");
        let below = browser.cookies(&below).await.unwrap_or_default();
        let same = |held: &Cookie| {
            (&held.name, &held.domain, &held.path) == (&params.name, &domain, &path)
        };
        if !below.iter().any(same) {
            domain.clear();
        }
    }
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
}

/// What the ✕ of a cookie does: the cookie of this row goes, and no other of its name.
async fn delete_cookie(browser: &dyn Browser, params: CookieDeleteParams) -> Result<bool, String> {
    let page = params.url.as_deref().and_then(host_of);
    let cookie = Cookie {
        name: params.name,
        domain: params
            .domain
            .or(page)
            .ok_or("a cookie delete needs a url or domain")?,
        path: params.path.unwrap_or_default(),
        // The engine takes nothing else for a `__Secure-` cookie, and any other goes too.
        secure: true,
        ..Cookie::default()
    };
    browser.delete_cookie(&cookie).await?;
    Ok(true)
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
        let wait = cx.background_executor().timer(PAGE_URL_WAIT);
        cx.background_spawn(async move {
            let tabs = browser.tabs().await?;
            let tab = tabs.into_iter().find(|tab| tab.active);
            let tab = tab.ok_or("no tab is open")?;
            let url = page_url(browser.as_ref(), &tab, wait).await;
            let origin = url::Url::parse(&url)
                .ok()
                .map(|u| u.origin().ascii_serialization());
            let cookies = browser.cookies(&url).await?;
            Ok(CookieList {
                cookies: cookies.iter().map(cookie_to_row).collect(),
                origin: origin.or(Some(url)),
                tab: Some(tab.number),
            })
        })
    }

    fn cookie_set(&self, params: CookieSetParams, cx: &mut App) -> Call<bool> {
        let browser = self.browser.clone();
        cx.background_spawn(async move { set_cookie(browser.as_ref(), params).await })
    }

    fn cookie_delete(&self, params: CookieDeleteParams, cx: &mut App) -> Call<bool> {
        let browser = self.browser.clone();
        cx.background_spawn(async move { delete_cookie(browser.as_ref(), params).await })
    }

    fn storage_get(
        &self,
        page: PageRef,
        area: StorageArea,
        cx: &mut App,
    ) -> Call<Vec<(String, String)>> {
        let browser = self.browser.clone();
        cx.background_spawn(async move { read_storage(browser.as_ref(), &page, area).await })
    }

    fn storage_set(
        &self,
        page: PageRef,
        area: StorageArea,
        key: String,
        value: String,
        cx: &mut App,
    ) -> Call<bool> {
        self.change(page, area, set_statement(&key, &value), cx)
    }

    fn storage_delete(
        &self,
        page: PageRef,
        area: StorageArea,
        key: String,
        cx: &mut App,
    ) -> Call<bool> {
        self.change(page, area, delete_statement(&key), cx)
    }

    fn storage_clear(&self, page: PageRef, area: StorageArea, cx: &mut App) -> Call<bool> {
        self.change(page, area, "storage.clear();".to_owned(), cx)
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
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex;

    use gpui::TestAppContext;
    use rever_tools_api::tool::{BoxFuture, Tool, ToolContext};
    use rever_tools_api::utils::Content;
    use rever_tools_inspect::auth::AuthDump;
    use rever_tools_page::storage::{Kind, Op, StorageTool};
    use rever_ui_storage::cookies_panel::REFRESH_MS;
    use serde_json::Value;

    use super::*;

    /// What a page may hold that would end a string or a script written by hand.
    const HARD_TEXT: &str = "it's \"a\\b\"\n</script>\u{2028}`${x}` \u{d55c}";

    fn entry(key: &str, value: &str) -> (String, String) {
        (key.to_owned(), value.to_owned())
    }

    /// The panel's scripts on a page of the engine, for its one test that runs Servo. The
    /// page put `v` under `k` in its localStorage, or has no storage (`stores` is false).
    pub(crate) async fn use_a_real_page(browser: Arc<dyn Browser>, stores: bool) {
        let tools = browser.clone();
        let (browser, area) = (browser.as_ref(), StorageArea::Local);
        let origin = browser.evaluate("location.origin").await.unwrap();
        let page = PageRef {
            origin: origin.as_str().map(str::to_owned),
            tab: None,
        };
        let set = set_statement(HARD_TEXT, HARD_TEXT);
        let set = in_storage(browser, &page, area, &set).await.unwrap();
        let mut listed = read_storage(browser, &page, area).await.unwrap();
        if !stores {
            assert!(
                set.error
                    .is_some_and(|error| error.contains("SecurityError"))
            );
            assert!(listed.is_empty());
            return;
        }
        assert_eq!(set.error, None);
        listed.sort();
        assert_eq!(listed, [entry(HARD_TEXT, HARD_TEXT), entry("k", "v")]);
        // The page sees the same characters.
        let seen = format!("localStorage.getItem({0}) === {0}", json!(HARD_TEXT));
        assert_eq!(browser.evaluate(&seen).await, Ok(json!(true)));
        // The agent's tools find the same entries.
        let context = ToolContext::new(Arc::default(), tools, std::env::temp_dir());
        let entries = json!({ "k": "v", HARD_TEXT: HARD_TEXT });
        let read = StorageTool(Kind::Local, Op::Get);
        let answers = [
            read.call(&context, json!({})).await,
            AuthDump.call(&context, json!({})).await,
        ];
        let [found, dump] = answers.map(|answer| {
            let Content::Text { text } = &answer.content[0];
            serde_json::from_str::<Value>(text).unwrap()
        });
        assert_eq!(found, entries);
        assert_eq!(dump["localStorage"], entries);
        // Meant for a page that is not there any more.
        let left = PageRef {
            origin: Some("https://a.test".to_owned()),
            tab: None,
        };
        let refused = in_storage(browser, &left, area, "storage.clear();").await;
        assert_eq!(refused.err().as_deref(), Some(PAGE_CHANGED));
        let deleted = in_storage(browser, &page, area, &delete_statement("k")).await;
        assert_eq!(deleted.unwrap().error, None);
        let left = browser.evaluate("localStorage.length").await;
        assert_eq!(left, Ok(json!(1)));
        let gone = browser.evaluate("localStorage.getItem('k')").await;
        assert_eq!(gone, Ok(Value::Null));
    }

    /// The editor and the ✕ of the cookies section on the jar of the engine, for its one test
    /// that runs Servo.
    pub(crate) async fn use_a_real_jar(browser: Arc<dyn Browser>) {
        use rever_ui_storage::cookies_panel::{delete_params, set_params};
        const PAGE: &str = "https://www.shop.test/app/";
        let (browser, origin) = (browser.as_ref(), Some("https://www.shop.test"));
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        let end = (now.unwrap().as_secs() + 30 * 24 * 60 * 60) as f64;
        let from = [
            ("sid", ".shop.test", "/"),
            ("sid", "", "/"),
            ("sid", "", "/app"),
            ("__Host-id", "", "/"),
            ("wide", "www.shop.test", "/"),
            ("capital", "Shop.Test", "/"),
        ];
        for (name, domain, path) in from {
            let cookie = Cookie {
                name: name.to_owned(),
                value: "v".to_owned(),
                domain: domain.to_owned(),
                path: path.to_owned(),
                expires: Some(end),
                http_only: true,
                secure: true,
                same_site: Some("Lax".to_owned()),
            };
            browser.set_cookie(PAGE, cookie).await.unwrap();
        }
        async fn rows(browser: &dyn Browser, url: &str) -> Vec<CookieRow> {
            let cookies = browser.cookies(url).await.unwrap();
            cookies.iter().map(cookie_to_row).collect()
        }
        const BELOW: &str = "https://api.www.shop.test/app/";
        let names = |mut rows: Vec<CookieRow>| -> Vec<String> {
            rows.sort_by(|a, b| a.name.cmp(&b.name));
            rows.into_iter().map(|row| row.name).collect()
        };
        let mut left = rows(browser, PAGE).await;
        assert_eq!(left.len(), 6, "{left:?}");
        let shared = ["capital", "sid", "wide"];
        assert_eq!(names(rows(browser, BELOW).await), shared);

        // An edited value changes nothing else, and each cookie goes to the hosts it went to.
        for row in &mut left {
            row.value = "new".to_owned();
            let set = set_cookie(browser, set_params(row, origin)).await;
            assert_eq!(set, Ok(true));
        }
        let sorted = |mut rows: Vec<CookieRow>| {
            rows.sort_by_key(|row| (row.name.clone(), row.domain.clone(), row.path.clone()));
            rows
        };
        left = sorted(left);
        assert_eq!(sorted(rows(browser, PAGE).await), left);
        assert_eq!(names(rows(browser, BELOW).await), shared);

        // Each ✕ takes its own row.
        while !left.is_empty() {
            let gone = left.remove(left.len() / 2);
            let deleted = delete_cookie(browser, delete_params(&gone, origin)).await;
            assert_eq!(deleted, Ok(true));
            assert_eq!(sorted(rows(browser, PAGE).await), left, "after {gone:?}");
        }
    }

    /// The popup that [`use_a_real_page`]'s page opened and wrote into, after that check.
    pub(crate) async fn use_a_written_popup(browser: Arc<dyn Browser>, opener: String) {
        let browser = browser.as_ref();
        let tab = TabInfo {
            url: "about:blank".to_owned(),
            ..TabInfo::default()
        };
        let url = page_url(browser, &tab, std::future::pending()).await;
        assert_eq!(url, opener);
        let page = PageRef {
            origin: Some(
                url::Url::parse(&url)
                    .unwrap()
                    .origin()
                    .ascii_serialization(),
            ),
            tab: None,
        };
        let listed = read_storage(browser, &page, StorageArea::Local).await;
        assert_eq!(listed, Ok(vec![entry(HARD_TEXT, HARD_TEXT)]));
    }

    /// A page at `https://a.test` that answers as the scripts do, from a localStorage it
    /// keeps here. It reads a statement's arguments back as the JSON they have to be.
    #[derive(Default)]
    struct StoragePage {
        entries: Mutex<Vec<(String, String)>>,
        /// What touching the storage throws, on a page that has none.
        throws: Option<&'static str>,
        /// A popup its opener wrote into: the tab says `about:blank`.
        written: bool,
        /// Its script never ends.
        hangs: bool,
    }

    impl StoragePage {
        fn answer(&self, script: &str) -> Value {
            if !script.contains("if (location.origin !== \"https://a.test\")") {
                return json!({ "moved": true });
            }
            if let Some(error) = self.throws {
                return json!({ "error": error });
            }
            let run = script.split_once("const storage = localStorage; ").unwrap();
            let (run, _) = run.1.rsplit_once(" }\ncatch").unwrap();
            let args = |call: &str| -> Option<Vec<String>> {
                let args = run.strip_prefix(call)?.strip_suffix(");")?;
                Some(serde_json::from_str(&format!("[{args}]")).expect("the arguments are JSON"))
            };
            let mut entries = self.entries.lock().unwrap();
            if let Some(args) = args("storage.setItem(") {
                let [key, value]: [String; 2] = args.try_into().unwrap();
                entries.push((key, value));
            } else if let Some(args) = args("storage.removeItem(") {
                entries.retain(|(key, _)| *key != args[0]);
            } else if run == "storage.clear();" {
                entries.clear();
            } else {
                return json!({ "entries": &*entries });
            }
            json!({})
        }
    }

    impl Browser for StoragePage {
        fn tabs(&self) -> BoxFuture<'_, Result<Vec<TabInfo>, String>> {
            let tab = |number, url: &str| TabInfo {
                number,
                url: url.to_owned(),
                active: number == 7,
                ..TabInfo::default()
            };
            let shown = if self.written {
                "about:blank"
            } else {
                "https://a.test/x"
            };
            let tabs = vec![tab(3, "https://b.test/"), tab(7, shown)];
            Box::pin(async move { Ok(tabs) })
        }

        fn cookies<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<Vec<Cookie>, String>> {
            let cookie = imported(url, "sid");
            Box::pin(async move { Ok(vec![cookie]) })
        }

        fn evaluate<'a>(&'a self, script: &'a str) -> BoxFuture<'a, Result<Value, String>> {
            if self.hangs {
                return Box::pin(std::future::pending());
            }
            let answer = if script == "location.href" {
                Value::from("https://a.test/x")
            } else {
                Value::from(self.answer(script).to_string())
            };
            Box::pin(async move { Ok(answer) })
        }
    }

    fn page(origin: &str) -> PageRef {
        PageRef {
            origin: Some(origin.to_owned()),
            tab: Some(7),
        }
    }

    #[gpui::test]
    async fn the_cookies_name_the_page_they_are_of(cx: &mut TestAppContext) {
        for written in [false, true] {
            let host = StorageBridge::new(Arc::new(StoragePage {
                written,
                ..StoragePage::default()
            }));
            let list = cx.update(|cx| host.cookies(cx)).await.unwrap();
            assert_eq!(
                (list.origin.as_deref(), list.tab),
                (Some("https://a.test"), Some(7))
            );
            assert_eq!(list.cookies[0].domain, "https://a.test/x");
        }
    }

    #[gpui::test]
    async fn a_popup_that_hangs_is_not_waited_for(cx: &mut TestAppContext) {
        let host = StorageBridge::new(Arc::new(StoragePage {
            written: true,
            hangs: true,
            ..StoragePage::default()
        }));
        let list = cx.update(|cx| host.cookies(cx));
        cx.executor().advance_clock(PAGE_URL_WAIT);
        let list = list.await.unwrap();
        assert_eq!((list.origin.as_deref(), list.tab), (Some("null"), Some(7)));
        // The answer is there before the panel asks again.
        assert!(PAGE_URL_WAIT < Duration::from_millis(REFRESH_MS));
    }

    #[gpui::test]
    async fn storage_text_goes_in_and_comes_out_as_it_was(cx: &mut TestAppContext) {
        let host = StorageBridge::new(Arc::new(StoragePage::default()));
        let (a, area) = (page("https://a.test"), StorageArea::Local);
        for (key, value) in [("plain", "1"), (HARD_TEXT, HARD_TEXT)] {
            let set =
                cx.update(|cx| host.storage_set(a.clone(), area, key.into(), value.into(), cx));
            assert_eq!(set.await, Ok(true));
        }
        let read = cx.update(|cx| host.storage_get(a.clone(), area, cx));
        assert_eq!(
            read.await,
            Ok(vec![entry("plain", "1"), entry(HARD_TEXT, HARD_TEXT)])
        );
        let deleted = cx.update(|cx| host.storage_delete(a.clone(), area, HARD_TEXT.into(), cx));
        assert_eq!(deleted.await, Ok(true));
        let read = cx.update(|cx| host.storage_get(a.clone(), area, cx));
        assert_eq!(read.await, Ok(vec![entry("plain", "1")]));
        let cleared = cx.update(|cx| host.storage_clear(a.clone(), area, cx));
        assert_eq!(cleared.await, Ok(true));
        let read = cx.update(|cx| host.storage_get(a.clone(), area, cx));
        assert_eq!(read.await, Ok(Vec::new()));
    }

    #[gpui::test]
    async fn a_call_for_a_page_that_is_gone_is_refused(cx: &mut TestAppContext) {
        let host = StorageBridge::new(Arc::new(StoragePage::default()));
        let (b, area) = (page("https://b.test"), StorageArea::Local);
        let changed = Err(PAGE_CHANGED.to_owned());
        let read = cx.update(|cx| host.storage_get(b.clone(), area, cx));
        assert_eq!(read.await.map(|_| true), changed);
        let set = cx.update(|cx| host.storage_set(b.clone(), area, "k".into(), "v".into(), cx));
        assert_eq!(set.await, changed);
    }

    #[gpui::test]
    async fn a_page_whose_storage_throws_lists_nothing_and_refuses_a_change(
        cx: &mut TestAppContext,
    ) {
        const ERROR: &str = "SecurityError: The operation is insecure.";
        let host = StorageBridge::new(Arc::new(StoragePage {
            throws: Some(ERROR),
            ..StoragePage::default()
        }));
        let (a, area) = (page("https://a.test"), StorageArea::Local);
        let read = cx.update(|cx| host.storage_get(a.clone(), area, cx));
        assert_eq!(read.await, Ok(Vec::new()));
        // What the user asked for is not dropped in silence.
        let set = cx.update(|cx| host.storage_set(a.clone(), area, "k".into(), "v".into(), cx));
        assert_eq!(set.await, Err(ERROR.to_owned()));
    }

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
