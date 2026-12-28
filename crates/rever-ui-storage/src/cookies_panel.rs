//! Port of `src/renderer/src/components/panels/CookiesPanel.tsx`: the storage panel, with the active tab's cookies, localStorage and sessionStorage and the browser import above the cookie table.
//!
//! Everything the component asked `window.rev` for goes through [`StorageHost`]. The
//! decisions (labels, the parameters of each call, entry order) are plain functions;
//! [`CookiesPanel`] lays their results out as the component does.

use std::collections::HashMap;
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gpui::{
    AnyElement, App, BoxShadow, ClickEvent, Context, Div, Entity, Focusable, FontWeight, Hsla,
    KeyDownEvent, MouseButton, MouseDownEvent, PromptButton, PromptLevel, Stateful, Subscription,
    Task, Window, anchored, deferred, div, point, prelude::*, px, relative, rgba,
};
use rever_ui_kit::i18n::{Lang, import_error};
use rever_ui_kit::text_input::{Submitted, TextInput};
use rever_ui_kit::theme::ThemeMode;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::ui::{MONO, Role, Tokens, button, check_mark, clickable, tooltip};

const INVALID_DATE: &str = "Invalid Date";

/// The error of a storage call for a page that is not there any more: a dictionary key.
pub const PAGE_CHANGED: &str = "cookies.pageChanged";
/// The error of a save when the end date of the cookie passed meanwhile: a dictionary key.
const COOKIE_ENDED: &str = "cookies.ended";

/// The panel re-reads the cookies this often, and the open storage section while it is on
/// screen.
pub const REFRESH_MS: u64 = 3000;
/// Characters of a cookie value shown in the table.
pub const COOKIE_VALUE_LIMIT: usize = 80;
/// Characters of a storage value shown in the table.
pub const STORAGE_VALUE_LIMIT: usize = 120;

// ── What crosses to the host ────────────────────────────────────────────────

/// A cookie as `storage.cookies()` lists it (a CDP `Network.Cookie`; fields the panel
/// does not show are ignored).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct CookieRow {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
    /// Seconds since the epoch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secure: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_only: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub same_site: Option<String>,
}

/// What `storage.cookies()` resolves to.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct CookieList {
    pub cookies: Vec<CookieRow>,
    /// The active page's `location.origin`; `None` without an active tab.
    pub origin: Option<String>,
    /// The app's number of the active tab.
    pub tab: Option<u32>,
}

/// The page whose data the panel shows. A storage call names it, so that it never reaches
/// the page that took its place.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PageRef {
    pub origin: Option<String>,
    pub tab: Option<u32>,
}

/// The argument of `storage.cookieSet`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct CookieSetParams {
    pub name: String,
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secure: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_only: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub same_site: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<f64>,
}

/// The argument of `storage.cookieDelete`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct CookieDeleteParams {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct BrowserProfileInfo {
    pub id: String,
    pub name: String,
}

/// A browser cookies can be imported from. `id` is the preload's `BrowserId` (chrome,
/// edge, brave, arc, chromium, vivaldi, firefox, safari); the panel only passes it back.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct BrowserInfo {
    pub id: String,
    pub name: String,
    pub profiles: Vec<BrowserProfileInfo>,
}

/// The argument of `storage.browserImport`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct BrowserImportOptions {
    pub browser: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hosts: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shared: Option<bool>,
}

/// What `storage.browserImport` resolves to.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct BrowserImportResult {
    pub ok: bool,
    pub imported: u64,
    pub skipped: u64,
    pub undecryptable: u64,
    pub total: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Which of the page's two storages a call is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageArea {
    Local,
    Session,
}

impl StorageArea {
    /// The storage's JavaScript name.
    pub fn name(self) -> &'static str {
        match self {
            StorageArea::Local => "localStorage",
            StorageArea::Session => "sessionStorage",
        }
    }
}

/// A call to the host: the promise of the Electron app. `Err` is the rejected promise.
pub type Call<T> = Task<Result<T, String>>;

/// What the component asked `window.rev` for, one method per call. The four pairs
/// `storage.local*` / `storage.session*` are one method each, told apart by the
/// [`StorageArea`]. Each fails with [`PAGE_CHANGED`] when the page is another one by now.
pub trait StorageHost {
    /// `storage.cookies()`: the cookies of the active page's origin.
    fn cookies(&self, cx: &mut App) -> Call<CookieList>;
    /// `storage.cookieSet(params)`; resolves to its `success`.
    fn cookie_set(&self, params: CookieSetParams, cx: &mut App) -> Call<bool>;
    /// `storage.cookieDelete(params)`.
    fn cookie_delete(&self, params: CookieDeleteParams, cx: &mut App) -> Call<bool>;
    /// `storage.localGet()` / `sessionGet()`: the entries, in any order (the panel
    /// orders them as a JavaScript object would, see [`record_entries`]).
    fn storage_get(
        &self,
        page: PageRef,
        area: StorageArea,
        cx: &mut App,
    ) -> Call<Vec<(String, String)>>;
    /// `storage.localSet(key, value)` / `sessionSet`.
    fn storage_set(
        &self,
        page: PageRef,
        area: StorageArea,
        key: String,
        value: String,
        cx: &mut App,
    ) -> Call<bool>;
    /// `storage.localDelete(key)` / `sessionDelete`.
    fn storage_delete(
        &self,
        page: PageRef,
        area: StorageArea,
        key: String,
        cx: &mut App,
    ) -> Call<bool>;
    /// `storage.localClear()` / `sessionClear`.
    fn storage_clear(&self, page: PageRef, area: StorageArea, cx: &mut App) -> Call<bool>;
    /// `storage.browsers()`: installed browsers with importable profiles.
    fn browsers(&self, cx: &mut App) -> Call<Vec<BrowserInfo>>;
    /// `storage.browserImport(options)`.
    fn browser_import(
        &self,
        options: BrowserImportOptions,
        cx: &mut App,
    ) -> Call<BrowserImportResult>;
}

// ── Labels and parameters ───────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Section {
    #[default]
    Cookies,
    Local,
    Session,
}

impl Section {
    /// The storage a non-cookie section shows.
    pub fn area(self) -> Option<StorageArea> {
        match self {
            Section::Cookies => None,
            Section::Local => Some(StorageArea::Local),
            Section::Session => Some(StorageArea::Session),
        }
    }

    fn tab_key(self) -> &'static str {
        match self {
            Section::Cookies => "cookies.tab.cookies",
            Section::Local => "cookies.tab.local",
            Section::Session => "cookies.tab.session",
        }
    }

    fn tab_id(self) -> &'static str {
        match self {
            Section::Cookies => "storage-tab-cookies",
            Section::Local => "storage-tab-local",
            Section::Session => "storage-tab-session",
        }
    }
}

/// `s.length > n ? s.slice(0, n) + '…' : s`, counting UTF-16 units as JavaScript does.
/// A character the cut would split in half is left out whole.
pub fn truncate(text: &str, limit: usize) -> String {
    if text.encode_utf16().count() <= limit {
        return text.to_string();
    }
    let mut units = 0;
    let mut cut: String = text
        .chars()
        .take_while(|c| {
            units += c.len_utf16();
            units <= limit
        })
        .collect();
    cut.push('…');
    cut
}

/// `white-space: normal` lays line breaks and tabs out as spaces. GPUI would start a
/// new line, and its single-line shaper rejects a line break outright.
fn flat(text: &str) -> String {
    text.replace(['\n', '\r', '\t'], " ")
}

/// What an `<input>` keeps of a value: line breaks are stripped.
fn input_value(text: &str) -> String {
    text.replace(['\n', '\r'], "")
}

/// Days since 1970-01-01 to (year, month, day) in the proleptic Gregorian calendar.
/// By hand because a JavaScript date reaches year ±275760, past what chrono holds.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    (year_of_era + era * 400 + i64::from(month <= 2), month, day)
}

/// The expires column: `session` for a cookie without an expiry, else the UTC minute,
/// `new Date(expires * 1000).toISOString().slice(0, 16).replace('T', ' ')`.
///
/// "Without an expiry" is JavaScript truthiness: missing, 0 or NaN. CDP reports a
/// session cookie as -1, which is truthy, so such a cookie reads `1969-12-31 23:59`
/// here exactly as in the Electron app.
pub fn expires_label(expires: Option<f64>, lang: Lang) -> String {
    let Some(seconds) = expires.filter(|seconds| *seconds != 0.0 && !seconds.is_nan()) else {
        return lang.t("cookies.expiresSession").to_string();
    };
    let ms = seconds * 1000.0;
    // Outside what a Date holds, toISOString throws and takes the component down; a
    // label is kinder.
    if !ms.is_finite() || ms.abs() > 8.64e15 {
        return INVALID_DATE.to_string();
    }
    let ms = ms.trunc() as i64;
    let (days, ms_of_day) = (ms.div_euclid(86_400_000), ms.rem_euclid(86_400_000));
    let (year, month, day) = civil_from_days(days);
    let (hour, minute) = (ms_of_day / 3_600_000, ms_of_day / 60_000 % 60);
    let iso = if (0..=9999).contains(&year) {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}")
    } else {
        // toISOString writes such years with a sign and six digits; sixteen characters
        // then end at the hour.
        let sign = if year < 0 { '-' } else { '+' };
        format!(
            "{sign}{:06}-{month:02}-{day:02}T{hour:02}:{minute:02}",
            year.abs()
        )
    };
    iso.get(..16).unwrap_or(&iso).replacen('T', " ", 1)
}

/// The tags of the flags column, in the component's order. Each shows when its field
/// is truthy.
pub fn cookie_flags(cookie: &CookieRow) -> Vec<String> {
    let mut flags = Vec::new();
    if cookie.secure == Some(true) {
        flags.push("Secure".to_string());
    }
    if cookie.http_only == Some(true) {
        flags.push("HttpOnly".to_string());
    }
    if let Some(same_site) = cookie.same_site.as_ref().filter(|s| !s.is_empty()) {
        flags.push(same_site.clone());
    }
    flags
}

/// `value || undefined`.
fn non_empty(text: &str) -> Option<String> {
    (!text.is_empty()).then(|| text.to_string())
}

/// Whether two rows are of one cookie: its name, its domain and its path tell it.
fn is_same(a: &CookieRow, b: &CookieRow) -> bool {
    (&a.name, &a.domain, &a.path) == (&b.name, &b.domain, &b.path)
}

/// What the ✕ of a cookie row sends.
pub fn delete_params(cookie: &CookieRow, origin: Option<&str>) -> CookieDeleteParams {
    CookieDeleteParams {
        name: cookie.name.clone(),
        url: origin.map(str::to_string),
        domain: non_empty(&cookie.domain),
        path: non_empty(&cookie.path),
    }
}

/// What the editor's Save sends: all of the cookie, also what the editor has no field for.
pub fn set_params(cookie: &CookieRow, origin: Option<&str>) -> CookieSetParams {
    CookieSetParams {
        name: cookie.name.clone(),
        value: cookie.value.clone(),
        url: origin.map(str::to_string),
        domain: non_empty(&cookie.domain),
        path: non_empty(&cookie.path),
        secure: cookie.secure.filter(|on| *on),
        http_only: cookie.http_only.filter(|on| *on),
        same_site: cookie.same_site.clone(),
        // The protocol's -1 is a session cookie, and no date.
        expires: cookie.expires.filter(|seconds| *seconds > 0.0),
    }
}

/// The cookie "+ cookie" starts from: the origin's host as its domain. `None` when the
/// origin is not a URL (`about:blank` reports the string "null"): `new URL` throws
/// there and the button does nothing.
pub fn new_cookie(origin: Option<&str>) -> Option<CookieRow> {
    let domain = match origin.filter(|origin| !origin.is_empty()) {
        Some(origin) => Url::parse(origin)
            .ok()?
            .host_str()
            .unwrap_or_default()
            .to_string(),
        None => String::new(),
    };
    Some(CookieRow {
        domain,
        path: "/".to_string(),
        ..CookieRow::default()
    })
}

pub fn empty_cookies_message(origin: Option<&str>, lang: Lang) -> String {
    match origin {
        Some(origin) => lang.t("cookies.empty").replace("{origin}", origin),
        None => lang.t("cookies.emptyHere").to_string(),
    }
}

pub fn editor_title(is_new: bool, name: &str, lang: Lang) -> String {
    if is_new {
        lang.t("cookies.newTitle").to_string()
    } else {
        lang.t("cookies.editTitle").replace("{name}", name)
    }
}

pub fn add_entry_label(area: StorageArea, lang: Lang) -> String {
    lang.t("cookies.addEntry").replace("{area}", area.name())
}

pub fn clear_confirm(area: StorageArea, lang: Lang) -> String {
    lang.t("cookies.clearConfirm")
        .replace("{area}", area.name())
}

/// A key JavaScript treats as an array index: canonical digits below 2^32 - 1.
fn array_index(key: &str) -> Option<u32> {
    let canonical = key == "0" || (!key.starts_with('0') && !key.is_empty());
    if !canonical || !key.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    key.parse::<u32>().ok().filter(|index| *index != u32::MAX)
}

/// The entries in the order `Object.entries` gives for the object the Electron app
/// received: integer-like keys first, ascending, then the others as they came. A key
/// listed twice keeps its first place and its last value, as an object would.
pub fn record_entries(entries: Vec<(String, String)>) -> Vec<(String, String)> {
    let mut places: HashMap<String, usize> = HashMap::new();
    let mut unique: Vec<(String, String)> = Vec::with_capacity(entries.len());
    for (key, value) in entries {
        match places.get(&key).and_then(|place| unique.get_mut(*place)) {
            Some(entry) => entry.1 = value,
            None => {
                places.insert(key.clone(), unique.len());
                unique.push((key, value));
            }
        }
    }
    // Stable, so the non-index keys keep the order they came in.
    unique.sort_by_key(|(key, _)| match array_index(key) {
        Some(index) => (0, index),
        None => (1, 0),
    });
    unique
}

/// `profiles.find(p => p.id === 'Default')?.id ?? profiles[0]?.id ?? ''`
pub fn default_profile_id(profiles: &[BrowserProfileInfo]) -> String {
    profiles
        .iter()
        .find(|profile| profile.id == "Default")
        .or(profiles.first())
        .map(|profile| profile.id.clone())
        .unwrap_or_default()
}

/// `String.prototype.trim`: its whitespace set is not Rust's (U+FEFF counts, U+0085 does not).
fn js_trim(text: &str) -> &str {
    text.trim_matches(|c: char| {
        matches!(
            c,
            '\u{9}'..='\u{d}'
                | ' '
                | '\u{a0}'
                | '\u{1680}'
                | '\u{2000}'..='\u{200a}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202f}'
                | '\u{205f}'
                | '\u{3000}'
                | '\u{feff}'
        )
    })
}

/// The domains field: comma-separated, trimmed, blanks dropped. Empty means all hosts.
pub fn parse_hosts(text: &str) -> Vec<String> {
    text.split(',')
        .map(js_trim)
        .filter(|host| !host.is_empty())
        .map(str::to_string)
        .collect()
}

/// The line under the import bar. `Err` is the rejected call.
pub fn import_result_text(outcome: Result<BrowserImportResult, String>, lang: Lang) -> String {
    let result = match outcome {
        Ok(result) => result,
        Err(message) => return format!("⚠ {}", import_error(Some(&message), lang)),
    };
    if !result.ok {
        return format!("⚠ {}", import_error(result.error.as_deref(), lang));
    }
    let mut text = lang
        .t("cookies.imported")
        .replace("{n}", &result.imported.to_string())
        .replace("{total}", &result.total.to_string());
    for (key, count) in [
        ("cookies.importedAppBound", result.undecryptable),
        ("cookies.importedSkipped", result.skipped),
    ] {
        if count > 0 {
            text.push_str(&lang.t(key).replace("{n}", &count.to_string()));
        }
    }
    text
}

/// Whether the import line is drawn as an error.
pub fn import_failed(result: &str) -> bool {
    result.starts_with('⚠')
}

/// What a `<select>` shows: the label of the option with this value, or of the first
/// option when none has it.
pub fn select_label(options: &[(String, String)], value: &str) -> String {
    options
        .iter()
        .find(|(option, _)| option == value)
        .or(options.first())
        .map(|(_, label)| label.clone())
        .unwrap_or_default()
}

/// The SameSite `<select>`: (value, label).
pub fn same_site_options(lang: Lang) -> Vec<(String, String)> {
    [
        ("", lang.t("cookies.sameSiteNone")),
        ("Strict", "Strict"),
        ("Lax", "Lax"),
        ("None", "None"),
    ]
    .into_iter()
    .map(|(value, label)| (value.to_string(), label.to_string()))
    .collect()
}

// ── View ────────────────────────────────────────────────────────────────────

/// The value being edited in place in a storage row.
struct Editing {
    key: String,
    /// What the field held when it opened.
    before: String,
    input: Entity<TextInput>,
    _submit: Subscription,
    _deactivated: Subscription,
}

/// The two fields of the "add entry" row.
struct Adding {
    /// The page it was opened for. While another one is shown the row is hidden: what was
    /// typed waits through a look at another tab and goes nowhere else.
    page: PageRef,
    key: Entity<TextInput>,
    value: Entity<TextInput>,
}

/// The cookie dialog: the text fields, and the flags the checkboxes and the select hold.
struct CookieEditor {
    is_new: bool,
    /// The cookie as it was when the dialog opened, and the page it is of. Its name is not
    /// editable, and its end date has no field.
    opened: CookieRow,
    origin: Option<String>,
    name_input: Entity<TextInput>,
    value_input: Entity<TextInput>,
    domain_input: Entity<TextInput>,
    path_input: Entity<TextInput>,
    secure: Option<bool>,
    http_only: Option<bool>,
    same_site: Option<String>,
}

/// `BrowserImportBar`: its state lives only while the cookies section is shown.
struct ImportBar {
    browsers: Vec<BrowserInfo>,
    browser_id: String,
    profile: String,
    hosts: Entity<TextInput>,
    busy: bool,
    result: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SelectId {
    Browser,
    Profile,
    SameSite,
}

impl SelectId {
    /// The dictionary key of the select's `title`.
    fn title_key(self) -> Option<&'static str> {
        match self {
            SelectId::Browser => Some("cookies.importBrowserTitle"),
            SelectId::Profile => Some("cookies.importProfileTitle"),
            SelectId::SameSite => None,
        }
    }

    fn element_id(self) -> &'static str {
        match self {
            SelectId::Browser => "import-browser",
            SelectId::Profile => "import-profile",
            SelectId::SameSite => "editor-same-site",
        }
    }
}

pub struct CookiesPanel {
    host: Rc<dyn StorageHost>,
    lang: Lang,
    theme_mode: ThemeMode,
    section: Section,
    cookies: Vec<CookieRow>,
    /// The cookies were read since the panel was last shown. Until then the page in front may
    /// be another one than `page`: nothing of what is held is drawn.
    fresh: bool,
    /// The page the cookies and the entries are of.
    page: PageRef,
    /// The entries of each storage, `None` until it was read for this page.
    local: Option<Vec<(String, String)>>,
    session: Option<Vec<(String, String)>>,
    /// The read of the open section that is under way. A newer one takes its place, so an
    /// old answer never covers a new one.
    section_read: Option<Task<()>>,
    /// Why the last action failed, until one works.
    error: Option<String>,
    editing: Option<Editing>,
    /// The open "add entry" rows, one for a page at most.
    adding: Vec<Adding>,
    editor: Option<CookieEditor>,
    import: Option<ImportBar>,
    /// Counts the import bar's mounts, so an answer for a bar that is gone is dropped.
    import_seq: u64,
    open_select: Option<SelectId>,
    /// Drawn since the timer last ran.
    drawn: bool,
    /// Off screen: nothing is read until the panel is drawn.
    asleep: bool,
}

impl CookiesPanel {
    pub fn new(
        host: Rc<dyn StorageHost>,
        lang: Lang,
        theme_mode: ThemeMode,
        cx: &mut Context<Self>,
    ) -> Self {
        let mut panel = Self {
            host,
            lang,
            theme_mode,
            section: Section::Cookies,
            cookies: Vec::new(),
            fresh: false,
            page: PageRef::default(),
            local: None,
            session: None,
            section_read: None,
            error: None,
            editing: None,
            adding: Vec::new(),
            editor: None,
            import: None,
            import_seq: 0,
            open_select: None,
            drawn: false,
            asleep: true,
        };
        panel.mount_import(cx);
        // One timer for the whole panel, for as long as the panel exists. The app keeps it
        // while it is closed too: see `tick`.
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(REFRESH_MS))
                    .await;
                if this.update(cx, |this, cx| this.tick(cx)).is_err() {
                    break;
                }
            }
        })
        .detach();
        panel
    }

    pub fn section(&self) -> Section {
        self.section
    }

    /// Run `then` once the action worked. One that failed is the error line instead, until
    /// an action works.
    fn after(
        &self,
        action: Call<bool>,
        cx: &mut Context<Self>,
        then: impl FnOnce(&mut Self, &mut Context<Self>) + 'static,
    ) {
        cx.spawn(async move |this, cx| {
            let outcome = action.await;
            let _ = this.update(cx, |this, cx| {
                this.error = outcome.err();
                if this.error.is_none() {
                    then(this, cx);
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Re-read the cookies and the storage section that is open, each on its own: a page
    /// whose storage throws keeps its cookies.
    pub fn refresh(&mut self, cx: &mut Context<Self>) {
        self.read_cookies(cx);
        self.read_section(cx);
    }

    /// The timer's re-read. It may run a script in the page, so it waits while nobody sees
    /// the panel. A storage waits also while the page still owes the last answer.
    fn tick(&mut self, cx: &mut Context<Self>) {
        self.asleep = !std::mem::take(&mut self.drawn);
        if self.asleep {
            return;
        }
        self.read_cookies(cx);
        if self.section_read.is_none() {
            self.read_section(cx);
        }
    }

    fn read_cookies(&mut self, cx: &mut Context<Self>) {
        let call = self.host.cookies(cx);
        cx.spawn(async move |this, cx| {
            let list = call.await;
            let _ = this.update(cx, |this, cx| {
                // Drawn again in any case: that is what keeps the timer reading.
                cx.notify();
                let Ok(list) = list else {
                    return;
                };
                let page = PageRef {
                    origin: list.origin,
                    tab: list.tab,
                };
                let moved = this.page != page;
                let waited = !std::mem::replace(&mut this.fresh, true);
                this.cookies = list.cookies;
                this.page = page;
                if moved {
                    // All of these are of the page before.
                    this.editing = None;
                    this.local = None;
                    this.session = None;
                }
                if moved || waited {
                    // And so is a read under way.
                    this.section_read = None;
                    if !this.asleep {
                        this.read_section(cx);
                    }
                }
            });
        })
        .detach();
    }

    /// Re-read the storage of the open section. A page that does not answer keeps the
    /// entries it had.
    fn read_section(&mut self, cx: &mut Context<Self>) {
        // Which page to read comes with the cookies.
        let Some(area) = self.section.area().filter(|_| self.fresh) else {
            return;
        };
        let call = self.host.storage_get(self.page.clone(), area, cx);
        self.section_read = Some(cx.spawn(async move |this, cx| {
            let read = call.await;
            let _ = this.update(cx, |this, cx| {
                this.section_read = None;
                let Ok(entries) = read else {
                    return;
                };
                // A row that is gone takes its open field along.
                let listed = |key: &str| entries.iter().any(|(entry, _)| entry == key);
                if this.editing.as_ref().is_some_and(|e| !listed(&e.key)) {
                    this.editing = None;
                }
                *this.slot(area) = Some(record_entries(entries));
                cx.notify();
            });
        }));
    }

    pub fn set_section(&mut self, section: Section, cx: &mut Context<Self>) {
        if self.section == section {
            return;
        }
        self.section = section;
        self.open_select = None;
        // The import bar is part of the cookies section only: it starts over each time.
        if section == Section::Cookies {
            self.mount_import(cx);
        } else {
            self.import = None;
        }
        self.read_section(cx);
        cx.notify();
    }

    fn slot(&mut self, area: StorageArea) -> &mut Option<Vec<(String, String)>> {
        match area {
            StorageArea::Local => &mut self.local,
            StorageArea::Session => &mut self.session,
        }
    }

    fn entries(&self, area: StorageArea) -> &[(String, String)] {
        let entries = match area {
            StorageArea::Local => &self.local,
            StorageArea::Session => &self.session,
        };
        entries.as_deref().unwrap_or_default()
    }

    // ── Browser import ──────────────────────────────────────────────────────

    fn mount_import(&mut self, cx: &mut Context<Self>) {
        self.import_seq += 1;
        let seq = self.import_seq;
        let placeholder = self.lang.t("cookies.domainsPlaceholder");
        self.import = Some(ImportBar {
            browsers: Vec::new(),
            browser_id: String::new(),
            profile: String::new(),
            hosts: cx.new(|cx| TextInput::new(placeholder, cx)),
            busy: false,
            result: None,
        });
        let call = self.host.browsers(cx);
        cx.spawn(async move |this, cx| {
            let Ok(browsers) = call.await else {
                return;
            };
            let _ = this.update(cx, |this, cx| {
                let Some(bar) = this.import.as_mut().filter(|_| this.import_seq == seq) else {
                    return;
                };
                if let Some(first) = browsers.first() {
                    bar.browser_id = first.id.clone();
                    bar.profile = default_profile_id(&first.profiles);
                }
                bar.browsers = browsers;
                cx.notify();
            });
        })
        .detach();
    }

    /// The Import button.
    pub fn run_import(&mut self, cx: &mut Context<Self>) {
        let seq = self.import_seq;
        let Some(bar) = self.import.as_mut() else {
            return;
        };
        if bar.browser_id.is_empty() || bar.busy {
            return;
        }
        bar.busy = true;
        bar.result = None;
        let options = BrowserImportOptions {
            browser: bar.browser_id.clone(),
            profile: Some(bar.profile.clone()),
            hosts: Some(parse_hosts(bar.hosts.read(cx).text())),
            shared: None,
        };
        let call = self.host.browser_import(options, cx);
        cx.notify();
        cx.spawn(async move |this, cx| {
            let outcome = call.await;
            let _ = this.update(cx, |this, cx| {
                let Some(bar) = this.import.as_mut().filter(|_| this.import_seq == seq) else {
                    return;
                };
                bar.result = Some(import_result_text(outcome, this.lang));
                bar.busy = false;
                cx.notify();
            });
        })
        .detach();
    }

    /// Open one of the selects without a click: `browser`, `profile` or `samesite`.
    /// For the preview, which has no pointer.
    #[doc(hidden)]
    pub fn show_select(&mut self, which: &str, cx: &mut Context<Self>) {
        self.open_select = match which {
            "browser" => Some(SelectId::Browser),
            "profile" => Some(SelectId::Profile),
            "samesite" => Some(SelectId::SameSite),
            _ => None,
        };
        cx.notify();
    }

    fn pick(&mut self, select: SelectId, value: &str, cx: &mut Context<Self>) {
        self.open_select = None;
        match select {
            SelectId::Browser => {
                if let Some(bar) = self.import.as_mut() {
                    let profiles = bar
                        .browsers
                        .iter()
                        .find(|browser| browser.id == value)
                        .map(|browser| browser.profiles.as_slice())
                        .unwrap_or_default();
                    bar.profile = default_profile_id(profiles);
                    bar.browser_id = value.to_string();
                }
            }
            SelectId::Profile => {
                if let Some(bar) = self.import.as_mut() {
                    bar.profile = value.to_string();
                }
            }
            SelectId::SameSite => {
                if let Some(editor) = self.editor.as_mut() {
                    editor.same_site = non_empty(value);
                }
            }
        }
        cx.notify();
    }

    // ── Cookies ─────────────────────────────────────────────────────────────

    fn delete_cookie(&mut self, cookie: &CookieRow, cx: &mut Context<Self>) {
        let params = delete_params(cookie, self.page.origin.as_deref());
        let call = self.host.cookie_delete(params, cx);
        self.after(call, cx, Self::refresh);
    }

    /// The ✎ of a cookie row.
    pub fn edit_cookie(&mut self, index: usize, cx: &mut Context<Self>) {
        if let Some(cookie) = self.cookies.get(index).cloned() {
            self.open_editor(cookie, false, cx);
        }
    }

    /// The "+ cookie" button.
    pub fn add_cookie(&mut self, cx: &mut Context<Self>) {
        if let Some(cookie) = new_cookie(self.page.origin.as_deref()) {
            self.open_editor(cookie, true, cx);
        }
    }

    fn open_editor(&mut self, cookie: CookieRow, is_new: bool, cx: &mut Context<Self>) {
        let field = |text: &str, cx: &mut Context<Self>| {
            let text = input_value(text);
            cx.new(|cx| {
                let mut input = TextInput::new("", cx);
                input.set_text(text, cx);
                input
            })
        };
        self.editor = Some(CookieEditor {
            is_new,
            name_input: field(&cookie.name, cx),
            value_input: field(&cookie.value, cx),
            domain_input: field(&cookie.domain, cx),
            path_input: field(&cookie.path, cx),
            secure: cookie.secure,
            http_only: cookie.http_only,
            same_site: cookie.same_site.clone(),
            origin: self.page.origin.clone(),
            opened: cookie,
        });
        // The dialog shows the error of its own save, not an older one.
        self.error = None;
        self.open_select = None;
        cx.notify();
    }

    fn close_editor(&mut self, cx: &mut Context<Self>) {
        self.editor = None;
        self.error = None;
        self.open_select = None;
        cx.notify();
    }

    fn save_editor(&mut self, cx: &mut Context<Self>) {
        let Some(editor) = self.editor.as_ref() else {
            return;
        };
        // The page may have given it another end date since.
        let opened = &editor.opened;
        let held = self.cookies.iter().find(|held| is_same(held, opened));
        let expires = held.unwrap_or(opened).expires;
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        let now = now.map_or(0.0, |now| now.as_secs_f64());
        if expires.is_some_and(|end| end > 0.0 && end < now) {
            self.error = Some(COOKIE_ENDED.to_owned());
            cx.notify();
            return;
        }
        let read = |input: &Entity<TextInput>| input.read(cx).text().to_string();
        let cookie = CookieRow {
            name: if editor.is_new {
                read(&editor.name_input)
            } else {
                opened.name.clone()
            },
            value: read(&editor.value_input),
            domain: read(&editor.domain_input),
            path: read(&editor.path_input),
            expires,
            secure: editor.secure,
            http_only: editor.http_only,
            same_site: editor.same_site.clone(),
        };
        let params = set_params(&cookie, editor.origin.as_deref());
        let call = self.host.cookie_set(params, cx);
        self.after(call, cx, |this, cx| {
            this.close_editor(cx);
            this.refresh(cx);
        });
    }

    // ── Storage entries ─────────────────────────────────────────────────────

    /// The ✎ of a storage row, or a double click on its value.
    pub fn start_editing(&mut self, key: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(area) = self.section.area() else {
            return;
        };
        let Some((_, value)) = self.entries(area).iter().find(|(entry, _)| entry == key) else {
            return;
        };
        let value = input_value(value);
        let before = value.clone();
        let input = cx.new(|cx| {
            let mut input = TextInput::new("", cx);
            input.set_text(value, cx);
            input
        });
        // autoFocus
        window.focus(&input.focus_handle(cx), cx);
        let submit = cx.subscribe(&input, |this, _, _: &Submitted, cx| this.commit_editing(cx));
        // A field also blurs when its window stops being the active one.
        let deactivated = cx.observe_window_activation(window, |this, window, cx| {
            if !window.is_window_active() {
                this.commit_editing(cx);
            }
        });
        self.editing = Some(Editing {
            key: key.to_string(),
            before,
            input,
            _submit: submit,
            _deactivated: deactivated,
        });
        cx.notify();
    }

    /// The field's `onBlur`: write the value and re-read. An unchanged one is left alone:
    /// the page may hold a newer token by now, or line breaks the field cannot show.
    fn commit_editing(&mut self, cx: &mut Context<Self>) {
        let Some(editing) = self.editing.take() else {
            return;
        };
        cx.notify();
        let Some(area) = self.section.area() else {
            return;
        };
        let value = editing.input.read(cx).text().to_string();
        if value == editing.before {
            return;
        }
        let page = self.page.clone();
        let call = self.host.storage_set(page, area, editing.key, value, cx);
        self.after(call, cx, Self::refresh);
    }

    fn delete_entry(&mut self, key: String, cx: &mut Context<Self>) {
        let Some(area) = self.section.area() else {
            return;
        };
        let page = self.page.clone();
        let call = self.host.storage_delete(page, area, key, cx);
        self.after(call, cx, Self::refresh);
    }

    /// The "+ localStorage entry" button.
    pub fn start_adding(&mut self, cx: &mut Context<Self>) {
        self.close_row();
        self.adding.push(Adding {
            page: self.page.clone(),
            key: cx.new(|cx| TextInput::new(self.lang.t("cookies.key"), cx)),
            value: cx.new(|cx| TextInput::new(self.lang.t("cookies.value"), cx)),
        });
        cx.notify();
    }

    /// The "add entry" row of the page the panel shows.
    fn open_row(&self) -> Option<&Adding> {
        self.adding.iter().find(|adding| adding.page == self.page)
    }

    fn close_row(&mut self) {
        let page = &self.page;
        self.adding.retain(|adding| adding.page != *page);
    }

    fn add_entry(&mut self, cx: &mut Context<Self>) {
        let (Some(adding), Some(area)) = (self.open_row(), self.section.area()) else {
            return;
        };
        let key = adding.key.read(cx).text().to_string();
        if key.is_empty() {
            return;
        }
        let value = adding.value.read(cx).text().to_string();
        let page = self.page.clone();
        let call = self.host.storage_set(page.clone(), area, key, value, cx);
        self.after(call, cx, move |this, cx| {
            this.adding.retain(|adding| adding.page != page);
            this.refresh(cx);
        });
    }

    /// The "clear all" button: ask first, as the component does with `confirm()`.
    fn request_clear(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(area) = self.section.area() else {
            return;
        };
        // The page the question is about, whatever is shown when it is answered.
        let page = self.page.clone();
        let answer = window.prompt(
            PromptLevel::Warning,
            &clear_confirm(area, self.lang),
            None,
            // Spelled out: GPUI's own conversion from "OK" labels the button "Ok".
            &[
                PromptButton::ok(self.lang.t("common.ok")),
                PromptButton::cancel(self.lang.t("common.cancel")),
            ],
            cx,
        );
        cx.spawn(async move |this, cx| {
            if answer.await != Ok(0) {
                return;
            }
            let _ = this.update(cx, |this, cx| {
                let call = this.host.storage_clear(page, area, cx);
                this.after(call, cx, Self::refresh);
            });
        })
        .detach();
    }
}

// ── Layout ──────────────────────────────────────────────────────────────────

/// How a table column takes its width. The component's `<table>` sizes its columns by
/// their content; GPUI has no table layout, so the widths are fixed shares.
#[derive(Clone, Copy)]
enum Col {
    /// A share of the table's width.
    Share(f32),
    /// What the other columns leave.
    Fill,
    Fixed(f32),
}

/// name, value, domain, path, flags (room for the three tags on one line), expires
/// (sixteen characters), the two buttons.
const COOKIE_COLS: [Col; 7] = [
    Col::Share(0.13),
    Col::Fill,
    Col::Share(0.13),
    Col::Share(0.06),
    Col::Fixed(170.0),
    Col::Fixed(122.0),
    Col::Fixed(58.0),
];
/// key, value, the two buttons.
const STORAGE_COLS: [Col; 3] = [Col::Share(0.28), Col::Fill, Col::Fixed(58.0)];

/// A `<td>`: 4px 7px padding, content at the top.
fn cell(col: Col) -> Div {
    let cell = div().min_w_0().px(px(7.0)).py(px(4.0));
    match col {
        Col::Share(share) => cell.flex_none().w(relative(share)),
        Col::Fill => cell.flex_1(),
        Col::Fixed(width) => cell.flex_none().w(px(width)),
    }
}

/// The `<thead>`: it stays above the scrolling rows, as `position: sticky` keeps it.
fn table_head(cols: &[Col], titles: &[&'static str], t: &Tokens) -> Div {
    div()
        .flex()
        .flex_none()
        .bg(t.theme.bg_bar)
        .border_b_1()
        .border_color(t.theme.border)
        .children(cols.iter().zip(titles).map(|(col, title)| {
            cell(*col)
                .py(px(5.0))
                .font_weight(FontWeight::MEDIUM)
                .opacity(0.75)
                .child(*title)
        }))
}

/// `valStyle`: the value as a `<code>` chip that wraps anywhere.
fn value_chip(text: String, t: &Tokens) -> Div {
    div()
        .max_w_full()
        .px(px(4.0))
        .py(px(1.0))
        .rounded(px(2.0))
        .bg(t.theme.bg)
        .child(text)
}

/// The box of a text field: `addInput` (6px padding) and `editorInput` (8px). The
/// field's own line is 20px; the box is the component's 23px.
fn field_box(id: &'static str, pad: f32, t: &Tokens) -> Stateful<Div> {
    clickable(id)
        .h(px(23.0))
        .px(px(pad))
        .flex()
        .items_center()
        .overflow_hidden()
        .bg(t.theme.bg)
        .text_color(t.theme.text)
        .border_1()
        .border_color(t.theme.border_2)
        .rounded(px(3.0))
        .text_size(px(11.0))
        .font_family(MONO)
}

/// A text field in its box. The padding is part of an `<input>`: a press there focuses
/// the field too.
fn input_box(id: &'static str, pad: f32, input: &Entity<TextInput>, t: &Tokens) -> Stateful<Div> {
    let focus = input.clone();
    field_box(id, pad, t)
        .on_mouse_down(MouseButton::Left, move |_, window, cx| {
            window.focus(&focus.focus_handle(cx), cx)
        })
        .child(input.clone())
}

/// The bar above the cookie table.
fn bar(t: &Tokens) -> Div {
    div()
        .flex()
        .flex_none()
        .items_center()
        .gap(px(8.0))
        .px(px(10.0))
        .py(px(6.0))
        .mb(px(8.0))
        .border_1()
        .border_color(t.theme.border)
        .rounded(px(4.0))
        .bg(t.theme.bg_bar)
        .text_size(px(11.0))
        .line_height(px(13.0))
}

impl CookiesPanel {
    fn header(&self, t: &Tokens, cx: &mut Context<Self>) -> Div {
        let theme = t.theme;
        let lang = self.lang;
        let current = self.section;
        let tab = |section: Section, count: Option<usize>| {
            let pressed = current == section;
            // `.seg > button`
            clickable(section.tab_id())
                .flex()
                .gap(px(3.0))
                .px(px(6.0))
                .pt(px(3.0))
                .pb(px(1.0))
                .border_b_2()
                .border_color(if pressed {
                    theme.accent
                } else {
                    rgba(0x00000000)
                })
                .line_height(px(16.0))
                .text_color(if pressed { theme.text } else { theme.text_dim })
                .cursor_pointer()
                .hover(move |style| style.text_color(theme.text))
                .on_click(
                    cx.listener(move |this, _: &ClickEvent, _, cx| this.set_section(section, cx)),
                )
                .child(lang.t(section.tab_key()))
                .children(count.map(|count| div().opacity(0.6).child(count.to_string())))
        };
        let count = |entries: &Option<Vec<_>>| {
            let entries = entries.as_ref().filter(|_| self.fresh);
            entries.map(Vec::len)
        };
        let tabs = div()
            .flex()
            .flex_none()
            .gap(px(2.0))
            .child(tab(
                Section::Cookies,
                self.fresh.then_some(self.cookies.len()),
            ))
            .child(tab(Section::Local, count(&self.local)))
            .child(tab(Section::Session, count(&self.session)));
        let origin = self.page.origin.as_ref().filter(|_| self.fresh);
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap(px(6.0))
            .mb(px(10.0))
            .child(tabs)
            .child(div().flex_1())
            .children(origin.map(|origin| {
                div()
                    .debug_selector(|| "storage-origin".into())
                    .min_w_0()
                    .mr(px(6.0))
                    .opacity(0.55)
                    .truncate()
                    .child(flat(origin))
            }))
            .child(
                button("storage-refresh", "↻", Role::Ghost, true, false, t)
                    .tooltip(tooltip(lang.t("cookies.refresh"), t))
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.refresh(cx))),
            )
    }

    /// Why the last action failed.
    fn error_line(&self, t: &Tokens) -> Option<Div> {
        let error = match self.error.as_deref()? {
            PAGE_CHANGED => self.lang.t(PAGE_CHANGED),
            COOKIE_ENDED => self.lang.t(COOKIE_ENDED),
            error => error,
        };
        Some(
            div()
                .debug_selector(|| "storage-error".into())
                .flex_none()
                .mb(px(8.0))
                .text_color(t.theme.status_error)
                .child(flat(&format!("⚠ {error}"))),
        )
    }

    /// A `<select>`: the box with the current label, and its options while it is open.
    ///
    /// The options of the two import selects float over what is below (`deferred`).
    /// The dialog is itself drawn deferred and GPUI cannot nest that, so the SameSite
    /// options open upward instead, over the fields drawn before them.
    fn select(
        &self,
        select: SelectId,
        value: &str,
        options: &[(String, String)],
        disabled: bool,
        t: &Tokens,
        cx: &mut Context<Self>,
    ) -> Div {
        let theme = t.theme;
        let open = self.open_select == Some(select) && !disabled;
        let trigger = clickable(select.element_id())
            .flex()
            .items_center()
            .gap(px(4.0))
            .px(px(4.0))
            .py(px(2.0))
            .rounded(px(3.0))
            .border_1()
            .border_color(theme.border_2)
            .bg(theme.bg)
            .text_color(theme.text)
            .whitespace_nowrap()
            .child(flat(&select_label(options, value)))
            .child(
                div()
                    .font_family(MONO)
                    .text_size(px(9.0))
                    .opacity(0.7)
                    .child("▾"),
            )
            .when_some(select.title_key(), |trigger, title| {
                trigger.tooltip(tooltip(self.lang.t(title), t))
            })
            .when(!disabled, |trigger| {
                trigger.on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.open_select = (this.open_select != Some(select)).then_some(select);
                    cx.notify();
                }))
            });
        let wrap = div().relative().flex_none().child(trigger);
        if !open {
            return wrap;
        }

        let hover = theme.chrome_hover;
        let rows = options.iter().enumerate().map(|(index, (option, label))| {
            let picked = option.clone();
            clickable((select.element_id(), index))
                .flex()
                .items_center()
                .gap(px(6.0))
                .px(px(8.0))
                .py(px(3.0))
                .cursor_pointer()
                .hover(move |style| style.bg(hover))
                .on_click(
                    cx.listener(move |this, _: &ClickEvent, _, cx| this.pick(select, &picked, cx)),
                )
                .child(
                    div()
                        .w(px(10.0))
                        .flex_none()
                        .when(option == value, |mark| mark.child("✓")),
                )
                .child(flat(label))
        });
        let upward = select == SelectId::SameSite;
        let menu = div()
            .absolute()
            .left_0()
            .map(|menu| {
                if upward {
                    menu.bottom(relative(1.0)).mb(px(2.0))
                } else {
                    menu.top(relative(1.0)).mt(px(2.0))
                }
            })
            .py(px(4.0))
            .rounded(px(4.0))
            .bg(t.surface)
            .border_1()
            .border_color(theme.border_2)
            .shadow(vec![BoxShadow {
                color: Hsla::from(t.shadow),
                offset: point(px(0.0), px(4.0)),
                blur_radius: px(16.0),
                spread_radius: px(0.0),
                inset: false,
            }])
            .text_color(theme.text)
            .whitespace_nowrap()
            .occlude()
            // A click outside closes the options and goes no further.
            .on_mouse_down_out(cx.listener(|this, event: &MouseDownEvent, _, cx| {
                if event.button == MouseButton::Left {
                    this.open_select = None;
                    cx.notify();
                }
                cx.stop_propagation();
            }))
            .children(rows);
        if upward {
            wrap.child(menu)
        } else {
            wrap.child(deferred(menu).with_priority(1))
        }
    }

    /// `BrowserImportBar`. Hidden on platforms / setups where no supported browser is
    /// detected.
    fn import_bar(&self, t: &Tokens, cx: &mut Context<Self>) -> Option<Div> {
        let bar_state = self
            .import
            .as_ref()
            .filter(|bar| !bar.browsers.is_empty())?;
        let lang = self.lang;
        let busy = bar_state.busy;
        let browsers: Vec<(String, String)> = bar_state
            .browsers
            .iter()
            .map(|browser| (browser.id.clone(), browser.name.clone()))
            .collect();
        let profiles: Vec<(String, String)> = bar_state
            .browsers
            .iter()
            .find(|browser| browser.id == bar_state.browser_id)
            .map(|browser| {
                browser
                    .profiles
                    .iter()
                    .map(|profile| (profile.id.clone(), profile.name.clone()))
                    .collect()
            })
            .unwrap_or_default();

        let hosts = if busy {
            // A disabled field: what it holds, not editable.
            let text = bar_state.hosts.read(cx).text().to_string();
            field_box("import-hosts", 6.0, t).child(if text.is_empty() {
                div()
                    .opacity(0.45)
                    .truncate()
                    .child(lang.t("cookies.domainsPlaceholder"))
            } else {
                div().truncate().child(text)
            })
        } else {
            input_box("import-hosts", 6.0, &bar_state.hosts, t)
        }
        .flex_1()
        .min_w(px(160.0))
        .tooltip(tooltip(lang.t("cookies.domainsTitle"), t));
        let run = button(
            "import-run",
            lang.t(if busy {
                "cookies.importing"
            } else {
                "cookies.import"
            }),
            Role::Plain,
            false,
            busy,
            t,
        )
        .tooltip(tooltip(lang.t("cookies.importTitle"), t))
        .when(!busy, |run| {
            run.on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.run_import(cx)))
        });

        Some(
            bar(t)
                .flex_wrap()
                .child(
                    div()
                        .flex_none()
                        .font_weight(FontWeight::BOLD)
                        .text_color(t.theme.text_2)
                        .child(lang.t("cookies.importFrom")),
                )
                .child(self.select(
                    SelectId::Browser,
                    &bar_state.browser_id,
                    &browsers,
                    busy,
                    t,
                    cx,
                ))
                .when(profiles.len() > 1, |bar| {
                    bar.child(self.select(
                        SelectId::Profile,
                        &bar_state.profile,
                        &profiles,
                        busy,
                        t,
                        cx,
                    ))
                })
                .child(hosts)
                .child(run)
                .children(bar_state.result.as_ref().map(|result| {
                    div()
                        .debug_selector(|| "import-result".into())
                        .w_full()
                        .opacity(0.8)
                        .text_color(if import_failed(result) {
                            t.theme.status_error
                        } else {
                            t.status_ok
                        })
                        .child(flat(result))
                })),
        )
    }

    fn cookie_rows(&self, t: &Tokens, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let theme = t.theme;
        if self.cookies.is_empty() {
            return vec![
                div()
                    .px(px(12.0))
                    .py(px(24.0))
                    .border_b_1()
                    .border_color(theme.border)
                    .text_center()
                    .text_color(theme.text_dim)
                    .child(flat(&empty_cookies_message(
                        self.page.origin.as_deref(),
                        self.lang,
                    )))
                    .into_any_element(),
            ];
        }
        self.cookies
            .iter()
            .enumerate()
            .map(|(index, cookie)| {
                let [name, value, domain, path, flags, expires, actions] = COOKIE_COLS;
                // By the cookie: a read between a press and its release may move the rows.
                let row = cookie.clone();
                let id = |action: &str| {
                    let CookieRow {
                        name, domain, path, ..
                    } = cookie;
                    format!("cookie-{action} {name} {domain} {path}")
                };
                let tags = cookie_flags(cookie).into_iter().map(|flag| {
                    // `Tag`
                    div()
                        .px(px(4.0))
                        .rounded(px(3.0))
                        .border_1()
                        .border_color(t.border_3)
                        .bg(theme.surface_2)
                        .text_size(px(10.0))
                        .child(flat(&flag))
                });
                div()
                    .flex()
                    .items_start()
                    .border_b_1()
                    .border_color(theme.border)
                    .child(
                        cell(name)
                            .font_weight(FontWeight::BOLD)
                            .child(flat(&cookie.name)),
                    )
                    .child(cell(value).flex().child(value_chip(
                        flat(&truncate(&cookie.value, COOKIE_VALUE_LIMIT)),
                        t,
                    )))
                    .child(cell(domain).child(flat(&cookie.domain)))
                    .child(cell(path).child(flat(&cookie.path)))
                    .child(cell(flags).flex().flex_wrap().gap(px(3.0)).children(tags))
                    .child(cell(expires).child(expires_label(cookie.expires, self.lang)))
                    .child(
                        cell(actions)
                            .flex()
                            .child(
                                button(id("edit"), "✎", Role::Ghost, true, false, t)
                                    .debug_selector(move || format!("cookie-edit-{index}"))
                                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                        this.edit_cookie(index, cx)
                                    })),
                            )
                            .child(
                                button(id("delete"), "✕", Role::Danger, true, false, t)
                                    .debug_selector(move || format!("cookie-delete-{index}"))
                                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                        this.delete_cookie(&row, cx)
                                    })),
                            ),
                    )
                    .into_any_element()
            })
            .collect()
    }

    fn storage_rows(
        &self,
        area: StorageArea,
        t: &Tokens,
        cx: &mut Context<Self>,
    ) -> Vec<AnyElement> {
        let theme = t.theme;
        self.entries(area)
            .iter()
            .enumerate()
            .map(|(index, (key, value))| {
                let [key_col, value_col, actions] = STORAGE_COLS;
                let editing = self.editing.as_ref().filter(|editing| &editing.key == key);
                let value_cell = match editing {
                    Some(editing) => cell(value_col).child(
                        div()
                            .debug_selector(|| "entry-input".into())
                            .w_full()
                            .p(px(2.0))
                            .overflow_hidden()
                            .bg(theme.bg)
                            .text_color(theme.text)
                            .border_1()
                            .border_color(t.border_3)
                            // The field's blur: GPUI moves no focus on a click
                            // elsewhere, so the click itself ends the edit.
                            .on_mouse_down_out(cx.listener(|this, _: &MouseDownEvent, _, cx| {
                                this.commit_editing(cx)
                            }))
                            .on_key_down(cx.listener(|this, event: &KeyDownEvent, _, cx| {
                                if event.keystroke.key == "escape" {
                                    this.editing = None;
                                    cx.notify();
                                }
                            }))
                            .child(editing.input.clone()),
                    ),
                    None => {
                        let edit_key = key.clone();
                        cell(value_col).flex().child(
                            clickable(("entry-value", index))
                                .max_w_full()
                                .cursor_text()
                                .on_click(cx.listener(
                                    move |this, event: &ClickEvent, window, cx| {
                                        if event.click_count() == 2 {
                                            this.start_editing(&edit_key, window, cx);
                                        }
                                    },
                                ))
                                .child(value_chip(flat(&truncate(value, STORAGE_VALUE_LIMIT)), t)),
                        )
                    }
                };
                let (edit_key, delete_key) = (key.clone(), key.clone());
                div()
                    .flex()
                    .items_start()
                    .border_b_1()
                    .border_color(theme.border)
                    .child(cell(key_col).font_weight(FontWeight::BOLD).child(flat(key)))
                    .child(value_cell)
                    .child(
                        cell(actions)
                            .flex()
                            .child(
                                button(("entry-edit", index), "✎", Role::Ghost, true, false, t)
                                    .on_click(cx.listener(
                                        move |this, _: &ClickEvent, window, cx| {
                                            this.start_editing(&edit_key, window, cx)
                                        },
                                    )),
                            )
                            .child(
                                button(("entry-delete", index), "✕", Role::Danger, true, false, t)
                                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                                        this.delete_entry(delete_key.clone(), cx)
                                    })),
                            ),
                    )
                    .into_any_element()
            })
            .collect()
    }

    fn table(&self, t: &Tokens, cx: &mut Context<Self>) -> Div {
        let lang = self.lang;
        let (head, rows) = match self.section.area() {
            None => (
                table_head(
                    &COOKIE_COLS,
                    &[
                        lang.t("cookies.name"),
                        lang.t("cookies.value"),
                        lang.t("cookies.domain"),
                        lang.t("cookies.path"),
                        lang.t("cookies.flags"),
                        lang.t("cookies.expires"),
                        "",
                    ],
                    t,
                ),
                self.cookie_rows(t, cx),
            ),
            Some(area) => (
                table_head(
                    &STORAGE_COLS,
                    &[lang.t("cookies.key"), lang.t("cookies.value"), ""],
                    t,
                ),
                self.storage_rows(area, t, cx),
            ),
        };
        div()
            .flex_none()
            .flex()
            .flex_col()
            .overflow_hidden()
            .border_1()
            .border_color(t.theme.border)
            .rounded(px(4.0))
            .font_family(MONO)
            .text_size(px(11.0))
            .line_height(px(13.0))
            .child(head)
            .child(div().children(rows))
    }

    /// The row under the table: what can be added to this section.
    fn add_row(&self, t: &Tokens, cx: &mut Context<Self>) -> Div {
        let lang = self.lang;
        let row = div()
            .flex()
            .flex_none()
            .items_center()
            .gap(px(6.0))
            .mt(px(8.0));
        let Some(area) = self.section.area() else {
            return row.child(
                button(
                    "cookie-add",
                    lang.t("cookies.addCookie"),
                    Role::Plain,
                    false,
                    false,
                    t,
                )
                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.add_cookie(cx))),
            );
        };
        match self.open_row() {
            Some(adding) => row
                .child(input_box("entry-add-key", 6.0, &adding.key, t).w(px(160.0)))
                .child(
                    input_box("entry-add-value", 6.0, &adding.value, t)
                        .flex_1()
                        .min_w_0(),
                )
                .child(
                    button(
                        "entry-add",
                        lang.t("cookies.add"),
                        Role::Primary,
                        false,
                        false,
                        t,
                    )
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.add_entry(cx))),
                )
                .child(
                    button("entry-add-cancel", "×", Role::Ghost, true, false, t).on_click(
                        cx.listener(|this, _: &ClickEvent, _, cx| {
                            this.close_row();
                            cx.notify();
                        }),
                    ),
                ),
            None => row
                .child(
                    button(
                        "entry-add-start",
                        add_entry_label(area, lang),
                        Role::Plain,
                        false,
                        false,
                        t,
                    )
                    .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.start_adding(cx))),
                )
                .child(
                    button(
                        "entry-clear",
                        lang.t("cookies.clearAll"),
                        Role::Danger,
                        false,
                        false,
                        t,
                    )
                    .on_click(cx.listener(
                        |this, _: &ClickEvent, window, cx| this.request_clear(window, cx),
                    )),
                ),
        }
    }

    /// `CookieEditor`: a dialog over the whole window.
    fn editor_modal(
        &self,
        t: &Tokens,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let editor = self.editor.as_ref()?;
        let theme = t.theme;
        let viewport = window.viewport_size();

        // `Field`
        let field = |label: &'static str, input: AnyElement| {
            div()
                .mb(px(8.0))
                .child(
                    div()
                        .mb(px(2.0))
                        .text_size(px(10.0))
                        .line_height(px(12.0))
                        .opacity(0.6)
                        .child(label),
                )
                .child(input)
        };
        let input = |id: &'static str, entity: &Entity<TextInput>| {
            input_box(id, 8.0, entity, t).w_full().into_any_element()
        };
        let name = if editor.is_new {
            input("editor-name", &editor.name_input)
        } else {
            // A disabled field: the name of an existing cookie is not editable.
            field_box("editor-name", 8.0, t)
                .w_full()
                .child(div().truncate().child(flat(&editor.opened.name)))
                .into_any_element()
        };
        // The component's <textarea>: 70px at least. The kit's field is one line.
        let value = input_box("editor-value", 8.0, &editor.value_input, t)
            .w_full()
            .h(px(70.0))
            .items_start()
            .py(px(4.0))
            .into_any_element();

        let check = |id: &'static str, checked: bool, label: &'static str| {
            clickable(id)
                .flex()
                .items_center()
                .gap(px(3.0))
                .cursor_pointer()
                .child(check_mark(checked, t))
                .child(label)
        };
        let same_site_options = same_site_options(self.lang);
        let flags = div()
            .flex()
            .items_center()
            .gap(px(12.0))
            .text_size(px(11.0))
            .line_height(px(13.0))
            .child(
                check("editor-secure", editor.secure == Some(true), "Secure").on_click(
                    cx.listener(|this, _: &ClickEvent, _, cx| {
                        if let Some(editor) = this.editor.as_mut() {
                            editor.secure = Some(editor.secure != Some(true));
                            cx.notify();
                        }
                    }),
                ),
            )
            .child(
                check(
                    "editor-http-only",
                    editor.http_only == Some(true),
                    "HttpOnly",
                )
                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| {
                    if let Some(editor) = this.editor.as_mut() {
                        editor.http_only = Some(editor.http_only != Some(true));
                        cx.notify();
                    }
                })),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(4.0))
                    .child("SameSite")
                    .child(self.select(
                        SelectId::SameSite,
                        editor.same_site.as_deref().unwrap_or_default(),
                        &same_site_options,
                        false,
                        t,
                        cx,
                    )),
            );
        let buttons = div()
            .flex()
            .justify_end()
            .gap(px(6.0))
            .mt(px(14.0))
            .child(
                button(
                    "editor-cancel",
                    self.lang.t("common.cancel"),
                    Role::Ghost,
                    false,
                    false,
                    t,
                )
                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.close_editor(cx))),
            )
            .child(
                button(
                    "editor-save",
                    self.lang.t("common.save"),
                    Role::Primary,
                    false,
                    false,
                    t,
                )
                .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.save_editor(cx))),
            );

        let dialog = div()
            .debug_selector(|| "cookie-editor".into())
            .w(px(460.0))
            .p(px(18.0))
            .rounded(px(6.0))
            .bg(theme.bg_bar)
            .border_1()
            .border_color(theme.border_2)
            .text_color(theme.text)
            // A click inside is not a click on the backdrop.
            .occlude()
            .child(
                div()
                    .mb(px(12.0))
                    .text_size(px(13.0))
                    .line_height(px(15.0))
                    .font_weight(FontWeight::SEMIBOLD)
                    .truncate()
                    .child(flat(&editor_title(
                        editor.is_new,
                        &editor.opened.name,
                        self.lang,
                    ))),
            )
            .child(field(self.lang.t("cookies.name"), name))
            .child(field(self.lang.t("cookies.value"), value))
            .child(field(
                self.lang.t("cookies.domain"),
                input("editor-domain", &editor.domain_input),
            ))
            .child(field(
                self.lang.t("cookies.path"),
                input("editor-path", &editor.path_input),
            ))
            .child(flags)
            .children(self.error_line(t).map(|line| line.mt(px(12.0))))
            .child(buttons);

        let backdrop = clickable("cookie-editor-backdrop")
            .w(viewport.width)
            .h(viewport.height)
            .flex()
            .items_center()
            .justify_center()
            // rgba(0, 0, 0, 0.55)
            .bg(rgba(0x0000008c))
            .occlude()
            .on_click(cx.listener(|this, _: &ClickEvent, _, cx| this.close_editor(cx)))
            .child(dialog);
        // `position: fixed; inset: 0`: over the window, not only over the panel.
        Some(
            deferred(anchored().position(point(px(0.0), px(0.0))).child(backdrop))
                .with_priority(2)
                .into_any_element(),
        )
    }
}

impl Render for CookiesPanel {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.drawn = true;
        // On screen, for the first time or again: what the panel holds is from before.
        if std::mem::take(&mut self.asleep) {
            self.fresh = false;
            self.refresh(cx);
        }
        let t = Tokens::resolve(self.theme_mode, window);
        // One scroll area under the tabs: in a short panel the import bar left the table
        // no height, and nothing above it could scroll.
        let mut body = div()
            .id("storage-body")
            .debug_selector(|| "storage-body".into())
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .flex()
            .flex_col();
        if self.section == Section::Cookies {
            body = body.children(self.import_bar(&t, cx));
        }
        if self.fresh {
            body = body.child(self.table(&t, cx)).child(self.add_row(&t, cx));
        }
        div()
            .size_full()
            .min_h_0()
            .flex()
            .flex_col()
            .p(px(10.0))
            .text_size(px(12.0))
            .line_height(px(14.0))
            .text_color(t.theme.text_2)
            .child(self.header(&t, cx))
            // An open dialog covers the panel and shows the line itself.
            .children(self.error_line(&t).filter(|_| self.editor.is_none()))
            .child(body)
            .children(self.editor_modal(&t, window, cx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn expires_label(expires: Option<f64>) -> String {
        super::expires_label(expires, Lang::En)
    }

    fn import_result_text(outcome: Result<BrowserImportResult, String>) -> String {
        super::import_result_text(outcome, Lang::En)
    }

    fn cookie(name: &str, domain: &str, path: &str) -> CookieRow {
        CookieRow {
            name: name.into(),
            value: "v".into(),
            domain: domain.into(),
            path: path.into(),
            ..CookieRow::default()
        }
    }

    fn pairs(entries: &[(&str, &str)]) -> Vec<(String, String)> {
        entries
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    }

    fn keys(entries: &[(String, String)]) -> Vec<&str> {
        entries.iter().map(|(key, _)| key.as_str()).collect()
    }

    // ── truncate ────────────────────────────────────────────────────────────

    #[test]
    fn leaves_value_within_limit_unchanged() {
        assert_eq!(truncate("", 80), "");
        assert_eq!(truncate("abc", 80), "abc");
        assert_eq!(truncate(&"a".repeat(80), 80), "a".repeat(80));
    }

    #[test]
    fn truncates_value_over_limit_and_appends_ellipsis() {
        assert_eq!(
            truncate(&"a".repeat(81), 80),
            format!("{}…", "a".repeat(80))
        );
        assert_eq!(truncate("abcdef", 3), "abc…");
        assert_eq!(truncate("abc", 0), "…");
    }

    #[test]
    fn counts_length_in_utf16_units() {
        // 한글은 한 단위, 이모지는 두 단위다.
        assert_eq!(truncate("가나다라", 4), "가나다라");
        assert_eq!(truncate("가나다라마", 4), "가나다라…");
        assert_eq!(truncate("😀😀", 4), "😀😀");
        assert_eq!(truncate("😀😀a", 4), "😀😀…");
    }

    #[test]
    fn drops_whole_char_straddling_cut_point() {
        // JS는 반쪽 대리 문자를 남기지만 Rust 문자열은 그럴 수 없다.
        assert_eq!(truncate("a😀b", 2), "a…");
    }

    // ── expires_label ───────────────────────────────────────────────────────

    #[test]
    fn missing_or_falsy_expiry_is_session() {
        assert_eq!(expires_label(None), "session");
        assert_eq!(expires_label(Some(0.0)), "session");
        assert_eq!(expires_label(Some(-0.0)), "session");
        assert_eq!(expires_label(Some(f64::NAN)), "session");
    }

    #[test]
    fn writes_expiry_in_utc_to_the_minute() {
        assert_eq!(expires_label(Some(1_700_000_000.0)), "2023-11-14 22:13");
        // 초와 그 아래는 버린다.
        assert_eq!(expires_label(Some(1_700_000_039.9)), "2023-11-14 22:13");
        assert_eq!(expires_label(Some(0.001)), "1970-01-01 00:00");
        // 윤일
        assert_eq!(expires_label(Some(1_709_164_800.0)), "2024-02-29 00:00");
        assert_eq!(expires_label(Some(951_782_400.0)), "2000-02-29 00:00");
        assert_eq!(expires_label(Some(1_709_251_199.0)), "2024-02-29 23:59");
    }

    #[test]
    fn cdp_session_cookie_minus_one_is_truthy_and_shows_as_1969() {
        // new Date(-1000).toISOString() === "1969-12-31T23:59:59.000Z"
        assert_eq!(expires_label(Some(-1.0)), "1969-12-31 23:59");
    }

    #[test]
    fn year_beyond_four_digits_is_signed_six_digits_and_keeps_only_hour() {
        // new Date(253402300800000).toISOString() === "+010000-01-01T00:00:00.000Z"
        assert_eq!(expires_label(Some(253_402_300_800.0)), "+010000-01-01 00");
        // new Date(-62167305600000).toISOString() === "-000001-12-31T00:00:00.000Z"
        assert_eq!(expires_label(Some(-62_167_305_600.0)), "-000001-12-31 00");
        assert_eq!(expires_label(Some(-62_167_219_200.0)), "0000-01-01 00:00");
        // Date가 담는 마지막 순간
        assert_eq!(expires_label(Some(8.64e12)), "+275760-09-13 00");
    }

    #[test]
    fn writes_invalid_date_for_time_date_cannot_hold() {
        assert_eq!(expires_label(Some(8.64e12 + 1.0)), "Invalid Date");
        assert_eq!(expires_label(Some(f64::INFINITY)), "Invalid Date");
        assert_eq!(expires_label(Some(-1e300)), "Invalid Date");
    }

    // ── cookie rows ─────────────────────────────────────────────────────────

    #[test]
    fn lists_only_true_flags_in_fixed_order() {
        let mut row = cookie("a", "a.test", "/");
        assert!(cookie_flags(&row).is_empty());
        row.secure = Some(false);
        row.http_only = Some(true);
        row.same_site = Some("Lax".into());
        assert_eq!(cookie_flags(&row), ["HttpOnly", "Lax"]);
        row.secure = Some(true);
        assert_eq!(cookie_flags(&row), ["Secure", "HttpOnly", "Lax"]);
        // 빈 sameSite는 거짓이다.
        row.same_site = Some(String::new());
        assert_eq!(cookie_flags(&row), ["Secure", "HttpOnly"]);
    }

    #[test]
    fn delete_request_passes_name_and_origin_and_omits_empty_domain_and_path() {
        assert_eq!(
            delete_params(&cookie("sid", ".a.test", "/app"), Some("https://a.test")),
            CookieDeleteParams {
                name: "sid".into(),
                url: Some("https://a.test".into()),
                domain: Some(".a.test".into()),
                path: Some("/app".into()),
            }
        );
        assert_eq!(
            delete_params(&cookie("sid", "", ""), None),
            CookieDeleteParams {
                name: "sid".into(),
                ..CookieDeleteParams::default()
            }
        );
        // `origin ?? undefined`: 빈 출처는 그대로 넘어간다.
        assert_eq!(
            delete_params(&cookie("sid", "", ""), Some("")).url,
            Some(String::new())
        );
    }

    #[test]
    fn set_request_omits_false_flags_and_empty_fields_and_sends_expiry() {
        let mut row = cookie("sid", "a.test", "/");
        row.value = "abc".into();
        row.expires = Some(1_700_000_000.0);
        row.secure = Some(true);
        row.http_only = Some(false);
        row.same_site = Some("Strict".into());
        let params = set_params(&row, Some("https://a.test"));
        assert_eq!(
            params,
            CookieSetParams {
                name: "sid".into(),
                value: "abc".into(),
                url: Some("https://a.test".into()),
                domain: Some("a.test".into()),
                path: Some("/".into()),
                secure: Some(true),
                http_only: None,
                same_site: Some("Strict".into()),
                expires: Some(1_700_000_000.0),
            }
        );
        assert_eq!(
            serde_json::to_value(&params).unwrap(),
            json!({
                "name": "sid", "value": "abc", "url": "https://a.test",
                "domain": "a.test", "path": "/", "secure": true, "sameSite": "Strict",
                "expires": 1_700_000_000.0
            })
        );
        // A session cookie stays one, in either way of writing it.
        for session in [None, Some(-1.0), Some(0.0)] {
            row.expires = session;
            assert_eq!(set_params(&row, None).expires, None);
        }

        let bare = set_params(&cookie("n", "", ""), None);
        assert_eq!(
            serde_json::to_value(&bare).unwrap(),
            json!({ "name": "n", "value": "v" })
        );
    }

    #[test]
    fn new_cookie_uses_origin_host_as_domain_and_root_path() {
        let fresh = new_cookie(Some("https://www.example.com:8443")).unwrap();
        assert_eq!(fresh.domain, "www.example.com");
        assert_eq!(fresh.path, "/");
        assert_eq!((fresh.name.as_str(), fresh.value.as_str()), ("", ""));
        assert_eq!(fresh.expires, None);
        assert_eq!(
            new_cookie(Some("http://127.0.0.1:8777")).unwrap().domain,
            "127.0.0.1"
        );
        assert_eq!(
            new_cookie(Some("https://한글.kr")).unwrap().domain,
            "xn--bj0bj06e.kr"
        );
        assert_eq!(new_cookie(Some("file://")).unwrap().domain, "");
    }

    #[test]
    fn new_cookie_domain_is_empty_without_origin() {
        assert_eq!(new_cookie(None).unwrap().domain, "");
        assert_eq!(new_cookie(Some("")).unwrap().domain, "");
    }

    #[test]
    fn makes_no_new_cookie_when_origin_is_not_url() {
        // about:blank의 location.origin은 문자열 "null"이고 new URL("null")은 던진다.
        assert_eq!(new_cookie(Some("null")), None);
        assert_eq!(new_cookie(Some("not a url")), None);
    }

    #[test]
    fn strings_match_english_written_in_component() {
        assert_eq!(
            empty_cookies_message(Some("https://a.test"), Lang::En),
            "No cookies for https://a.test"
        );
        assert_eq!(
            empty_cookies_message(None, Lang::En),
            "No cookies for this origin"
        );
        // `origin ?? …`: 빈 출처는 빈 채로 쓴다.
        assert_eq!(empty_cookies_message(Some(""), Lang::En), "No cookies for ");
        assert_eq!(editor_title(true, "ignored", Lang::En), "New cookie");
        assert_eq!(editor_title(false, "sid", Lang::En), "Edit sid");
        assert_eq!(
            add_entry_label(StorageArea::Local, Lang::En),
            "+ localStorage entry"
        );
        assert_eq!(
            add_entry_label(StorageArea::Session, Lang::En),
            "+ sessionStorage entry"
        );
        assert_eq!(
            clear_confirm(StorageArea::Local, Lang::En),
            "Clear all localStorage?"
        );
        assert_eq!(
            clear_confirm(StorageArea::Session, Lang::En),
            "Clear all sessionStorage?"
        );
    }

    #[test]
    fn section_maps_to_storage_area() {
        assert_eq!(Section::default(), Section::Cookies);
        assert_eq!(Section::Cookies.area(), None);
        assert_eq!(Section::Local.area(), Some(StorageArea::Local));
        assert_eq!(Section::Session.area(), Some(StorageArea::Session));
    }

    // ── record_entries ──────────────────────────────────────────────────────

    #[test]
    fn storage_entries_keep_insertion_order() {
        let entries = record_entries(pairs(&[("b", "1"), ("a", "2"), ("c", "3")]));
        assert_eq!(keys(&entries), ["b", "a", "c"]);
    }

    #[test]
    fn integer_like_keys_come_first_ascending_like_javascript_object() {
        let entries = record_entries(pairs(&[
            ("b", ""),
            ("10", ""),
            ("a", ""),
            ("2", ""),
            ("0", ""),
        ]));
        assert_eq!(keys(&entries), ["0", "2", "10", "b", "a"]);
    }

    #[test]
    fn integer_looking_keys_that_are_not_array_indexes_are_string_keys() {
        let entries = record_entries(pairs(&[
            ("01", ""),
            ("-1", ""),
            ("1.5", ""),
            ("4294967295", ""),
            ("", ""),
            ("+1", ""),
            ("4294967294", ""),
            ("1", ""),
        ]));
        assert_eq!(
            keys(&entries),
            ["1", "4294967294", "01", "-1", "1.5", "4294967295", "", "+1"]
        );
    }

    #[test]
    fn duplicate_key_keeps_first_position_with_last_value() {
        let entries = record_entries(pairs(&[("a", "1"), ("b", "2"), ("a", "3")]));
        assert_eq!(entries, pairs(&[("a", "3"), ("b", "2")]));
        assert!(record_entries(Vec::new()).is_empty());
    }

    // ── browser import ──────────────────────────────────────────────────────

    fn profiles(ids: &[&str]) -> Vec<BrowserProfileInfo> {
        ids.iter()
            .map(|id| BrowserProfileInfo {
                id: id.to_string(),
                name: format!("name of {id}"),
            })
            .collect()
    }

    #[test]
    fn default_profile_is_default_else_first_profile() {
        assert_eq!(
            default_profile_id(&profiles(&["Profile 1", "Default"])),
            "Default"
        );
        assert_eq!(
            default_profile_id(&profiles(&["Profile 1", "Profile 2"])),
            "Profile 1"
        );
        assert_eq!(default_profile_id(&[]), "");
        // 대소문자까지 같아야 한다.
        assert_eq!(default_profile_id(&profiles(&["x", "default"])), "x");
    }

    #[test]
    fn domain_field_splits_on_commas_trims_and_drops_empty() {
        assert_eq!(
            parse_hosts(" github.com , ,google.com,, "),
            ["github.com", "google.com"]
        );
        assert!(parse_hosts("").is_empty());
        assert!(parse_hosts(" , ").is_empty());
        assert_eq!(parse_hosts("a b"), ["a b"]);
        // JS trim은 U+FEFF를 공백으로 보고 U+0085는 아니다.
        assert_eq!(parse_hosts("\u{feff}a\u{3000},\u{85}"), ["a", "\u{85}"]);
    }

    fn imported(
        imported: u64,
        total: u64,
        undecryptable: u64,
        skipped: u64,
    ) -> BrowserImportResult {
        BrowserImportResult {
            ok: true,
            imported,
            skipped,
            undecryptable,
            total,
            error: None,
        }
    }

    #[test]
    fn import_result_shows_count_and_skipped() {
        assert_eq!(
            import_result_text(Ok(imported(12, 15, 0, 0))),
            "✓ Imported 12 of 15."
        );
        assert_eq!(
            import_result_text(Ok(imported(12, 15, 2, 0))),
            "✓ Imported 12 of 15. 2 could not be decrypted."
        );
        assert_eq!(
            import_result_text(Ok(imported(12, 15, 0, 1))),
            "✓ Imported 12 of 15. 1 skipped."
        );
        assert_eq!(
            import_result_text(Ok(imported(12, 15, 2, 1))),
            "✓ Imported 12 of 15. 2 could not be decrypted. 1 skipped."
        );
        assert_eq!(
            super::import_result_text(Ok(imported(12, 15, 0, 1)), Lang::Ko),
            "✓ 15개 중 12개를 가져왔습니다. 1개를 건너뛰었습니다."
        );
        assert_eq!(
            import_result_text(Ok(imported(0, 0, 0, 0))),
            "✓ Imported 0 of 0."
        );
    }

    #[test]
    fn import_failure_shows_warning_mark_and_error() {
        let failed = |error: Option<&str>| BrowserImportResult {
            ok: false,
            error: error.map(str::to_string),
            ..BrowserImportResult::default()
        };
        assert_eq!(
            import_result_text(Ok(failed(Some("Keychain denied")))),
            "⚠ Keychain denied"
        );
        assert_eq!(
            import_result_text(Ok(failed(None))),
            "⚠ Cookie import failed."
        );
        assert_eq!(
            import_result_text(Ok(failed(Some("")))),
            "⚠ Cookie import failed."
        );
        assert_eq!(import_result_text(Err("boom".into())), "⚠ boom");
        // The host gives a key and, in a second line, a detail for the log.
        let refused = "import.keychainDenied\nthe keychain did not give a key";
        assert_eq!(
            super::import_result_text(Err(refused.into()), Lang::Ko),
            "⚠ Keychain 접근이 허용되지 않았습니다. 허용한 뒤 다시 시도해 주세요."
        );
    }

    #[test]
    fn result_starting_with_warning_uses_error_color() {
        assert!(import_failed("⚠ boom"));
        assert!(!import_failed("✓ Imported 1 of 1."));
        assert!(!import_failed(""));
    }

    // ── select ──────────────────────────────────────────────────────────────

    #[test]
    fn select_shows_label_of_option_with_same_value() {
        let options = same_site_options(Lang::En);
        assert_eq!(select_label(&options, "Lax"), "Lax");
        assert_eq!(select_label(&options, ""), "(none)");
    }

    #[test]
    fn shows_first_option_when_none_matches() {
        assert_eq!(select_label(&same_site_options(Lang::En), "lax"), "(none)");
        assert_eq!(select_label(&[], "x"), "");
    }

    #[test]
    fn samesite_options_are_none_strict_lax_none_in_order() {
        let options = same_site_options(Lang::En);
        let values: Vec<&str> = options.iter().map(|(value, _)| value.as_str()).collect();
        assert_eq!(values, ["", "Strict", "Lax", "None"]);
    }

    // ── JSON ────────────────────────────────────────────────────────────────

    #[test]
    fn reads_cdp_cookies_and_skips_unknown_fields() {
        let list: CookieList = serde_json::from_value(json!({
            "cookies": [{
                "name": "sid", "value": "abc", "domain": ".a.test", "path": "/",
                "expires": 1700000000.5, "size": 6, "httpOnly": true, "secure": false,
                "session": false, "sameSite": "Lax", "priority": "Medium"
            }, { "name": "bare" }],
            "origin": null
        }))
        .unwrap();
        assert_eq!(list.origin, None);
        assert_eq!(
            list.cookies,
            [
                CookieRow {
                    name: "sid".into(),
                    value: "abc".into(),
                    domain: ".a.test".into(),
                    path: "/".into(),
                    expires: Some(1_700_000_000.5),
                    secure: Some(false),
                    http_only: Some(true),
                    same_site: Some("Lax".into()),
                },
                CookieRow {
                    name: "bare".into(),
                    ..CookieRow::default()
                },
            ]
        );
    }

    #[test]
    fn import_values_use_electron_app_field_names() {
        let options = BrowserImportOptions {
            browser: "chrome".into(),
            profile: Some("Default".into()),
            hosts: Some(vec!["github.com".into()]),
            shared: None,
        };
        assert_eq!(
            serde_json::to_value(&options).unwrap(),
            json!({ "browser": "chrome", "profile": "Default", "hosts": ["github.com"] })
        );

        let result: BrowserImportResult = serde_json::from_value(json!({
            "ok": true, "imported": 3, "skipped": 1, "undecryptable": 2, "total": 6
        }))
        .unwrap();
        assert_eq!(result, imported(3, 6, 2, 1));

        let browser: BrowserInfo = serde_json::from_value(json!({
            "id": "arc", "name": "Arc", "profiles": [{ "id": "Default", "name": "Me" }]
        }))
        .unwrap();
        assert_eq!(browser.profiles[0].name, "Me");
    }

    #[test]
    fn newlines_become_spaces_on_screen_and_vanish_in_input() {
        assert_eq!(flat("a\nb\r\nc\td"), "a b  c d");
        assert_eq!(input_value("a\nb\r\nc\td"), "abc\td");
    }
}

/// The view in a window, against the in-memory host: clicks, typing, the confirm prompt.
#[cfg(test)]
mod view_tests {
    use super::*;
    use crate::memory_host::{MemoryState, MemoryStorageHost};
    use gpui::{
        Modifiers, MouseUpEvent, ScrollDelta, ScrollEvent, TestAppContext, VisualTestContext, size,
    };

    fn cookie(name: &str, domain: &str) -> CookieRow {
        CookieRow {
            name: name.into(),
            value: format!("value of {name}"),
            domain: domain.into(),
            path: "/".into(),
            expires: Some(1_900_000_000.0),
            secure: Some(true),
            http_only: None,
            same_site: Some("Lax".into()),
        }
    }

    fn pairs(entries: &[(&str, &str)]) -> Vec<(String, String)> {
        entries
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    }

    fn browser(id: &str, profiles: &[&str]) -> BrowserInfo {
        BrowserInfo {
            id: id.into(),
            name: id.to_uppercase(),
            profiles: profiles
                .iter()
                .map(|profile| BrowserProfileInfo {
                    id: profile.to_string(),
                    name: profile.to_string(),
                })
                .collect(),
        }
    }

    fn fixture() -> MemoryState {
        MemoryState {
            cookies: vec![cookie("sid", "a.test"), cookie("theme", ".a.test")],
            origin: Some("https://a.test".into()),
            tab: Some(1),
            local: pairs(&[("alpha", "1"), ("beta", "2")]),
            session: pairs(&[("gamma", "3")]),
            browsers: vec![
                browser("chrome", &["Profile 1", "Default"]),
                browser("firefox", &["abc.default"]),
            ],
            importable: vec![
                ("chrome".into(), cookie("from_chrome", ".github.com")),
                ("chrome".into(), cookie("other", ".example.org")),
                ("firefox".into(), cookie("from_firefox", ".github.com")),
            ],
            ..MemoryState::default()
        }
    }

    fn open(
        state: MemoryState,
        cx: &mut TestAppContext,
    ) -> (
        Rc<MemoryStorageHost>,
        Entity<CookiesPanel>,
        &mut VisualTestContext,
    ) {
        cx.update(rever_ui_kit::text_input::bind_keys);
        let host = Rc::new(MemoryStorageHost::new(state));
        let (panel, cx) = cx.add_window_view({
            let host = host.clone();
            move |_, cx| CookiesPanel::new(host, Lang::En, ThemeMode::Light, cx)
        });
        cx.run_until_parked();
        (host, panel, cx)
    }

    /// Click where `selector` was last painted.
    fn click(selector: &'static str, cx: &mut VisualTestContext) {
        let bounds = cx
            .debug_bounds(selector)
            .unwrap_or_else(|| panic!("{selector} is not on screen"));
        cx.simulate_click(bounds.center(), Modifiers::none());
        cx.run_until_parked();
    }

    fn double_click(selector: &'static str, cx: &mut VisualTestContext) {
        let position = cx
            .debug_bounds(selector)
            .unwrap_or_else(|| panic!("{selector} is not on screen"))
            .center();
        cx.simulate_event(MouseDownEvent {
            position,
            button: MouseButton::Left,
            modifiers: Modifiers::none(),
            click_count: 2,
            first_mouse: false,
        });
        cx.simulate_event(MouseUpEvent {
            position,
            button: MouseButton::Left,
            modifiers: Modifiers::none(),
            click_count: 2,
        });
        cx.run_until_parked();
    }

    fn names(cookies: &[CookieRow]) -> Vec<String> {
        cookies.iter().map(|cookie| cookie.name.clone()).collect()
    }

    impl CookiesPanel {
        /// How many entries the open storage section lists.
        fn entries_shown(&self) -> usize {
            self.entries(self.section.area().unwrap()).len()
        }
    }

    #[gpui::test]
    fn short_panel_scrolls_to_the_last_cookie_and_the_add_button(cx: &mut TestAppContext) {
        let mut state = fixture();
        state.cookies = (0..40)
            .map(|i| cookie(&format!("c{i}"), "a.test"))
            .collect();
        let (_, panel, cx) = open(state, cx);
        cx.simulate_resize(size(px(900.0), px(280.0)));
        cx.run_until_parked();
        let body = cx.debug_bounds("storage-body").unwrap();
        assert!(cx.debug_bounds("cookie-add").unwrap().bottom() > body.bottom());

        cx.simulate_event(ScrollEvent {
            position: body.center(),
            delta: ScrollDelta::Pixels(point(px(0.0), px(-4000.0))),
            ..ScrollEvent::default()
        });
        cx.run_until_parked();
        assert!(cx.debug_bounds("cookie-delete-39").unwrap().bottom() <= body.bottom());
        click("cookie-add", cx);
        panel.read_with(cx, |panel, _| assert!(panel.editor.is_some()));
    }

    // ── loading ─────────────────────────────────────────────────────────────

    #[gpui::test]
    fn reads_cookies_and_browsers_from_host_on_open(cx: &mut TestAppContext) {
        let (_, panel, cx) = open(fixture(), cx);
        panel.read_with(cx, |panel, _| {
            assert_eq!(panel.section(), Section::Cookies);
            assert_eq!(names(&panel.cookies), ["sid", "theme"]);
            assert_eq!(panel.page.origin.as_deref(), Some("https://a.test"));
            let bar = panel.import.as_ref().unwrap();
            // The first browser, and its `Default` profile though it is listed second.
            assert_eq!(bar.browser_id, "chrome");
            assert_eq!(bar.profile, "Default");
        });
    }

    /// Let the panel's timer run once.
    fn wait_for_tick(cx: &mut VisualTestContext) {
        cx.executor()
            .advance_clock(Duration::from_millis(REFRESH_MS));
        cx.run_until_parked();
    }

    #[gpui::test]
    fn only_the_open_section_is_read(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        wait_for_tick(cx);
        assert!(host.state.borrow().reads.is_empty());
        panel.read_with(cx, |panel, _| {
            // Not read is not the same as empty: the tab shows no count.
            assert_eq!((&panel.local, &panel.session), (&None, &None));
        });
        click("storage-tab-local", cx);
        wait_for_tick(cx);
        assert_eq!(host.state.borrow().reads, [StorageArea::Local; 2]);
        panel.read_with(cx, |panel, _| {
            assert_eq!(panel.local, Some(pairs(&[("alpha", "1"), ("beta", "2")])));
            assert_eq!(panel.session, None);
        });
        click("storage-tab-session", cx);
        assert_eq!(
            host.state.borrow().reads.last(),
            Some(&StorageArea::Session)
        );
        panel.read_with(cx, |panel, _| {
            assert_eq!(panel.session, Some(pairs(&[("gamma", "3")])));
        });
    }

    #[gpui::test]
    fn a_section_that_fails_keeps_the_cookies(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        host.state.borrow_mut().fail_storage = Some("the script did not finish".into());
        click("storage-tab-local", cx);
        host.state.borrow_mut().cookies.pop();
        click("storage-refresh", cx);
        panel.read_with(cx, |panel, _| {
            assert_eq!(names(&panel.cookies), ["sid"]);
            // Not read, which is not the same as empty.
            assert_eq!(panel.local, None);
        });
        host.state.borrow_mut().fail_storage = None;
        click("storage-refresh", cx);
        host.state.borrow_mut().fail_storage = Some("the script did not finish".into());
        click("storage-refresh", cx);
        // A page that is slow once keeps its list.
        assert_eq!(panel.read_with(cx, |panel, _| panel.entries_shown()), 2);
        // Nobody asked for anything: no error line.
        assert_gone("storage-error", cx);
    }

    #[gpui::test]
    fn a_failed_action_shows_its_error(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        click("storage-tab-local", cx);
        host.state.borrow_mut().fail_storage = Some("QuotaExceededError".into());
        click("entry-delete-0", cx);
        assert!(cx.debug_bounds("storage-error").is_some());
        assert_eq!(
            panel.read_with(cx, |panel, _| panel.error.clone()),
            Some("QuotaExceededError".to_string())
        );
        // Reading works again and says nothing about the action.
        host.state.borrow_mut().fail_storage = None;
        click("storage-refresh", cx);
        assert!(cx.debug_bounds("storage-error").is_some());
        click("entry-delete-0", cx);
        assert_gone("storage-error", cx);
        assert_eq!(host.state.borrow().local, pairs(&[("beta", "2")]));
    }

    /// Go to a page with other entries, in the same tab or in another one.
    fn go_to(host: &MemoryStorageHost, origin: &str, tab: u32) {
        let mut state = host.state.borrow_mut();
        state.origin = Some(origin.into());
        state.tab = Some(tab);
        state.local = pairs(&[("delta", "4")]);
        state.session = pairs(&[("gamma", "of the new page")]);
    }

    #[gpui::test]
    fn another_page_drops_what_was_read_of_the_one_before(cx: &mut TestAppContext) {
        // Another site in the same tab, and the same site in another tab.
        for (origin, tab) in [("https://b.test", 1), ("https://a.test", 2)] {
            let (host, panel, cx) = open(fixture(), cx);
            click("storage-tab-local", cx);
            click("storage-tab-session", cx);
            click("entry-edit-0", cx);
            cx.simulate_input("!");
            go_to(&host, origin, tab);
            wait_for_tick(cx);
            let new = pairs(&[("gamma", "of the new page")]);
            panel.read_with(cx, |panel, _| {
                assert_eq!(panel.local, None);
                assert_eq!(panel.session, Some(new.clone()));
                assert!(panel.editing.is_none());
            });
            assert_eq!(host.state.borrow().session, new);
        }
    }

    #[gpui::test]
    fn a_change_never_reaches_the_page_that_took_the_place(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        click("storage-tab-session", cx);
        click("entry-edit-0", cx);
        cx.simulate_input("!");
        // The timer has not run yet: the panel still shows the page before.
        go_to(&host, "https://b.test", 1);
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        let new = pairs(&[("gamma", "of the new page")]);
        assert_eq!(host.state.borrow().session, new);
        assert!(cx.debug_bounds("storage-error").is_some());
        click("entry-delete-0", cx);
        assert_eq!(host.state.borrow().session, new);
        // The question was asked on one page and is answered on the next one.
        wait_for_tick(cx);
        click("entry-clear", cx);
        go_to(&host, "https://c.test", 1);
        wait_for_tick(cx);
        cx.simulate_prompt_answer("OK");
        cx.run_until_parked();
        assert_eq!(host.state.borrow().session, new);
        assert_eq!(
            panel.read_with(cx, |panel, _| panel.error.clone()),
            Some(PAGE_CHANGED.to_string())
        );
        assert_ne!(Lang::En.t(PAGE_CHANGED), PAGE_CHANGED);
    }

    #[gpui::test]
    fn an_entry_goes_to_the_page_its_row_was_opened_for(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        click("storage-tab-local", cx);
        click("entry-add-start", cx);
        click("entry-add-key", cx);
        cx.simulate_input("token");
        // Another site in the same tab, and the same site in another tab.
        for (origin, tab) in [("https://b.test", 1), ("https://a.test", 2)] {
            go_to(&host, origin, tab);
            wait_for_tick(cx);
            assert_gone("entry-add", cx);
            assert!(cx.debug_bounds("entry-add-start").is_some());
        }
        // The other page has a row of its own.
        click("entry-add-start", cx);
        click("entry-add-key", cx);
        cx.simulate_input("other");
        // Back on its page, with what was typed.
        go_to(&host, "https://a.test", 1);
        wait_for_tick(cx);
        click("entry-add", cx);
        assert_eq!(
            host.state.borrow().local,
            pairs(&[("delta", "4"), ("token", "")])
        );
        assert!(panel.read_with(cx, |panel, _| panel.open_row().is_none()));
    }

    #[gpui::test]
    fn a_page_that_hangs_does_not_hold_up_the_next_one(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        click("storage-tab-local", cx);
        host.state.borrow_mut().hold_storage = true;
        wait_for_tick(cx);
        let read = host.state.borrow().reads.len();
        wait_for_tick(cx);
        // One question at a time, and what it had stays.
        assert_eq!(host.state.borrow().reads.len(), read);
        assert_eq!(panel.read_with(cx, |panel, _| panel.entries_shown()), 2);
        host.state.borrow_mut().hold_storage = false;
        go_to(&host, "https://b.test", 1);
        wait_for_tick(cx);
        panel.read_with(cx, |panel, _| {
            assert_eq!(panel.local, Some(pairs(&[("delta", "4")])));
        });
    }

    #[gpui::test]
    fn an_edit_ends_when_the_page_removes_its_key(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        cx.update(|window, _| window.activate_window());
        click("storage-tab-local", cx);
        click("entry-edit-0", cx);
        cx.simulate_input("9");
        host.state.borrow_mut().local.remove(0);
        wait_for_tick(cx);
        assert!(panel.read_with(cx, |panel, _| panel.editing.is_none()));
        // Leaving the window would have written the key back.
        cx.deactivate_window();
        cx.run_until_parked();
        assert_eq!(host.state.borrow().local, pairs(&[("beta", "2")]));
    }

    /// The panel in a window that can stop drawing it, as the app does when it is closed.
    struct Drawer {
        panel: Entity<CookiesPanel>,
        open: bool,
    }

    impl Render for Drawer {
        fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
            div()
                .size_full()
                .children(self.open.then(|| self.panel.clone()))
        }
    }

    /// The panel in a [`Drawer`] that is closed, and what opens and closes it.
    fn in_a_drawer(
        cx: &mut TestAppContext,
    ) -> (
        Rc<MemoryStorageHost>,
        impl Fn(bool, &mut VisualTestContext),
        &mut VisualTestContext,
    ) {
        cx.update(rever_ui_kit::text_input::bind_keys);
        let host = Rc::new(MemoryStorageHost::new(fixture()));
        let (drawer, cx) = cx.add_window_view({
            let host = host.clone();
            move |_, cx| Drawer {
                panel: cx.new(|cx| CookiesPanel::new(host, Lang::En, ThemeMode::Light, cx)),
                open: false,
            }
        });
        let set_open = move |open: bool, cx: &mut VisualTestContext| {
            drawer.update(cx, |drawer, cx| {
                drawer.open = open;
                cx.notify();
            });
            cx.run_until_parked();
        };
        (host, set_open, cx)
    }

    // It drew the rows of the page before until the new page answered.
    #[gpui::test]
    fn a_panel_shown_again_draws_nothing_of_the_page_before(cx: &mut TestAppContext) {
        let (host, set_open, cx) = in_a_drawer(cx);
        let sleep = |cx: &mut VisualTestContext| {
            set_open(false, cx);
            wait_for_tick(cx);
            wait_for_tick(cx);
        };
        for (tab, row, add) in [
            ("storage-tab-cookies", "cookie-edit-0", "cookie-add"),
            ("storage-tab-local", "entry-edit-0", "entry-add-start"),
        ] {
            set_open(true, cx);
            click(tab, cx);
            for shown in ["storage-origin", row, add] {
                assert!(cx.debug_bounds(shown).is_some(), "{shown}");
            }
            sleep(cx);
            host.state.borrow_mut().hold_cookies = true;
            set_open(true, cx);
            for gone in ["storage-origin", row, add] {
                assert_gone(gone, cx);
            }
            host.state.borrow_mut().hold_cookies = false;
            wait_for_tick(cx);
            for shown in ["storage-origin", row, add] {
                assert!(cx.debug_bounds(shown).is_some(), "{shown}");
            }
        }
        // On the page it was on, an open field waits for the panel.
        click("entry-edit-0", cx);
        sleep(cx);
        set_open(true, cx);
        assert!(cx.debug_bounds("entry-input").is_some());
        sleep(cx);
        go_to(&host, "https://b.test", 1);
        set_open(true, cx);
        assert_gone("entry-input", cx);
        assert!(cx.debug_bounds("entry-edit-0").is_some());
        assert_gone("entry-edit-1", cx);
    }

    #[gpui::test]
    fn nothing_is_read_while_the_panel_is_off_screen(cx: &mut TestAppContext) {
        let (host, set_open, cx) = in_a_drawer(cx);
        let reads = || {
            let state = host.state.borrow();
            (state.cookie_reads, state.reads.len())
        };
        // Never opened: even a read of the cookies may ask the page for its address.
        wait_for_tick(cx);
        wait_for_tick(cx);
        assert_eq!(reads(), (0, 0));
        set_open(true, cx);
        assert_eq!(reads(), (1, 0));
        click("storage-tab-local", cx);
        assert_eq!(reads(), (1, 1));
        set_open(false, cx);
        // Drawn since the last tick: this one still reads.
        wait_for_tick(cx);
        let before = reads();
        for _ in 0..3 {
            wait_for_tick(cx);
        }
        assert_eq!(reads(), before);
        // Back on screen it reads at once, not at the next tick.
        set_open(true, cx);
        assert_eq!(reads(), (before.0 + 1, before.1 + 1));
        wait_for_tick(cx);
        assert_eq!(reads(), (before.0 + 2, before.1 + 2));
    }

    #[gpui::test]
    fn rereads_every_three_seconds(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        click("storage-tab-local", cx);
        host.state.borrow_mut().cookies.pop();
        host.state
            .borrow_mut()
            .local
            .push(("new".into(), "9".into()));
        cx.executor()
            .advance_clock(Duration::from_millis(REFRESH_MS - 1));
        cx.run_until_parked();
        assert_eq!(panel.read_with(cx, |panel, _| panel.cookies.len()), 2);
        cx.executor().advance_clock(Duration::from_millis(1));
        cx.run_until_parked();
        panel.read_with(cx, |panel, _| {
            assert_eq!(names(&panel.cookies), ["sid"]);
            assert_eq!(panel.entries_shown(), 3);
        });
        // And again, three seconds later.
        host.state.borrow_mut().cookies.clear();
        wait_for_tick(cx);
        assert!(panel.read_with(cx, |panel, _| panel.cookies.is_empty()));
    }

    #[gpui::test]
    fn refresh_button_rereads_immediately(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        host.state.borrow_mut().origin = Some("https://b.test".into());
        click("storage-refresh", cx);
        assert_eq!(
            panel.read_with(cx, |panel, _| panel.page.origin.clone()),
            Some("https://b.test".to_string())
        );
    }

    #[gpui::test]
    fn keeps_the_cookies_when_their_read_fails(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        host.state.borrow_mut().cookies.clear();
        host.state.borrow_mut().fail = Some("no active browser target".into());
        click("storage-refresh", cx);
        assert_eq!(panel.read_with(cx, |panel, _| panel.cookies.len()), 2);
    }

    #[gpui::test]
    fn clicking_tab_switches_section(cx: &mut TestAppContext) {
        let (_, panel, cx) = open(fixture(), cx);
        assert!(cx.debug_bounds("cookie-add").is_some());
        click("storage-tab-local", cx);
        assert_eq!(
            panel.read_with(cx, |panel, _| panel.section()),
            Section::Local
        );
        assert!(cx.debug_bounds("entry-edit-1").is_some());
        click("storage-tab-session", cx);
        assert_eq!(
            panel.read_with(cx, |panel, _| panel.section()),
            Section::Session
        );
        click("storage-tab-cookies", cx);
        assert_eq!(
            panel.read_with(cx, |panel, _| panel.section()),
            Section::Cookies
        );
    }

    // ── cookies ─────────────────────────────────────────────────────────────

    #[gpui::test]
    fn cookie_delete_button_deletes_that_cookie_and_rereads(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        click("cookie-delete-0", cx);
        assert_eq!(names(&host.state.borrow().cookies), ["theme"]);
        assert_eq!(
            panel.read_with(cx, |panel, _| names(&panel.cookies)),
            ["theme"]
        );
    }

    #[gpui::test]
    fn does_not_reread_when_delete_fails(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        host.state.borrow_mut().origin = Some("https://changed.test".into());
        host.state.borrow_mut().fail = Some("no active browser target".into());
        click("cookie-delete-0", cx);
        host.state.borrow_mut().fail = None;
        cx.run_until_parked();
        // A refresh would have brought the new origin.
        assert_eq!(
            panel.read_with(cx, |panel, _| panel.page.origin.clone()),
            Some("https://a.test".to_string())
        );
    }

    #[gpui::test]
    fn saving_edited_cookie_keeps_its_end_date(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        click("cookie-edit-0", cx);
        assert!(panel.read_with(cx, |panel, _| panel.editor.is_some()));
        click("editor-value", cx);
        cx.simulate_input("!");
        click("editor-secure", cx);
        click("editor-http-only", cx);
        click("editor-save", cx);

        assert!(panel.read_with(cx, |panel, _| panel.editor.is_none()));
        let state = host.state.borrow();
        assert_eq!(state.cookies.len(), 2);
        let saved = &state.cookies[0];
        assert_eq!(saved.name, "sid");
        assert_eq!(saved.value, "value of sid!");
        // Unchecked is not sent; checked is.
        assert_eq!(saved.secure, None);
        assert_eq!(saved.http_only, Some(true));
        assert_eq!(saved.same_site.as_deref(), Some("Lax"));
        assert_eq!(saved.expires, Some(1_900_000_000.0));
        drop(state);
        assert_eq!(
            panel.read_with(cx, |panel, _| panel.cookies[0].value.clone()),
            "value of sid!"
        );
    }

    #[gpui::test]
    fn a_save_keeps_the_end_date_the_page_gave_meanwhile(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        click("cookie-edit-0", cx);
        host.state.borrow_mut().cookies[0].expires = Some(1_950_000_000.0);
        panel.update(cx, |panel, cx| panel.refresh(cx));
        cx.run_until_parked();
        click("editor-save", cx);
        assert_eq!(
            host.state.borrow().cookies[0].expires,
            Some(1_950_000_000.0)
        );
        // One that has ended is not saved, which would delete it, and the dialog says so.
        click("cookie-edit-0", cx);
        host.state.borrow_mut().cookies[0].expires = Some(1_700_000_000.0);
        panel.update(cx, |panel, cx| panel.refresh(cx));
        cx.run_until_parked();
        click("editor-value", cx);
        cx.simulate_input("!");
        click("editor-save", cx);
        assert_eq!(host.state.borrow().cookies[0].value, "value of sid");
        assert!(panel.read_with(cx, |panel, _| panel.editor.is_some()));
        assert!(cx.debug_bounds("storage-error").is_some());
    }

    #[gpui::test]
    fn a_save_is_for_the_page_the_dialog_was_opened_on(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        click("cookie-edit-0", cx);
        // The tab goes on to another site, and the cookies of that one are read.
        let before = std::mem::take(&mut host.state.borrow_mut().cookies);
        host.state.borrow_mut().origin = Some("https://b.test".into());
        panel.update(cx, |panel, cx| panel.refresh(cx));
        cx.run_until_parked();
        click("editor-save", cx);
        let state = host.state.borrow();
        assert_eq!(state.cookies, before[..1]);
        assert_eq!(state.last_set.as_deref(), Some("https://a.test"));
    }

    #[gpui::test]
    fn existing_cookie_name_cannot_be_edited(cx: &mut TestAppContext) {
        let (host, _, cx) = open(fixture(), cx);
        click("cookie-edit-0", cx);
        click("editor-name", cx);
        cx.simulate_input("zzz");
        click("editor-save", cx);
        assert_eq!(names(&host.state.borrow().cookies), ["sid", "theme"]);
    }

    #[gpui::test]
    fn creates_new_cookie_with_origin_host_as_domain(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        click("cookie-add", cx);
        click("editor-name", cx);
        cx.simulate_input("fresh");
        click("editor-value", cx);
        cx.simulate_input("42");
        click("editor-save", cx);

        let state = host.state.borrow();
        let saved = state.cookies.last().unwrap();
        assert_eq!(
            (
                saved.name.as_str(),
                saved.value.as_str(),
                saved.domain.as_str(),
                saved.path.as_str()
            ),
            ("fresh", "42", "a.test", "/")
        );
        assert_eq!(
            (saved.secure, saved.http_only, &saved.same_site),
            (None, None, &None)
        );
        drop(state);
        assert_eq!(panel.read_with(cx, |panel, _| panel.cookies.len()), 3);
    }

    #[gpui::test]
    fn cookie_add_button_does_nothing_when_origin_is_not_url(cx: &mut TestAppContext) {
        let mut state = fixture();
        state.origin = Some("null".into());
        let (_, panel, cx) = open(state, cx);
        click("cookie-add", cx);
        assert!(panel.read_with(cx, |panel, _| panel.editor.is_none()));
    }

    #[gpui::test]
    fn saves_with_chosen_samesite_value(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        click("cookie-edit-0", cx);
        click("editor-same-site", cx);
        // Options: (none), Strict, Lax, None.
        click("editor-same-site-1", cx);
        assert_eq!(panel.read_with(cx, |panel, _| panel.open_select), None);
        click("editor-save", cx);
        assert_eq!(
            host.state.borrow().cookies[0].same_site.as_deref(),
            Some("Strict")
        );

        click("cookie-edit-0", cx);
        click("editor-same-site", cx);
        click("editor-same-site-0", cx);
        click("editor-save", cx);
        assert_eq!(host.state.borrow().cookies[0].same_site, None);
    }

    #[gpui::test]
    fn cancel_and_outside_click_close_without_saving(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        click("cookie-edit-0", cx);
        click("editor-value", cx);
        cx.simulate_input("!");
        click("editor-cancel", cx);
        assert!(panel.read_with(cx, |panel, _| panel.editor.is_none()));

        click("cookie-edit-0", cx);
        // Inside the dialog, away from any control: it stays open.
        let dialog = cx.debug_bounds("cookie-editor").unwrap();
        cx.simulate_click(dialog.origin + point(px(4.0), px(4.0)), Modifiers::none());
        cx.run_until_parked();
        assert!(panel.read_with(cx, |panel, _| panel.editor.is_some()));
        // On the backdrop: it closes.
        let backdrop = cx.debug_bounds("cookie-editor-backdrop").unwrap();
        cx.simulate_click(backdrop.origin + point(px(4.0), px(4.0)), Modifiers::none());
        cx.run_until_parked();
        assert!(panel.read_with(cx, |panel, _| panel.editor.is_none()));
        assert_eq!(host.state.borrow().cookies[0].value, "value of sid");
    }

    #[gpui::test]
    fn editor_stays_open_when_save_fails(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        click("cookie-edit-0", cx);
        host.state.borrow_mut().fail = Some("no active browser target".into());
        click("editor-save", cx);
        assert!(panel.read_with(cx, |panel, _| panel.editor.is_some()));
        // The dialog covers the panel, so the reason is inside of it.
        let error = cx.debug_bounds("storage-error").unwrap();
        let dialog = cx.debug_bounds("cookie-editor").unwrap();
        assert!(dialog.contains(&error.center()));
        click("editor-cancel", cx);
        assert_gone("storage-error", cx);
    }

    #[gpui::test]
    fn buttons_underneath_are_not_clickable_while_editor_open(cx: &mut TestAppContext) {
        let (host, _, cx) = open(fixture(), cx);
        let delete = cx.debug_bounds("cookie-delete-1").unwrap().center();
        click("cookie-edit-0", cx);
        cx.simulate_click(delete, Modifiers::none());
        cx.run_until_parked();
        assert_eq!(host.state.borrow().cookies.len(), 2);
    }

    // ── storage entries ─────────────────────────────────────────────────────

    #[gpui::test]
    fn editing_value_and_pressing_enter_saves_and_rereads(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        click("storage-tab-local", cx);
        click("entry-edit-0", cx);
        // The field took focus by itself, with the cursor after the value.
        cx.simulate_input("23");
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        assert_eq!(
            host.state.borrow().local,
            pairs(&[("alpha", "123"), ("beta", "2")])
        );
        panel.read_with(cx, |panel, _| {
            assert!(panel.editing.is_none());
            assert_eq!(panel.entries(StorageArea::Local)[0].1, "123");
        });
        // sessionStorage was not touched.
        assert_eq!(host.state.borrow().session, pairs(&[("gamma", "3")]));
    }

    #[gpui::test]
    fn session_storage_value_is_written_to_session_storage(cx: &mut TestAppContext) {
        let (host, _, cx) = open(fixture(), cx);
        click("storage-tab-session", cx);
        click("entry-edit-0", cx);
        cx.simulate_input("!");
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        assert_eq!(host.state.borrow().session, pairs(&[("gamma", "3!")]));
        assert_eq!(host.state.borrow().local.len(), 2);
    }

    #[gpui::test]
    fn double_clicking_value_starts_editing(cx: &mut TestAppContext) {
        let (_, panel, cx) = open(fixture(), cx);
        click("storage-tab-local", cx);
        click("entry-value-1", cx);
        assert!(panel.read_with(cx, |panel, _| panel.editing.is_none()));
        double_click("entry-value-1", cx);
        assert_eq!(
            panel.read_with(cx, |panel, _| panel.editing.as_ref().map(|e| e.key.clone())),
            Some("beta".to_string())
        );
    }

    #[gpui::test]
    fn esc_ends_editing_without_saving(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        click("storage-tab-local", cx);
        click("entry-edit-0", cx);
        cx.simulate_input("zzz");
        cx.simulate_keystrokes("escape");
        cx.run_until_parked();
        assert!(panel.read_with(cx, |panel, _| panel.editing.is_none()));
        assert_eq!(host.state.borrow().local[0].1, "1");
    }

    #[gpui::test]
    fn clicking_outside_edit_field_saves(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        click("storage-tab-local", cx);
        click("entry-edit-0", cx);
        cx.simulate_input("0");
        // Inside the field: still editing.
        click("entry-input", cx);
        assert!(panel.read_with(cx, |panel, _| panel.editing.is_some()));
        click("entry-value-1", cx);
        assert!(panel.read_with(cx, |panel, _| panel.editing.is_none()));
        assert_eq!(host.state.borrow().local[0].1, "10");
    }

    #[gpui::test]
    fn saves_value_being_edited_when_window_deactivates(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        cx.update(|window, _| window.activate_window());
        cx.run_until_parked();
        click("storage-tab-local", cx);
        click("entry-edit-0", cx);
        cx.simulate_input("9");
        // Becoming active again is not a blur.
        assert!(panel.read_with(cx, |panel, _| panel.editing.is_some()));
        cx.deactivate_window();
        cx.run_until_parked();
        assert!(panel.read_with(cx, |panel, _| panel.editing.is_none()));
        assert_eq!(host.state.borrow().local[0].1, "19");
    }

    #[gpui::test]
    fn switching_tab_while_editing_writes_to_storage_being_edited(cx: &mut TestAppContext) {
        let mut state = fixture();
        // The same key in both storages: only the one being edited may change.
        state.session.push(("alpha".into(), "s".into()));
        let (host, panel, cx) = open(state, cx);
        click("storage-tab-local", cx);
        click("entry-edit-0", cx);
        cx.simulate_input("5");
        click("storage-tab-session", cx);
        panel.read_with(cx, |panel, _| {
            assert_eq!(panel.section(), Section::Session);
            assert!(panel.editing.is_none());
        });
        assert_eq!(host.state.borrow().local[0].1, "15");
        assert_eq!(
            host.state.borrow().session,
            pairs(&[("gamma", "3"), ("alpha", "s")])
        );
    }

    #[gpui::test]
    fn add_row_survives_tab_switch_and_add_writes_to_visible_storage(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        click("storage-tab-local", cx);
        click("entry-add-start", cx);
        click("entry-add-key", cx);
        cx.simulate_input("token");
        click("storage-tab-session", cx);
        assert!(panel.read_with(cx, |panel, _| panel.open_row().is_some()));
        click("entry-add", cx);
        assert_eq!(
            host.state.borrow().session.last(),
            Some(&("token".to_string(), String::new()))
        );
        assert_eq!(host.state.borrow().local.len(), 2);
    }

    #[gpui::test]
    fn ending_an_unchanged_edit_writes_nothing(cx: &mut TestAppContext) {
        let mut state = fixture();
        state.local[1].1 = "two\nlines".into();
        let (host, panel, cx) = open(state, cx);
        click("storage-tab-local", cx);
        click("entry-edit-0", cx);
        // The page renews the value meanwhile; the field still holds the old one.
        host.state.borrow_mut().local[0].1 = "renewed by the page".into();
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        assert!(panel.read_with(cx, |panel, _| panel.editing.is_none()));
        assert_eq!(host.state.borrow().local[0].1, "renewed by the page");
        // The field shows a value without its line breaks; looking at it keeps them.
        click("entry-edit-1", cx);
        cx.simulate_keystrokes("enter");
        cx.run_until_parked();
        assert_eq!(host.state.borrow().local[1].1, "two\nlines");
    }

    #[gpui::test]
    fn entry_delete_button_removes_that_key(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        click("storage-tab-local", cx);
        click("entry-delete-0", cx);
        assert_eq!(host.state.borrow().local, pairs(&[("beta", "2")]));
        assert_eq!(panel.read_with(cx, |panel, _| panel.entries_shown()), 1);
        assert_eq!(host.state.borrow().session.len(), 1);
    }

    #[gpui::test]
    fn entering_key_and_value_and_clicking_add_creates_entry(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        click("storage-tab-local", cx);
        click("entry-add-start", cx);
        click("entry-add-key", cx);
        cx.simulate_input("token");
        click("entry-add-value", cx);
        cx.simulate_input("abc");
        click("entry-add", cx);
        assert_eq!(
            host.state.borrow().local.last(),
            Some(&("token".to_string(), "abc".to_string()))
        );
        panel.read_with(cx, |panel, _| {
            assert!(panel.open_row().is_none());
            assert_eq!(panel.entries_shown(), 3);
        });
    }

    #[gpui::test]
    fn add_does_nothing_when_key_is_empty(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        click("storage-tab-session", cx);
        click("entry-add-start", cx);
        click("entry-add-value", cx);
        cx.simulate_input("abc");
        click("entry-add", cx);
        assert_eq!(host.state.borrow().session.len(), 1);
        assert!(panel.read_with(cx, |panel, _| panel.open_row().is_some()));
        // × puts the two buttons back.
        click("entry-add-cancel", cx);
        assert!(panel.read_with(cx, |panel, _| panel.open_row().is_none()));
    }

    #[gpui::test]
    fn clear_all_empties_that_storage_only_after_confirmation(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        click("storage-tab-local", cx);
        click("entry-clear", cx);
        assert_eq!(
            cx.pending_prompt().map(|(message, _)| message),
            Some("Clear all localStorage?".to_string())
        );
        cx.simulate_prompt_answer("Cancel");
        cx.run_until_parked();
        assert_eq!(host.state.borrow().local.len(), 2);

        click("entry-clear", cx);
        cx.simulate_prompt_answer("OK");
        cx.run_until_parked();
        assert!(host.state.borrow().local.is_empty());
        assert_eq!(panel.read_with(cx, |panel, _| panel.entries_shown()), 0);
        assert_eq!(host.state.borrow().session.len(), 1);

        click("storage-tab-session", cx);
        click("entry-clear", cx);
        assert_eq!(
            cx.pending_prompt().map(|(message, _)| message),
            Some("Clear all sessionStorage?".to_string())
        );
        cx.simulate_prompt_answer("OK");
        cx.run_until_parked();
        assert!(host.state.borrow().session.is_empty());
    }

    // ── browser import ──────────────────────────────────────────────────────

    #[gpui::test]
    fn import_passes_chosen_browser_profile_and_domains_and_shows_result(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        click("import-hosts", cx);
        cx.simulate_input(" github , ,nowhere ");
        click("import-run", cx);
        assert_eq!(
            host.state.borrow().last_import,
            Some(BrowserImportOptions {
                browser: "chrome".into(),
                profile: Some("Default".into()),
                hosts: Some(vec!["github".into(), "nowhere".into()]),
                shared: None,
            })
        );
        panel.read_with(cx, |panel, _| {
            let bar = panel.import.as_ref().unwrap();
            assert!(!bar.busy);
            assert_eq!(bar.result.as_deref(), Some("✓ Imported 1 of 2. 1 skipped."));
        });
        assert!(cx.debug_bounds("import-result").is_some());
        assert!(names(&host.state.borrow().cookies).contains(&"from_chrome".to_string()));
    }

    #[gpui::test]
    fn buttons_are_not_clickable_while_importing(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        host.state.borrow_mut().hold_import = true;
        click("import-run", cx);
        panel.read_with(cx, |panel, _| {
            let bar = panel.import.as_ref().unwrap();
            assert!(bar.busy);
            assert_eq!(bar.result, None);
        });
        host.state.borrow_mut().last_import = None;
        click("import-run", cx);
        assert_eq!(host.state.borrow().last_import, None);
        // The selects are disabled too.
        click("import-browser", cx);
        assert_eq!(panel.read_with(cx, |panel, _| panel.open_select), None);
    }

    #[gpui::test]
    fn failed_import_call_shows_error_and_can_be_retried(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        host.state.borrow_mut().fail = Some("Keychain access denied".into());
        click("import-run", cx);
        panel.read_with(cx, |panel, _| {
            let bar = panel.import.as_ref().unwrap();
            assert!(!bar.busy);
            assert_eq!(bar.result.as_deref(), Some("⚠ Keychain access denied"));
        });
    }

    #[gpui::test]
    fn switching_browser_sets_profile_to_its_default_profile(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        // Chrome has two profiles, so its profile select is there.
        click("import-profile", cx);
        click("import-profile-0", cx);
        assert_eq!(
            panel.read_with(cx, |panel, _| panel
                .import
                .as_ref()
                .unwrap()
                .profile
                .clone()),
            "Profile 1"
        );
        click("import-browser", cx);
        click("import-browser-1", cx);
        panel.read_with(cx, |panel, _| {
            let bar = panel.import.as_ref().unwrap();
            assert_eq!(bar.browser_id, "firefox");
            assert_eq!(bar.profile, "abc.default");
            assert_eq!(panel.open_select, None);
        });
        click("import-run", cx);
        assert_eq!(
            host.state
                .borrow()
                .last_import
                .as_ref()
                .map(|o| o.browser.clone()),
            Some("firefox".to_string())
        );
    }

    #[gpui::test]
    fn open_select_closes_on_outside_click(cx: &mut TestAppContext) {
        let (_, panel, cx) = open(fixture(), cx);
        click("import-browser", cx);
        assert!(panel.read_with(cx, |panel, _| panel.open_select.is_some()));
        click("cookie-add", cx);
        panel.read_with(cx, |panel, _| {
            assert_eq!(panel.open_select, None);
            // The click went no further than closing the options.
            assert!(panel.editor.is_none());
        });
    }

    fn assert_gone(selector: &'static str, cx: &mut VisualTestContext) {
        assert!(
            cx.debug_bounds(selector).is_none(),
            "{selector} is on screen"
        );
    }

    #[gpui::test]
    fn import_row_exists_only_in_cookies_section(cx: &mut TestAppContext) {
        let (host, panel, cx) = open(fixture(), cx);
        assert!(cx.debug_bounds("import-run").is_some());
        click("storage-tab-local", cx);
        assert_gone("import-run", cx);
        assert_gone("cookie-add", cx);
        assert_eq!(host.state.borrow().last_import, None);
        assert!(panel.read_with(cx, |panel, _| panel.editor.is_none()));
    }

    #[gpui::test]
    fn profile_select_exists_only_with_two_or_more_profiles(cx: &mut TestAppContext) {
        let (_, panel, cx) = open(fixture(), cx);
        click("import-profile", cx);
        assert_eq!(
            panel.read_with(cx, |panel, _| panel.open_select),
            Some(SelectId::Profile)
        );
        click("import-profile-0", cx);
        click("import-browser", cx);
        // Firefox has one profile.
        click("import-browser-1", cx);
        assert_eq!(
            panel.read_with(cx, |panel, _| panel
                .import
                .as_ref()
                .unwrap()
                .browser_id
                .clone()),
            "firefox"
        );
        assert_gone("import-profile", cx);
        assert_eq!(panel.read_with(cx, |panel, _| panel.open_select), None);
    }

    #[gpui::test]
    fn does_not_render_import_row_when_no_browser_found(cx: &mut TestAppContext) {
        let mut state = fixture();
        state.browsers.clear();
        let (_, _, cx) = open(state, cx);
        assert!(cx.debug_bounds("import-run").is_none());
        assert!(cx.debug_bounds("cookie-add").is_some());
    }

    #[gpui::test]
    fn import_row_resets_after_leaving_and_returning_to_cookies_section(cx: &mut TestAppContext) {
        let (_, panel, cx) = open(fixture(), cx);
        click("import-hosts", cx);
        cx.simulate_input("github");
        click("import-run", cx);
        click("storage-tab-local", cx);
        assert!(panel.read_with(cx, |panel, _| panel.import.is_none()));
        click("storage-tab-cookies", cx);
        panel.read_with(cx, |panel, cx| {
            let bar = panel.import.as_ref().unwrap();
            assert_eq!(bar.result, None);
            assert_eq!(bar.hosts.read(cx).text(), "");
            assert_eq!(bar.browser_id, "chrome");
        });
    }
}
