//! Port of `src/renderer/src/components/BrowserImportModal.tsx` — one-click "bring your
//! logins over" import, Aside-style. Offered once after first-run onboarding (macOS only)
//! and reopened from the app menu. Cookies go into the shared browsing session; reading
//! the source browser's Safe Storage key makes macOS show its Keychain prompt. Saved
//! passwords are never read.
//!
//! The first-run offer waits until the provider onboarding modal closes: the host
//! notifies this view when that happens (it reads [`SetupHost::onboarded`] on render).

use std::rc::Rc;

use gpui::{
    AnyElement, Context, Empty, Entity, FontWeight, SharedString, Window, anchored, deferred, div,
    point, prelude::*, px, rgba, svg,
};
use rever_ui_kit::i18n::{Lang, import_error};
use rever_ui_kit::text_input::TextInput;
use rever_ui_state::Storage;

use crate::host::{BrowserId, BrowserImportOptions, BrowserImportResult, BrowserInfo, SetupHost};
use crate::ui::{
    Anchor, DISABLED_OPACITY, LookFn, SANS, Tokens, Z_MODAL, clickable, field_box, fill,
    group_thousands, link_button, select_box, select_list, shadow, text, use_button,
};

const OFFERED_KEY: &str = "rev:browser-import-offered";

/// `useBrowserImport`'s first value: the offer is open until it has been closed once,
/// and only on a Mac.
pub fn initially_open(storage: &dyn Storage, is_mac: bool) -> bool {
    storage.get(OFFERED_KEY).is_none() && is_mac
}

/// The profile a browser starts on: its `Default` one, else its first, else none.
pub fn default_profile(browser: Option<&BrowserInfo>) -> String {
    let Some(browser) = browser else {
        return String::new();
    };
    browser
        .profiles
        .iter()
        .find(|profile| profile.id == "Default")
        .or_else(|| browser.profiles.first())
        .map(|profile| profile.id.clone())
        .unwrap_or_default()
}

/// The line under the fields once an import has ended.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportOutcome {
    pub ok: bool,
    pub text: String,
    /// macOS privacy protection refused the read: offer the settings pane.
    pub privacy: bool,
    /// Cookies brought over, for the done screen's "완료" line.
    pub imported: u64,
    /// Cookies that could not be read, for its "건너뜀" line.
    pub skipped: u64,
}

/// The host's first line when macOS privacy protection refused the cookies DB.
const PRIVACY_DENIED: &str = "import.privacyDenied";

/// System Settings, Privacy and Security, Full Disk Access.
const FULL_DISK_ACCESS_URL: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles";

pub(super) fn empty_import(total: u64, lang: Lang) -> &'static str {
    if total == 0 {
        lang.t("import.empty")
    } else {
        lang.t("import.nothingImported")
    }
}

pub fn import_outcome(result: Result<BrowserImportResult, String>, lang: Lang) -> ImportOutcome {
    let failure = |text| ImportOutcome {
        ok: false,
        text,
        ..Default::default()
    };
    let refused = |error: Option<&str>| ImportOutcome {
        ok: false,
        text: import_error(error, lang),
        privacy: error.and_then(|e| e.lines().next()) == Some(PRIVACY_DENIED),
        ..Default::default()
    };
    let result = match result {
        Ok(result) => result,
        Err(message) => return refused(Some(&message)),
    };
    if !result.ok {
        return refused(result.error.as_deref());
    }
    if result.imported == 0 {
        if result.undecryptable > 0 && result.undecryptable == result.total {
            return failure(lang.t("import.unreadable").to_owned());
        }
        return failure(empty_import(result.total, lang).to_owned());
    }
    let mut text = fill(
        lang.t("import.done"),
        &[("n", &group_thousands(result.imported))],
    );
    if result.undecryptable > 0 {
        text.push_str(". ");
        text.push_str(&fill(
            lang.t("import.appBound"),
            &[("n", &group_thousands(result.undecryptable))],
        ));
        text.push('.');
    }
    ImportOutcome {
        ok: true,
        text,
        privacy: false,
        imported: result.imported,
        skipped: result.undecryptable,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpenSelect {
    Browser,
    Profile,
}

/// Which cookies to bring over: every site, or only the hosts the user types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SiteMode {
    All,
    Some,
}

/// The hosts typed for [`SiteMode::Some`], split on spaces and commas. Each is matched
/// as a substring of a cookie's domain, so `google` keeps `.google.com` and `mail.google.com`.
fn parse_hosts(text: &str) -> Vec<String> {
    text.split([' ', ',', '\n', '\t'])
        .map(str::trim)
        .filter(|host| !host.is_empty())
        .map(str::to_owned)
        .collect()
}

pub struct BrowserImportModal {
    host: Rc<dyn SetupHost>,
    storage: Rc<dyn Storage>,
    look: LookFn,
    /// `useBrowserImport`'s `open`.
    open: bool,
    /// On a Mac an empty browser list can mean that Full Disk Access is off. It says the same
    /// when there is no browser with cookies.
    mac: bool,
    /// Whether the last render showed the modal: the browsers are listed anew each time
    /// it appears.
    shown: bool,
    /// The Full Disk Access guide's "how to turn it on" steps are expanded.
    guide_open: bool,
    /// `None` until the list has arrived.
    browsers: Option<Vec<BrowserInfo>>,
    browser_id: Option<BrowserId>,
    profile: String,
    /// The 쿠키 data row's toggle: cookies are the one data type imported today.
    cookies_on: bool,
    /// All sites, or only the hosts in [`Self::hosts_field`].
    site_mode: SiteMode,
    /// The hosts to keep when [`SiteMode::Some`] is chosen.
    hosts_field: Entity<TextInput>,
    busy: bool,
    result: Option<ImportOutcome>,
    open_select: Option<OpenSelect>,
    browser_anchor: Anchor,
    profile_anchor: Anchor,
}

impl BrowserImportModal {
    pub fn new(
        host: Rc<dyn SetupHost>,
        storage: Rc<dyn Storage>,
        look: LookFn,
        cx: &mut Context<Self>,
    ) -> Self {
        let hosts_field = cx.new(|cx| TextInput::new("example.com", cx));
        Self {
            // `navigator.userAgent.includes('Mac')`
            open: initially_open(storage.as_ref(), cfg!(target_os = "macos")),
            mac: cfg!(target_os = "macos"),
            host,
            storage,
            look,
            shown: false,
            guide_open: false,
            browsers: None,
            browser_id: None,
            profile: String::new(),
            cookies_on: true,
            site_mode: SiteMode::All,
            hosts_field,
            busy: false,
            result: None,
            open_select: None,
            browser_anchor: Anchor::default(),
            profile_anchor: Anchor::default(),
        }
    }

    pub fn is_open(&self) -> bool {
        self.open
    }

    /// Open the modal again: the app menu's entry (`useBrowserImport.setState({ open: true })`).
    pub fn open(&mut self, cx: &mut Context<Self>) {
        self.open = true;
        cx.notify();
    }

    pub fn result(&self) -> Option<&ImportOutcome> {
        self.result.as_ref()
    }

    fn selected(&self) -> Option<&BrowserInfo> {
        let id = self.browser_id?;
        self.browsers
            .as_ref()?
            .iter()
            .find(|browser| browser.id == id)
    }

    /// The modal has just appeared: forget the last result and list the browsers.
    fn appeared(&mut self, cx: &mut Context<Self>) {
        self.result = None;
        self.guide_open = false;
        self.cookies_on = true;
        self.site_mode = SiteMode::All;
        let listed = self.host.browsers(cx);
        cx.spawn(async move |this, cx| {
            let list = listed.await;
            let _ = this.update(cx, |this, cx| {
                this.browser_id = list.first().map(|browser| browser.id);
                this.profile = default_profile(list.first());
                this.browsers = Some(list);
                cx.notify();
            });
        })
        .detach();
    }

    pub fn close(&mut self, cx: &mut Context<Self>) {
        // A failed write only means the offer comes back on the next start.
        let _ = self.storage.set(OFFERED_KEY, "1");
        self.open = false;
        self.open_select = None;
        self.guide_open = false;
        cx.notify();
    }

    fn run(&mut self, cx: &mut Context<Self>) {
        let Some(browser) = self.browser_id else {
            return;
        };
        if !self.cookies_on {
            return;
        }
        let hosts = match self.site_mode {
            SiteMode::All => None,
            SiteMode::Some => {
                let list = parse_hosts(self.hosts_field.read(cx).text());
                (!list.is_empty()).then_some(list)
            }
        };
        self.busy = true;
        self.result = None;
        self.open_select = None;
        self.guide_open = false;
        cx.notify();
        let lang = (self.look)(cx).lang;
        let imported = self.host.browser_import(
            BrowserImportOptions {
                browser,
                profile: Some(self.profile.clone()),
                hosts,
                shared: Some(true),
            },
            cx,
        );
        cx.spawn(async move |this, cx| {
            let outcome = import_outcome(imported.await, lang);
            let _ = this.update(cx, |this, cx| {
                this.result = Some(outcome);
                this.busy = false;
                cx.notify();
            });
        })
        .detach();
    }

    fn toggle_select(&mut self, which: OpenSelect, cx: &mut Context<Self>) {
        self.open_select = (self.open_select != Some(which)).then_some(which);
        cx.notify();
    }

    fn dismiss_select(&mut self, cx: &mut Context<Self>) {
        self.open_select = None;
        cx.notify();
    }

    fn pick_browser(&mut self, index: usize, cx: &mut Context<Self>) {
        let browser = self.browsers.as_ref().and_then(|list| list.get(index));
        if let Some(browser) = browser {
            self.browser_id = Some(browser.id);
            self.profile = default_profile(Some(browser));
        }
        self.dismiss_select(cx);
    }

    fn pick_profile(&mut self, index: usize, cx: &mut Context<Self>) {
        let profile = self
            .selected()
            .and_then(|browser| browser.profiles.get(index));
        if let Some(profile) = profile {
            self.profile = profile.id.clone();
        }
        self.dismiss_select(cx);
    }

    fn toggle_cookies(&mut self, cx: &mut Context<Self>) {
        self.cookies_on = !self.cookies_on;
        cx.notify();
    }

    fn set_site_mode(&mut self, mode: SiteMode, cx: &mut Context<Self>) {
        self.site_mode = mode;
        cx.notify();
    }
}

/// The result card once cookies have been imported: a 완료 line with the count, and a
/// 건너뜀 line when some could not be read.
fn done_screen(result: Option<&ImportOutcome>, tokens: &Tokens, lang: Lang) -> gpui::Div {
    let theme = tokens.theme;
    let imported = result.map_or(0, |result| result.imported);
    let skipped = result.map_or(0, |result| result.skipped);
    let badge = |label: &'static str, color| {
        div()
            .flex_none()
            .px(px(8.0))
            .py(px(1.0))
            .rounded_full()
            .border_1()
            .border_color(color)
            .text_color(color)
            .text_size(px(11.0))
            .child(label)
    };
    let line = |badge_el: gpui::Div, body: String| {
        div()
            .flex()
            .items_center()
            .gap(px(8.0))
            .child(badge_el)
            .child(div().text_size(px(12.5)).child(body))
    };
    let mut card = div()
        .debug_selector(|| "import-result".into())
        .mt(px(12.0))
        .flex()
        .flex_col()
        .gap(px(8.0))
        .p(px(14.0))
        .rounded(px(11.0))
        .border_1()
        .border_color(theme.border_2)
        .bg(theme.bg_bar)
        .child(line(
            badge(lang.t("import.badgeDone"), tokens.status_ok),
            fill(lang.t("import.done"), &[("n", &group_thousands(imported))]),
        ));
    if skipped > 0 {
        card = card.child(line(
            badge(lang.t("import.badgeSkipped"), theme.status_warn),
            fill(
                lang.t("import.skippedLine"),
                &[("n", &group_thousands(skipped))],
            ),
        ));
    }
    card
}

/// What the guide says above its steps, when macOS refused the data of `browser` and when no
/// browser was found at all. Nobody knows why none was found, so that is only an "if".
fn guide_text(browser: Option<&str>, lang: Lang) -> (String, &'static str) {
    match browser {
        Some(browser) => (
            fill(lang.t("import.privacyTitle"), &[("browser", browser)]),
            lang.t("import.privacySub"),
        ),
        None => (lang.t("import.none").to_owned(), lang.t("import.noneSub")),
    }
}

/// The flat guide shown when macOS privacy protection may have hidden the browsers or refused
/// the cookies file of `browser`: Full Disk Access is the one setting that lets an app read
/// another app's data and that the user can add an app to by hand. A one-line summary with an
/// Open System Settings button, and a disclosure that reveals the steps. `retry`, inside the
/// last step, runs again what was refused.
fn privacy_guide(
    browser: Option<&str>,
    steps_open: bool,
    busy: bool,
    tokens: &Tokens,
    lang: Lang,
    retry: fn(&mut BrowserImportModal, &mut Context<BrowserImportModal>),
    cx: &mut Context<BrowserImportModal>,
) -> gpui::Div {
    let theme = tokens.theme;
    let (title, sub) = guide_text(browser, lang);
    let step3 = lang.t("import.privacyStep3");
    let (before, after) = step3.split_once("{retry}").unwrap_or((step3, ""));
    let step = |n: &'static str, body: AnyElement| {
        div()
            .flex()
            .gap(px(8.0))
            .child(
                div()
                    .flex_none()
                    .min_w(px(14.0))
                    .text_color(theme.text_2)
                    .child(n),
            )
            .child(div().flex_1().child(body))
    };
    let steps = div()
        .mt(px(10.0))
        .flex()
        .flex_col()
        .gap(px(9.0))
        .text_size(px(12.5))
        .line_height(px(17.0))
        .child(step("1", lang.t("import.privacyStep1").into_any_element()))
        .child(step("2", lang.t("import.privacyStep2").into_any_element()))
        .child(step(
            "3",
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .child(before)
                .child(
                    clickable("import-retry")
                        .underline()
                        .text_color(theme.accent)
                        .map(|link| {
                            if busy {
                                link.opacity(DISABLED_OPACITY)
                            } else {
                                link.cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| retry(this, cx)))
                            }
                        })
                        .child(lang.t("import.retry")),
                )
                .child(after)
                .into_any_element(),
        ));
    div()
        .debug_selector(|| "import-result".into())
        .mt(px(12.0))
        .flex()
        .flex_col()
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(12.0))
                .child(
                    svg()
                        .path("icons/lock.svg")
                        .size(px(26.0))
                        .flex_none()
                        .text_color(theme.text_2),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(2.0))
                        .child(
                            div()
                                .font_weight(FontWeight::BOLD)
                                .text_size(px(14.0))
                                .text_color(theme.text)
                                .child(title),
                        )
                        .child(
                            div()
                                .text_size(px(12.5))
                                .text_color(theme.text_2)
                                .child(sub),
                        ),
                )
                .child(
                    use_button(
                        "import-privacy-settings",
                        lang.t("import.privacySettings"),
                        tokens,
                    )
                    .cursor_pointer()
                    .on_click(|_, _, cx| cx.open_url(FULL_DISK_ACCESS_URL)),
                ),
        )
        .child(
            clickable("import-guide-steps")
                .mt(px(12.0))
                .cursor_pointer()
                .text_size(px(12.0))
                .text_color(theme.text_2)
                .child(lang.t("import.privacyGuide"))
                .on_click(cx.listener(|this, _, _, cx| {
                    this.guide_open = !this.guide_open;
                    cx.notify();
                })),
        )
        .when(steps_open, |guide| guide.child(steps))
}

impl Render for BrowserImportModal {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // The first-run offer waits until the provider onboarding modal closes.
        let visible = self.open && self.host.onboarded(cx);
        if visible && !self.shown {
            self.appeared(cx);
        }
        self.shown = visible;
        if !visible {
            return Empty.into_any_element();
        }
        let look = (self.look)(cx);
        let tokens = Tokens::resolve(look.theme_mode, window);
        let theme = tokens.theme;
        let lang = look.lang;
        let busy = self.busy;
        let done = self.result.as_ref().is_some_and(|result| result.ok);
        let none_found = self.browsers.as_ref().is_some_and(Vec::is_empty);
        let any_found = self.browsers.as_ref().is_some_and(|list| !list.is_empty());

        // `selectStyle`
        let select = |id, label: SharedString, anchor: &Anchor, disabled: bool| {
            select_box(id, label, anchor, disabled)
                .px(px(8.0))
                .py(px(5.0))
                .rounded(px(6.0))
                .bg(theme.bg_bar)
                .border_color(theme.border_2)
                .text_size(px(12.0))
                .line_height(px(15.0))
                .text_color(theme.text)
        };

        let selected = self.selected().cloned();
        let mut list: Option<AnyElement> = None;

        // Everything between the title row and the footer.
        let body: AnyElement = if none_found && self.mac {
            privacy_guide(
                None,
                self.guide_open,
                busy,
                &tokens,
                lang,
                Self::appeared,
                cx,
            )
            .into_any_element()
        } else if none_found {
            div()
                .mt(px(16.0))
                .text_size(px(12.0))
                .line_height(px(14.0))
                .child(lang.t("import.none"))
                .into_any_element()
        } else if done {
            done_screen(self.result.as_ref(), &tokens, lang).into_any_element()
        } else {
            // ── 원본 (source) row: the browser and, when it has more than one, the profile ──
            let browser_disabled = busy || self.browsers.is_none();
            let browser_label = selected
                .as_ref()
                .map(|browser| browser.name.clone())
                .unwrap_or_default();
            let mut source =
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.0))
                    .mt(px(16.0))
                    .child(
                        text(12.0)
                            .flex_none()
                            .text_color(theme.text_2)
                            .child(lang.t("import.source")),
                    )
                    // A neutral mark for the source browser.
                    .child(
                        div()
                            .size(px(14.0))
                            .flex_none()
                            .rounded_full()
                            .bg(theme.accent),
                    )
                    .child(
                        select(
                            "import-browser",
                            browser_label.into(),
                            &self.browser_anchor,
                            browser_disabled,
                        )
                        .flex_1()
                        .when(!browser_disabled, |select| {
                            select.on_click(cx.listener(|this, _, _, cx| {
                                this.toggle_select(OpenSelect::Browser, cx)
                            }))
                        }),
                    );
            if self.open_select == Some(OpenSelect::Browser) {
                let browsers = self.browsers.as_deref().unwrap_or_default();
                let options: Vec<SharedString> =
                    browsers.iter().map(|b| b.name.clone().into()).collect();
                list = Some(select_list(
                    "import-browser-list",
                    &options,
                    browsers.iter().position(|b| Some(b.id) == self.browser_id),
                    &self.browser_anchor,
                    &tokens,
                    cx,
                    Self::pick_browser,
                    Self::dismiss_select,
                ));
            }
            if let Some(browser) = selected.as_ref().filter(|b| b.profiles.len() > 1) {
                let at = browser.profiles.iter().position(|p| p.id == self.profile);
                let label = browser
                    .profiles
                    .get(at.unwrap_or(0))
                    .map(|profile| profile.name.clone())
                    .unwrap_or_default();
                source = source.child(
                    select("import-profile", label.into(), &self.profile_anchor, busy)
                        .flex_none()
                        .when(!busy, |select| {
                            select.on_click(cx.listener(|this, _, _, cx| {
                                this.toggle_select(OpenSelect::Profile, cx)
                            }))
                        }),
                );
                if self.open_select == Some(OpenSelect::Profile) {
                    let options: Vec<SharedString> = browser
                        .profiles
                        .iter()
                        .map(|p| p.name.clone().into())
                        .collect();
                    list = Some(select_list(
                        "import-profile-list",
                        &options,
                        at,
                        &self.profile_anchor,
                        &tokens,
                        cx,
                        Self::pick_profile,
                        Self::dismiss_select,
                    ));
                }
            }

            // ── data card: the 쿠키 row with its toggle, then the 사이트 sub-row ──
            let on = self.cookies_on;
            let cookie_row = div()
                .flex()
                .items_center()
                .gap(px(10.0))
                .px(px(12.0))
                .py(px(11.0))
                .child(text(13.0).child(lang.t("import.cookies")))
                .child(div().flex_1())
                .child(
                    clickable("import-cookies-toggle")
                        .w(px(34.0))
                        .h(px(20.0))
                        .flex_none()
                        .rounded(px(10.0))
                        .relative()
                        .border_1()
                        .border_color(if on { theme.accent } else { theme.border_2 })
                        .bg(if on { theme.accent } else { theme.surface_3 })
                        .when(!busy, |toggle| {
                            toggle
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| this.toggle_cookies(cx)))
                        })
                        .child(
                            div()
                                .absolute()
                                .top(px(2.0))
                                .left(if on { px(16.0) } else { px(2.0) })
                                .size(px(14.0))
                                .rounded_full()
                                .bg(if on { theme.bg } else { theme.text_2 }),
                        ),
                );
            let seg_disabled = busy || !on;
            let site_seg = |id: &'static str, label: &'static str, active: bool| {
                clickable(id)
                    .px(px(10.0))
                    .py(px(3.0))
                    .rounded(px(6.0))
                    .text_size(px(12.0))
                    .text_color(if active { theme.text } else { theme.text_2 })
                    .when(active, |seg| {
                        seg.bg(theme.bg_bar).font_weight(FontWeight::MEDIUM)
                    })
                    .child(label)
            };
            let all_seg = site_seg(
                "import-sites-all",
                lang.t("import.allSites"),
                self.site_mode == SiteMode::All,
            )
            .when(!seg_disabled, |seg| {
                seg.cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| this.set_site_mode(SiteMode::All, cx)))
            });
            let some_seg = site_seg(
                "import-sites-some",
                lang.t("import.someSites"),
                self.site_mode == SiteMode::Some,
            )
            .when(!seg_disabled, |seg| {
                seg.cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| this.set_site_mode(SiteMode::Some, cx)))
            });
            let site_row = div()
                .flex()
                .items_center()
                .gap(px(10.0))
                .px(px(12.0))
                .py(px(9.0))
                .pl(px(40.0))
                .border_t_1()
                .border_color(theme.border_2)
                .when(!on, |row| row.opacity(DISABLED_OPACITY))
                .child(
                    text(12.0)
                        .text_color(theme.text_2)
                        .child(lang.t("import.sites")),
                )
                .child(div().flex_1())
                .child(
                    div()
                        .flex()
                        .flex_none()
                        .gap(px(2.0))
                        .p(px(2.0))
                        .rounded(px(8.0))
                        .bg(theme.surface_3)
                        .child(all_seg)
                        .child(some_seg),
                );
            let mut data_card = div()
                .mt(px(14.0))
                .rounded(px(11.0))
                .border_1()
                .border_color(theme.border_2)
                .bg(theme.bg_bar)
                .child(cookie_row)
                .child(site_row);
            if on && self.site_mode == SiteMode::Some {
                data_card = data_card.child(
                    div()
                        .px(px(12.0))
                        .py(px(9.0))
                        .pl(px(40.0))
                        .border_t_1()
                        .border_color(theme.border_2)
                        .child(
                            field_box(28.0, 8.0)
                                .w_full()
                                .rounded(px(6.0))
                                .bg(tokens.surface)
                                .border_color(theme.border_2)
                                .text_size(px(13.0))
                                .text_color(theme.text)
                                .child(self.hosts_field.clone()),
                        ),
                );
            }

            let mut body = div().flex().flex_col().child(source).child(data_card);
            if let Some(result) = self.result.as_ref() {
                if result.privacy {
                    let browser = selected
                        .as_ref()
                        .map_or("Chrome", |browser| browser.name.as_str());
                    body = body.child(privacy_guide(
                        Some(browser),
                        self.guide_open,
                        busy,
                        &tokens,
                        lang,
                        Self::run,
                        cx,
                    ));
                } else if !result.ok {
                    body = body.child(
                        div()
                            .debug_selector(|| "import-result".into())
                            .mt(px(12.0))
                            .text_size(px(12.0))
                            .line_height(px(14.0))
                            .text_color(theme.status_error)
                            .child(result.text.clone()),
                    );
                }
            }
            body.into_any_element()
        };

        // ── footer: close (나중에 / 취소 / 완료) and, unless done, the primary 가져오기 ──
        let can_run = any_found && self.cookies_on;
        let run = (!done && can_run).then(|| {
            let label = if busy {
                lang.t("import.running")
            } else {
                lang.t("import.run")
            };
            use_button("import-run", label, &tokens).map(|button| {
                if busy {
                    button.opacity(DISABLED_OPACITY)
                } else {
                    button
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| this.run(cx)))
                }
            })
        });
        let close_label = if done {
            lang.t("import.close")
        } else if busy {
            lang.t("import.cancel")
        } else {
            lang.t("import.later")
        };
        let footer = div()
            .flex()
            .items_center()
            .justify_end()
            .gap(px(12.0))
            .mt(px(16.0))
            .child(
                link_button("import-close", close_label, false, &tokens)
                    .on_click(cx.listener(|this, _, _, cx| this.close(cx))),
            )
            .children(run);

        // The onboarding modal's `card`, with the title row and its close control.
        let card = div()
            .id("import-card")
            .debug_selector(|| "import-card".into())
            .w(px(420.0))
            .max_w_full()
            .max_h_full()
            .overflow_y_scroll()
            .p(px(18.0))
            .rounded(px(14.0))
            .bg(theme.bg_bar)
            .border_1()
            .border_color(theme.border)
            .text_color(theme.text)
            .shadow(vec![shadow(16.0, 48.0, rgba(0x0000008c))])
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(16.0))
                            .line_height(px(20.0))
                            .font_weight(FontWeight::BOLD)
                            .child(lang.t("import.title")),
                    )
                    .child(
                        clickable("import-x")
                            .flex_none()
                            .text_size(px(14.0))
                            .text_color(theme.text_2)
                            .cursor_pointer()
                            .child("✕")
                            .on_click(cx.listener(|this, _, _, cx| this.close(cx))),
                    ),
            )
            .child(body)
            .child(footer);

        let viewport = window.viewport_size();
        let backdrop = div()
            .w(viewport.width)
            .h(viewport.height)
            .p(px(16.0))
            .flex()
            .items_center()
            .justify_center()
            .bg(rgba(0x00000099))
            .font_family(SANS)
            .text_size(px(13.0))
            .occlude()
            .child(card)
            // After the card, so the open list covers it.
            .children(list);
        deferred(anchored().position(point(px(0.0), px(0.0))).child(backdrop))
            .with_priority(Z_MODAL)
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use rever_ui_state::MemoryStorage;

    use super::*;
    use crate::host::BrowserProfileInfo;

    fn browser(profiles: &[&str]) -> BrowserInfo {
        BrowserInfo {
            id: BrowserId::Chrome,
            name: "Chrome".to_owned(),
            profiles: profiles
                .iter()
                .map(|id| BrowserProfileInfo {
                    id: (*id).to_owned(),
                    name: format!("{id} name"),
                })
                .collect(),
        }
    }

    fn imported(imported: u64, undecryptable: u64) -> Result<BrowserImportResult, String> {
        Ok(BrowserImportResult {
            ok: true,
            imported,
            undecryptable,
            ..Default::default()
        })
    }

    #[test]
    fn starts_open_only_on_mac_when_never_dismissed() {
        let storage = MemoryStorage::new();
        assert!(initially_open(&storage, true));
        assert!(!initially_open(&storage, false));
        storage.set("rev:browser-import-offered", "1").unwrap();
        assert!(!initially_open(&storage, true));
        // Any stored value counts, an empty one too (`getItem(...) === null`).
        storage.set("rev:browser-import-offered", "").unwrap();
        assert!(!initially_open(&storage, true));
    }

    #[test]
    fn default_profile_is_default_or_else_first_profile() {
        assert_eq!(
            default_profile(Some(&browser(&["Profile 1", "Default"]))),
            "Default"
        );
        assert_eq!(
            default_profile(Some(&browser(&["Profile 1", "Profile 2"]))),
            "Profile 1"
        );
        assert_eq!(default_profile(Some(&browser(&[]))), "");
        assert_eq!(default_profile(None), "");
    }

    #[test]
    fn zero_imports_distinguish_an_empty_source_from_skipped_items() {
        for (total, unreadable, en, ko) in [
            (0, 0, "No cookies were found.", "쿠키를 찾지 못했습니다."),
            (
                4,
                0,
                "No cookies could be imported.",
                "가져올 수 있는 쿠키가 없습니다.",
            ),
            (
                4,
                4,
                "No cookies could be read.",
                "읽을 수 있는 쿠키가 없습니다.",
            ),
        ] {
            let result = BrowserImportResult {
                ok: true,
                total,
                undecryptable: unreadable,
                ..Default::default()
            };
            for (lang, reason) in [(Lang::En, en), (Lang::Ko, ko)] {
                let outcome = import_outcome(Ok(result.clone()), lang);
                assert!(!outcome.ok);
                assert_eq!(outcome.text, reason);
            }
        }
    }

    #[test]
    fn import_errors_use_the_first_line_and_shorten_the_home_directory() {
        let home = std::env::home_dir().unwrap();
        let error = format!("  Cannot read {}/Work  \r\nMore details", home.display());
        let outcome = import_outcome(Err(error), Lang::En);
        assert!(!outcome.ok);
        assert_eq!(outcome.text, "Cannot read ~/Work");
        let long = "가".repeat(161);
        let error = format!("{}/{}", home.display(), long);
        assert_eq!(
            import_outcome(Err(error), Lang::Ko).text,
            format!("~/{}", "가".repeat(158))
        );
    }

    #[test]
    fn unsupported_browser_and_blank_errors_follow_the_ui_language() {
        for (lang, unsupported, fallback) in [
            (
                Lang::En,
                "Only Chromium browsers can be imported yet.",
                "Cookie import failed.",
            ),
            (
                Lang::Ko,
                "아직은 Chromium 계열 브라우저만 가져올 수 있습니다.",
                "쿠키 가져오기에 실패했습니다.",
            ),
        ] {
            let error = "import.unsupportedBrowser".to_owned();
            assert_eq!(import_outcome(Err(error), lang).text, unsupported);
            assert_eq!(import_outcome(Err("  \nmore".into()), lang).text, fallback);
        }
    }

    #[test]
    fn a_privacy_refusal_offers_the_settings_pane() {
        let code = "import.privacyDenied\nmacOS refused access to the cookies DB";
        for lang in [Lang::En, Lang::Ko] {
            let outcome = import_outcome(Err(code.to_owned()), lang);
            assert!(!outcome.ok);
            assert!(outcome.privacy);
            assert_eq!(outcome.text, lang.t("import.privacyDenied"));
            let failed = BrowserImportResult {
                ok: false,
                error: Some(code.to_owned()),
                ..Default::default()
            };
            assert!(import_outcome(Ok(failed), lang).privacy);
        }
        for other in [
            "import.dbUnreadable",
            "import.keychainDenied",
            "authorization denied",
        ] {
            assert!(
                !import_outcome(Err(other.to_owned()), Lang::En).privacy,
                "{other}"
            );
        }
    }

    #[test]
    fn host_error_codes_become_a_sentence_in_the_ui_language() {
        let error = "import.keychainDenied\nthe keychain did not give \"Chrome Safe Storage\"";
        assert_eq!(
            import_outcome(Err(error.to_owned()), Lang::En).text,
            "Keychain access was not allowed. Allow it and try again."
        );
        assert_eq!(
            import_outcome(Err(error.to_owned()), Lang::Ko).text,
            "Keychain 접근이 허용되지 않았습니다. 허용한 뒤 다시 시도해 주세요."
        );
        for code in rever_ui_kit::i18n::HOST_ERROR_CODES {
            let text = import_outcome(Err(format!("{code}\ndetail")), Lang::Ko).text;
            assert_ne!(text, code, "{code} has no Korean line");
            assert!(!text.contains("detail"));
        }
    }

    #[test]
    fn success_shows_imported_cookie_count_with_thousands_separators() {
        assert_eq!(
            import_outcome(imported(12_345, 0), Lang::En),
            ImportOutcome {
                ok: true,
                text: "Imported 12,345 cookies".to_owned(),
                privacy: false,
                imported: 12_345,
                skipped: 0,
            }
        );
        assert_eq!(
            import_outcome(imported(7, 0), Lang::Ko).text,
            "쿠키 7개를 가져왔습니다"
        );
    }

    #[test]
    fn appends_count_of_undecryptable_cookies() {
        assert_eq!(
            import_outcome(imported(980, 1_204), Lang::En).text,
            "Imported 980 cookies. 1,204 could not be decrypted."
        );
    }

    #[test]
    fn failure_preserves_the_host_reason_unless_empty() {
        let failed = |error: Option<&str>| {
            import_outcome(
                Ok(BrowserImportResult {
                    ok: false,
                    imported: 5,
                    error: error.map(str::to_owned),
                    ..Default::default()
                }),
                Lang::En,
            )
        };
        assert_eq!(
            failed(Some("Keychain access denied")),
            ImportOutcome {
                ok: false,
                text: "Keychain access denied".to_owned(),
                privacy: false,
                imported: 0,
                skipped: 0,
            }
        );
        assert_eq!(failed(Some("  Busy  \nDetails")).text, "Busy");
        for error in [None, Some(""), Some("   ")] {
            assert_eq!(failed(error).text, "Cookie import failed.");
        }
    }

    #[test]
    fn shows_message_when_call_itself_fails() {
        assert_eq!(
            import_outcome(Err("IPC channel closed".to_owned()), Lang::Ko),
            ImportOutcome {
                ok: false,
                text: "IPC channel closed".to_owned(),
                privacy: false,
                imported: 0,
                skipped: 0,
            }
        );
    }

    #[test]
    fn parse_hosts_splits_on_spaces_and_commas_and_drops_blanks() {
        assert_eq!(
            parse_hosts("  google.com,  naver.com  mail.x "),
            vec!["google.com", "naver.com", "mail.x"]
        );
        assert!(parse_hosts("   ,  \n ").is_empty());
    }

    #[test]
    fn a_done_outcome_keeps_the_imported_and_skipped_counts() {
        let outcome = import_outcome(imported(1_500, 3), Lang::En);
        assert!(outcome.ok);
        assert_eq!(outcome.imported, 1_500);
        assert_eq!(outcome.skipped, 3);
    }
}

#[cfg(test)]
mod view_tests {
    use std::cell::Cell;

    use gpui::{Entity, Modifiers, TestAppContext, VisualTestContext};
    use rever_ui_state::MemoryStorage;

    use super::*;
    use crate::host::BrowserProfileInfo;
    use crate::ui::testing::{FakeHost, click, elsewhere, look, stage};

    fn profile(id: &str, name: &str) -> BrowserProfileInfo {
        BrowserProfileInfo {
            id: id.to_owned(),
            name: name.to_owned(),
        }
    }

    /// Chrome with two profiles (the second is `Default`) and Arc with one.
    fn two_browsers() -> Vec<BrowserInfo> {
        vec![
            BrowserInfo {
                id: BrowserId::Chrome,
                name: "Chrome".to_owned(),
                profiles: vec![profile("Profile 1", "Work"), profile("Default", "Personal")],
            },
            BrowserInfo {
                id: BrowserId::Arc,
                name: "Arc".to_owned(),
                profiles: vec![profile("Default", "Default")],
            },
        ]
    }

    struct Fixture {
        host: Rc<FakeHost>,
        storage: Rc<MemoryStorage>,
    }

    /// A host past onboarding, with the offer already closed once: the tests open the
    /// modal themselves, so they do not depend on the platform they run on.
    fn fixture(browsers: Vec<BrowserInfo>) -> Fixture {
        let host = Rc::new(FakeHost::default());
        host.onboarded.set(true);
        *host.browsers.borrow_mut() = browsers;
        let storage = Rc::new(MemoryStorage::new());
        storage.set(OFFERED_KEY, "1").unwrap();
        Fixture { host, storage }
    }

    fn modal<'a>(
        fixture: &Fixture,
        cx: &'a mut TestAppContext,
    ) -> (
        Entity<BrowserImportModal>,
        Rc<Cell<usize>>,
        &'a mut VisualTestContext,
    ) {
        modal_on(fixture, true, cx)
    }

    /// [`modal`] on a Mac or on another platform.
    fn modal_on<'a>(
        fixture: &Fixture,
        mac: bool,
        cx: &'a mut TestAppContext,
    ) -> (
        Entity<BrowserImportModal>,
        Rc<Cell<usize>>,
        &'a mut VisualTestContext,
    ) {
        let (host, storage) = (fixture.host.clone(), fixture.storage.clone());
        let (modal, presses, cx) = stage(cx, move |cx| {
            let mut modal = BrowserImportModal::new(host, storage, look(), cx);
            modal.mac = mac;
            modal
        });
        modal.update(cx, |modal, cx| modal.open(cx));
        cx.run_until_parked();
        (modal, presses, cx)
    }

    #[gpui::test]
    fn does_not_start_open_when_offer_already_dismissed(cx: &mut TestAppContext) {
        let fixture = fixture(two_browsers());
        let (host, storage) = (fixture.host.clone(), fixture.storage.clone());
        let (modal, _, cx) = stage(cx, move |cx| {
            BrowserImportModal::new(host, storage, look(), cx)
        });
        assert!(!modal.read_with(cx, |modal, _| modal.is_open()));
        assert!(cx.debug_bounds("import-card").is_none());
        assert!(fixture.host.calls().is_empty());
    }

    #[gpui::test]
    fn stays_hidden_while_open_until_onboarding_ends(cx: &mut TestAppContext) {
        let fixture = fixture(two_browsers());
        fixture.host.onboarded.set(false);
        let (modal, presses, cx) = modal(&fixture, cx);
        assert!(modal.read_with(cx, |modal, _| modal.is_open()));
        assert!(fixture.host.calls().is_empty());
        cx.simulate_click(elsewhere(), Modifiers::none());
        assert_eq!(presses.get(), 1);

        // Onboarding closes: the host notifies the view, which lists the browsers.
        fixture.host.onboarded.set(true);
        modal.update(cx, |_, cx| cx.notify());
        cx.run_until_parked();
        assert_eq!(fixture.host.calls(), ["browsers"]);
        assert!(cx.debug_bounds("import-run").is_some());
    }

    #[gpui::test]
    fn opens_with_first_browser_and_its_default_profile_selected(cx: &mut TestAppContext) {
        let fixture = fixture(two_browsers());
        let (modal, presses, cx) = modal(&fixture, cx);
        modal.read_with(cx, |modal, _| {
            assert_eq!(modal.browser_id, Some(BrowserId::Chrome));
            assert_eq!(modal.profile, "Default");
        });
        // Two profiles: the second select is there.
        assert!(cx.debug_bounds("import-profile").is_some());
        let card = cx.debug_bounds("import-card").unwrap();
        assert_eq!(card.size.width, px(420.0));
        // Nothing under the modal takes the mouse.
        cx.simulate_click(elsewhere(), Modifiers::none());
        assert_eq!(presses.get(), 0);
    }

    #[gpui::test]
    fn changing_browser_resets_profile_to_its_default(cx: &mut TestAppContext) {
        let fixture = fixture(two_browsers());
        let (modal, _, cx) = modal(&fixture, cx);
        modal.update(cx, |modal, cx| {
            modal.pick_profile(0, cx);
            assert_eq!(modal.profile, "Profile 1");
        });
        click("import-browser", cx);
        assert_eq!(
            modal.read_with(cx, |modal, _| modal.open_select),
            Some(OpenSelect::Browser)
        );
        // The list opens under the select, as wide as it.
        let select = cx.debug_bounds("import-browser").unwrap();
        let list = cx.debug_bounds("import-browser-list").unwrap();
        // The centered card can sit on a half pixel; the list snaps to a whole one.
        assert!((list.top() - select.bottom() - px(2.0)).abs() < px(1.0));
        assert!((list.left() - select.left()).abs() < px(1.0));
        assert_eq!(list.size.width, select.size.width);

        click("import-browser-list-1", cx);
        modal.read_with(cx, |modal, _| {
            assert_eq!(modal.browser_id, Some(BrowserId::Arc));
            assert_eq!(modal.profile, "Default");
            assert_eq!(modal.open_select, None);
        });
    }

    #[gpui::test]
    fn browser_with_single_profile_has_no_profile_select(cx: &mut TestAppContext) {
        let fixture = fixture(two_browsers().split_off(1));
        let (_, _, cx) = modal(&fixture, cx);
        assert!(cx.debug_bounds("import-browser").is_some());
        assert!(cx.debug_bounds("import-profile").is_none());
    }

    #[gpui::test]
    fn clicking_outside_list_closes_only_the_list(cx: &mut TestAppContext) {
        let fixture = fixture(two_browsers());
        let (modal, _, cx) = modal(&fixture, cx);
        click("import-profile", cx);
        assert_eq!(
            modal.read_with(cx, |modal, _| modal.open_select),
            Some(OpenSelect::Profile)
        );
        // On the Import button: the press closes the list and goes no further.
        click("import-run", cx);
        modal.read_with(cx, |modal, _| {
            assert_eq!(modal.open_select, None);
            assert!(modal.is_open());
        });
        assert_eq!(fixture.host.calls(), ["browsers"]);
    }

    #[gpui::test]
    fn import_brings_chosen_browser_and_profile_into_shared_session(cx: &mut TestAppContext) {
        let fixture = fixture(two_browsers());
        *fixture.host.import.borrow_mut() = Some(Ok(BrowserImportResult {
            ok: true,
            imported: 1_500,
            undecryptable: 3,
            total: 1_503,
            ..Default::default()
        }));
        let (modal, _, cx) = modal(&fixture, cx);
        click("import-run", cx);
        assert_eq!(
            fixture.host.calls().last().unwrap(),
            r#"browser_import {"browser":"chrome","profile":"Default","shared":true}"#
        );
        modal.read_with(cx, |modal, _| {
            assert!(!modal.busy);
            assert_eq!(
                modal.result(),
                Some(&ImportOutcome {
                    ok: true,
                    text: "Imported 1,500 cookies. 3 could not be decrypted.".to_owned(),
                    privacy: false,
                    imported: 1_500,
                    skipped: 3,
                })
            );
        });
        assert!(cx.debug_bounds("import-result").is_some());
    }

    #[gpui::test]
    fn zero_imports_show_an_error_and_keep_the_form_open(cx: &mut TestAppContext) {
        let fixture = fixture(two_browsers());
        *fixture.host.import.borrow_mut() = Some(Ok(BrowserImportResult {
            ok: true,
            ..Default::default()
        }));
        let (modal, _, cx) = modal(&fixture, cx);
        modal.update(cx, |modal, _| {
            modal.look = Rc::new(|cx| crate::ui::Look {
                lang: Lang::Ko,
                ..look()(cx)
            });
        });
        click("import-run", cx);
        modal.read_with(cx, |modal, _| {
            let result = modal.result().unwrap();
            assert!(!result.ok);
            assert_eq!(result.text, "쿠키를 찾지 못했습니다.");
        });
        assert!(cx.debug_bounds("import-result").is_some());
        assert!(cx.debug_bounds("import-run").is_some());
    }

    #[gpui::test]
    fn after_success_import_button_goes_and_only_close_remains(cx: &mut TestAppContext) {
        let fixture = fixture(two_browsers());
        let (modal, _, cx) = modal(&fixture, cx);
        click("import-run", cx);
        assert!(cx.debug_bounds("import-run").is_none());
        let imports = fixture
            .host
            .calls()
            .iter()
            .filter(|call| call.starts_with("browser_import"))
            .count();
        assert_eq!(imports, 1);
        click("import-close", cx);
        assert!(!modal.read_with(cx, |modal, _| modal.is_open()));
    }

    #[gpui::test]
    fn privacy_refusal_shows_a_button_to_the_settings_pane(cx: &mut TestAppContext) {
        let fixture = fixture(two_browsers());
        *fixture.host.import.borrow_mut() = Some(Err(
            "import.privacyDenied\nmacOS refused access to the cookies DB".to_owned(),
        ));
        let (modal, _, cx) = modal(&fixture, cx);
        click("import-run", cx);
        assert!(cx.debug_bounds("import-result").is_some());
        click("import-privacy-settings", cx);
        assert_eq!(cx.opened_url().as_deref(), Some(FULL_DISK_ACCESS_URL));
        // Try again sits inside the "how to turn it on" steps, collapsed by default.
        assert!(cx.debug_bounds("import-retry").is_none());
        click("import-guide-steps", cx);
        // Once access is on, Try again runs the import again and succeeds.
        *fixture.host.import.borrow_mut() = None;
        click("import-retry", cx);
        let imports = fixture
            .host
            .calls()
            .iter()
            .filter(|call| call.starts_with("browser_import"))
            .count();
        assert_eq!(imports, 2);
        assert!(modal.read_with(cx, |modal, _| {
            modal.result().is_some_and(|r| r.ok && !r.privacy)
        }));
    }

    #[gpui::test]
    fn failure_shows_error_and_allows_retry(cx: &mut TestAppContext) {
        let fixture = fixture(two_browsers());
        *fixture.host.import.borrow_mut() = Some(Err("Keychain access denied".to_owned()));
        let (modal, _, cx) = modal(&fixture, cx);
        click("import-run", cx);
        assert_eq!(
            modal.read_with(cx, |modal, _| modal.result().cloned()),
            Some(ImportOutcome {
                ok: false,
                text: "Keychain access denied".to_owned(),
                privacy: false,
                imported: 0,
                skipped: 0,
            })
        );
        assert!(cx.debug_bounds("import-privacy-settings").is_none());
        assert!(cx.debug_bounds("import-retry").is_none());
        *fixture.host.import.borrow_mut() = None;
        click("import-run", cx);
        assert!(modal.read_with(cx, |modal, _| modal.result().is_some_and(|r| r.ok)));
    }

    #[gpui::test]
    fn closing_saves_offer_and_next_time_does_not_start_open(cx: &mut TestAppContext) {
        let fixture = fixture(two_browsers());
        fixture.storage.remove(OFFERED_KEY).unwrap();
        let (modal, presses, cx) = modal(&fixture, cx);
        click("import-close", cx);
        assert!(!modal.read_with(cx, |modal, _| modal.is_open()));
        assert_eq!(fixture.storage.get(OFFERED_KEY).as_deref(), Some("1"));
        assert!(!initially_open(fixture.storage.as_ref(), true));
        cx.simulate_click(elsewhere(), Modifiers::none());
        assert_eq!(presses.get(), 1);
    }

    #[gpui::test]
    fn reopening_clears_last_result_and_reloads_browsers(cx: &mut TestAppContext) {
        let fixture = fixture(two_browsers());
        let (modal, _, cx) = modal(&fixture, cx);
        click("import-run", cx);
        click("import-close", cx);
        modal.update(cx, |modal, cx| modal.open(cx));
        cx.run_until_parked();
        assert_eq!(
            modal.read_with(cx, |modal, _| modal.result().cloned()),
            None
        );
        let listed = fixture
            .host
            .calls()
            .iter()
            .filter(|call| *call == "browsers")
            .count();
        assert_eq!(listed, 2);
    }

    #[gpui::test]
    fn no_browsers_off_mac_shows_only_empty_text_and_no_import_button(cx: &mut TestAppContext) {
        let fixture = fixture(Vec::new());
        let (modal, _, cx) = modal_on(&fixture, false, cx);
        assert!(cx.debug_bounds("import-browser").is_none());
        assert!(cx.debug_bounds("import-run").is_none());
        assert!(cx.debug_bounds("import-privacy-settings").is_none());
        modal.update(cx, |modal, cx| modal.run(cx));
        cx.run_until_parked();
        assert_eq!(fixture.host.calls(), ["browsers"]);
        click("import-close", cx);
        assert!(!modal.read_with(cx, |modal, _| modal.is_open()));
    }

    #[test]
    fn a_mac_without_a_browser_is_not_told_that_a_right_is_off() {
        for (lang, off, says_if) in [(Lang::En, "is off", "If "), (Lang::Ko, "꺼져", "있다면")]
        {
            let (title, sub) = guide_text(None, lang);
            assert!(!title.contains(off), "{title}");
            assert_eq!(title, lang.t("import.none"));
            assert!(sub.contains(says_if), "{sub}");
            // macOS named the browser that it refused, so the cause is known.
            let (title, refused) = guide_text(Some("Arc"), lang);
            assert!(title.contains("Arc"), "{title}");
            assert_ne!(refused, sub);
        }
    }

    #[gpui::test]
    fn no_browsers_on_mac_shows_the_full_disk_access_guide(cx: &mut TestAppContext) {
        let fixture = fixture(Vec::new());
        let (modal, _, cx) = modal(&fixture, cx);
        assert!(cx.debug_bounds("import-run").is_none());
        click("import-privacy-settings", cx);
        assert_eq!(cx.opened_url().as_deref(), Some(FULL_DISK_ACCESS_URL));
        // With access on, Try again (inside the collapsed steps) lists the browsers
        // again and the form comes back.
        click("import-guide-steps", cx);
        *fixture.host.browsers.borrow_mut() = two_browsers();
        click("import-retry", cx);
        let listed = fixture
            .host
            .calls()
            .iter()
            .filter(|call| *call == "browsers")
            .count();
        assert_eq!(listed, 2);
        assert!(cx.debug_bounds("import-run").is_some());
        assert!(modal.read_with(cx, |modal, _| modal.selected().is_some()));
    }

    #[gpui::test]
    fn turning_cookies_off_hides_the_import_button(cx: &mut TestAppContext) {
        let fixture = fixture(two_browsers());
        let (modal, _, cx) = modal(&fixture, cx);
        assert!(cx.debug_bounds("import-run").is_some());
        click("import-cookies-toggle", cx);
        modal.read_with(cx, |modal, _| assert!(!modal.cookies_on));
        // With nothing to bring over, the primary button goes.
        assert!(cx.debug_bounds("import-run").is_none());
        click("import-cookies-toggle", cx);
        assert!(cx.debug_bounds("import-run").is_some());
    }

    #[gpui::test]
    fn choosing_some_sites_limits_the_import_to_the_typed_hosts(cx: &mut TestAppContext) {
        let fixture = fixture(two_browsers());
        let (modal, _, cx) = modal(&fixture, cx);
        // All sites by default sends no host filter.
        click("import-sites-some", cx);
        modal.read_with(cx, |modal, _| assert_eq!(modal.site_mode, SiteMode::Some));
        modal.update(cx, |modal, cx| {
            modal
                .hosts_field
                .update(cx, |field, cx| field.set_text("google.com naver.com", cx))
        });
        cx.run_until_parked();
        click("import-run", cx);
        let last = fixture.host.calls().last().cloned().unwrap_or_default();
        assert!(
            last.contains(r#""hosts":["google.com","naver.com"]"#),
            "{last}"
        );
    }

    #[gpui::test]
    fn the_done_screen_shows_the_imported_and_skipped_counts(cx: &mut TestAppContext) {
        let fixture = fixture(two_browsers());
        *fixture.host.import.borrow_mut() = Some(Ok(BrowserImportResult {
            ok: true,
            imported: 1_204,
            undecryptable: 12,
            total: 1_216,
            ..Default::default()
        }));
        let (modal, _, cx) = modal(&fixture, cx);
        click("import-run", cx);
        modal.read_with(cx, |modal, _| {
            let result = modal.result().unwrap();
            assert_eq!(result.imported, 1_204);
            assert_eq!(result.skipped, 12);
        });
        // The done screen replaces the form: no toggle, and the result card is shown.
        assert!(cx.debug_bounds("import-result").is_some());
        assert!(cx.debug_bounds("import-cookies-toggle").is_none());
        assert!(cx.debug_bounds("import-run").is_none());
    }
}
