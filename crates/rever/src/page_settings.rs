//! The page-facing settings of the app menu: the page's color scheme, whether pages may
//! show notifications, and the page source view.

use rever_core::kept_list::KeptList;
use rever_scope::match_replace::MatchReplaceRule;
use rever_scope::scope_rules::ScopeRules;
use rever_ui_kit::i18n::Lang;
use rever_ui_state::Storage;
use rever_ui_state::storage::keep_unread;
use serde_json::Value;

/// The color scheme pages are told to use, apart from the app's own theme.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum PageTheme {
    /// Whatever the app's theme is.
    #[default]
    Auto,
    Light,
    Dark,
}

impl PageTheme {
    pub(crate) fn next(self) -> Self {
        match self {
            PageTheme::Auto => PageTheme::Light,
            PageTheme::Light => PageTheme::Dark,
            PageTheme::Dark => PageTheme::Auto,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            PageTheme::Auto => "auto",
            PageTheme::Light => "light",
            PageTheme::Dark => "dark",
        }
    }

    /// The stored choice; an unknown or missing one is Auto.
    pub(crate) fn from_name(name: Option<&str>) -> Self {
        [PageTheme::Light, PageTheme::Dark]
            .into_iter()
            .find(|theme| name == Some(theme.name()))
            .unwrap_or_default()
    }

    /// Whether pages are told to be dark, given whether the app is.
    pub(crate) fn dark(self, app_dark: bool) -> bool {
        match self {
            PageTheme::Auto => app_dark,
            PageTheme::Light => false,
            PageTheme::Dark => true,
        }
    }

    /// The menu's word for it.
    pub(crate) fn label_key(self) -> &'static str {
        match self {
            PageTheme::Auto => "menu.pageTheme.auto",
            PageTheme::Light => "menu.theme.light",
            PageTheme::Dark => "menu.theme.dark",
        }
    }
}

pub(crate) const PAGE_THEME_KEY: &str = "rever.pageTheme";
pub(crate) const NOTIFICATIONS_KEY: &str = "rever.notifications";
pub(crate) const SHOW_MEMORY_KEY: &str = "rever.showMemory";
pub(crate) const SHOW_BOOKMARKS_KEY: &str = "rever.showBookmarks";
pub(crate) const PANEL_DOCK_KEY: &str = "rever.panelDock";
/// The shared target scope, as JSON of `rever_scope::scope_rules::ScopeRules`.
pub(crate) const SCOPE_KEY: &str = "rever.scope";
/// The Match & Replace rules, as JSON of `Vec<rever_scope::match_replace::MatchReplaceRule>`.
pub(crate) const MATCH_REPLACE_KEY: &str = "rever.matchReplace";

/// The saved Match & Replace rules, and those of them that cannot be read: the next save has
/// them too. A value that is no list is kept beside the next one.
pub(crate) fn saved_match_replace(storage: &dyn Storage) -> (Vec<MatchReplaceRule>, KeptList) {
    let stored = storage.get(MATCH_REPLACE_KEY).unwrap_or_default();
    match serde_json::from_str(&stored) {
        Ok(Value::Array(rules)) => KeptList::read(rules),
        _ => {
            keep_unread(storage, MATCH_REPLACE_KEY, &stored);
            Default::default()
        }
    }
}

/// The saved scope, and whether all of it could be read ([`ScopeRules::from_saved`]). One
/// with anything in it that cannot be read is kept beside the next one.
pub(crate) fn saved_scope(storage: &dyn Storage) -> Option<(ScopeRules, bool)> {
    let mut stored = storage.get(SCOPE_KEY);
    // A scope may have been in a settings file that could not be read. What is saved for it
    // is no scope either, so that the next starts, with a new file, do not find an empty one.
    if stored.is_none() && storage.opened_unreadable() {
        let lost = "null";
        if let Err(error) = storage.set(SCOPE_KEY, lost) {
            eprintln!("rever: {SCOPE_KEY} was not saved: {error}");
        }
        stored = Some(lost.to_owned());
    }
    let stored = stored?;
    let (rules, whole) = ScopeRules::from_saved(&stored);
    if !whole {
        keep_unread(storage, SCOPE_KEY, &stored);
    }
    Some((rules, whole))
}

/// The language picked in the menu. Without one it is the system's.
pub(crate) const LANG_KEY: &str = "rever.lang";

pub(crate) fn lang_name(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "en",
        Lang::Ko => "ko",
    }
}

pub(crate) fn lang_from(stored: Option<&str>) -> Option<Lang> {
    [Lang::En, Lang::Ko]
        .into_iter()
        .find(|lang| stored == Some(lang_name(*lang)))
}

/// The memory and frame-rate readout stays hidden until the user turns it on.
pub(crate) fn show_memory_on(stored: Option<&str>) -> bool {
    stored == Some("on")
}

/// The bookmark bar is shown by default; it stays shown unless the user turned it off.
pub(crate) fn show_bookmarks_on(stored: Option<&str>) -> bool {
    stored != Some("off")
}

/// The bottom panel floats over the page by default so opening it never resizes the
/// webview; docked mode makes it take height from the page instead (the old split).
pub(crate) fn panel_docked_on(stored: Option<&str>) -> bool {
    stored == Some("on")
}

/// Pages may show notifications only once the user turned them on: a tool for
/// looking at sites should not let every site it opens put up alerts.
pub(crate) fn notifications_on(stored: Option<&str>) -> bool {
    stored == Some("on")
}

/// `osascript` arguments that show a notification. The page's title and body are passed
/// as arguments to the script, never put into it, so a page cannot run AppleScript.
pub(crate) fn notification_args(title: &str, body: &str) -> Vec<String> {
    [
        "-e",
        "on run argv",
        "-e",
        "display notification (item 2 of argv) with title (item 1 of argv)",
        "-e",
        "end run",
        title,
        body,
    ]
    .map(str::to_owned)
    .to_vec()
}

/// Show a page's notification as a macOS one. Nothing is waited for.
pub(crate) fn show_notification(title: &str, body: &str) {
    if let Ok(mut child) = std::process::Command::new("osascript")
        .args(notification_args(title, body))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
}

fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

/// A page that shows `source` as text, the way Chrome's view-source does.
pub(crate) fn view_source_page(url: &str, source: &str) -> String {
    format!(
        "<!doctype html><meta charset=\"utf-8\"><title>view-source:{}</title>\
         <style>body{{margin:0}}pre{{margin:0;padding:8px 12px;font:12px/1.5 Menlo,monospace;\
         white-space:pre-wrap;word-break:break-all}}</style><pre>{}</pre>",
        escape_html(url),
        escape_html(source)
    )
}

#[cfg(test)]
mod tests {
    use rever_ui_state::MemoryStorage;
    use serde_json::json;

    use super::*;

    /// One such rule once turned the others off, and the next save wrote over them all.
    #[test]
    fn a_rule_that_cannot_be_read_stays_and_the_others_apply() {
        let storage = MemoryStorage::new();
        let rule = json!({
            "enabled": true, "kind": "header", "pattern": "x-a", "replacement": "1", "url_filter": ""
        });
        let newer = json!({ "enabled": true, "kind": "body", "pattern": "secret", "count": 2 });
        let list = json!([newer, rule]);
        storage.set(MATCH_REPLACE_KEY, &list.to_string()).unwrap();
        let (rules, kept) = saved_match_replace(&storage);
        assert_eq!((rules.len(), rules[0].pattern.as_str()), (1, "x-a"));
        assert_eq!(kept.unread(), ["secret"]);
        assert_eq!(json!(kept.write(&rules).unwrap()), list);
        assert_eq!(storage.get("rever.matchReplace.unread-1"), None);
    }

    #[test]
    fn rules_and_a_scope_that_cannot_be_read_at_all_are_kept_beside_the_next_ones() {
        let storage = MemoryStorage::new();
        assert!(saved_match_replace(&storage).0.is_empty() && saved_scope(&storage).is_none());
        let rules = r#"{"version":2,"rules":[]}"#;
        let scope = r#"{"include":[{"host":"a.test"}],"exclude":[]}"#;
        storage.set(MATCH_REPLACE_KEY, rules).unwrap();
        storage.set(SCOPE_KEY, scope).unwrap();
        assert!(saved_match_replace(&storage).0.is_empty());
        let (read, whole) = saved_scope(&storage).unwrap();
        assert!(!whole && !read.contains("https://a.test/"));
        let kept = |key: &str| storage.get(&format!("{key}.unread-1"));
        assert_eq!(kept(MATCH_REPLACE_KEY).as_deref(), Some(rules));
        assert_eq!(kept(SCOPE_KEY).as_deref(), Some(scope));
    }

    #[test]
    fn an_entry_of_the_saved_scope_that_cannot_be_read_leaves_the_others() {
        let rules = |include: &[&str], exclude: &[&str]| {
            let list = |rules: &[&str]| rules.iter().map(|rule| rule.to_string()).collect();
            let (include, exclude) = (list(include), list(exclude));
            ScopeRules { include, exclude }
        };
        for (stored, mut read) in [
            (
                json!({ "include": ["a.test", { "host": "b.test" }], "exclude": [7, "a.test/logout"] }),
                (rules(&["a.test"], &["a.test/logout"]), false),
            ),
            // One list is another thing, or is not there.
            (
                json!({ "include": ["a.test"], "exclude": "a.test/logout" }),
                (rules(&["a.test"], &[]), false),
            ),
            (json!({ "exclude": [] }), (rules(&[], &[]), false)),
            (json!(["a.test"]), (rules(&[], &[]), false)),
            // What the user saved empty was read.
            (
                json!({ "include": [], "exclude": [] }),
                (rules(&[], &[]), true),
            ),
        ] {
            let storage = MemoryStorage::new();
            storage.set(SCOPE_KEY, &stored.to_string()).unwrap();
            let whole = read.1;
            if !whole {
                // For what could not be read.
                read.0.include.push(String::new());
            }
            assert_eq!(saved_scope(&storage), Some(read), "{stored}");
            let kept = storage.get("rever.scope.unread-1");
            assert_eq!(kept, (!whole).then(|| stored.to_string()));
        }
    }

    #[test]
    fn page_theme_cycles_auto_light_dark() {
        assert_eq!(PageTheme::Auto.next(), PageTheme::Light);
        assert_eq!(PageTheme::Light.next(), PageTheme::Dark);
        assert_eq!(PageTheme::Dark.next(), PageTheme::Auto);
    }

    #[test]
    fn auto_follows_app_theme_and_others_are_fixed() {
        assert!(PageTheme::Auto.dark(true));
        assert!(!PageTheme::Auto.dark(false));
        assert!(!PageTheme::Light.dark(true));
        assert!(PageTheme::Dark.dark(false));
    }

    #[test]
    fn reads_saved_page_theme_and_unknown_value_is_auto() {
        for theme in [PageTheme::Auto, PageTheme::Light, PageTheme::Dark] {
            assert_eq!(PageTheme::from_name(Some(theme.name())), theme);
        }
        assert_eq!(PageTheme::from_name(Some("sepia")), PageTheme::Auto);
        assert_eq!(PageTheme::from_name(None), PageTheme::Auto);
    }

    #[test]
    fn the_language_picked_is_read_back() {
        for lang in [Lang::En, Lang::Ko] {
            assert_eq!(lang_from(Some(lang_name(lang))), Some(lang));
        }
        assert_eq!(lang_from(Some("fr")), None);
        assert_eq!(lang_from(None), None);
    }

    #[test]
    fn notifications_on_only_when_saved_as_on() {
        assert!(notifications_on(Some("on")));
        assert!(!notifications_on(Some("off")));
        assert!(!notifications_on(None));
    }

    #[test]
    fn memory_readout_is_hidden_by_default_and_on_only_when_saved_as_on() {
        assert!(!show_memory_on(None));
        assert!(!show_memory_on(Some("off")));
        assert!(show_memory_on(Some("on")));
    }

    #[test]
    fn bookmarks_bar_is_shown_by_default_and_hidden_only_when_saved_as_off() {
        assert!(show_bookmarks_on(None));
        assert!(show_bookmarks_on(Some("on")));
        assert!(!show_bookmarks_on(Some("off")));
    }

    #[test]
    fn bottom_panel_overlays_by_default_and_docks_only_when_saved_as_on() {
        assert!(!panel_docked_on(None));
        assert!(!panel_docked_on(Some("off")));
        assert!(panel_docked_on(Some("on")));
    }

    #[test]
    fn notification_command_passes_title_and_body_as_args_not_script() {
        let args = notification_args("Hi \" & do shell script", "body");
        // 스크립트 자체에는 페이지가 준 글자가 들어가지 않는다.
        assert!(
            args.iter()
                .take(args.len() - 2)
                .all(|arg| !arg.contains("Hi"))
        );
        assert_eq!(&args[args.len() - 2..], ["Hi \" & do shell script", "body"]);
    }

    #[test]
    fn view_source_page_shows_escaped_source() {
        let page = view_source_page("https://a.test/", "<b>x</b> & \"y\"");
        assert!(page.contains("&lt;b&gt;x&lt;/b&gt; &amp; \"y\""));
        assert!(!page.contains("<b>x</b>"));
        assert!(page.contains("<title>view-source:https://a.test/</title>"));
    }
}
