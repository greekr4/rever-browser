//! A tab as the views know it, and the format in which the open tabs are saved so that a
//! restart reopens them.

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyScheme {
    Http,
    Https,
    Socks5,
}

/// Per-tab upstream proxy. Mirrors main/tab-proxy.ts TabProxyConfig. Held in
/// memory only (tabs aren't persisted), so it resets on restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyConfig {
    pub enabled: bool,
    pub scheme: ProxyScheme,
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tab {
    pub id: String,
    pub url: String,
    pub title: String,
    pub web_contents_id: Option<u64>,
    /// Set when the tab is first created. Used as the webview's `src` exactly
    /// once — afterwards the user/AI drives navigation on the view itself, so
    /// the view is not re-mounted.
    pub initial_url: String,
    /// `None` = direct connection (default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyConfig>,
    /// Isolated session partition (proxy or non-default profile tabs). `None` =
    /// the shared persist:rever-shared partition. Set once at creation — a
    /// webview's partition cannot change after mount.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partition: Option<String>,
    /// Which named profile this tab browses under. `None` / 'default' = the
    /// Default (shared) profile. Used for the tab-bar label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
}

/// The optional second argument of `add_tab`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddTabOptions {
    /// Whether the new tab becomes the active one.
    pub activate: bool,
    pub proxy: Option<ProxyConfig>,
    pub partition: Option<String>,
    pub profile_id: Option<String>,
}

impl Default for AddTabOptions {
    fn default() -> Self {
        Self {
            activate: true,
            proxy: None,
            partition: None,
            profile_id: None,
        }
    }
}

/// What a new tab and a first run open: a local page, so neither connects anywhere.
pub const NEW_TAB_URL: &str = "about:blank";

/// What the address bar shows for a tab on `url`: nothing on a new tab.
pub fn address_text(url: &str) -> String {
    if url == NEW_TAB_URL {
        String::new()
    } else {
        url.to_owned()
    }
}

// Session restore: remember the open tabs across restarts so the app reopens
// where the user left off instead of always starting on a blank tab. Proxy
// tabs are left out — their proxy config lives only in memory, so restoring the
// URL without it would load the page directly (wrong). Isolated-session
// partitions for named profiles are stable across restarts and kept.
pub const STORE_KEY: &str = "rev:tabs";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedTab {
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partition: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SavedTabs {
    pub tabs: Vec<SavedTab>,
    /// Any JSON number is accepted, so this is not yet a valid index.
    pub active_index: f64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SavedTabsOut {
    tabs: Vec<SavedTab>,
    active_index: usize,
}

pub fn serialize_tabs(tabs: &[Tab], active_id: &str) -> String {
    let savable: Vec<&Tab> = tabs
        .iter()
        .filter(|t| t.proxy.is_none() && !t.url.is_empty())
        .collect();
    let active_index = savable.iter().position(|t| t.id == active_id).unwrap_or(0);
    let out = SavedTabsOut {
        tabs: savable
            .iter()
            .map(|t| SavedTab {
                url: t.url.clone(),
                title: Some(t.title.clone()),
                profile_id: t.profile_id.clone(),
                partition: t.partition.clone(),
            })
            .collect(),
        active_index,
    };
    // Plain structs of strings and integers always serialize.
    serde_json::to_string(&out).unwrap_or_default()
}

pub fn parse_saved_tabs(raw: Option<&str>) -> Option<SavedTabs> {
    let raw = raw.filter(|r| !r.is_empty())?;
    let saved: Value = serde_json::from_str(raw).ok()?;
    let items = saved.get("tabs")?.as_array()?;
    if items.is_empty() {
        return None;
    }
    let text = |item: &Value, key: &str| item.get(key).and_then(Value::as_str).map(str::to_owned);
    // One entry without a string url rejects the whole save.
    let tabs = items
        .iter()
        .map(|item| {
            Some(SavedTab {
                url: text(item, "url")?,
                title: text(item, "title"),
                profile_id: text(item, "profileId"),
                partition: text(item, "partition"),
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let active_index = saved
        .get("activeIndex")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    Some(SavedTabs { tabs, active_index })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn tab(id: &str, url: &str) -> Tab {
        Tab {
            id: id.to_owned(),
            url: url.to_owned(),
            title: "T".to_owned(),
            web_contents_id: None,
            initial_url: url.to_owned(),
            proxy: None,
            partition: None,
            profile_id: None,
        }
    }

    fn proxy() -> ProxyConfig {
        ProxyConfig {
            enabled: true,
            scheme: ProxyScheme::Http,
            host: "h".to_owned(),
            port: 1,
            username: None,
            password: None,
        }
    }

    fn parsed(raw: &str) -> Value {
        serde_json::from_str(raw).unwrap()
    }

    // --- tabs.test.ts: serializeTabs ---

    #[test]
    fn saves_url_title_profileid_partition_and_active_index() {
        let tabs = [
            tab("t1", "https://a.test"),
            Tab {
                profile_id: Some("work".to_owned()),
                ..tab("t2", "https://b.test")
            },
        ];
        let parsed = parsed(&serialize_tabs(&tabs, "t2"));
        assert_eq!(parsed["tabs"].as_array().unwrap().len(), 2);
        assert_eq!(parsed["tabs"][1]["url"], "https://b.test");
        assert_eq!(parsed["tabs"][1]["profileId"], "work");
        assert_eq!(parsed["activeIndex"], 1);
        // Under another name the tabs of the last session would be gone.
        assert_eq!(STORE_KEY, "rev:tabs");
    }

    #[test]
    fn excludes_proxy_tabs_and_empty_url_tabs_from_save() {
        let tabs = [
            tab("t1", "https://a.test"),
            Tab {
                proxy: Some(proxy()),
                ..tab("t2", "https://p.test")
            },
            tab("t3", ""),
        ];
        let parsed = parsed(&serialize_tabs(&tabs, "t1"));
        let urls: Vec<&Value> = parsed["tabs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| &t["url"])
            .collect();
        assert_eq!(urls, [&json!("https://a.test")]);
    }

    #[test]
    fn active_index_falls_back_to_0_when_active_tab_is_excluded() {
        let tabs = [
            tab("t1", "https://a.test"),
            Tab {
                proxy: Some(proxy()),
                ..tab("t2", "https://p.test")
            },
        ];
        assert_eq!(parsed(&serialize_tabs(&tabs, "t2"))["activeIndex"], 0);
    }

    // --- tabs.test.ts: parseSavedTabs ---

    #[test]
    fn restores_valid_saved_tabs() {
        let raw = serialize_tabs(&[tab("t1", "https://a.test")], "t1");
        assert_eq!(
            parse_saved_tabs(Some(&raw)),
            Some(SavedTabs {
                tabs: vec![SavedTab {
                    url: "https://a.test".to_owned(),
                    title: Some("T".to_owned()),
                    profile_id: None,
                    partition: None,
                }],
                active_index: 0.0,
            })
        );
    }

    #[test]
    fn returns_none_for_null_broken_json_empty_tabs_or_entry_without_url() {
        assert_eq!(parse_saved_tabs(None), None);
        assert_eq!(parse_saved_tabs(Some("not json")), None);
        assert_eq!(
            parse_saved_tabs(Some(&json!({ "tabs": [], "activeIndex": 0 }).to_string())),
            None
        );
        assert_eq!(
            parse_saved_tabs(Some(
                &json!({ "tabs": [{ "title": "x" }], "activeIndex": 0 }).to_string()
            )),
            None
        );
    }

    // --- not covered by tabs.test.ts ---

    #[test]
    fn saved_string_uses_javascript_key_order_and_omits_missing_fields() {
        let tabs = [
            tab("t1", "https://a.test"),
            Tab {
                profile_id: Some("work".to_owned()),
                partition: Some("persist:work".to_owned()),
                ..tab("t2", "https://b.test")
            },
        ];
        assert_eq!(
            serialize_tabs(&tabs, "t2"),
            r#"{"tabs":[{"url":"https://a.test","title":"T"},{"url":"https://b.test","title":"T","profileId":"work","partition":"persist:work"}],"activeIndex":1}"#
        );
    }

    #[test]
    fn parse_rejects_empty_string_non_object_values_and_null_entries() {
        for raw in [
            "",
            "null",
            "5",
            "[]",
            r#"{"tabs":{"url":"https://a.test"}}"#,
            r#"{"tabs":[null]}"#,
            r#"{"tabs":[{"url":"https://a.test"},{"url":5}]}"#,
        ] {
            assert_eq!(parse_saved_tabs(Some(raw)), None, "{raw}");
        }
    }

    #[test]
    fn saved_activeindex_that_is_not_a_number_is_0() {
        let saved = parse_saved_tabs(Some(
            r#"{"tabs":[{"url":"https://a.test"}],"activeIndex":"1"}"#,
        ))
        .unwrap();
        assert_eq!(saved.active_index, 0.0);
        assert_eq!(saved.tabs[0].title, None);
        let missing = parse_saved_tabs(Some(r#"{"tabs":[{"url":"https://a.test"}]}"#)).unwrap();
        assert_eq!(missing.active_index, 0.0);
    }

    #[test]
    fn address_bar_is_empty_on_a_new_tab_only() {
        assert_eq!(address_text("about:blank"), "");
        assert_eq!(address_text("https://a.test/x"), "https://a.test/x");
    }

    #[test]
    fn tab_and_proxy_serialize_to_camelcase_json() {
        let t = Tab {
            web_contents_id: Some(4),
            proxy: Some(ProxyConfig {
                scheme: ProxyScheme::Socks5,
                username: Some("u".to_owned()),
                ..proxy()
            }),
            ..tab("t1", "https://a.test")
        };
        assert_eq!(
            json!(t),
            json!({
                "id": "t1",
                "url": "https://a.test",
                "title": "T",
                "webContentsId": 4,
                "initialUrl": "https://a.test",
                "proxy": { "enabled": true, "scheme": "socks5", "host": "h", "port": 1, "username": "u" }
            })
        );
        assert_eq!(serde_json::from_value::<Tab>(json!(t)).unwrap(), t);
    }
}
