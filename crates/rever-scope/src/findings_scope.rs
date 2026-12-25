//! Which site a finding belongs
//! to, and which site a findings export covers.

use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

use crate::js_regex;
use crate::scope::scope_key;

// The TypeScript pattern ends in a lookahead `(?=:\d+$|$)`; the regex crate has
// none, so the optional port is captured and put back instead.
static LOOPBACK_KEY: LazyLock<Regex> =
    LazyLock::new(|| js_regex(r"^(?:\[?::1\]?|127\.\d{1,3}\.\d{1,3}\.\d{1,3})(:\d+)?$"));

/// Fold loopback spellings in an already-computed site key — heals legacy
/// findings stamped "127.0.0.1:1337" before the fold existed.
pub fn canonical_origin_key(key: Option<&str>) -> Option<String> {
    let key = key.filter(|k| !k.is_empty())?;
    Some(LOOPBACK_KEY.replace(key, "localhost$1").into_owned())
}

/// `/^(https?|wss?):\/\//i`: a WebSocket URL belongs to the site of its
/// http(s) twin (ws → http, wss → https share host, port and default ports).
fn is_web_url(url: &str) -> bool {
    let starts_with = |prefix: &str| {
        url.as_bytes()
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
    };
    ["http://", "https://", "ws://", "wss://"]
        .iter()
        .any(|prefix| starts_with(prefix))
}

/// Scope key of an http(s) or ws(s) URL (localhost:8080 → "localhost:8080"); None otherwise.
pub fn origin_of(url: Option<&str>) -> Option<String> {
    let url = url.filter(|u| is_web_url(u))?;
    canonical_origin_key(scope_key(url).as_deref())
}

/// Anything that may carry the site key it was recorded on.
pub trait HasOrigin {
    fn origin(&self) -> Option<&str>;
}

/// Scope findings to one site. `all` returns everything (incl. legacy findings
/// with no origin). A missing scope returns everything too — better a full
/// report than an empty one when the current site can't be determined.
pub fn filter_by_origin<T: HasOrigin>(list: Vec<T>, scope: Option<&str>, all: bool) -> Vec<T> {
    let Some(scope) = scope.filter(|s| !all && !s.is_empty()) else {
        return list;
    };
    list.into_iter()
        .filter(|f| f.origin() == Some(scope))
        .collect()
}

/// Either the site key to export, an error to show instead, or neither when
/// the whole store was asked for.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ExportScope {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Scope for finding_export: an explicit `site` wins (the scan knows its target
/// even when no tab is attached anymore), as an address or a bare host, and one that
/// names no host is an error and not the site of another page. Then the active page's
/// URL. Neither →
/// error instead of a whole-store dump: the store spans months of sites and a
/// scopeless export once hit 343KB / 392 findings, which the agent cannot even
/// ingest.
pub fn resolve_export_scope(
    site: Option<&str>,
    active_url: Option<&str>,
    all: bool,
) -> ExportScope {
    if all {
        return ExportScope::default();
    }
    let given = site.filter(|site| !site.trim().is_empty());
    let scope = match given {
        Some(site) => origin_of(given).or_else(|| canonical_origin_key(scope_key(site).as_deref())),
        None => origin_of(active_url),
    };
    match (scope, given) {
        (Some(scope), _) => ExportScope {
            scope: Some(scope),
            error: None,
        },
        (None, Some(site)) => ExportScope {
            scope: None,
            error: Some(format!(
                "no scope: site \"{site}\" names no host. Pass the scanned URL (e.g. site: \"http://localhost:1337\") or all=true."
            )),
        },
        (None, None) => ExportScope {
            scope: None,
            error: Some(
                "no scope: pass site with the scanned URL (e.g. site: \"http://localhost:1337\") or all=true — otherwise I cannot tell which site the report covers."
                    .to_string(),
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone)]
    struct Item {
        id: &'static str,
        origin: Option<&'static str>,
    }

    impl HasOrigin for Item {
        fn origin(&self) -> Option<&str> {
            self.origin
        }
    }

    fn list() -> Vec<Item> {
        vec![
            Item {
                id: "1",
                origin: Some("localhost"),
            },
            Item {
                id: "2",
                origin: Some("careernote.io"),
            },
            // legacy finding — no origin
            Item {
                id: "3",
                origin: None,
            },
        ]
    }

    fn ids(items: Vec<Item>) -> Vec<&'static str> {
        items.iter().map(|f| f.id).collect()
    }

    fn scoped(scope: &str) -> ExportScope {
        ExportScope {
            scope: Some(scope.to_string()),
            error: None,
        }
    }

    #[test]
    fn folds_http_url_to_registrable_domain() {
        assert_eq!(
            origin_of(Some("https://api.careernote.io/v1/x")).as_deref(),
            Some("careernote.io")
        );
        assert_eq!(
            origin_of(Some("https://www.example.co.kr/")).as_deref(),
            Some("example.co.kr")
        );
    }

    #[test]
    fn localhost_keeps_port_to_tell_apps_apart() {
        assert_eq!(
            origin_of(Some("http://localhost:8080/my")).as_deref(),
            Some("localhost:8080")
        );
        assert_eq!(
            origin_of(Some("http://localhost:3000/v1/jobs")).as_deref(),
            Some("localhost:3000")
        );
    }

    #[test]
    fn folds_loopback_forms_into_localhost_key() {
        assert_eq!(
            origin_of(Some("http://127.0.0.1:1337/panel/search")).as_deref(),
            Some("localhost:1337")
        );
        assert_eq!(
            origin_of(Some("http://[::1]:1337/")).as_deref(),
            Some("localhost:1337")
        );
    }

    #[test]
    fn websocket_url_takes_the_origin_of_its_http_twin() {
        assert_eq!(
            origin_of(Some("ws://localhost:8080/_next/webpack-hmr")).as_deref(),
            Some("localhost:8080")
        );
        assert_eq!(
            origin_of(Some("wss://api.careernote.io/live")).as_deref(),
            Some("careernote.io")
        );
        assert_eq!(
            origin_of(Some("WS://127.0.0.1:8099/ws")).as_deref(),
            Some("localhost:8099")
        );
    }

    #[test]
    fn non_http_or_unreadable_gives_none() {
        assert_eq!(origin_of(Some("about:blank")), None);
        assert_eq!(origin_of(Some("")), None);
        assert_eq!(origin_of(None), None);
    }

    #[test]
    fn rewrites_loopback_ip_port_stamp_to_localhost_port() {
        assert_eq!(
            canonical_origin_key(Some("127.0.0.1:1337")).as_deref(),
            Some("localhost:1337")
        );
        assert_eq!(
            canonical_origin_key(Some("[::1]:1337")).as_deref(),
            Some("localhost:1337")
        );
    }

    #[test]
    fn leaves_non_loopback_key_and_none_unchanged() {
        assert_eq!(
            canonical_origin_key(Some("example.com")).as_deref(),
            Some("example.com")
        );
        assert_eq!(
            canonical_origin_key(Some("10.0.0.1:8080")).as_deref(),
            Some("10.0.0.1:8080")
        );
        assert_eq!(canonical_origin_key(None), None);
    }

    #[test]
    fn all_true_returns_everything_including_old_findings_without_origin() {
        assert_eq!(
            ids(filter_by_origin(list(), Some("localhost"), true)),
            ["1", "2", "3"]
        );
    }

    #[test]
    fn scope_keeps_only_that_site_dropping_old_and_other_site_findings() {
        assert_eq!(
            ids(filter_by_origin(list(), Some("localhost"), false)),
            ["1"]
        );
    }

    #[test]
    fn none_scope_returns_everything() {
        assert_eq!(ids(filter_by_origin(list(), None, false)), ["1", "2", "3"]);
    }

    #[test]
    fn explicit_site_wins_over_active_tab() {
        assert_eq!(
            resolve_export_scope(Some("http://localhost:1337/"), None, false),
            scoped("localhost:1337")
        );
        assert_eq!(
            resolve_export_scope(
                Some("https://arqoven.com"),
                Some("http://other:8080/"),
                false
            ),
            scoped("arqoven.com")
        );
    }

    #[test]
    fn a_bare_host_is_a_site_and_what_names_none_is_an_error() {
        let tab = Some("http://other:8080/");
        for (site, key) in [
            ("arqoven.com", "arqoven.com"),
            ("127.0.0.1:1337", "localhost:1337"),
            ("\u{d55c}\u{ae00}.kr", "xn--bj0bj06e.kr"),
            ("", "other"),
        ] {
            assert_eq!(resolve_export_scope(Some(site), tab, false), scoped(key));
        }
        let none = resolve_export_scope(Some("about:blank"), tab, false);
        assert_eq!(none.scope, None);
        assert!(
            none.error
                .is_some_and(|error| error.contains("about:blank"))
        );
    }

    #[test]
    fn without_site_scopes_by_active_tab_url() {
        assert_eq!(
            resolve_export_scope(None, Some("https://api.careernote.io/v1/x"), false),
            scoped("careernote.io")
        );
    }

    #[test]
    fn without_either_returns_guidance_error_instead_of_full_dump() {
        let r = resolve_export_scope(None, None, false);
        assert_eq!(r.scope, None);
        assert!(r.error.is_some_and(|e| e.contains("site")));
    }

    #[test]
    fn all_true_allows_full_export_without_error() {
        assert_eq!(
            resolve_export_scope(None, None, true),
            ExportScope::default()
        );
    }
}
