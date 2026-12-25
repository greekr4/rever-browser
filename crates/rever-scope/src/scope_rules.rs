//! The user-facing target scope: host/path glob rules with an include list and
//! an exclude list, Burp-style.
//!
//! This is the one shared scope the Scope editor writes and the Traffic panel's
//! "in-scope only" filter reads. Whatever an agent or a scan sends has to pass it too
//! ([`crate::scope::scope_block_for_url`]), and no tool changes it. The hosts of the
//! include list also go into the scope an agent sees and may change
//! ([`crate::scope::set_scope`]).
//!
//! A rule is a glob matched case-insensitively. `*` stands for any run of
//! characters (including `/`) and `?` for one. A rule with no `/` matches the
//! host; one with a `/` matches host and path. A port in a rule has to be the port of the
//! address. A bare host with no wildcard ("example.com") also covers its subdomains, as a
//! Burp host scope does.
//!
//! In the host of an include rule a `*` at the start stands for all that is before it, and
//! one inside for a part of one label: `api.*.example.com` is `api.eu.example.com` and not
//! `api.a.b.example.com`. A path covers what is below it too: `/shop` is `/shop/cart` and not
//! `/shopping`. A rule can be an address as it is copied out of the address bar.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

use percent_encoding::percent_decode_str;
use rever_core::address::normalize_address;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::lock;
use crate::scope::{
    has_scheme, is_dotted_quad, is_host_labels, is_localhost_ip, scope_key, typed_host,
};

/// The include and exclude rule lists. With an empty include list every URL is in scope
/// that no exclude rule is about.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeRules {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

/// What the rules have against an address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Against {
    /// This rule cannot be read. Nobody knows what the user meant to keep, so all is kept.
    Unread(String),
    /// This exclude rule is about the address.
    Excluded(String),
    /// An include rule is about its host, and none about its path.
    PathNotIncluded,
    /// None of the include rules is about its host.
    NotIncluded,
}

impl ScopeRules {
    /// The rules the Scope editor saved, and whether all of them could be read. What could
    /// not may be a limit, so an empty rule stands for it, which cannot be read either
    /// ([`Against::Unread`]), until the user saves the scope again.
    pub fn from_saved(text: &str) -> (Self, bool) {
        if let Ok(rules) = serde_json::from_str(text) {
            return (rules, true);
        }
        let saved: Value = serde_json::from_str(text).unwrap_or_default();
        let read = |list: &str| -> Vec<String> {
            let entries = saved[list].as_array().into_iter().flatten();
            let texts = entries.filter_map(Value::as_str);
            texts.map(str::to_owned).collect()
        };
        let mut include = read("include");
        include.push(String::new());
        let exclude = read("exclude");
        (Self { include, exclude }, false)
    }

    /// Whether `url` is in scope: inside an include rule and outside every
    /// exclude rule. With no include rules, everything else is in scope.
    pub fn contains(&self, url: &str) -> bool {
        self.against(url, None).is_none()
    }

    /// What the rules have against `url`, `None` for one without a host: it goes nowhere.
    /// `scanned` is the address of a scan the user started, when `url` is one of that scan.
    /// The include rules can be about another site than either of them: then the start is
    /// the newest word of the user, and only the exclude rules hold.
    pub fn against(&self, url: &str, scanned: Option<&str>) -> Option<Against> {
        let at = Address::of(url)?;
        if let Some(rule) = self.unread() {
            return Some(Against::Unread(rule.to_owned()));
        }
        let mut exclude = self.exclude.iter();
        if let Some(rule) =
            exclude.find(|rule| Rule::exclude(rule).is_some_and(|r| r.excludes(&at)))
        {
            return Some(Against::Excluded(rule.clone()));
        }
        let include: Vec<Rule> = self
            .include
            .iter()
            .filter_map(|rule| Rule::include(rule))
            .collect();
        if include.is_empty() || include.iter().any(|rule| rule.includes(&at)) {
            return None;
        }
        let elsewhere = scanned.is_some_and(|scanned| {
            let mut include = include.iter();
            !include.any(|rule| rule.is_about(scanned) || rule.is_about(url))
        });
        if elsewhere {
            return None;
        }
        Some(if include.iter().any(|rule| rule.names(&at)) {
            Against::PathNotIncluded
        } else {
            Against::NotIncluded
        })
    }

    /// Whether a rule is about paths of the host of `url`, so that one has to be known.
    pub fn names_paths_at(&self, url: &str) -> bool {
        let include = self.include.iter().filter_map(|rule| Rule::include(rule));
        let exclude = self.exclude.iter().filter_map(|rule| Rule::exclude(rule));
        let at = Address::of(url);
        at.is_some_and(|at| {
            let mut rules = include.chain(exclude);
            rules.any(|rule| rule.path.is_some() && rule.is_here(&at))
        })
    }

    /// The first rule that cannot be read.
    pub fn unread(&self) -> Option<&str> {
        self.unread_include().or_else(|| self.unread_exclude())
    }

    /// The first include rule that cannot be read.
    pub fn unread_include(&self) -> Option<&str> {
        let mut rules = self.include.iter();
        let unread = rules.find(|rule| Rule::include(rule).is_none());
        unread.map(String::as_str)
    }

    /// The first exclude rule that cannot be read.
    pub fn unread_exclude(&self) -> Option<&str> {
        let mut rules = self.exclude.iter();
        let unread = rules.find(|rule| Rule::exclude(rule).is_none());
        unread.map(String::as_str)
    }

    /// The rules as they hold: `example.com/shop` for `https://Example.com/shop?item=1`, and
    /// a host as an address and a finding name it. One that cannot be read is as it was typed.
    pub fn as_read(&self) -> Self {
        let texts = |rules: &[String], read: fn(&str) -> Option<Rule>| {
            let text = |rule: &String| read(rule).map_or_else(|| rule.clone(), |rule| rule.text());
            rules.iter().map(text).collect()
        };
        Self {
            include: texts(&self.include, Rule::include),
            exclude: texts(&self.exclude, Rule::exclude),
        }
    }

    /// The hosts of the include rules, for the registrable-domain scope
    /// ([`crate::scope::set_scope`]). Of a host with a wildcard it is the part behind the
    /// wildcard, when that is one site: `example.com` of `api-*.example.com`, nothing of
    /// `shop*.com`.
    pub fn include_hosts(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for rule in self.include.iter().filter_map(|rule| Rule::include(rule)) {
            if let Some(host) = rule.site()
                && !out.contains(&host)
            {
                out.push(host);
            }
        }
        out
    }
}

/// Split an editor line into rules: whitespace- or comma-separated, trimmed,
/// lowercased, de-duplicated. Empty tokens are dropped.
pub fn parse_list(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for token in text.split([',', ' ', '\t', '\n', '\r']) {
        let token = token.trim().to_lowercase();
        if !token.is_empty() && !out.contains(&token) {
            out.push(token);
        }
    }
    out
}

/// A path as a rule and an address are compared: decoded and lowercased.
fn plain(path: &str) -> String {
    percent_decode_str(path).decode_utf8_lossy().to_lowercase()
}

/// `path` with one slash where there are more: a server may read it so.
fn one_slash(path: &str) -> String {
    let mut path = path.to_owned();
    while path.contains("//") {
        path = path.replace("//", "/");
    }
    path
}

/// An address as the rules see it.
struct Address {
    /// The host as it is written, and `localhost` when it is a number of this computer.
    hosts: [String; 2],
    /// Whether the host is another name of this computer, as far as one can be told.
    local: bool,
    /// The IPv4 address the host is, however it is written.
    ipv4: Option<Ipv4Addr>,
    port: Option<u16>,
    /// The path as it is written and as a server may read it, whether that joins its slashes
    /// before it resolves the dots or after: `/b` for `/a/%2e%2e//b` and `/a//../b`.
    paths: [String; 3],
    query: Option<String>,
}

impl Address {
    /// `None` for one that has no host. The app loads an address without a scheme too.
    fn of(url: &str) -> Option<Self> {
        let parse = |url: &str| {
            let url = Url::parse(url).ok()?;
            let host = url.host_str()?.trim_end_matches('.').to_lowercase();
            (!host.is_empty()).then_some((url, host))
        };
        let (mut url, host) = parse(url).or_else(|| parse(&normalize_address(url)))?;
        let ipv4 = ipv4_of(&host);
        let local = host.ends_with(".localhost")
            || ipv4.is_some_and(|ip| ip.is_loopback() || ip.is_unspecified());
        let folded = is_localhost_ip(&host).then(|| "localhost".to_owned());
        let decoded = percent_decode_str(url.path())
            .decode_utf8_lossy()
            .into_owned();
        let written = decoded.to_lowercase();
        let mut read = |path: &str| {
            url.set_path(path);
            one_slash(&plain(url.path()))
        };
        Some(Self {
            paths: [written, read(&decoded), read(&one_slash(&decoded))],
            hosts: [folded.unwrap_or_else(|| host.clone()), host],
            local,
            ipv4,
            port: url.port_or_known_default(),
            query: url.query().map(plain),
        })
    }
}

/// A rule as it is matched.
struct Rule {
    /// A glob.
    host: String,
    /// `None` for every port.
    port: Option<u16>,
    /// A glob. `None` for every path.
    path: Option<String>,
}

impl Rule {
    /// `None` for a rule no address can be compared with.
    fn read(rule: &str) -> Option<Self> {
        let rule = rule.trim().to_lowercase();
        // Copied out of the address bar. A rule holds whatever the scheme is.
        let rule: &str = match rule.split_once("://") {
            Some((_, rest)) if has_scheme(&rule) => rest,
            _ => &rule,
        };
        let (place, path) = rule.split_at(rule.find('/').unwrap_or(rule.len()));
        let (host, port) = match place.rsplit_once(':') {
            // The colons of an IPv6 address stand before its bracket.
            Some((host, port)) if !port.ends_with(']') => (host, Some(port.parse().ok()?)),
            _ => (place, None),
        };
        let host = host_glob(host.strip_suffix('.').unwrap_or(host))?;
        // The `*` at the end of a host goes on into the path: `*/api/*` is `/v1/api/x` too.
        let on = if host.ends_with('*') { "*" } else { "" };
        Some(Self {
            path: (!matches!(path, "" | "/")).then(|| format!("{on}{}", plain(path))),
            host: if is_localhost_ip(&host) {
                "localhost".to_owned()
            } else {
                host
            },
            port,
        })
    }

    /// [`Self::read`] for an include rule. It can be a page out of the address bar, and what
    /// stands behind the path there is no part of a path: `?item=1` and `#reviews`.
    fn include(rule: &str) -> Option<Self> {
        let page = rule.split('#').next().unwrap_or_default();
        let query = page.find('?').filter(|&at| {
            let name = page[at + 1..].split(['/', '?']).next();
            name.is_some_and(|name| name.contains('='))
        });
        Self::read(&page[..query.unwrap_or(page.len())])
    }

    /// [`Self::read`] for an exclude rule: a path alone is that path on every host. As an
    /// include rule it would open every host. `None` for one with a `#` too: a request does not
    /// say what stands behind it, so the rule would hold nothing.
    fn exclude(rule: &str) -> Option<Self> {
        let rule = rule.trim();
        if rule.contains('#') {
            return None;
        }
        if rule.starts_with('/') {
            return Some(Self {
                host: "*".to_owned(),
                port: None,
                path: Some(plain(rule)),
            });
        }
        Self::read(rule)
    }

    /// The rule in the spelling it is matched in.
    fn text(&self) -> String {
        let port = self.port.map(|port| format!(":{port}")).unwrap_or_default();
        let path = self.path.as_deref().unwrap_or_default();
        // An exclude rule can be a path alone, and `read` puts a `*` before the path of the others.
        let on = self.host.ends_with('*');
        match path.strip_prefix('*').filter(|_| on) {
            None if on && !path.is_empty() => path.to_owned(),
            rest => format!("{}{port}{}", self.host, rest.unwrap_or(path)),
        }
    }

    /// Whether the rule is about the host and the port of `at`, whatever its path.
    fn names(&self, at: &Address) -> bool {
        self.is_on(at, host_matches)
    }

    /// [`Self::names`] by `same`, which compares the glob of the host with a host.
    fn is_on(&self, at: &Address, same: fn(&str, &str) -> bool) -> bool {
        // A bare host with no wildcard also covers its subdomains.
        let bare = self.path.is_none() && !self.host.contains(['*', '?']);
        let below = |host: &str| {
            let rest = host.strip_suffix(self.host.as_str());
            bare && rest.is_some_and(|rest| rest.ends_with('.'))
        };
        self.port.is_none_or(|port| at.port == Some(port))
            && at
                .hosts
                .iter()
                .any(|host| same(&self.host, host) || below(host))
    }

    /// Whether the rule is about the site of `url`, be it this address or another one.
    fn is_about(&self, url: &str) -> bool {
        let site = self.site().and_then(|site| scope_key(&site));
        Address::of(url).is_some_and(|at| self.names(&at))
            || (site.is_some() && site == scope_key(url))
    }

    /// Whether `at` is inside, however a server reads its path.
    fn includes(&self, at: &Address) -> bool {
        let inside = |glob: &String| at.paths.iter().all(|path| path_matches(glob, path));
        self.names(at) && self.path.as_ref().is_none_or(inside)
    }

    /// Whether `at` is ruled out, by one way to read its path. A rule with a `?` can be about
    /// the query too.
    fn excludes(&self, at: &Address) -> bool {
        let asked = |path: &String| at.query.as_ref().map(|query| format!("{path}?{query}"));
        let meets = |glob: &String| {
            let asks = glob.contains('?');
            at.paths.iter().any(|path| {
                path_matches(glob, path)
                    || asks && asked(path).is_some_and(|path| path_matches(glob, &path))
            })
        };
        self.is_here(at) && self.path.as_ref().is_none_or(meets)
    }

    /// [`Self::names`] for an exclude rule: a `*` in its host stands for more than one label
    /// too, for whoever wrote it wants less to be sent, a rule about `localhost` is about the
    /// other names of this computer, and one about an IPv4 address about its IPv6 spellings.
    fn is_here(&self, at: &Address) -> bool {
        let port = self.port.is_none_or(|port| at.port == Some(port));
        let number = at.ipv4.is_some_and(|ip| {
            glob_match(&self.host, &ip.to_string()) || ipv4_of(&self.host) == Some(ip)
        });
        let local = at.local && self.host == "localhost";
        self.is_on(at, glob_match) || port && (local || number)
    }

    /// The one site the rule is about, as an entry of the scope.
    fn site(&self) -> Option<String> {
        let host = match self.host.rsplit_once(['*', '?']) {
            // Behind a wildcard a public suffix (`com`) is many sites.
            Some((before, rest)) => {
                let behind_a_dot = rest.split_once('.').map(|(_, host)| host);
                // `*example.com` is meant for that site.
                let whole = Some(rest).filter(|rest| before.is_empty() && !rest.starts_with('.'));
                let site = |host: &&str| psl::domain_str(host).is_some();
                whole.filter(site).or(behind_a_dot.filter(site))?
            }
            None => self.host.as_str(),
        };
        Some(
            self.port
                .map_or_else(|| host.to_owned(), |port| format!("{host}:{port}")),
        )
    }
}

/// The IPv4 address `host` leads to: itself, or the one inside of an IPv6 address that stands
/// for it, `203.0.113.7` in `[::ffff:cb00:7107]`, `[::cb00:7107]` and `[64:ff9b::cb00:7107]`.
fn ipv4_of(host: &str) -> Option<Ipv4Addr> {
    let Some(ip) = host.strip_prefix('[').and_then(|ip| ip.strip_suffix(']')) else {
        return host.parse().ok();
    };
    let ip: Ipv6Addr = ip.parse().ok()?;
    match ip.segments() {
        // The way from a network without IPv4 (RFC 6052).
        [0x64, 0xff9b, 0, 0, 0, 0, high, low] => {
            Some(Ipv4Addr::from(u32::from(high) << 16 | u32::from(low)))
        }
        _ => ip.to_ipv4(),
    }
}

/// The host of a rule as an address writes it, with its wildcards. `None` for what is no
/// host, and for a wildcard inside of a label that is not ASCII: an address has another
/// spelling of the whole label, which no part of it matches.
fn host_glob(host: &str) -> Option<String> {
    let wild = |label: &str| label.contains(['*', '?']);
    if !wild(host) {
        return typed_host(host);
    }
    let label = |label: &str| {
        if label.is_ascii() {
            Some(label.to_owned())
        } else {
            typed_host(label).filter(|_| !wild(label))
        }
    };
    let labels: Option<Vec<String>> = host.split('.').map(label).collect();
    let host = labels?.join(".");
    is_host_labels(&host.replace(['*', '?'], "x")).then_some(host)
}

/// Whether `host` is one that the glob of an include rule names. A `*` at its start stands
/// for any labels, and one inside for a part of a label.
fn host_matches(glob: &str, host: &str) -> bool {
    if is_dotted_quad(host) {
        // Its parts are no labels: `10.*` is a network.
        return glob_match(glob, host);
    }
    match (glob.rsplit_once('.'), host.rsplit_once('.')) {
        (Some((glob, last)), Some((host, label))) => {
            glob_match(last, label) && host_matches(glob, host)
        }
        (None, None) => glob_match(glob, host),
        (None, _) => glob.starts_with('*') && glob_match(glob, host),
        (Some(_), None) => false,
    }
}

/// Whether `path` is what the glob of a path names, or below it.
fn path_matches(glob: &str, path: &str) -> bool {
    let glob = glob.trim_end_matches('/');
    glob_match(glob, path) || glob_match(&format!("{glob}/*"), path)
}

/// Case-sensitive (callers lowercase first) glob with `*` = any run, `?` = one
/// character. Linear with backtracking only on `*`, so pathological patterns
/// cost O(n·m) at worst — fine for the short rules a scope holds.
fn glob_match(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.chars().collect();
    let txt: Vec<char> = text.chars().collect();
    let (mut p, mut t) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while t < txt.len() {
        if p < pat.len() && (pat[p] == '?' || pat[p] == txt[t]) {
            p += 1;
            t += 1;
        } else if p < pat.len() && pat[p] == '*' {
            star = Some(p);
            mark = t;
            p += 1;
        } else if let Some(sp) = star {
            p = sp + 1;
            mark += 1;
            t = mark;
        } else {
            return false;
        }
    }
    while p < pat.len() && pat[p] == '*' {
        p += 1;
    }
    p == pat.len()
}

static RULES: Mutex<ScopeRules> = Mutex::new(ScopeRules {
    include: Vec::new(),
    exclude: Vec::new(),
});

pub fn set_rules(rules: ScopeRules) {
    *lock(&RULES) = rules;
}

pub fn get_rules() -> ScopeRules {
    lock(&RULES).clone()
}

pub fn clear_rules() {
    *lock(&RULES) = ScopeRules::default();
}

/// Whether there is an include rule, so that not every host is in scope.
pub fn enabled() -> bool {
    !lock(&RULES).include.is_empty()
}

/// Whether `url` is in the current shared scope. With no rules, true.
pub fn url_in_scope(url: &str) -> bool {
    lock(&RULES).contains(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::isolated;

    fn rules(include: &[&str], exclude: &[&str]) -> ScopeRules {
        ScopeRules {
            include: include.iter().map(|s| s.to_string()).collect(),
            exclude: exclude.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn empty_scope_lets_everything_through() {
        let scope = ScopeRules::default();
        assert!(scope.contains("https://anything.test/x"));
    }

    #[test]
    fn bare_host_matches_itself_and_subdomains_only() {
        let scope = rules(&["example.com"], &[]);
        assert!(scope.contains("https://example.com/"));
        assert!(scope.contains("https://api.example.com/v1"));
        assert!(!scope.contains("https://notexample.com/"));
        assert!(!scope.contains("https://example.com.evil.test/"));
    }

    #[test]
    fn wildcard_host_glob_matches() {
        let scope = rules(&["*.example.com"], &[]);
        assert!(scope.contains("https://api.example.com/"));
        // "*.example.com" needs a label before the dot, so the apex does not match.
        assert!(!scope.contains("https://example.com/"));
        assert!(!scope.contains("https://other.test/"));
    }

    #[test]
    fn path_glob_matches_host_and_path() {
        let scope = rules(&["api.example.com/v1/*"], &[]);
        assert!(scope.contains("https://api.example.com/v1/orders"));
        assert!(!scope.contains("https://api.example.com/v2/orders"));
    }

    #[test]
    fn an_exclude_rule_for_an_ipv4_address_holds_for_its_ipv6_spellings() {
        let scope = rules(&[], &["203.0.113.7", "198.51.100.*:8443/pay"]);
        for url in [
            "http://203.0.113.7/",
            "http://[::ffff:203.0.113.7]/",
            "http://[::ffff:cb00:7107]:8080/x",
            "http://[0:0:0:0:0:FFFF:cb00:7107]/",
            "http://[::203.0.113.7]/",
            "http://[64:ff9b::203.0.113.7]/",
            "https://[::ffff:198.51.100.9]:8443/pay",
        ] {
            assert!(!scope.contains(url), "{url}");
        }
        for url in [
            "http://[::ffff:203.0.113.8]/",
            "http://[2001:db8::cb00:7107]/",
            "https://[::ffff:198.51.100.9]/pay",
            "https://[::ffff:198.51.100.9]:8443/",
        ] {
            assert!(scope.contains(url), "{url}");
        }
        // The other way round, and of this computer.
        let mapped = rules(&[], &["[::ffff:203.0.113.7]", "127.0.0.1"]);
        for url in ["http://203.0.113.7/", "http://[::127.0.0.1]:3000/"] {
            assert!(!mapped.contains(url), "{url}");
        }
        // An include rule opens the address it names.
        let include = rules(&["203.0.113.7"], &[]);
        assert!(include.contains("http://203.0.113.7/"));
        assert!(!include.contains("http://[::ffff:203.0.113.7]/"));
    }

    #[test]
    fn exclude_overrides_include() {
        let scope = rules(&["example.com"], &["example.com/logout*"]);
        assert!(scope.contains("https://example.com/home"));
        assert!(!scope.contains("https://example.com/logout?all=1"));
    }

    #[test]
    fn include_hosts_strips_wildcards_and_paths() {
        let scope = rules(&["*.example.com", "api.other.io/v1/*", "example.com"], &[]);
        assert_eq!(
            scope.include_hosts(),
            ["example.com", "api.other.io", "example.com"]
                .into_iter()
                // de-dup keeps the first "example.com"; the second is dropped.
                .take(2)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn parse_list_splits_trims_lowercases_and_dedups() {
        assert_eq!(
            parse_list("  Example.com,  api.example.com\n*.cdn.test  example.com "),
            ["example.com", "api.example.com", "*.cdn.test"]
        );
        assert!(parse_list("   ").is_empty());
    }

    #[test]
    fn glob_star_and_question_mark() {
        assert!(glob_match("a*c", "abbbc"));
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "ac"));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("a*", "a"));
    }

    #[test]
    fn global_state_round_trips() {
        let _clean = isolated(clear_rules);
        assert!(!enabled());
        assert!(url_in_scope("https://whatever.test/"));
        set_rules(rules(&["example.com"], &[]));
        assert!(enabled());
        assert!(url_in_scope("https://api.example.com/x"));
        assert!(!url_in_scope("https://evil.test/x"));
        assert_eq!(get_rules().include, ["example.com"]);
    }

    #[test]
    fn unparseable_url_is_not_hidden() {
        let scope = rules(&["example.com"], &[]);
        assert!(scope.contains("not a url"));
    }

    #[test]
    fn a_rule_is_read_as_people_write_it() {
        for (rule, inside, outside) in [
            (
                "https://App.example.com/",
                "http://app.example.com/x",
                "https://example.com/",
            ),
            (
                "https://app.example.com/Shop/*",
                "https://app.example.com/shop/a",
                "https://app.example.com/",
            ),
            (
                "localhost:3000",
                "http://127.0.0.1:3000/x",
                "http://localhost:4000/",
            ),
            ("127.0.0.1", "http://localhost:4000/", "http://10.0.0.1/"),
            ("[::1]:3000", "http://localhost:3000/", "http://localhost/"),
            (
                "example.com:443",
                "https://example.com/",
                "http://example.com/",
            ),
            ("한글.kr", "https://www.한글.kr/", "https://글.kr/"),
            (
                "example.com/검색*",
                "https://example.com/%EA%B2%80%EC%83%89",
                "https://example.com/",
            ),
        ] {
            let scope = rules(&[&rule.to_lowercase()], &[]);
            assert_eq!(scope.unread(), None, "{rule}");
            assert!(scope.contains(inside), "{rule}: {inside}");
            assert!(!scope.contains(outside), "{rule}: {outside}");
        }
        // A `*` for the host goes on into the path, and a query brings nobody into a rule.
        for scope in [
            rules(&["*/api/*"], &[]),
            rules(&["any.test"], &["*/logout*"]),
        ] {
            let inside = |path: &str| scope.contains(&format!("https://any.test{path}"));
            assert!(inside("/v1/api/x?next=/logout") && !inside("/v1/logout"));
        }
        // A path alone is excluded everywhere, and with its query when the rule has one.
        let scope = rules(&[], &["/logout*", "example.com/?do=logout*"]);
        assert!(!scope.contains("https://any.test/logout"));
        assert!(!scope.contains("https://example.com/?do=logout&x=1"));
        assert!(scope.contains("https://example.com/?do=login"));
    }

    #[test]
    fn a_star_inside_a_name_is_a_part_of_one_label() {
        for (rule, inside, outside) in [
            (
                "api.*.example.com",
                &["api.eu.example.com"][..],
                &[
                    "api.a.b.example.com",
                    "api.example.com",
                    "x.api.eu.example.com",
                ][..],
            ),
            (
                "api-*.example.com",
                &["api-1.example.com", "api-.example.com"],
                &["api-1.evil.example.com", "api-.evil.test"],
            ),
            (
                "shop*.com",
                &["shop1.com", "shop.com"],
                &["shop.evil.com", "shop.evil.test.com"],
            ),
            (
                "example.com*",
                &["example.com", "example.community"],
                &["example.com.evil.test"],
            ),
            // At the start it is all that is before.
            (
                "*.example.com",
                &["a.example.com", "a.b.example.com"],
                &["example.com"],
            ),
            (
                "*example.com",
                &["example.com", "a.myexample.com"],
                &["example.org"],
            ),
            ("*", &["a.b.test", "localhost"], &[]),
            // The parts of an IP address are no labels.
            (
                "10.*",
                &["10.0.0.5", "10.1.2.3"],
                &["11.0.0.5", "10.evil.test"],
            ),
            (
                "api.*.\u{d55c}\u{ae00}.kr",
                &["api.eu.\u{d55c}\u{ae00}.kr"],
                &["api.eu.\u{ae00}.kr"],
            ),
        ] {
            let scope = rules(&[rule], &[]);
            assert_eq!(scope.unread(), None, "{rule}");
            for (hosts, kept) in [(inside, false), (outside, true)] {
                for host in hosts {
                    let url = format!("https://{host}/");
                    assert_eq!(!scope.contains(&url), kept, "{rule}: {host}");
                }
            }
        }
        // Whoever excludes a name wants less to be sent: there it stands for more labels too.
        let scope = rules(&[], &["api.*.example.com"]);
        assert!(!scope.contains("https://api.a.b.example.com/"));
        assert!(!scope.contains("https://api.eu.example.com/"));
        assert!(scope.contains("https://www.example.com/"));
    }

    #[test]
    fn a_path_covers_what_is_below_it_at_a_slash() {
        for typed in [
            "https://example.com/shop",
            "example.com/shop/",
            "https://example.com/shop?item=1&next=/x",
            "https://example.com/shop#reviews",
        ] {
            let scope = rules(&[typed], &[]);
            assert_eq!(scope.unread(), None, "{typed}");
            for (path, inside) in [
                ("/shop", true),
                ("/shop/", true),
                ("/shop/cart?x=1", true),
                ("/Shop/a/b", true),
                ("/shopping", false),
                ("/shop-old/a", false),
                ("/", false),
                ("/a/shop", false),
                ("/shop/..%2fadmin", false),
            ] {
                let url = format!("https://example.com{path}");
                assert_eq!(scope.contains(&url), inside, "{typed}: {path}");
            }
        }
        // One with a wildcard ends where it is written to end, and goes on below.
        let scope = rules(&["example.com/v*/items"], &[]);
        assert!(scope.contains("https://example.com/v2/items/7"));
        assert!(!scope.contains("https://example.com/v2/itemsold"));
        // An excluded path takes what is below it along.
        let scope = rules(&[], &["/admin", "example.com/pay"]);
        for url in ["https://a.test/admin/users", "https://example.com/pay/now"] {
            assert!(!scope.contains(url), "{url}");
        }
        assert!(scope.contains("https://a.test/administration"));
        assert!(scope.contains("https://a.test/pay/now"));
    }

    #[test]
    fn a_port_is_a_part_of_the_rule() {
        let scope = rules(&["https://example.com:8443"], &[]);
        assert!(scope.contains("https://example.com:8443/shop"));
        assert!(scope.contains("http://api.example.com:8443/"));
        assert!(!scope.contains("https://example.com/"));
        assert_eq!(scope.include_hosts(), ["example.com:8443"]);
    }

    #[test]
    fn a_rule_that_would_match_nothing_is_not_read_as_one() {
        for rule in [
            // No part of the ASCII spelling of this label matches.
            "\u{d55c}*.kr",
            "a b.test",
            "example.com:port",
            "user@example.com",
            "https://",
        ] {
            assert_eq!(rules(&[rule], &[]).unread_include(), Some(rule));
            assert_eq!(rules(&["a.test"], &[rule]).unread_exclude(), Some(rule));
        }
        // No request says what stands behind a `#`.
        let page = "example.com/#/admin";
        let scope = rules(&[page], &[page]);
        assert_eq!((scope.unread_include(), scope.unread()), (None, Some(page)));
    }

    #[test]
    fn the_rules_as_they_hold_name_a_host_as_an_address_does() {
        let typed = rules(
            &[
                "https://example.com/shop?item=1",
                "\u{d55c}\u{ae00}.kr:8443",
                "api.*.example.com",
                "*/api/*",
                "127.0.0.1:3000",
                "!!!",
            ],
            &["/logout*", "*", "example.com/?do=logout*"],
        );
        let held = typed.as_read();
        let include = [
            "example.com/shop",
            "xn--bj0bj06e.kr:8443",
            "api.*.example.com",
            "*/api/*",
            "localhost:3000",
            "!!!",
        ];
        let exclude = ["/logout*", "*", "example.com/?do=logout*"];
        assert_eq!(held, rules(&include, &exclude));
        assert_eq!(held.as_read(), held);
    }

    #[test]
    fn a_query_does_not_carry_an_address_into_an_include_rule() {
        let scope = rules(&["*.example.com/shop/*"], &[]);
        assert!(scope.contains("https://a.example.com/shop/x"));
        for url in [
            "https://a.example.com/admin?/shop/x",
            "https://evil.test/a.example.com/shop/x",
            "https://evil.test/?a.example.com/shop/x",
        ] {
            assert!(!scope.contains(url), "{url}");
        }
    }

    #[test]
    fn a_saved_scope_that_cannot_be_read_lets_nothing_out() {
        let kept = rules(&["example.com"], &["example.com/a"]);
        let saved = serde_json::to_string(&kept).unwrap();
        assert_eq!(ScopeRules::from_saved(&saved), (kept, true));
        let none = r#"{"include":[],"exclude":[]}"#;
        assert_eq!(ScopeRules::from_saved(none), (ScopeRules::default(), true));
        // What of it can be read is shown in the editor, and lets nothing out by itself.
        let part = r#"{"include":["a.test",{"host":"b.test"}],"exclude":[7,"a.test/x"]}"#;
        let half = r#"{"include":["a.test"],"exclude":"a.test/x"}"#;
        let saved: [(&str, &[&str], &[&str]); 6] = [
            ("", &[""], &[]),
            ("{", &[""], &[]),
            ("null", &[""], &[]),
            (r#"["a.test"]"#, &[""], &[]),
            (part, &["a.test", ""], &["a.test/x"]),
            (half, &["a.test", ""], &[]),
        ];
        for (text, include, exclude) in saved {
            let (scope, whole) = ScopeRules::from_saved(text);
            assert_eq!((&scope, whole), (&rules(include, exclude), false), "{text}");
            assert!(!scope.contains("https://a.test/"), "{text}");
        }
    }

    #[test]
    fn the_hosts_of_a_rule_with_a_wildcard_inside_are_its_one_site() {
        let scope = rules(
            &["api-*.example.com:8443", "shop*.com", "*", "example.com*"],
            &[],
        );
        assert_eq!(scope.include_hosts(), ["example.com:8443"]);
        let leading = rules(&["*example.org"], &[]);
        assert_eq!(leading.include_hosts(), ["example.org"]);
    }
}
