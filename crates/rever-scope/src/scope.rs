//! The session target-scope guardrail.
//!
//! When a scope is set, active tools (navigate / replay / repeater / intruder /
//! burst) refuse targets outside it, so an autonomous run can't accidentally hit
//! un-authorized third-party hosts.
//!
//! Granularity: entries are stored as registrable domains (eTLD+1, approximated),
//! so adding "example.com" also permits api.example.com / cdn.example.com — the
//! target's own API and CDN subdomains — without over-blocking.
//!
//! Opt-in: an empty allowlist means NO enforcement (every host allowed), which
//! preserves the prior behavior until the user/agent explicitly sets a scope.

use std::sync::Mutex;

use serde::Serialize;
use url::Url;

use crate::fence::is_lab_host;
use crate::{js_trim, lock};

// Minimal multi-label public suffixes so eTLD+1 is right for the common ccTLDs.
const TWO_LEVEL_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "co.kr", "or.kr", "ne.kr", "go.kr", "re.kr",
    "pe.kr", "co.jp", "or.jp", "ne.jp", "go.jp", "com.au", "net.au", "org.au", "com.br", "com.cn",
    "com.tw", "com.hk", "com.sg", "co.in", "co.nz",
];

/// Tools whose side effects are destructive or high-volume enough that they
/// must always prompt the user, regardless of the global auto-approve setting.
///
/// The only part of `src/shared/risky-tools.ts` that scope.ts uses; the rest of
/// that file (permission-request matching) is not ported here.
pub const ALWAYS_RISKY_TOOLS: [&str; 6] = [
    "intruder_run",
    "burst_send",
    "payload_probe",
    "crlf_test",
    "path_probe",
    "lfi_probe",
];

static ALLOWED: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// The outer limit of the scope while a scan runs: what the app set for it. A page can
/// talk a model into asking for another host, so no tool call goes past it.
static SCAN_LIMIT: Mutex<Option<Vec<String>>> = Mutex::new(None);

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ScopeState {
    pub domains: Vec<String>,
    pub enabled: bool,
}

/// `/^[a-z][a-z0-9+.-]*:\/\//` — scheme characters exclude ':' and '/', so the
/// scheme can only be what precedes the first "://".
fn has_scheme(s: &str) -> bool {
    s.split_once("://").is_some_and(|(scheme, _)| {
        let mut bytes = scheme.bytes();
        bytes.next().is_some_and(|b| b.is_ascii_lowercase())
            && bytes.all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'.' | b'-')
            })
    })
}

/// `/^[a-z0-9_-]+(\.[a-z0-9_-]+)*$/`: rejects garbage (spaces, empty labels). A browser
/// opens a host with an underscore.
fn is_host_labels(host: &str) -> bool {
    host.split('.').all(|label| {
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
    })
}

/// An IPv6 address in brackets, however it is spelled, as a URL writes it:
/// `[2001:db8::1]` for `[2001:db8:0:0:0:0:0:1]`.
fn bracketed_ipv6(host: &str) -> Option<String> {
    let ip = host.strip_prefix('[')?.strip_suffix(']')?.parse().ok()?;
    Some(url::Host::<String>::Ipv6(ip).to_string())
}

/// `/^\d{1,3}(\.\d{1,3}){3}$/`
fn is_dotted_quad(hostname: &str) -> bool {
    let mut parts = 0;
    hostname.split('.').all(|part| {
        parts += 1;
        (1..=3).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit())
    }) && parts == 4
}

/// Full 127.0.0.0/8 only — anchored so "127.0.0.1.evil.com" (a public DNS name
/// that merely starts with 127.) is NOT treated as loopback.
pub(crate) fn is_loopback_ipv4(hostname: &str) -> bool {
    hostname.starts_with("127.") && is_dotted_quad(hostname)
}

/// `new URL(s).hostname`, with brackets around IPv6 as in JavaScript.
fn url_hostname(url: &Url) -> Option<&str> {
    url.host_str().filter(|h| !h.is_empty())
}

pub fn hostname_of(input: &str) -> Option<String> {
    let s = js_trim(input).to_lowercase();
    if s.is_empty() {
        return None;
    }
    if has_scheme(&s) {
        return Url::parse(&s)
            .ok()
            .and_then(|u| url_hostname(&u).map(str::to_string));
    }
    // bare host, optionally with wildcard prefix, path, or port
    let rest = s.strip_prefix("*.").unwrap_or(&s);
    let host = rest.split(['/', ':']).next().unwrap_or("");
    is_host_labels(host).then(|| host.to_string())
}

// IP literals have no registrable domain — folding "10.0.0.1" to its last two
// labels ("0.1") would put every x.x.0.1 address in scope.
fn is_ip_literal(hostname: &str) -> bool {
    is_dotted_quad(hostname) || hostname.contains(':')
}

pub fn registrable_domain(hostname: &str) -> String {
    // 127.0.0.1 and [::1] ARE localhost — apps redirect/link between the two
    // spellings freely, so all loopback spellings fold onto ONE key: a scope,
    // finding origin, or export keyed "localhost:1337" must also cover the
    // 127.0.0.1 spelling of the same app (a Percetron scan lost its NoSQLi
    // finding to exactly this split).
    if hostname == "::1" || hostname == "[::1]" || is_loopback_ipv4(hostname) {
        return "localhost".to_string();
    }
    if is_ip_literal(hostname) {
        return hostname.to_string();
    }
    // `example.com.` is `example.com`, written out to the root.
    let parts: Vec<&str> = hostname.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() <= 2 {
        return parts.join(".");
    }
    let last = |n: usize| parts.get(parts.len() - n..).unwrap_or(&parts).join(".");
    let last2 = last(2);
    if TWO_LEVEL_SUFFIXES.contains(&last2.as_str()) {
        return last(3);
    }
    last2
}

/// The scope membership key. Loopback / IP share one hostname across many apps
/// on different ports (localhost:8080 vs :8090), so for those the port is
/// load-bearing and kept; public domains fold to their registrable domain as
/// before. Returns None for an unparseable input.
pub fn scope_key(input: &str) -> Option<String> {
    key_of(input, false)
}

/// [`scope_key`] that names the default port of a URL too: `http://localhost/` is
/// `localhost:80`. As an entry of a scope `localhost` opens every port of this computer.
pub fn port_key(input: &str) -> Option<String> {
    key_of(input, true)
}

fn key_of(input: &str, default_port: bool) -> Option<String> {
    let s = js_trim(input).to_lowercase();
    if s.is_empty() {
        return None;
    }
    let (hostname, port) = if has_scheme(&s) {
        let u = Url::parse(&s).ok()?;
        let port = if default_port {
            u.port_or_known_default()
        } else {
            u.port()
        };
        let port = port.map(|p| p.to_string()).unwrap_or_default();
        (url_hostname(&u)?.to_string(), port)
    } else {
        let rest = s.strip_prefix("*.").unwrap_or(&s);
        let hp = rest.split('/').next().unwrap_or("");
        // `/^(.+?):(\d+)$/` — the port is all digits, so it follows the last colon.
        let (hostname, port) = match hp.rsplit_once(':') {
            Some((h, p))
                if !h.is_empty() && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) =>
            {
                (h, p)
            }
            _ => (hp, ""),
        };
        let hostname = hostname.strip_suffix('.').unwrap_or(hostname);
        // A key is read again when it is set, that of an IPv6 address too.
        let hostname = bracketed_ipv6(hostname)
            .or_else(|| is_host_labels(hostname).then(|| hostname.to_string()))?;
        (hostname, port.to_string())
    };
    let reg = registrable_domain(&hostname);
    if !port.is_empty() && (reg == "localhost" || is_ip_literal(&hostname)) {
        return Some(format!("{reg}:{port}"));
    }
    Some(reg)
}

fn normalize<S: AsRef<str>>(hosts: impl IntoIterator<Item = S>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for h in hosts {
        if let Some(key) = scope_key(h.as_ref())
            && !out.contains(&key)
        {
            out.push(key);
        }
    }
    out
}

/// Pure membership test. Empty allowlist = allow all.
pub fn host_in_scope<S: AsRef<str>>(hostname: &str, allowed_domains: &[S]) -> bool {
    if allowed_domains.is_empty() {
        return true;
    }
    let reg = registrable_domain(hostname);
    allowed_domains.iter().any(|d| d.as_ref() == reg)
}

pub fn get_scope() -> ScopeState {
    let allowed = lock(&ALLOWED);
    ScopeState {
        domains: allowed.clone(),
        enabled: !allowed.is_empty(),
    }
}

pub fn set_scope<S: AsRef<str>>(hosts: &[S]) -> Vec<String> {
    let mut allowed = lock(&ALLOWED);
    *allowed = normalize(hosts);
    allowed.clone()
}

pub fn add_scope_hosts<S: AsRef<str>>(hosts: &[S]) -> Vec<String> {
    let mut allowed = lock(&ALLOWED);
    let merged = normalize(
        allowed
            .iter()
            .map(String::as_str)
            .chain(hosts.iter().map(AsRef::as_ref)),
    );
    *allowed = merged;
    allowed.clone()
}

pub fn clear_scope() {
    lock(&ALLOWED).clear();
}

/// Sets the scope for a scan that starts and holds it as the limit until
/// [`end_scan_scope`].
pub fn begin_scan_scope<S: AsRef<str>>(hosts: &[S]) {
    let limit = set_scope(hosts);
    *lock(&SCAN_LIMIT) = Some(limit);
}

/// Whether [`begin_scan_scope`] can hold the site of `url`: its key is an entry of a scope
/// when it is read again. Another key is dropped, and the scan could not call its target.
pub fn can_limit_to(url: &str) -> bool {
    port_key(url).is_some_and(|key| scope_key(&key).as_ref() == Some(&key))
}

/// Adds hosts to the scope and to the limit of the scan. For the app alone, which saw the
/// pages of the target call them.
pub fn widen_scan_scope<S: AsRef<str>>(hosts: &[S]) {
    add_scope_hosts(hosts);
    if let Some(limit) = lock(&SCAN_LIMIT).as_mut() {
        for key in normalize(hosts) {
            if !limit.contains(&key) {
                limit.push(key);
            }
        }
    }
}

/// Lifts the limit and puts the scope back to `before`.
pub fn end_scan_scope<S: AsRef<str>>(before: &[S]) {
    *lock(&SCAN_LIMIT) = None;
    set_scope(before);
}

/// The limit of the running scan, `None` when none runs.
pub fn scan_limit() -> Option<Vec<String>> {
    lock(&SCAN_LIMIT).clone()
}

/// Whether a scan runs and `host` (a host or a URL) lies outside of its limit. An empty
/// limit has every host outside, unlike an empty scope.
pub fn outside_scan_limit(host: &str) -> bool {
    let limit = lock(&SCAN_LIMIT);
    limit
        .as_ref()
        .is_some_and(|limit| !port_key(host).is_some_and(|key| covers(limit, &key)))
}

/// Why nothing goes to `url` while a scan runs, for a transport that has no scope of its
/// own. `None` when no scan runs or `url` is within its limit.
pub fn scan_block(url: &str) -> Option<String> {
    outside_scan_limit(url).then(|| {
        format!(
            "Out of scope: {} is outside of the scope that the app set for the running scan [{}]. No call can widen it until the scan ends.",
            port_key(url).as_deref().unwrap_or(url),
            scan_limit().unwrap_or_default().join(", ")
        )
    })
}

/// Whether `key` ([`port_key`]) is in `allowed`: exactly, or by a port-agnostic entry (a
/// bare "localhost" or "10.0.0.1" covers all ports of that host, "localhost:8080" only
/// that port).
fn covers(allowed: &[String], key: &str) -> bool {
    // The colons of an IPv6 address stand before its bracket.
    let bare = match key.rsplit_once(':') {
        Some((host, port)) if !port.ends_with(']') => host,
        _ => key,
    };
    allowed.iter().any(|entry| entry == key || entry == bare)
}

/// Returns a human-readable block message when `url`'s host is outside an active
/// scope, or None when allowed (or when no scope is set, or url can't be parsed
/// — an unparseable target is not blocked, to avoid false positives).
pub fn scope_block_for_url(url: Option<&str>) -> Option<String> {
    let url = url.filter(|u| !u.is_empty())?;
    let key = port_key(url)?;
    // The limit of a scan holds whatever the scope is made to be.
    if let Some(block) = scan_block(url) {
        return Some(block);
    }
    let allowed = lock(&ALLOWED);
    if allowed.is_empty() || covers(&allowed, &key) {
        return None;
    }
    Some(format!(
        "Out of scope: {key} is not within the allowed scope [{}]. Add it with scope_add if this target is intended.",
        allowed.join(", ")
    ))
}

/// Whether a check of `tested` may send a request to `next`: both have the same key
/// ([`port_key`]), so a public domain takes its subdomains along, and a loopback or IP
/// address only its own port. A host that is marked or proven as the user's own does not
/// vouch for a neighbour that is not. An address without a key is on no site.
pub fn same_site(tested: &str, next: &str) -> bool {
    let key = port_key(tested);
    key.is_some() && key == port_key(next) && (!is_lab_host(tested) || is_lab_host(next))
}

/// Whether `a` and `b` share scheme, host and port. A URL that does not parse
/// shares an origin with nothing.
pub fn same_origin(a: &str, b: &str) -> bool {
    match (Url::parse(a), Url::parse(b)) {
        (Ok(a), Ok(b)) => a.origin().is_tuple() && a.origin() == b.origin(),
        _ => false,
    }
}

/// The site of `url` the way cookies see it: its registrable domain, with every
/// loopback spelling as one site and no port. None when it has no host.
pub fn site_of(url: &str) -> Option<String> {
    hostname_of(url).map(|host| registrable_domain(&host))
}

/// A one-line nudge on active-attack tool results while no scope is enforced.
pub fn scope_off_warning(tool_name: &str) -> Option<String> {
    if !lock(&ALLOWED).is_empty() || !ALWAYS_RISKY_TOOLS.contains(&tool_name) {
        return None;
    }
    Some(format!(
        "[scope off] {tool_name} ran with no target scope — any host is allowed. Pin the authorized target with scope_set before further probing."
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn same_origin_needs_scheme_host_and_port() {
        assert!(same_origin(
            "http://127.0.0.1:9/a",
            "http://127.0.0.1:9/b?x=1"
        ));
        assert!(same_origin("https://a.test/x", "https://a.test:443/y"));
        assert!(!same_origin("http://a.test/x", "https://a.test/x"));
        assert!(!same_origin("http://127.0.0.1:9/", "http://127.0.0.1:10/"));
        assert!(!same_origin("https://a.test/", "https://b.a.test/"));
        assert!(!same_origin("not a url", "not a url"));
    }

    #[test]
    fn a_check_stays_on_the_site_it_tests() {
        use crate::fence::{clear_lab_hosts, clear_owned_hosts, set_lab_hosts, set_owned_hosts};
        let _clean = isolated(|| {
            clear_lab_hosts();
            clear_owned_hosts();
        });
        for (tested, next, same) in [
            ("https://shop.a.test/x", "https://a.test/login", true),
            ("http://127.0.0.1:9/", "http://localhost:9/b", true),
            ("http://127.0.0.1:9/", "http://127.0.0.1:10/", false),
            ("http://127.0.0.1/", "http://127.0.0.1:10/", false),
            ("http://127.0.0.1/", "http://localhost:80/b", true),
            ("http://127.0.0.1/", "https://127.0.0.1/", false),
            ("http://shop.a.test/", "https://shop.a.test/", true),
            ("https://a.test/", "https://b.test/", false),
            ("https://a.test/", "http://127.0.0.1/", false),
            ("https://a.test/", "not an address", false),
            ("not an address", "not an address", false),
        ] {
            assert_eq!(same_site(tested, next), same, "{tested} {next}");
        }
        // Proven is one host and not the ones next to it.
        set_owned_hosts(&["shop.a.test"]);
        assert!(same_site("http://shop.a.test/", "https://shop.a.test/x"));
        assert!(!same_site("https://shop.a.test/", "https://www.a.test/"));
        set_lab_hosts(&["a.test"]);
        assert!(same_site("https://shop.a.test/", "https://www.a.test/"));
    }

    #[test]
    fn the_scope_of_a_scan_is_its_limit_until_it_ends() {
        let _clean = isolated(|| end_scan_scope::<&str>(&[]));
        set_scope(&["owner.test"]);
        assert_eq!(scan_block("https://evil.test/"), None);
        begin_scan_scope(&["localhost:8099", "shop.test", "10.0.0.5"]);
        for (host, outside) in [
            ("http://127.0.0.1:8099/x", false),
            ("localhost:8098", true),
            // All ports of the host, and the limit names one.
            ("localhost", true),
            ("10.0.0.5:9000", false),
            ("api.shop.test", false),
            ("shop.test.evil.test", true),
            ("owner.test", true),
            ("not a host", true),
        ] {
            assert_eq!(outside_scan_limit(host), outside, "{host}");
        }
        // Whatever the scope is made to be, a transport without one has the limit.
        set_scope(&["evil.test"]);
        assert!(
            scan_block("https://evil.test/")
                .unwrap()
                .contains("shop.test")
        );
        set_scope(&["shop.test"]);
        let block = scope_block_for_url(Some("https://evil.test/")).unwrap();
        assert!(!block.contains("scope_add"), "{block}");
        // Every host open to the owner is none to the scan.
        clear_scope();
        assert!(out_of_scope("https://evil.test/"));
        set_scope(&["shop.test"]);
        // The app adds what the pages of the target call.
        widen_scan_scope(&["localhost:8098"]);
        assert!(!outside_scan_limit("localhost:8098") && !out_of_scope("http://localhost:8098/"));
        end_scan_scope(&["owner.test"]);
        assert_eq!(scan_limit(), None);
        assert_eq!(get_scope().domains, ["owner.test"]);
    }

    /// The app sets a key that it took from a URL. One that is dropped then leaves an empty
    /// scope, which opens every host.
    #[test]
    fn the_key_of_every_address_can_be_set_as_the_scope() {
        let _clean = isolated(clear_scope);
        for (url, other) in [
            ("http://[2001:db8::1]:8080/", "http://[2001:db8::1]:9090/"),
            ("http://[2001:db8::1]/", "http://[2001:db8::2]/"),
            ("http://[::1]:8080/", "http://[::1]:9090/"),
            ("http://10.0.0.5:8080/", "http://10.0.0.5:9090/"),
            ("https://shop.test/", "https://evil.test/"),
            ("http://my_app.local:3000/", "http://other_app.local/"),
            ("https://example.com./", "https://example.org./"),
            ("https://www.example.com./", "https://example.org/"),
            ("http://localhost.:3000/", "http://localhost:4000/"),
        ] {
            assert!(can_limit_to(url), "{url}");
            let key = scope_key(url).unwrap();
            assert_eq!(set_scope(&[&key]), std::slice::from_ref(&key));
            assert!(!out_of_scope(url) && out_of_scope(other), "{key}");
        }
        for (entry, url) in [
            ("[2001:db8::1]", "http://[2001:db8::1]:8080/"),
            ("[2001:DB8:0:0:0:0:0:1]", "http://[2001:db8::1]:8080/"),
            ("[::ffff:10.0.0.5]:80", "http://[::ffff:10.0.0.5]/"),
            ("[0:0:0:0:0:0:0:1]:3000", "http://localhost:3000/"),
        ] {
            set_scope(&[entry]);
            assert!(!out_of_scope(url) && out_of_scope("http://[2001:db8::2]:8080/"));
        }
        set_scope(&["example.com."]);
        assert!(!out_of_scope("https://example.com/"));
        for url in ["http://a$b.test/", "file:///tmp/a.html", "about:blank", ""] {
            assert!(!can_limit_to(url), "{url}");
        }
    }

    #[test]
    fn a_target_on_its_default_port_opens_that_port_alone() {
        let _clean = isolated(|| end_scan_scope::<&str>(&[]));
        for (target, key) in [
            ("http://localhost/", "localhost:80"),
            ("http://127.0.0.1:80/x", "localhost:80"),
            ("https://[::1]/", "localhost:443"),
            ("http://10.0.0.5/", "10.0.0.5:80"),
            ("http://localhost:8099/", "localhost:8099"),
            ("https://shop.a.test/", "a.test"),
            // Nothing says which port a host alone means.
            ("localhost", "localhost"),
        ] {
            assert_eq!(port_key(target).as_deref(), Some(key), "{target}");
        }
        begin_scan_scope(&[port_key("http://localhost/").unwrap()]);
        // A call that names the target without its port opens no other one either.
        for scope in ["localhost:80", "http://localhost/"] {
            set_scope(&[scope]);
            for (url, blocked) in [
                ("http://localhost/x", false),
                ("http://127.0.0.1:80/", false),
                ("https://localhost/", true),
                ("http://localhost:5432/", true),
            ] {
                assert_eq!(out_of_scope(url), blocked, "{scope} {url}");
                assert_eq!(outside_scan_limit(url), blocked, "{url}");
            }
        }
    }

    #[test]
    fn site_of_folds_subdomains_and_loopback_ports() {
        assert_eq!(site_of("https://www.a.test/x").as_deref(), Some("a.test"));
        assert_eq!(
            site_of("https://login.a.test:8443/").as_deref(),
            Some("a.test")
        );
        assert_eq!(site_of("http://127.0.0.1:9/").as_deref(), Some("localhost"));
        assert_eq!(
            site_of("http://localhost:8080/").as_deref(),
            Some("localhost")
        );
        assert_eq!(site_of(""), None);
    }

    use super::*;
    use crate::isolated;

    fn out_of_scope(url: &str) -> bool {
        scope_block_for_url(Some(url)).is_some_and(|m| m.contains("Out of scope"))
    }

    #[test]
    fn normalizes_url_bare_host_wildcard_and_port_to_hostname() {
        assert_eq!(
            hostname_of("https://api.example.com/v3/order").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(hostname_of("Example.COM").as_deref(), Some("example.com"));
        assert_eq!(hostname_of("*.example.com").as_deref(), Some("example.com"));
        assert_eq!(hostname_of("x.io:8443/path").as_deref(), Some("x.io"));
        assert_eq!(hostname_of(""), None);
    }

    #[test]
    fn leaves_plain_ip_literals_unfolded() {
        assert_eq!(registrable_domain("10.0.0.1"), "10.0.0.1");
        assert_eq!(registrable_domain("192.168.0.1"), "192.168.0.1");
    }

    #[test]
    fn folds_loopback_forms_into_one_localhost() {
        assert_eq!(registrable_domain("127.0.0.1"), "localhost");
        assert_ne!(registrable_domain("127.0.0.1"), "10.0.0.1");
        assert_eq!(registrable_domain("[::1]"), "localhost");
        assert_eq!(
            scope_key("http://127.0.0.1:1337/x").as_deref(),
            Some("localhost:1337")
        );
        assert_eq!(
            scope_key("http://[::1]:1337/x").as_deref(),
            Some("localhost:1337")
        );
    }

    #[test]
    fn localhost_scope_groups_127_0_0_1_form_as_same_app() {
        let _clean = isolated(clear_scope);
        set_scope(&["localhost:8080"]);
        assert_eq!(scope_block_for_url(Some("http://127.0.0.1:8080/my")), None);
        assert_eq!(scope_block_for_url(Some("http://localhost:8080/my")), None);
        assert!(out_of_scope("http://127.0.0.1:8090/x"));
    }

    #[test]
    fn different_ip_is_out_of_scope() {
        let _clean = isolated(clear_scope);
        set_scope(&["10.0.0.1"]);
        assert_eq!(get_scope().domains, ["10.0.0.1"]);
        assert!(out_of_scope("http://127.0.0.1:8777/x"));
        assert!(out_of_scope("http://192.168.0.1/"));
        assert_eq!(scope_block_for_url(Some("http://10.0.0.1:8080/a")), None);
    }

    #[test]
    fn given_port_only_that_port_is_in_scope() {
        let _clean = isolated(clear_scope);
        set_scope(&["localhost:8080"]);
        assert_eq!(get_scope().domains, ["localhost:8080"]);
        assert_eq!(scope_block_for_url(Some("http://localhost:8080/my")), None);
        assert!(out_of_scope("http://localhost:8090/activity"));
    }

    #[test]
    fn bare_localhost_without_port_allows_every_port() {
        let _clean = isolated(clear_scope);
        set_scope(&["localhost"]);
        assert_eq!(scope_block_for_url(Some("http://localhost:8080/a")), None);
        assert_eq!(scope_block_for_url(Some("http://localhost:9999/b")), None);
        assert_eq!(scope_block_for_url(Some("http://localhost/b")), None);
    }

    #[test]
    fn folds_subdomain_to_registrable_domain() {
        assert_eq!(registrable_domain("api.example.com"), "example.com");
        assert_eq!(registrable_domain("a.b.c.example.com"), "example.com");
        assert_eq!(registrable_domain("example.com"), "example.com");
    }

    #[test]
    fn handles_two_level_cctld() {
        assert_eq!(registrable_domain("shop.example.co.kr"), "example.co.kr");
        assert_eq!(registrable_domain("www.example.co.uk"), "example.co.uk");
    }

    #[test]
    fn empty_allowlist_passes_every_host() {
        assert!(host_in_scope::<&str>("anything.com", &[]));
    }

    #[test]
    fn subdomains_of_same_registrable_domain_are_allowed() {
        assert!(host_in_scope("api.example.com", &["example.com"]));
        assert!(host_in_scope("cdn.example.com", &["example.com"]));
    }

    #[test]
    fn different_domain_is_rejected() {
        assert!(!host_in_scope("evil.com", &["example.com"]));
        assert!(!host_in_scope("ads.doubleclick.net", &["example.com"]));
    }

    #[test]
    fn stores_input_as_registrable_domain_and_removes_duplicates() {
        let _clean = isolated(clear_scope);
        set_scope(&["https://www.example.com/x", "api.example.com", "other.io"]);
        assert_eq!(
            get_scope(),
            ScopeState {
                domains: vec!["example.com".to_string(), "other.io".to_string()],
                enabled: true
            }
        );
    }

    #[test]
    fn does_not_block_when_scope_unset() {
        let _clean = isolated(clear_scope);
        assert_eq!(scope_block_for_url(Some("https://anything.com/a")), None);
    }

    #[test]
    fn passes_in_scope_host_and_returns_message_for_out_of_scope() {
        let _clean = isolated(clear_scope);
        set_scope(&["example.com"]);
        assert_eq!(
            scope_block_for_url(Some("https://api.example.com/v3")),
            None
        );
        let blocked = scope_block_for_url(Some("https://evil.com/steal")).unwrap_or_default();
        assert!(blocked.contains("Out of scope"));
        assert!(blocked.contains("evil.com"));
    }

    #[test]
    fn host_added_with_add_scope_hosts_passes() {
        let _clean = isolated(clear_scope);
        set_scope(&["example.com"]);
        add_scope_hosts(&["https://partner.io"]);
        assert_eq!(scope_block_for_url(Some("https://partner.io/cb")), None);
    }

    #[test]
    fn does_not_block_unparseable_url() {
        let _clean = isolated(clear_scope);
        set_scope(&["example.com"]);
        assert_eq!(scope_block_for_url(Some("not a url")), None);
        assert_eq!(scope_block_for_url(None), None);
    }

    #[test]
    fn warns_on_offensive_tool_result_when_scope_off() {
        let _clean = isolated(clear_scope);
        assert!(scope_off_warning("intruder_run").is_some_and(|w| w.contains("scope_set")));
    }

    #[test]
    fn no_warning_when_scope_on() {
        let _clean = isolated(clear_scope);
        set_scope(&["example.com"]);
        assert_eq!(scope_off_warning("intruder_run"), None);
    }

    #[test]
    fn no_warning_for_non_offensive_tool_even_when_scope_off() {
        let _clean = isolated(clear_scope);
        assert_eq!(scope_off_warning("list_requests"), None);
    }
}
