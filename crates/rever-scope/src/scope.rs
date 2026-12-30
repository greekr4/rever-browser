//! The session target-scope guardrail.
//!
//! When a scope is set, active tools (navigate / replay / repeater / intruder /
//! burst) refuse targets outside it, so an autonomous run can't accidentally hit
//! un-authorized third-party hosts.
//!
//! Granularity: entries are stored as registrable domains (eTLD+1, by the public
//! suffix list), so adding "example.com" also permits api.example.com /
//! cdn.example.com — the target's own API and CDN subdomains — without over-blocking.
//!
//! Opt-in: an empty allowlist means NO enforcement (every host allowed), which
//! preserves the prior behavior until the user/agent explicitly sets a scope.
//!
//! The rules of the Scope editor ([`crate::scope_rules`]) hold on top of it. An agent
//! sets the hosts above by itself, and those rules only the user does.

use std::sync::Mutex;

use rever_core::address::normalize_address;
use rever_tool_profile::risky_tools::ALWAYS_RISKY_TOOLS;
use serde::Serialize;
use url::Url;

use crate::fence::is_lab_host;
use crate::scope_rules::{self, Against, ScopeRules};
use crate::{js_trim, lock};

static ALLOWED: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// What tools fetch from pages now: the tab, the address, whether the user sent it by hand,
/// and what stopped a redirect of it.
static PAGE_FETCHES: Mutex<Vec<Fetched>> = Mutex::new(Vec::new());
type Fetched = (u64, String, bool, Option<String>);

/// The outer limit of the scope while a scan runs: what the app set for it. A page can
/// talk a model into asking for another host, so no tool call goes past it.
static SCAN_LIMIT: Mutex<Option<Vec<String>>> = Mutex::new(None);

/// The address the user started the running scan for, and the keys of the hosts that are the
/// scan's own: the target and what the app saw its pages call.
static SCAN: Mutex<Option<(String, Vec<String>)>> = Mutex::new(None);

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ScopeState {
    pub domains: Vec<String>,
    pub enabled: bool,
}

/// `/^[a-z][a-z0-9+.-]*:\/\//` — scheme characters exclude ':' and '/', so the
/// scheme can only be what precedes the first "://".
pub(crate) fn has_scheme(s: &str) -> bool {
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
pub(crate) fn is_host_labels(host: &str) -> bool {
    host.split('.').all(|label| {
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
    })
}

/// A host without an address around it, as an address writes it: a name in ASCII, and
/// `[2001:db8::1]` for `[2001:db8:0:0:0:0:0:1]`. `None` for what is no host.
pub(crate) fn typed_host(host: &str) -> Option<String> {
    let host = url::Host::parse(host).ok()?.to_string();
    (host.starts_with('[') || is_host_labels(&host)).then_some(host)
}

/// `/^\d{1,3}(\.\d{1,3}){3}$/`
pub(crate) fn is_dotted_quad(hostname: &str) -> bool {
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
    typed_host(rest.split(['/', ':']).next().unwrap_or(""))
}

// IP literals have no registrable domain — folding "10.0.0.1" to its last two
// labels ("0.1") would put every x.x.0.1 address in scope.
fn is_ip_literal(hostname: &str) -> bool {
    is_dotted_quad(hostname) || hostname.contains(':')
}

/// Whether `hostname` is a number of this computer.
///
/// 127.0.0.1 and [::1] ARE localhost — apps redirect/link between the two
/// spellings freely, so all loopback spellings fold onto ONE key: a scope,
/// finding origin, or export keyed "localhost:1337" must also cover the
/// 127.0.0.1 spelling of the same app (a Percetron scan lost its NoSQLi
/// finding to exactly this split).
pub(crate) fn is_localhost_ip(hostname: &str) -> bool {
    hostname == "::1" || hostname == "[::1]" || is_loopback_ipv4(hostname)
}

pub fn registrable_domain(hostname: &str) -> String {
    if is_localhost_ip(hostname) {
        return "localhost".to_string();
    }
    if is_ip_literal(hostname) {
        return hostname.to_string();
    }
    // `example.com.` is `example.com`, written out to the root.
    let labels: Vec<&str> = hostname.split('.').filter(|p| !p.is_empty()).collect();
    let host = labels.join(".");
    // The sites of a hosting suffix (`vercel.app`, `github.io`) belong to different people.
    // A host that is a suffix itself stands alone.
    psl::domain_str(&host).map_or_else(|| host.clone(), str::to_owned)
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
    // A browser reads `http:evil.test` as an address, too.
    let web = Url::parse(&s).ok().filter(|u| url_hostname(u).is_some());
    let (hostname, port) = if has_scheme(&s) || web.is_some() {
        let u = web?;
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
        (typed_host(hostname)?, port.to_string())
    };
    let reg = registrable_domain(&hostname);
    if !port.is_empty() && (reg == "localhost" || is_ip_literal(&hostname)) {
        return Some(format!("{reg}:{port}"));
    }
    Some(reg)
}

/// The entry of the scope that a tool or the app names with `host`. One with a wildcard
/// inside (`api.*.example.com`) is about its site.
pub fn entry_of(host: &str) -> Option<String> {
    let wild = || {
        let include = vec![host.to_owned()];
        let exclude = Vec::new();
        let rule = ScopeRules { include, exclude };
        scope_key(rule.include_hosts().first()?)
    };
    scope_key(host).or_else(wild)
}

fn normalize<S: AsRef<str>>(hosts: impl IntoIterator<Item = S>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for h in hosts {
        if let Some(key) = entry_of(h.as_ref())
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

/// The scan the user started is of `target`, also one that has no limit. `None` at its end.
pub fn set_scan_target(target: Option<&str>) {
    *lock(&SCAN) = target.map(|target| (target.to_owned(), Vec::from_iter(port_key(target))));
}

/// The address the user started the running scan at, whole.
pub(crate) fn scan_target() -> Option<String> {
    let target = lock(&SCAN).as_ref().map(|(target, _)| target.clone())?;
    Some(normalize_address(&target))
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
    if let Some((_, own)) = lock(&SCAN).as_mut() {
        own.extend(normalize(hosts));
    }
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

/// Why nothing goes to `url` while a scan runs. `None` when no scan runs or `url` is within
/// its limit.
fn scan_block(url: &str) -> Option<String> {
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

/// Whether there is a scope: hosts that were set, or include rules of the Scope editor.
pub fn is_scoped() -> bool {
    get_scope().enabled || scope_rules::enabled()
}

/// Whether the write fence holds the writes to `url`: there is a scope and its site is
/// inside. An address that a rule of the Scope editor keeps out is on its site all the same.
/// A neighbour on shared hosting (`shop-api.vercel.app` beside `shop.vercel.app`) is another
/// site, but often a part of the same project.
pub fn holds_writes(url: &str) -> bool {
    let hosting = |site: &str| {
        let suffix = psl::suffix(site.as_bytes())?;
        let shared = suffix.typ() == Some(psl::Type::Private);
        shared.then(|| suffix.as_bytes().to_vec())
    };
    let beside = |site: String| {
        let on = hosting(&site);
        on.is_some() && lock(&ALLOWED).iter().any(|entry| hosting(entry) == on)
    };
    is_scoped() && (site_block(url).is_none() || scope_key(url).is_some_and(beside))
}

/// The target of the running scan when `url` is on one of that scan's own hosts.
fn scanned_with(url: &str) -> Option<String> {
    let key = port_key(url)?;
    let (target, own) = lock(&SCAN).clone()?;
    covers(&own, &key).then_some(target)
}

/// What the rules of the Scope editor have against sending to `url`. On the hosts of the
/// running scan its target counts ([`scope_rules::ScopeRules::against`]).
pub fn against(url: &str) -> Option<Against> {
    scope_rules::get_rules().against(url, scanned_with(url).as_deref())
}

/// Why the rules of the Scope editor keep an agent and a scan from sending to `url`.
pub fn rule_block(url: &str) -> Option<String> {
    let against = against(url)?;
    let at = port_key(url).unwrap_or_else(|| url.to_owned());
    let why = match against {
        Against::Unread(rule) if rule.is_empty() => "The saved scope of the user could not be read, so nothing may be sent until they save the scope again.".to_owned(),
        Against::Unread(rule) => format!(
            "The scope rule \"{rule}\" of the user cannot be read, so nothing may be sent until they correct it and save the scope again."
        ),
        Against::Excluded(rule) => {
            format!(
                "Out of scope: the user excluded this address of {at} with the rule \"{rule}\"."
            )
        }
        Against::PathNotIncluded | Against::NotIncluded => format!(
            "Out of scope: this address of {at} is in none of the scope rules of the user [{}].",
            scope_rules::get_rules().include.join(", ")
        ),
    };
    Some(format!(
        "{why} Only the user can change that, in the Scope editor. Ask them and do not try another way."
    ))
}

/// Whether the running scan may open `url`, a page of its target: no rule of the Scope
/// editor is against it.
pub fn open_to_scan(url: &str) -> bool {
    scanned_with(url).is_none() || against(url).is_none()
}

/// Why nothing goes to `url`, whoever set the scope: a scan runs and `url` is outside of its
/// limit, or a rule of the Scope editor is against it. For what is fetched because of a page
/// and not because a caller named its host.
pub fn limit_block(url: &str) -> Option<String> {
    scan_block(url).or_else(|| rule_block(url))
}

/// Why an agent or a scan sends nothing to `url`: its host is outside an active scope, or a
/// rule of the Scope editor is against it. None when allowed (or when no scope is set, or url
/// can't be parsed — an unparseable target is not blocked, to avoid false positives).
pub fn scope_block_for_url(url: Option<&str>) -> Option<String> {
    let url = url.filter(|u| !u.is_empty() && port_key(u).is_some())?;
    // What an agent can change itself comes last: nobody sends it to scope_add for nothing.
    limit_block(url).or_else(|| site_block(url))
}

/// [`scope_block_for_url`] for a sender that connects to a host it got as text. The system may
/// still find one that no address can be made of, so while there is a scope nothing goes there.
pub fn socket_block(url: &str) -> Option<String> {
    let nowhere = || {
        let limited = get_scope().enabled || scope_rules::get_rules() != ScopeRules::default();
        (limited && port_key(url).is_none())
            .then(|| format!("Out of scope: {url} is no address, so nobody can tell its host."))
    };
    limit_block(url)
        .or_else(|| site_block(url))
        .or_else(nowhere)
}

/// [`scope_block_for_url`] without the rules of the Scope editor: for what the user sends by
/// hand, and for a question about a whole site.
pub fn site_block(url: &str) -> Option<String> {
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

/// A fetch that a tool makes from the page of a tab. The page can neither judge a redirect
/// nor see where it leads, so while this lives the request hook does ([`stops_page_fetch`]).
pub struct PageFetch {
    tab: u64,
    url: String,
}

impl PageFetch {
    pub fn new(tab: u64, url: &str) -> Self {
        Self::of(tab, url, false)
    }

    /// One the user sends by hand: a redirect stays in the hosts of the scope, and the rules
    /// of the Scope editor are for agents ([`site_block`]).
    pub fn by_hand(tab: u64, url: &str) -> Self {
        Self::of(tab, url, true)
    }

    fn of(tab: u64, url: &str, by_hand: bool) -> Self {
        let url = Url::parse(url).map_or_else(|_| url.to_owned(), String::from);
        lock(&PAGE_FETCHES).push((tab, url.clone(), by_hand, None));
        Self { tab, url }
    }

    /// Where a redirect led that was not followed, as a sentence.
    pub fn stopped(&self) -> Option<String> {
        let fetches = lock(&PAGE_FETCHES);
        let mut own = fetches.iter().filter(|fetch| self.is(fetch));
        own.find_map(|(.., stopped)| stopped.clone())
    }

    fn is(&self, (tab, url, ..): &Fetched) -> bool {
        *tab == self.tab && *url == self.url
    }
}

impl Drop for PageFetch {
    fn drop(&mut self) {
        let mut fetches = lock(&PAGE_FETCHES);
        if let Some(at) = fetches.iter().position(|fetch| self.is(fetch)) {
            fetches.remove(at);
        }
    }
}

/// Whether the request hook answers the redirect to `next` of what `tab` asked for at `first`
/// in place of the site: a rule holds it already (`held`), or it leaves the scope and a tool
/// fetches it. That tool hears where it led.
pub fn stops_page_fetch(tab: Option<u64>, first: &str, next: &str, held: bool) -> bool {
    let mut fetches = lock(&PAGE_FETCHES);
    let mut own = fetches
        .iter_mut()
        .filter(|(of, url, ..)| Some(*of) == tab && url == first)
        .peekable();
    let Some(&&mut (_, _, by_hand, _)) = own.peek() else {
        return held;
    };
    let blocked = if by_hand {
        site_block(next)
    } else {
        scope_block_for_url(Some(next))
    };
    if !held && blocked.is_none() {
        return false;
    }
    // Without the query, which can carry a login.
    let next = next.split(['?', '#']).next().unwrap_or(next);
    let why = blocked.map(|blocked| format!(" {blocked}"));
    let stopped = format!(
        "The site redirects to {next}, and that was not followed.{}",
        why.unwrap_or_default()
    );
    for (.., said) in own {
        *said = Some(stopped.clone());
    }
    true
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
    if is_scoped() || !ALWAYS_RISKY_TOOLS.contains(&tool_name) {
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
    fn a_redirect_of_what_a_tool_fetches_from_a_page_stays_in_the_scope() {
        let _clean = isolated(clear_scope);
        let first = "https://shop.test/a?q=1";
        let away = "https://files.other.test/b.png?key=made-up";
        let stops = |tab, next, held| stops_page_fetch(Some(tab), first, next, held);
        let fetch = PageFetch::new(1, first);
        // Every host is in a scope that is not set.
        assert!(!stops(1, away, false));
        set_scope(&["shop.test"]);
        assert!(!stops(1, "https://www.shop.test/b", false));
        assert_eq!(fetch.stopped(), None);
        // What the page asks for itself, and another tab, go anywhere.
        assert!(!stops(2, away, false));
        assert!(!stops_page_fetch(
            Some(1),
            "https://shop.test/c",
            away,
            false
        ));
        assert!(!stops_page_fetch(None, first, away, false));

        assert!(stops(1, away, false));
        let said = fetch.stopped().unwrap();
        let start = "The site redirects to https://files.other.test/b.png, and that was not followed. Out of scope: other.test ";
        assert!(
            said.starts_with(start) && !said.contains("made-up"),
            "{said}"
        );
        // What a rule holds is held whoever asks, and the tool hears of it.
        assert!(stops(2, "https://shop.test/logout", true));
        assert!(stops(1, "https://shop.test/logout", true));
        let said = "The site redirects to https://shop.test/logout, and that was not followed.";
        assert_eq!(fetch.stopped().as_deref(), Some(said));
        drop(fetch);
        assert!(!stops(1, away, false));
    }

    #[test]
    fn a_redirect_of_a_page_fetch_keeps_to_the_rules_of_the_user_but_not_by_hand() {
        let _clean = isolated(no_rules);
        user_sets(&["shop.test"], &["shop.test/logout*"]);
        let first = "https://shop.test/a";
        let stops = |next| stops_page_fetch(Some(1), first, next, false);
        for (by_hand, stopped) in [(false, true), (true, false)] {
            let _fetch = match by_hand {
                true => PageFetch::by_hand(1, first),
                false => PageFetch::new(1, first),
            };
            assert_eq!(stops("https://shop.test/logout"), stopped);
            assert!(stops("https://evil.test/") && !stops("https://shop.test/b"));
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
        for tool in ALWAYS_RISKY_TOOLS {
            assert!(
                scope_off_warning(tool).is_some_and(|w| w.contains("scope_set")),
                "{tool}"
            );
        }
        assert!(ALWAYS_RISKY_TOOLS.contains(&"race_probe"));
    }

    /// `vercel.app` belongs to nobody who has a site there.
    #[test]
    fn a_site_below_a_public_suffix_does_not_open_its_neighbours() {
        let _clean = isolated(clear_scope);
        for (mine, other) in [
            ("https://myapp.vercel.app/", "https://other.vercel.app/"),
            ("https://me.github.io/x", "https://them.github.io/"),
            ("https://shop.example.co.za/", "https://bank.co.za/"),
            ("https://www.x.com.mx/", "https://y.com.mx/"),
            ("https://shop.example.co.kr/", "https://bank.co.kr/"),
        ] {
            set_scope(&[mine]);
            assert!(!out_of_scope(mine) && out_of_scope(other), "{mine}");
            assert!(!same_site(mine, other), "{mine}");
        }
        assert_eq!(registrable_domain("a.b.example.co.za"), "example.co.za");
        // The suffix itself is one host, and opens none of the sites below it.
        set_scope(&["vercel.app"]);
        assert!(out_of_scope("https://myapp.vercel.app/"));
        assert!(!out_of_scope("https://vercel.app/"));
    }

    /// The rules of the Scope editor, with the hosts the app takes from them.
    fn user_sets(include: &[&str], exclude: &[&str]) {
        let list = |rules: &[&str]| rules.iter().map(|rule| rule.to_string()).collect();
        let rules = scope_rules::ScopeRules {
            include: list(include),
            exclude: list(exclude),
        };
        set_scope(&rules.include_hosts());
        scope_rules::set_rules(rules);
    }

    fn no_rules() {
        clear_scope();
        scope_rules::clear_rules();
    }

    #[test]
    fn the_exclude_and_the_path_rules_of_the_user_hold_for_what_is_sent() {
        let _clean = isolated(no_rules);
        user_sets(&["app.example.com/shop/*"], &["app.example.com/shop/pay*"]);
        for (url, kept) in [
            ("https://app.example.com/shop/cart?x=1", false),
            ("https://app.example.com/shop/pay", true),
            ("https://app.example.com/shop/Pay/now", true),
            ("https://app.example.com/shop/%70ay", true),
            ("https://app.example.com/shop/x/..%2fpay", true),
            ("https://app.example.com/shop//pay", true),
            ("https://app.example.com./shop/pay", true),
            ("https://app.example.com/logout", true),
            ("https://app.example.com/shop/..%2flogout", true),
            ("https://payments.example.com/shop/x", true),
            ("https://other.test/app.example.com/shop/x", true),
            // The app loads an address without its scheme too.
            ("app.example.com/shop/cart", false),
            ("app.example.com/logout", true),
        ] {
            assert_eq!(out_of_scope(url), kept, "{url}");
        }
        // Without an include rule every other address stays open.
        user_sets(&[], &["payments.example.com", "localhost:3000/logout*"]);
        for (url, kept) in [
            ("https://payments.example.com/", true),
            ("https://api.payments.example.com/x", true),
            ("https://example.com/", false),
            ("http://127.0.0.1:3000/logout?all=1", true),
            ("http://localhost:3000/", false),
            ("http://localhost:4000/logout", false),
            ("localhost:3000/logout", true),
            // Other names of this computer, and other ways to write the path.
            ("http://0.0.0.0:3000/logout", true),
            ("http://[::ffff:127.0.0.1]:3000/logout", true),
            ("http://app.localhost:3000/logout", true),
            ("http://localhost:3000/a/%2f..%2flogout", true),
        ] {
            assert_eq!(out_of_scope(url), kept, "{url}");
        }
    }

    #[test]
    fn no_scope_an_agent_sets_gets_past_the_rules_of_the_user() {
        let _clean = isolated(no_rules);
        user_sets(&["shop.test"], &["shop.test/logout*"]);
        let set: [fn(); 3] = [
            || drop(add_scope_hosts(&["evil.test"])),
            || drop(set_scope(&["evil.test", "shop.test"])),
            clear_scope,
        ];
        for set in set {
            set();
            assert!(!out_of_scope("https://shop.test/"));
            for url in ["https://shop.test/logout", "https://evil.test/"] {
                let block = scope_block_for_url(Some(url)).expect("kept");
                assert!(!block.contains("scope_add"), "{block}");
            }
            assert!(is_scoped());
        }
    }

    #[test]
    fn a_rule_nobody_can_read_lets_nothing_out() {
        let _clean = isolated(no_rules);
        for rule in ["https://", "/shop/*", "shop test", "shop..test", "a.test:x"] {
            user_sets(&[rule], &[]);
            let block = scope_block_for_url(Some("https://shop.test/")).expect(rule);
            assert!(block.contains(rule), "{block}");
        }
        // One of several is enough, and an exclude rule counts as much.
        user_sets(&["shop.test", "!"], &[]);
        assert!(scope_block_for_url(Some("https://shop.test/")).is_some());
        user_sets(&["shop.test"], &["!"]);
        assert!(scope_block_for_url(Some("https://shop.test/")).is_some());
        // A wildcard inside of a host can be read.
        user_sets(&["api-*.example.com"], &[]);
        assert!(!out_of_scope("https://api-1.example.com/"));
        for url in ["https://www.example.com/", "https://evil.test/"] {
            assert!(out_of_scope(url), "{url}");
        }
        user_sets(&["shop*.com"], &[]);
        assert!(!out_of_scope("https://shop1.com/"));
        assert!(out_of_scope("https://evil.test/") && is_scoped());
    }

    /// What the user may type or copy, and the entry it is in the scope an agent sees.
    #[test]
    fn a_typed_host_is_the_entry_of_the_host_it_means() {
        for (typed, entry) in [
            ("https://example.com", Some("example.com")),
            ("https://example.com/shop", Some("example.com")),
            ("example.com:8443", Some("example.com")),
            ("api.*.example.com", Some("example.com")),
            ("https://api.*.example.com/v1", Some("example.com")),
            ("\u{d55c}\u{ae00}.kr", Some("xn--bj0bj06e.kr")),
            ("*.\u{d55c}\u{ae00}.kr/shop", Some("xn--bj0bj06e.kr")),
            (
                "https://www.\u{d55c}\u{ae00}.kr:8443/",
                Some("xn--bj0bj06e.kr"),
            ),
            // As a browser reads the number.
            ("127.1:3000", Some("localhost:3000")),
            ("shop*.com", None),
            ("*", None),
            ("!!!", None),
            ("", None),
        ] {
            assert_eq!(entry_of(typed).as_deref(), entry, "{typed}");
        }
        assert_eq!(
            hostname_of("www.\u{d55c}\u{ae00}.kr/x").as_deref(),
            Some("www.xn--bj0bj06e.kr")
        );
    }

    /// `scope_set` holds for a socket as for the other senders, and a target that is no address
    /// cannot be told from one outside.
    #[test]
    fn a_socket_asks_for_the_hosts_that_were_set() {
        let _clean = isolated(no_rules);
        let odd = "http://[fe80::1%en0]:80/";
        for url in ["http://evil.test:50045/Svc/Do", odd] {
            assert_eq!(socket_block(url), None, "{url}");
        }
        set_scope(&["shop.test"]);
        assert_eq!(socket_block("http://api.shop.test:50045/Svc/Do"), None);
        for url in ["http://evil.test:50045/Svc/Do", odd] {
            assert!(socket_block(url).is_some(), "{url}");
        }
        user_sets(&[], &["shop.test"]);
        assert!(socket_block(odd).is_some());
    }

    #[test]
    fn an_address_without_its_slashes_is_one_too() {
        let _clean = isolated(clear_scope);
        set_scope(&["shop.test"]);
        for url in ["http:evil.test/", "https:/evil.test/x"] {
            assert!(out_of_scope(url), "{url}");
        }
    }

    #[test]
    fn what_the_user_sends_by_hand_asks_for_the_hosts_alone() {
        let _clean = isolated(no_rules);
        user_sets(&["shop.test"], &["shop.test/logout*"]);
        assert_eq!(site_block("https://shop.test/logout"), None);
        assert!(site_block("https://evil.test/").is_some());
        // The write fence is about the whole site, too.
        assert!(holds_writes("https://shop.test/logout") && !holds_writes("https://evil.test/"));
    }

    /// The user starts a scan at an address they type. When their include rules are about
    /// another site, that start is their newest word about this one.
    #[test]
    fn a_scan_of_a_site_no_include_rule_is_about_keeps_the_other_rules() {
        let _clean = isolated(|| {
            set_scan_target(None);
            end_scan_scope::<&str>(&[]);
            scope_rules::clear_rules();
        });
        user_sets(&["shop.test/a/*"], &["*/logout*"]);
        // An agent had added the second host before.
        set_scan_target(Some("http://localhost:3000/"));
        begin_scan_scope(&["shop.test", "evil.test", "localhost:3000"]);
        // The app saw the pages of the target call this one.
        widen_scan_scope(&["localhost:5000"]);
        for (url, kept) in [
            ("http://localhost:3000/b", false),
            ("http://localhost:3000/logout", true),
            ("http://localhost:5000/api", false),
            ("http://localhost:4000/", true),
            ("https://shop.test/a/b", false),
            ("https://shop.test/b", true),
            ("https://pay.shop.test/a/b", true),
            ("https://evil.test/", true),
        ] {
            assert_eq!(out_of_scope(url), kept, "{url}");
            assert_eq!(limit_block(url).is_some(), kept, "{url}");
        }
        assert!(open_to_scan("http://localhost:3000/b"));
        assert!(!open_to_scan("http://localhost:3000/logout"));
        // A scan without a limit opens its own site and nothing else to the agents beside it.
        end_scan_scope::<&str>(&[]);
        set_scan_target(Some("http://localhost:3000/"));
        assert!(!out_of_scope("http://localhost:3000/b"));
        assert!(out_of_scope("http://localhost:5000/api") && out_of_scope("https://evil.test/"));
        // Of a site they are about, all of them hold.
        set_scan_target(Some("https://shop.test/a/"));
        begin_scan_scope(&["shop.test"]);
        widen_scan_scope(&["api.test"]);
        for (url, kept) in [
            ("https://shop.test/a/b", false),
            ("https://shop.test/b", true),
            ("https://pay.shop.test/a/b", true),
            ("https://api.test/", true),
        ] {
            assert_eq!(out_of_scope(url), kept, "{url}");
        }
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
