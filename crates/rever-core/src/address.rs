//! Port of `src/renderer/src/lib/url.ts`: address-bar input → a loadable URL.
//!
//! A bare host gets a scheme prepended; loopback/localhost default to http://
//! (dev servers rarely serve https), so typing `localhost:8080/my` reaches the
//! dev server instead of failing on TLS.

use std::sync::LazyLock;

use regex::Regex;
use url::{Url, form_urlencoded};

static LOOPBACK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(localhost|[^./\s]+\.localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[?::1\]?)(:\d+)?(/|$|\?|#)")
        .expect("built-in pattern compiles")
});
static HAS_SCHEME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(https?|view-source|file|about|data):").expect("built-in pattern compiles")
});
/// `user:password@` wherever it stands and whatever the password holds, or at the start
/// with spaces around the marks. Words with a space on both marks (`npm error: @types/node`)
/// are no password.
static PASSWORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s):\S(.*\S)?@|^\S+\s*:\s*\S+\s*@").expect("built-in pattern compiles")
});
/// `host?key=value`: the values are for that host, and may be a password or a token.
static QUERY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\S+\?[^\s=]+=").expect("built-in pattern compiles"));

pub fn normalize_address(input: &str) -> String {
    let target = input.trim();
    if target.is_empty() || HAS_SCHEME.is_match(target) {
        return target.to_owned();
    }
    let scheme = if LOOPBACK.is_match(target) {
        "http://"
    } else {
        "https://"
    };
    format!("{scheme}{target}")
}

/// What the user's Enter in the address bar loads: the address as [`normalize_address`]
/// completes it, else a Google search for the text. Only for text the user typed there:
/// an address from a page, a panel or an outside caller must not reach Google.
pub fn address_or_search(input: &str) -> String {
    let target = input.trim();
    if target.is_empty() || is_address(target) {
        return normalize_address(target);
    }
    let query: String = form_urlencoded::byte_serialize(target.as_bytes()).collect();
    format!("https://www.google.com/search?q={query}")
}

/// Whether `target` names a host: one with a dot, a port, a slash after it, or an IPv6
/// literal. A bare word does not. A typed scheme, loopback, password or query string is
/// always an address, even a broken one, so what was meant for a server is not sent to
/// Google.
fn is_address(target: &str) -> bool {
    if [&HAS_SCHEME, &LOOPBACK, &PASSWORD, &QUERY]
        .iter()
        .any(|address| address.is_match(target))
    {
        return true;
    }
    // The URL parser skips leading slashes too.
    let target = target.trim_start_matches('/');
    let host = target.split(['/', '?', '#']).next().unwrap_or_default();
    if host.contains(char::is_whitespace) {
        return false;
    }
    if Url::parse(&normalize_address(target)).is_err() {
        return false;
    }
    let has_port = host.rsplit_once(':').is_some_and(|(_, port)| {
        !port.is_empty() && port.bytes().all(|digit| digit.is_ascii_digit())
    });
    host.contains('.') || has_port || host.starts_with('[') || target[host.len()..].starts_with('/')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completes_localhost_with_http() {
        assert_eq!(
            normalize_address("localhost:8080/my"),
            "http://localhost:8080/my"
        );
        assert_eq!(normalize_address("localhost"), "http://localhost");
        assert_eq!(normalize_address("127.0.0.1:8090"), "http://127.0.0.1:8090");
        assert_eq!(
            normalize_address("app.localhost:3000"),
            "http://app.localhost:3000"
        );
    }

    #[test]
    fn completes_plain_domains_with_https() {
        assert_eq!(normalize_address("example.com"), "https://example.com");
        assert_eq!(
            normalize_address("naver.com/path"),
            "https://naver.com/path"
        );
    }

    #[test]
    fn leaves_address_with_scheme_as_is() {
        assert_eq!(
            normalize_address("http://localhost:8080"),
            "http://localhost:8080"
        );
        assert_eq!(
            normalize_address("https://example.com"),
            "https://example.com"
        );
        assert_eq!(
            normalize_address("view-source:https://x.com"),
            "view-source:https://x.com"
        );
        assert_eq!(normalize_address("about:blank"), "about:blank");
    }

    #[test]
    fn trims_whitespace_and_empty_input_is_empty_string() {
        assert_eq!(normalize_address("  example.com  "), "https://example.com");
        assert_eq!(normalize_address("   "), "");
    }
    /// The text opens as the address it was before the address bar could search.
    fn opens(input: &str) {
        assert_eq!(
            address_or_search(input),
            normalize_address(input),
            "{input}"
        );
    }

    fn searches(input: &str, query: &str) {
        assert_eq!(
            address_or_search(input),
            format!("https://www.google.com/search?q={query}"),
            "{input}"
        );
    }

    #[test]
    fn address_bar_opens_what_has_a_scheme() {
        for input in [
            "https://example.com/a?b=c d#e",
            "HTTP://EXAMPLE.COM",
            "view-source:https://a.test/",
            "file:///tmp/a b.html",
            "about:blank",
            "data:text/html,<b>hi there</b>",
        ] {
            opens(input);
        }
    }

    #[test]
    fn address_bar_opens_hosts_ports_and_ip_addresses() {
        for input in [
            "localhost",
            "localhost:3000",
            "localhost/my page",
            "app.localhost:3000",
            "127.0.0.1:8090",
            "[::1]:3000",
            "192.168.0.1",
            "10.0.0.5:8080/admin",
            "[2001:db8::1]/x",
            "jenkins:8080",
            "jenkins:443/job",
            "me:secret@jenkins",
        ] {
            opens(input);
        }
    }

    #[test]
    fn address_bar_opens_domains_and_paths() {
        for input in [
            "example.com",
            "  example.com  ",
            "sub.example.com:8443/a/b?q=1#top",
            "example.com?q=two words",
            "example.com/path with spaces",
            "한글.한국",
            "한글.kr/경로 하나",
            "//example.com/x",
            "jenkins/",
            "jenkins/job/my job",
        ] {
            opens(input);
        }
        assert_eq!(address_or_search("jenkins/"), "https://jenkins/");
        assert_eq!(address_or_search("한글.kr"), "https://한글.kr");
    }

    #[test]
    fn address_bar_searches_words() {
        for (input, query) in [
            ("weather seoul", "weather+seoul"),
            ("서울 날씨", "%EC%84%9C%EC%9A%B8+%EB%82%A0%EC%94%A8"),
            ("  weather  ", "weather"),
            ("jenkins", "jenkins"),
            ("날씨", "%EB%82%A0%EC%94%A8"),
            ("2026", "2026"),
            ("what is node.js?", "what+is+node.js%3F"),
            ("example.com down", "example.com+down"),
            ("localhost refused", "localhost+refused"),
            ("site:github.com rever", "site%3Agithub.com+rever"),
            ("site:github.com", "site%3Agithub.com"),
            ("c#", "c%23"),
            ("a&b=c 100%", "a%26b%3Dc+100%25"),
            ("@rever", "%40rever"),
        ] {
            searches(input, query);
        }
    }

    #[test]
    fn address_bar_never_runs_a_script() {
        searches("javascript:alert(1)", "javascript%3Aalert%281%29");
        searches(
            " JavaScript:alert(document.cookie)",
            "JavaScript%3Aalert%28document.cookie%29",
        );
        for input in [
            "javascript://example.com/%0aalert(1)",
            "javascript:alert('a@b.test')",
            "java\tscript:alert(1)",
            "vbscript:msgbox(1)",
        ] {
            let opened = Url::parse(&address_or_search(input)).unwrap();
            assert_eq!(opened.scheme(), "https", "{input}");
        }
    }

    #[test]
    fn address_bar_does_nothing_on_empty_input() {
        assert_eq!(address_or_search(""), "");
        assert_eq!(address_or_search("   "), "");
    }

    #[test]
    fn a_broken_address_with_a_scheme_or_loopback_is_not_sent_to_google() {
        for input in ["https://me:secret@ho st/", "http://", "localhost:99999"] {
            opens(input);
        }
    }

    #[test]
    fn a_user_name_and_a_password_are_never_sent_to_google() {
        for input in [
            "me:secret@ho st",
            "https://me:secret@ho st",
            "user:pass@host/a b",
            "me:two words@host",
            "me:a/b?c#d@ho st",
            "htp://me:secret@ho st",
            "open me:secret@ho st",
            "me:x@y z",
            // A line break that was pasted is a space here.
            "me:secret @host",
            "me: secret@host",
            "me : secret @ ho st",
        ] {
            opens(input);
        }
        searches("npm error: @types/node", "npm+error%3A+%40types%2Fnode");
        searches("E1: cannot find @a", "E1%3A+cannot+find+%40a");
    }

    #[test]
    fn a_query_string_is_never_sent_to_google() {
        for input in [
            "jenkins?user=me&password=x",
            "192.168.0.300/login?token=x",
            "example.com:99999/reset?token=x y",
        ] {
            opens(input);
        }
        searches("what is a?b=c", "what+is+a%3Fb%3Dc");
        searches("why?", "why%3F");
    }

    #[test]
    fn an_address_stays_the_same_when_it_is_completed_again() {
        // The address bar's text goes through `normalize_address` once more in the app.
        for input in ["weather seoul", "example.com", "localhost:3000", "jenkins/"] {
            let once = address_or_search(input);
            assert_eq!(normalize_address(&once), once);
        }
    }
}
