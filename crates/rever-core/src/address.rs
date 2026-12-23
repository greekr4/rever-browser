//! Port of `src/renderer/src/lib/url.ts`: address-bar input → a loadable URL.
//!
//! A bare host gets a scheme prepended; loopback/localhost default to http://
//! (dev servers rarely serve https), so typing `localhost:8080/my` reaches the
//! dev server instead of failing on TLS.

use std::sync::LazyLock;

use regex::Regex;
use url::{Url, form_urlencoded};

use crate::secret_scan::{SECRET_PATTERNS, is_secret_param, is_sensitive_header};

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
/// `host?key=value` or `host#key=value`, alone or after a word (`curl host?key=value`): the
/// values are for that host, and may be a password or a token.
static QUERY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(^|\s)\S+[?#][^\s=]+=").expect("built-in pattern compiles"));
/// The value of an `Authorization` header, or the header itself.
static AUTHORIZATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(Bearer|Basic) |(?i:authorization:)").expect("built-in pattern compiles")
});
/// The dots a host may be typed with. The URL parser reads the full width ones as `.` too.
const DOTS: [char; 4] = ['.', '\u{FF0E}', '\u{3002}', '\u{FF61}'];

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
/// literal. A bare word or a number does not. A scheme, a loopback host, a password, a query
/// string, a key or a secret value always counts, even in a broken address, so what was
/// meant for a server is not sent to Google.
fn is_address(target: &str) -> bool {
    if target.contains("://")
        || [&HAS_SCHEME, &LOOPBACK, &PASSWORD, &QUERY]
            .iter()
            .any(|address| address.is_match(target))
        || holds_key(target)
        || holds_secret_value(target)
    {
        return true;
    }
    // The URL parser skips leading slashes too.
    let target = target.trim_start_matches('/');
    let host = target.split(['/', '?', '#']).next().unwrap_or_default();
    if host.contains(char::is_whitespace) {
        return false;
    }
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    let (name, has_port) = match host.rsplit_once(':') {
        Some((name, port)) if digits(port) => (name, true),
        _ => (host, false),
    };
    let is_number = name.chars().all(|c| c.is_numeric() || DOTS.contains(&c));
    let parts = name.split(DOTS).filter(|part| !part.is_empty()).count();
    // `24/7`, `16:9` and `3.14`. The URL parser reads them as short IP addresses.
    if is_number && (1..4).contains(&parts) {
        return false;
    }
    if Url::parse(&normalize_address(target)).is_err() {
        // A mistyped port or IP address (`192.168.0.256`), but not `gpt-4.5`.
        return has_port || (is_number && parts >= 4);
    }
    host.contains(DOTS)
        || has_port
        || host.starts_with('[')
        || target[host.len()..].starts_with('/')
}

/// Whether `target` holds an API key or a token: a known kind anywhere in it, or a long
/// word that mixes small letters, capitals and digits. A hash has letters of one case and
/// is looked up like any word.
fn holds_key(target: &str) -> bool {
    target.split(|c: char| !c.is_ascii_graphic()).any(|word| {
        let has = |kind: fn(&u8) -> bool| word.as_bytes().iter().any(kind);
        word.len() >= 20
            && has(u8::is_ascii_lowercase)
            && has(u8::is_ascii_uppercase)
            && has(u8::is_ascii_digit)
    }) || AUTHORIZATION.is_match(target)
        || SECRET_PATTERNS
            .iter()
            .any(|pattern| pattern.re.is_match(target))
}

/// Whether `target` gives a value to a name that says it is a secret: a credential header
/// at the start (`Cookie: ...`), or `password=...` in any word or query pair.
fn holds_secret_value(target: &str) -> bool {
    target
        .split_once(':')
        .is_some_and(|(name, _)| is_sensitive_header(name))
        || target
            .split(|c: char| c.is_whitespace() || c == '&')
            .filter_map(|pair| pair.split_once('='))
            // The name in `--pass=...` is `pass`.
            .any(|(name, _)| {
                is_secret_param(name.trim_matches(|c: char| !c.is_ascii_alphanumeric()))
            })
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
            "curl intranet.corp/reset?token=abc",
            "GET /api?key=abc",
            "intranet#access_token=abc",
            "what is a?b=c",
        ] {
            opens(input);
        }
        searches("why?", "why%3F");
        searches("c# list = new", "c%23+list+%3D+new");
    }

    #[test]
    fn text_with_a_url_in_it_is_never_sent_to_google() {
        for input in [
            "Link: https://intranet.corp/reset?token=abc",
            "GET https://10.0.0.5/api",
            "<https://intranet.corp/x>",
            "blob:http://10.0.0.5:8080/x",
            "jdbc:mysql://10.0.0.5:3306/db",
        ] {
            opens(input);
        }
    }

    #[test]
    fn a_key_or_a_token_is_never_sent_to_google() {
        for input in [
            "Bearer abc",
            "Basic dXNlcjpwYXNz",
            "authorization: Basic dXNlcjpwYXNz",
            "ghp_16C7e42F292c6912E7710c838347Ae178B4a",
            "sk-ant-api03-AbCd1234",
            // A known kind of key is found between other words too.
            "export GH=ghp_16C7e42F292c6912E7710c838347Ae178B4a now",
        ] {
            opens(input);
        }
        // People look up hashes, and words that only begin like a header.
        for input in [
            "d41d8cd98f00b204e9800998ecf8427e",
            "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709",
            "internationalization",
            "aB3aB3aB3aB3aB3aB3a",
        ] {
            searches(input, input);
        }
        searches("bearer token", "bearer+token");
        searches("Basically yes", "Basically+yes");
    }

    #[test]
    fn a_key_between_other_words_is_never_sent_to_google() {
        for input in [
            "export ANTHROPIC_API_KEY=sk-ant-api03-AbCd1234efGH5678",
            "X-Api-Key: aB3dE5fG7hJ9kL1mN3pQ5rS7",
            "DB_HOST=10.0.0.5 DB_PASSWORD=S3cretPassw0rd",
            "my key aB3dE5fG7hJ9kL1mN3pQ5rS7 fails",
            "토큰:aB3dE5fG7hJ9kL1mN3pQ5rS7",
            // Also held back: a long identifier looks the same.
            "what is NSURLErrorDomain-1009",
        ] {
            opens(input);
        }
        // Small letters, capitals and digits, but in different words.
        searches(
            "Internationalization of 2026 calendars",
            "Internationalization+of+2026+calendars",
        );
    }

    #[test]
    fn a_value_under_a_secret_name_is_never_sent_to_google() {
        for input in [
            "password=hunter2hunter2",
            "user=admin&password=hunter2",
            "sessionid=8f3a9c2e1b7d4f6a8c0e2b4d6f8a1c3e",
            "login user=admin password=hunter2",
            "mysqldump --pass=hunter2",
            "password= hunter2",
            "Cookie: sessionid=8f3a9c2e1b7d4f6a8c0e2b4d6f8a1c3e",
            "cookie: theme=dark",
            "x-csrf-token: abc",
            "Proxy-Authorization: Digest abc",
            // `user:password` in base64, too short for the rule on long words.
            "curl -H 'Authorization: Basic dXNlcjpwYXNz' intranet",
        ] {
            opens(input);
        }
        searches("what is a session cookie", "what+is+a+session+cookie");
        searches("password manager", "password+manager");
        searches("a = b", "a+%3D+b");
        searches("color=red&size=2", "color%3Dred%26size%3D2");
        searches("recipe: cookie dough", "recipe%3A+cookie+dough");
    }

    #[test]
    fn a_mistyped_ip_address_or_port_is_not_sent_to_google() {
        for input in [
            "192.168.0.256",
            "192.168.0.256/admin",
            "intranet.corp:99999",
        ] {
            opens(input);
        }
        // Too long for an IP address, but a number people look up.
        searches("9788966262281", "9788966262281");
    }

    #[test]
    fn address_bar_searches_names_with_a_version() {
        for input in [
            "gpt-4.5",
            "claude-3.5",
            "python3.12",
            "ubuntu22.04",
            "v1.2.3",
            "2026.12.23",
        ] {
            searches(input, input);
        }
    }

    #[test]
    fn address_bar_searches_numbers_that_are_no_ip_address() {
        for (input, query) in [
            ("24/7", "24%2F7"),
            ("9/11 memorial", "9%2F11+memorial"),
            ("1/2 cup in grams", "1%2F2+cup+in+grams"),
            ("16:9", "16%3A9"),
            ("3.14", "3.14"),
            ("3.14.", "3.14."),
            ("999.5", "999.5"),
            // The URL parser reads full width digits as an IP address too.
            (
                "\u{FF13}\u{FF0E}\u{FF11}\u{FF14}",
                "%EF%BC%93%EF%BC%8E%EF%BC%91%EF%BC%94",
            ),
        ] {
            searches(input, query);
        }
        for input in [
            "1.1.1.1",
            "192.168.0.1/24",
            "192.168.0.256:8080",
            "1.2.3.4.5",
            "http://10.1/",
            "0.0.0.0:3000",
            "127.0.0.1/7",
            "ac/dc",
            "ci/cd pipeline",
        ] {
            opens(input);
        }
    }

    #[test]
    fn address_bar_opens_a_domain_typed_in_full_width() {
        for input in [
            "\u{FF4E}\u{FF41}\u{FF56}\u{FF45}\u{FF52}\u{FF0E}\u{FF43}\u{FF4F}\u{FF4D}",
            "naver\u{3002}com",
            "naver\u{FF61}com",
        ] {
            opens(input);
            let opened = Url::parse(&address_or_search(input)).unwrap();
            assert_eq!(opened.host_str(), Some("naver.com"));
        }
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
