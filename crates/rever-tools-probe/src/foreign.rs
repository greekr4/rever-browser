//! The origins that a page of somebody else can have, for the checks of an `Origin` header.
//!
//! A server that knows its own name and compares a part of it lets a foreign page in. The
//! README of the `cors` package of Express shows the first way: `origin: /example\.com$/` takes
//! every name that ends so, `https://notexample.com` as well. One that compares the start takes
//! `https://example.com.evil.test`, and one that looks at the name alone takes `http://`, which
//! anybody on the same network can answer. `null` is what a sandboxed frame sends.

use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock};

use regex::Regex;
use rever_core::traffic::StoredRequest;
use rever_scope::scope::port_key;

use crate::common::random_nonce;

/// Names of a site that are tried.
const NAMES: usize = 2;
/// Letters of one page that are read for them.
const READ: usize = 256 * 1024;

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("built-in pattern compiles")
}

/// Whether `host` is a name that somebody can have next to it: no address and not this computer.
fn is_name(host: &str) -> bool {
    let last = host.rsplit('.').next().unwrap_or_default();
    host.contains('.') && last.len() >= 2 && last.bytes().all(|b| b.is_ascii_alphabetic())
}

/// The names that the pages of the site at `url` use for it, the most frequent first: its own
/// host, and for a site at an address of numbers what its mails and its own address say.
fn own_names(url: &str, rows: &[Arc<StoredRequest>]) -> Vec<String> {
    static SAYS: LazyLock<[Regex; 3]> = LazyLock::new(|| {
        [
            r"(?i)[a-z0-9._%+-]+@([a-z0-9-]+(?:\.[a-z0-9-]+)+)",
            r#"(?i)<link[^>]*\brel=["']?canonical\b[^>]*\bhref=["']https?://([^/"':]+)"#,
            r#"(?i)<meta[^>]*\bproperty=["']og:url["'][^>]*\bcontent=["']https?://([^/"':]+)"#,
        ]
        .map(regex)
    });
    // Mails that anybody has.
    const OTHERS: [&str; 8] = [
        "gmail.com",
        "googlemail.com",
        "hotmail.com",
        "icloud.com",
        "naver.com",
        "outlook.com",
        "yahoo.com",
        "example.com",
    ];
    let bare = |host: &str| {
        let host = host.to_ascii_lowercase();
        host.strip_prefix("www.").unwrap_or(&host).to_owned()
    };
    let host = url::Url::parse(url).ok();
    let host = host.and_then(|url| url.host_str().map(bare));
    if let Some(host) = host.filter(|host| is_name(host)) {
        return vec![host];
    }
    let site = port_key(url);
    let mut found: BTreeMap<String, usize> = BTreeMap::new();
    for row in rows.iter().filter(|row| port_key(&row.url) == site) {
        let body = row.response_body.as_deref().unwrap_or_default();
        let is_page = row.resource_type == "Document" || body.trim_start().starts_with('<');
        if !is_page || row.response_body_base64 == Some(true) {
            continue;
        }
        let end = body.floor_char_boundary(READ.min(body.len()));
        for name in SAYS
            .iter()
            .flat_map(|says| says.captures_iter(&body[..end]))
        {
            let name = bare(&name[1]);
            if is_name(&name) && !OTHERS.contains(&name.as_str()) {
                *found.entry(name).or_default() += 1;
            }
        }
    }
    let mut found: Vec<(String, usize)> = found.into_iter().collect();
    found.sort_by_key(|(_, times)| std::cmp::Reverse(*times));
    found
        .into_iter()
        .take(NAMES)
        .map(|(name, _)| name)
        .collect()
}

/// The origins to try at `url` once a wholly foreign one was refused. Each has a random part
/// where it can, so that no cache answers for another one.
pub(crate) fn lookalikes(url: &str, rows: &[Arc<StoredRequest>]) -> Vec<String> {
    let mut all = Vec::new();
    let secure = url.starts_with("https://") || url.starts_with("wss://");
    for name in own_names(url, rows) {
        all.push(format!("https://not{}{name}", random_nonce()));
        all.push(format!("https://{name}.evil-{}.example", random_nonce()));
        if secure {
            all.push(format!("http://{name}"));
        }
    }
    all.push("null".to_owned());
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(url: &str, body: &str) -> Arc<StoredRequest> {
        Arc::new(StoredRequest {
            url: url.to_owned(),
            resource_type: "Document".to_owned(),
            response_body: Some(body.to_owned()),
            ..StoredRequest::default()
        })
    }

    #[test]
    fn a_site_at_an_address_of_numbers_has_the_name_that_its_pages_say() {
        let here = "http://127.0.0.1:8099/api/me";
        let rows = [
            page(
                "http://127.0.0.1:8099/",
                "<footer>help@garden.test, ann@example.com <a href='mailto:Shop@Garden.test'>x</a>",
            ),
            page(
                "http://127.0.0.1:8099/about",
                "<link rel=canonical href='https://www.garden.test/about'> press@paper.test",
            ),
            page(
                "http://127.0.0.1:9000/",
                "me@elsewhere.test me@elsewhere.test",
            ),
        ];
        assert_eq!(own_names(here, &rows), ["garden.test", "paper.test"]);
        assert_eq!(own_names("https://www.shop.test/x", &rows), ["shop.test"]);
        let origins = lookalikes("https://shop.test/x", &[]);
        assert!(origins[0].starts_with("https://not") && origins[0].ends_with("shop.test"));
        assert!(!origins[0].contains(".shop.test"));
        assert!(origins[1].starts_with("https://shop.test.evil-"));
        assert_eq!(origins[2..], ["http://shop.test", "null"]);
        assert_eq!(lookalikes("http://127.0.0.1:8099/", &[]), ["null"]);
    }
}
