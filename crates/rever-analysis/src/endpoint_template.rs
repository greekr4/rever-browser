//! Port of `src/shared/endpoint-template.ts` — folds id-like path segments, for the pages
//! a scan explores and the findings it compares. What counts as one endpoint is asked of
//! [`rever_core::endpoint_path`], which takes `KIT-1` and `u6` for ids too.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;
use rever_core::traffic::after_id;

use crate::unread::{is_key, is_mostly_words};

fn is_hex(bytes: &[u8]) -> bool {
    bytes.iter().all(u8::is_ascii_hexdigit)
}

/// Whether a path segment is an id: digits, a hex run of 16 or more, or a UUID.
// Mirrors the three patterns of the TypeScript, which are ASCII-only: `\d`
// there never matches other scripts' digits.
pub fn is_id(seg: &str) -> bool {
    let b = seg.as_bytes();
    // ^\d+$
    b.iter().all(u8::is_ascii_digit)
        // ^[0-9a-f]{16,}$ (case-insensitive)
        || (b.len() >= 16 && is_hex(b))
        // ^[0-9a-f]{8}-[0-9a-f]{4}- (case-insensitive, prefix only)
        || (b.len() >= 14
            && b.get(..8).is_some_and(is_hex)
            && b.get(8) == Some(&b'-')
            && b.get(9..13).is_some_and(is_hex)
            && b.get(13) == Some(&b'-'))
}

/// Letters before a number that are a word of an address and no code: a way to sign, a
/// version, a count (`rs256`, `v12`, `top100`, `last-30-days`).
const COUNTED: [&str; 25] = [
    "aes", "day", "days", "es", "first", "hs", "iso", "last", "level", "md", "month", "next",
    "oauth", "page", "part", "past", "ps", "rs", "sha", "step", "top", "utf", "v", "week", "year",
];

/// Whether `seg` is a word with a number that people count by: `v2`, `step1`. A letter in the
/// middle of a code is no word: `ab_22SZYQ8V77`.
pub fn is_counted(seg: &str) -> bool {
    let mut pieces = seg.split(|c: char| !c.is_ascii_alphanumeric());
    pieces.any(|piece| {
        let piece = piece.trim_start_matches(|c: char| c.is_ascii_digit());
        let word = piece.split(|c: char| c.is_ascii_digit()).next();
        let word = word.unwrap_or_default();
        // `V7K2ABCD` goes on with capital letters.
        let rest = piece[word.len()..].contains(|c: char| c.is_ascii_uppercase());
        !rest && COUNTED.contains(&word.to_ascii_lowercase().as_str())
    })
}

/// Whether `seg` behind the segment `before` is the code of an item: `/orders/K26-1234`. It
/// has a number beside letters or a hyphen, and stands behind a word for many, or behind any
/// word when it is all capital letters and numbers (`/track/QX204`). A version (`v2`) and a
/// word with a number that people read (`top10`) are none.
pub fn is_item_code(before: &str, seg: &str) -> bool {
    // `2031-32`, `12-4` and the number of an order of Cafe24, `20310501-0000123`: numbers alone.
    let mut numbers = seg.split('-');
    let number = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    if seg.contains('-') && numbers.all(number) {
        return true;
    }
    let runs = seg.split(|c: char| !c.is_ascii_digit());
    let longest = runs.map(str::len).max().unwrap_or(0);
    let digits = seg.bytes().filter(u8::is_ascii_digit).count();
    let capital = seg.contains(|c: char| c.is_ascii_uppercase());
    let small = seg.contains(|c: char| c.is_ascii_lowercase());
    let mixed = capital || small || seg.contains(['-', '_']);
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '~');
    if digits < 2 || !mixed || is_counted(seg) || !seg.chars().all(plain) {
        return false;
    }
    let digit_before = before.contains(|c: char| c.is_ascii_digit());
    let many = before.len() > 3 && before.to_ascii_lowercase().ends_with('s') && !digit_before;
    // A word that a number stands behind, like `web-24`, is no code by two digits.
    let word = |part: &str| part.len() > 3 && !part.contains(|c: char| c.is_ascii_uppercase());
    let words = seg.split(|c: char| !c.is_ascii_alphabetic()).any(word);
    let spelled = before.starts_with([':', '{'])
        || before.contains(|c: char| c.is_ascii_alphabetic())
            && !digit_before
            && !matches!(before, "api" | "rest" | "rpc" | "graphql");
    many && (longest >= 3 || capital || !words) || spelled && capital && !small && digits >= 3
}

/// `address` with `{id}` for each placeholder that a template of a page or a string of a script
/// has in it: `{{no}}`, `${no}`, `<%= no %>`, `[[no]]`, `%s` and `__NO__`.
pub fn fold_placeholders(address: &str) -> Cow<'_, str> {
    static PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?i)\{\{[^{}]*\}\}|\$\{[^{}]*\}|<%[^%]*%>|\[\[[^\[\]]*\]\]|%7B%7B[^/]*?%7D%7D|%7B[^/]*?%7D|\{[^{}/]*\}|%[sd]\b|__[a-z]\w*?__",
        )
        .expect("constant pattern")
    });
    PLACEHOLDER.replace_all(address, "{id}")
}

/// Whether an address hands out a file, by its ending or by a word in it: `/report.csv`,
/// `/orders/export?as=x` and `/get.ashx?id=7`.
pub fn is_file_address(url: &str) -> bool {
    const ENDINGS: [&str; 24] = [
        "7z", "ashx", "csv", "doc", "docx", "eml", "epub", "gz", "ics", "json", "ods", "odt",
        "pdf", "ppt", "pptx", "rtf", "tar", "tsv", "txt", "vcf", "xls", "xlsx", "xml", "zip",
    ];
    const WORDS: [&str; 5] = ["attachment", "download", "export", "getfile", "handler"];
    let url = url.split('#').next().unwrap_or(url);
    let (address, query) = url.split_once('?').unwrap_or((url, ""));
    let path = address.split_once("://").map_or(address, |(_, rest)| {
        rest.find('/').map_or("", |at| &rest[at..])
    });
    let last = path.rsplit('/').next().unwrap_or_default();
    let ending = last
        .rsplit_once('.')
        .map(|(_, ending)| ending.to_ascii_lowercase());
    let mut words = String::new();
    let of_names = query.split('&').filter_map(|pair| pair.split('=').next());
    for part in path.split('/').rev().take(3).chain(of_names) {
        words.push(' ');
        let mut small = false;
        for c in part.chars() {
            if c.is_uppercase() && small {
                words.push(' ');
            }
            small = c.is_lowercase();
            words.push(if c.is_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                ' '
            });
        }
    }
    ending.is_some_and(|ending| ENDINGS.contains(&&*ending))
        || words.split(' ').any(|word| WORDS.contains(&word))
}

/// `path` with `:id` for each code of an item in it ([`is_item_code`]). `None` without one.
pub fn fold_item_codes(path: &str) -> Option<String> {
    let parts: Vec<&str> = path.split('/').collect();
    let code = |at: usize| at > 0 && is_item_code(parts[at - 1], parts[at]);
    if !(0..parts.len()).any(code) {
        return None;
    }
    let folded = parts.iter().enumerate();
    let folded = folded.map(|(at, part)| if code(at) { ":id" } else { part });
    Some(folded.collect::<Vec<_>>().join("/"))
}

/// /users/12/orders/9f8a-... → /users/:id/orders/:id. A short ending of a UUID
/// stays: `/files/9f8a-....json` → `/files/:id.json`.
pub fn template_path(path: &str) -> String {
    path.split('/')
        .map(|seg| {
            if !seg.is_empty() && is_id(seg) {
                Cow::Owned(format!(":id{}", after_id(seg)))
            } else {
                Cow::Borrowed(seg)
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Whether `seg` is the code of an item by itself: next to no letters and a long number
/// (`b1234`, `26-0412`), or a short mark before random letters (`ab-_XyZ12q`). A word with a
/// number (`sha256`, `top10`) and a version are none.
fn is_short_code(seg: &str) -> bool {
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_');
    if !seg.chars().all(plain) {
        return false;
    }
    let letters = seg.bytes().filter(u8::is_ascii_alphabetic).count();
    let gap = seg.contains(['-', '_']);
    let runs = seg.split(|c: char| !c.is_ascii_digit());
    let longest = runs.map(str::len).max().unwrap_or(0);
    if longest >= 3 && letters + usize::from(gap) > 0 && (letters <= 2 || gap && letters <= 4) {
        return true;
    }
    let Some((mark, rest)) = seg.split_once(['-', '_']) else {
        return false;
    };
    let kind = |b: u8| {
        (
            b.is_ascii_digit(),
            b.is_ascii_uppercase(),
            b.is_ascii_lowercase(),
        )
    };
    let turns = rest
        .as_bytes()
        .windows(2)
        .filter(|two| kind(two[0]) != kind(two[1]))
        .count();
    (1..=4).contains(&mark.len()) && rest.len() >= 6 && 2 * turns >= rest.len() - 1
}

/// Whether `seg` is the name of an article or of a product, and another one can be another
/// page: three words or more, and numbers, with a hyphen between them
/// (`10-ways-to-learn-rust-in-2026`), or two that make most of it (`iphone15promax256gb`).
fn is_title(seg: &str) -> bool {
    let words = seg.split(|c: char| !c.is_ascii_lowercase());
    if is_mostly_words(seg) && words.filter(|word| word.len() >= 3).count() >= 2 {
        return true;
    }
    let parts = || seg.split(['-', '_']);
    let word = |part: &&str| {
        let rest = part.strip_prefix(|c: char| c.is_ascii_alphabetic());
        rest.is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_lowercase()))
    };
    let number = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    parts().filter(word).count() >= 3 && parts().all(|part| word(&part) || number(part))
}

/// [`template_path`] that knows the items a site gives names of its own too: a key of random
/// letters (`/r/SclMCpTqYU8RQiVr/points`) and a code behind a word for many (`/tools/t_2259`).
/// One of many stands for its endpoint wherever a weakness is looked for: it is repaired once.
pub fn fold_items(path: &str) -> String {
    let mut before = "";
    let folded = path.split('/').map(|seg| {
        // The first part of an address is a place of the site: `/page-101`.
        let short = !before.is_empty() && is_short_code(seg);
        let item = !is_title(seg) && (is_key(seg) || is_item_code(before, seg) || short);
        before = seg;
        if item { ":id" } else { seg }
    });
    template_path(&folded.collect::<Vec<_>>().join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_item_with_a_name_of_its_own_is_folded_too() {
        for (path, folded) in [
            ("/api/bed/Tq7LmZ0xVb3KdR9w/soil", "/api/bed/:id/soil"),
            ("/api/bed/x4_NcP-8sHfW2jYv", "/api/bed/:id"),
            ("/tools/t_2259/loans/7", "/tools/:id/loans/:id"),
            ("/orders/K26-1234", "/orders/:id"),
            // Behind a word for one, too.
            ("/repair/ab-_XyZ12q/cancel", "/repair/:id/cancel"),
            ("/repair/qr-7Hk2mPx9", "/repair/:id"),
            ("/repair/b1234", "/repair/:id"),
            ("/repair/26-0412/state", "/repair/:id/state"),
            ("/hash/sha256", "/hash/sha256"),
            ("/auth/oauth2/sign-in", "/auth/oauth2/sign-in"),
            ("/my-account/e-mail/log-in", "/my-account/e-mail/log-in"),
            ("/to-do/re-open", "/to-do/re-open"),
            // Words, a version and a word with a number.
            (
                "/api/v2/open-beds/callback-list",
                "/api/v2/open-beds/callback-list",
            ),
            ("/lists/top10", "/lists/top10"),
            ("/page-101", "/page-101"),
            ("/pages/page-101", "/pages/:id"),
            // The name of an article or of a product.
            (
                "/posts/10-ways-to-learn-rust-in-2026",
                "/posts/10-ways-to-learn-rust-in-2026",
            ),
            (
                "/shop/iphone15promax256gbblack",
                "/shop/iphone15promax256gbblack",
            ),
            ("/", "/"),
        ] {
            assert_eq!(fold_items(path), folded);
        }
    }

    #[test]
    fn replaces_numeric_segments_with_id() {
        assert_eq!(template_path("/users/12/orders"), "/users/:id/orders");
        assert_eq!(template_path("/users/12/orders/0"), "/users/:id/orders/:id");
    }

    #[test]
    fn replaces_hex_segments_of_16_or_more_chars_with_id() {
        assert_eq!(template_path("/f/0123456789abcdef"), "/f/:id");
        assert_eq!(template_path("/f/0123456789ABCDEF00"), "/f/:id");
        // 15 hex characters is one short.
        assert_eq!(template_path("/f/0123456789abcde"), "/f/0123456789abcde");
        assert_eq!(template_path("/f/0123456789abcdeg"), "/f/0123456789abcdeg");
    }

    #[test]
    fn replaces_segments_starting_like_uuid_with_id() {
        assert_eq!(
            template_path("/o/9F8A1b2c-3d4e-5f60-7182-93a4b5c6d7e8/x"),
            "/o/:id/x"
        );
        // Only the `8 hex - 4 hex -` prefix is checked.
        assert_eq!(template_path("/o/9f8a1b2c-3d4e-anything"), "/o/:id");
        assert_eq!(template_path("/o/9f8a1b2c-3d4e"), "/o/9f8a1b2c-3d4e");
    }

    #[test]
    fn a_file_named_by_an_id_keeps_its_ending() {
        assert_eq!(
            template_path("/o/9f8a1b2c-3d4e-5f60-7182-93a4b5c6d7e8.json"),
            "/o/:id.json"
        );
        assert_eq!(template_path("/o/9f8a1b2c-3d4e-a.1"), "/o/:id");
        assert_eq!(
            template_path("/o/9f8a1b2c-3d4e-5f60-7182-93a4b5c6d7e8.v1.json"),
            "/o/:id.v1.json"
        );
    }

    #[test]
    fn a_signature_or_a_name_behind_an_id_makes_no_row_of_its_own() {
        for value in [
            ".aGVsbG8gc2VjcmV0c2ln",
            ".c2Vjb25kIHNpZ25hdHVyZQ",
            ":alice",
            ":bob",
        ] {
            let path = format!("/share/9f8a1b2c-3d4e-5f60-7182-93a4b5c6d7e8{value}");
            assert_eq!(template_path(&path), "/share/:id", "{value}");
        }
    }

    #[test]
    fn keeps_empty_and_plain_segments_as_is() {
        assert_eq!(template_path(""), "");
        assert_eq!(template_path("/"), "/");
        assert_eq!(template_path("//a//"), "//a//");
        assert_eq!(template_path("/v1/users/me"), "/v1/users/me");
        assert_eq!(template_path("/a/12b"), "/a/12b");
    }

    #[test]
    fn a_code_behind_a_word_for_many_is_an_item() {
        for seg in ["K26-1234", "ORD42", "inv-00012", "2024-0007", "a1b2c345"] {
            assert!(is_item_code("orders", seg), "{seg}");
            // Numbers alone are an item anywhere.
            let numbers = !seg.contains(|c: char| c.is_ascii_alphabetic());
            assert_eq!(is_item_code("v2s", seg), numbers, "{seg}");
            assert_eq!(is_item_code("api", seg), numbers, "{seg}");
        }
        for seg in ["QX204", "AB-12-7", "web-24", "a17", "K26-12"] {
            assert!(is_item_code("orders", seg), "{seg}");
        }
        for seg in [
            "v2",
            "v12",
            "top10",
            "top100",
            "q1",
            "oauth2",
            "latest",
            "1234",
            "a.123",
            "last-30-days",
            "RS256",
        ] {
            assert!(!is_item_code("orders", seg), "{seg}");
        }
    }

    #[test]
    fn an_address_of_a_file_is_known_by_its_ending_or_a_word() {
        for url in [
            "https://a.test/files/may.csv?x=1",
            "/orders/export?as=x",
            "https://a.test/get.ashx?id=7",
            "/orders/7/downloadPdf",
            "/report?download=1",
        ] {
            assert!(is_file_address(url), "{url}");
        }
        for url in [
            "https://download.a.test/orders",
            "/downloads",
            "/exporters/7",
            "/a.html",
            "/orders?page=2",
        ] {
            assert!(!is_file_address(url), "{url}");
        }
    }

    #[test]
    fn capital_letters_with_a_number_are_an_item_behind_any_word() {
        for seg in ["QX204", "K26-1234", "INV-2024-7"] {
            assert!(is_item_code("track", seg) && is_item_code(":id", seg));
            assert!(!is_item_code("", seg) && !is_item_code("v2", seg));
        }
        for seg in ["2031-32", "12-4", "2024-01-15"] {
            assert!(is_item_code("track", seg) && is_item_code("v2", seg));
        }
        for seg in ["ORD42", "inv-00012", "sha256", "SHA256", "MAIN", "-", "12-"] {
            assert!(!is_item_code("track", seg), "{seg}");
        }
        assert_eq!(
            fold_item_codes("/api/track/QX204/parts/latest").as_deref(),
            Some("/api/track/:id/parts/latest")
        );
        assert_eq!(fold_item_codes("/api/v2/track/latest"), None);
    }

    #[test]
    fn does_not_treat_non_ascii_digits_as_id() {
        // JavaScript's \d is [0-9]; Arabic-Indic digits stay as they are.
        assert_eq!(template_path("/a/١٢٣"), "/a/١٢٣");
    }
}
