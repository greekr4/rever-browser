//! Port of `src/shared/endpoint-template.ts` — folds id-like path segments, for the pages
//! a scan explores and the findings it compares. What counts as one endpoint is asked of
//! [`rever_core::endpoint_path`], which takes `KIT-1` and `u6` for ids too.

use std::borrow::Cow;

use rever_core::traffic::after_id;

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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn does_not_treat_non_ascii_digits_as_id() {
        // JavaScript's \d is [0-9]; Arabic-Indic digits stay as they are.
        assert_eq!(template_path("/a/١٢٣"), "/a/١٢٣");
    }
}
