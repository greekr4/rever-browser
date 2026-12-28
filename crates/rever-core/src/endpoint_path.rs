//! Which parts of a path are ids, so that the calls of one endpoint count as one. The API
//! Map, `list_endpoints`, the Client shelf, the exports and the scans all ask here, as they
//! ask [`crate::call_kind`] which requests are calls.
//!
//! What is a page of its own to explore is another question: a name with a digit in it
//! (`/docs/q1`) is a page, see `rever_analysis::endpoint_template`.

use crate::traffic::{after_id, file_ending};

/// `path` with each id as `:id`: `/users/u6/orders/7.json` is `/users/:id/orders/:id.json`.
pub fn endpoint_path(path: &str) -> String {
    path.split('/')
        .enumerate()
        .map(|(at, segment)| match id_ending(segment) {
            Some(ending) if !is_area(at, segment) => format!(":id{ending}"),
            _ => segment.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// What stays behind the id a path segment holds: `.json` of `7.json`, and nothing of `7`.
/// `None` for a segment that holds none.
pub fn id_ending(segment: &str) -> Option<&str> {
    if is_id(segment) {
        return Some(after_id(segment));
    }
    let ending = file_ending(segment);
    let stem = &segment[..segment.len() - ending.len()];
    // Any other ending is that of a program, whose name `ABC1010` is.
    let named = is_name_and_number(stem) && !is_document(ending.trim_start_matches('.'));
    (!ending.is_empty() && is_id(stem) && !named).then_some(ending)
}

/// Whether the segment at the place `at` of a path (1 for the first) is an area or a version of
/// the site and no item: `/m1/orders`.
pub fn is_area(at: usize, segment: &str) -> bool {
    at == 1 && segment.len() < 4 && is_name_and_number(segment)
}

/// The endings of files with data and of documents: the id of an item can stand before one
/// (`KIT-1.json`, `7.pdf`).
const DOCUMENTS: [&str; 40] = [
    "7z", "atom", "avif", "bin", "csv", "doc", "docx", "eml", "geojson", "gif", "gz", "htm",
    "html", "ics", "jpeg", "jpg", "json", "jsonl", "log", "md", "mp3", "mp4", "ndjson", "pdf",
    "png", "ppt", "pptx", "rss", "svg", "tar", "tsv", "txt", "vcf", "webp", "xls", "xlsx", "xml",
    "yaml", "yml", "zip",
];
/// The endings of programs that a server runs.
const PROGRAMS: [&str; 16] = [
    "act", "action", "asmx", "asp", "aspx", "cfm", "cgi", "dll", "do", "jsf", "jsp", "jspx", "nhn",
    "php", "pl", "svc",
];

/// The ending of `segment` when it can be that of a program: `act` of `ABC1010.act`. Nothing of
/// `1010.act`, where digits alone are an id, and of `KIT-1.json`, which is a document.
pub fn program_ending(segment: &str) -> Option<&str> {
    let ending = file_ending(segment);
    let stem = &segment[..segment.len() - ending.len()];
    let named = !stem.is_empty() && !stem.bytes().all(|b| b.is_ascii_digit());
    let ending = ending.strip_prefix('.').filter(|_| named)?;
    (!is_document(ending)).then_some(ending)
}

/// Whether the path segment `segment` names a program of the server: `/acct/ABC1010.act`. A letter
/// with a number in it is the name of one there, and each does something else. Digits alone are
/// an id also before such an ending.
pub fn names_a_program(segment: &str) -> bool {
    program_ending(segment)
        .is_some_and(|ending| PROGRAMS.iter().any(|one| ending.eq_ignore_ascii_case(one)))
}

/// Whether what stands before `ending` can be the id of an item for all one address says.
pub fn is_document(ending: &str) -> bool {
    DOCUMENTS
        .iter()
        .any(|known| ending.eq_ignore_ascii_case(known))
}

/// Digits, also of several parts (`2031-32`, a date), a hex run of 16 or more, a UUID or what
/// starts like one, and an id that a site makes of a name and a number.
fn is_id(segment: &str) -> bool {
    let hex = |part: &str| part.bytes().all(|b| b.is_ascii_hexdigit());
    if segment.is_empty() {
        return false;
    }
    let mut parts = segment.splitn(3, '-');
    let uuid_start = matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some(a), Some(b), Some(_)) if a.len() == 8 && b.len() == 4 && hex(a) && hex(b)
    );
    let number = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    segment.split('-').all(number)
        || (segment.len() >= 16 && hex(segment))
        || uuid_start
        || is_name_and_number(segment)
}

/// An id a site makes of a name and a number: `KIT-1` and `ORD-7001`, `ck_7003`, `QX204`, and
/// `u6` or `p40`. A word with a digit in it is none (`oauth2`, `base64`, `top-10`,
/// `utf-8`), and a version (`v1`) is none too.
fn is_name_and_number(segment: &str) -> bool {
    let Some(at) = segment.find(|c: char| c.is_ascii_digit()) else {
        return false;
    };
    let (name, number) = segment.split_at(at);
    if name.is_empty()
        || !number.bytes().all(|b| b.is_ascii_digit())
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'-')
    {
        return false;
    }
    // One letter and a number, which a version is too.
    if name.len() == 1 {
        return name != "v";
    }
    let (stem, joiner) = name.split_at(name.len() - 1);
    match joiner {
        // `ck_7003`: a name, an underscore and a number.
        "_" => true,
        // `KIT-1`: a name with a capital, a hyphen and a number.
        "-" => stem.bytes().any(|b| b.is_ascii_uppercase()),
        // `QX204`: a few capitals and a number. A way to sign or to write text has a name
        // like that too.
        _ => {
            const NAMES: [&str; 8] = ["AES", "ES", "HS", "ISO", "PS", "RS", "SHA", "UTF"];
            name.len() <= 4
                && number.len() >= 3
                && name.bytes().all(|b| b.is_ascii_uppercase())
                && !NAMES.contains(&name)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_of_id_is_one_slot_and_a_word_is_none() {
        for (path, templated) in [
            ("/users/12/orders/0", "/users/:id/orders/:id"),
            ("/f/0123456789ABCDEF00", "/f/:id"),
            ("/o/9F8A1b2c-3d4e-5f60-7182-93a4b5c6d7e8/x", "/o/:id/x"),
            ("/orders/ORD-7001/cancel", "/orders/:id/cancel"),
            ("/items/ck_7003", "/items/:id"),
            ("/users/u6", "/users/:id"),
            // An area of the site, a year of two parts, and capitals with a number.
            ("/m1/orders/u6", "/m1/orders/:id"),
            ("/terms/2031-32/list", "/terms/:id/list"),
            ("/parts/QX204", "/parts/:id"),
            ("/keys/RS256/SHA256/ISO4217", "/keys/RS256/SHA256/ISO4217"),
            // One digit short, no hex, and no number at all.
            ("/f/0123456789abcde", "/f/0123456789abcde"),
            ("/f/0123456789abcdeg", "/f/0123456789abcdeg"),
            ("/o/9f8a1b2c-3d4e", "/o/9f8a1b2c-3d4e"),
            // Five words that have the length of a UUID together.
            (
                "/blog/ways-to-brew-better-coffeeathomenow1",
                "/blog/ways-to-brew-better-coffeeathomenow1",
            ),
            (
                "/v1/oauth2/base64/top-10/utf-8",
                "/v1/oauth2/base64/top-10/utf-8",
            ),
            ("/a/١٢٣", "/a/١٢٣"),
            ("", ""),
            ("/", "/"),
            ("//a//", "//a//"),
        ] {
            assert_eq!(endpoint_path(path), templated, "{path}");
        }
    }

    #[test]
    fn the_file_type_behind_an_id_stays_and_another_value_goes() {
        let id = "9f8a1b2c-3d4e-5f60-7182-93a4b5c6d7e8";
        for (segment, ending) in [
            ("7.json", Some(".json")),
            ("KIT-1.csv", Some(".csv")),
            (&format!("{id}.v1.json"), Some(".v1.json")),
            (&format!("{id}.aGVsbG8gc2VjcmV0c2ln"), Some("")),
            (&format!("{id}:alice"), Some("")),
            (&format!("{id}_thumb.png"), Some(".png")),
            ("7.aGVsbG8gc2VjcmV0c2ln", None),
            ("3.14", None),
            ("1.2.0", None),
            ("7.tar.gz", None),
            ("config.json", None),
            // The name of a program, and an id that one gets.
            ("ABC1010.act", None),
            ("1010.act", Some(".act")),
            ("K26-1234.pdf", None),
            ("KIT-26.pdf", Some(".pdf")),
            (".json", None),
        ] {
            assert_eq!(id_ending(segment), ending, "{segment}");
        }
    }

    #[test]
    fn a_letter_and_a_number_before_the_ending_of_a_program_is_its_name() {
        for program in ["ABC1010.act", "u6.php", "list.DO"] {
            assert!(names_a_program(program), "{program}");
        }
        for other in ["12.act", "ABC1010.json", "act", ".act", "A-1.xyz"] {
            assert!(!names_a_program(other), "{other}");
        }
        assert_eq!(program_ending("A-1.xyz"), Some("xyz"));
    }
}
