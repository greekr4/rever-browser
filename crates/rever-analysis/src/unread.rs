//! What the static pass ([`crate::source_scan`]) could not read. A script can spell a path
//! in a way the pass gives up on: a method of a class, a table of routes, a client made
//! by a factory. The path still stands there as text. This finds every such text that no
//! call the pass read and no captured call has, with the code around it, so that a model
//! can say which call it belongs to.
//!
//! Plain patterns over untrusted text: nothing is run and nothing recurses.

use std::sync::LazyLock;

use regex::Regex;

/// Bytes of code kept on each side of a path.
const AROUND: usize = 300;
/// Bytes of one piece at most. Paths that stand close together share a piece.
const PIECE: usize = 3_000;
/// A longer text is no path.
const MAX_PATH: usize = 200;

/// A string of a script on one line, or a template. Quotes in a comment or in a regular
/// expression are read as strings too.
static LITERAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|`(?:[^`\\]|\\[\s\S])*`"#)
        .expect("constant pattern")
});

/// A piece of a script that spells at least one unknown path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unread {
    /// The URL of the script.
    pub script: String,
    /// 1-based line of the first unknown path.
    pub line: usize,
    pub code: String,
}

/// The pieces of `scripts`, each `(url, body)`, that spell a path none of `known` holds.
/// `known` are the addresses the static pass read and the ones in traffic.
pub fn unread(scripts: &[(&str, &str)], known: &[&str]) -> Vec<Unread> {
    let mut out: Vec<Unread> = Vec::new();
    for (url, body) in scripts {
        // The piece being grown: where it starts and ends, and its first path.
        let mut piece: Option<(usize, usize, usize)> = None;
        let mut close = |piece: Option<(usize, usize, usize)>| {
            let Some((from, to, at)) = piece else { return };
            out.push(Unread {
                script: (*url).to_owned(),
                line: body[..at].bytes().filter(|b| *b == b'\n').count() + 1,
                code: body[boundary(body, from)..boundary(body, to)].to_owned(),
            });
        };
        for literal in LITERAL.find_iter(body) {
            let text = &body[literal.start() + 1..literal.end() - 1];
            let Some(path) = fixed_path(text) else {
                continue;
            };
            if known.iter().any(|known| known.contains(path)) {
                continue;
            }
            let from = literal.start().saturating_sub(AROUND);
            let to = (literal.end() + AROUND).min(body.len());
            piece = match piece {
                Some((start, end, at)) if from <= end && to - start <= PIECE => {
                    Some((start, to, at))
                }
                grown => {
                    close(grown);
                    Some((from, to, literal.start()))
                }
            };
        }
        close(piece);
    }
    out
}

/// A script that stands in a page, without what the server wrote into it: the state of
/// the signed in user stands there as strings and numbers. Paths, methods and the names
/// of an object's fields stay, any other string is `...` and a long number is `0`. Every
/// line keeps its number.
pub fn without_values(script: &str) -> String {
    static NUMBER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\b\d{4,}(?:\.\d+)?\b").expect("constant pattern"));
    const METHODS: [&str; 7] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
    let mut out = String::with_capacity(script.len());
    let mut end = 0;
    for literal in LITERAL.find_iter(script) {
        let (before, after) = (&script[end..literal.start()], &script[literal.end()..]);
        out.push_str(&NUMBER.replace_all(before, "0"));
        let text = &script[literal.start() + 1..literal.end() - 1];
        let names_a_field = before.trim_end().ends_with(['{', ','])
            && after.trim_start().starts_with(':')
            && text.len() <= 40;
        if names_a_field
            || fixed_path(text).is_some()
            || METHODS.contains(&text.to_ascii_uppercase().as_str())
        {
            out.push_str(literal.as_str());
        } else {
            let quote = &literal.as_str()[..1];
            let lines = "\n".repeat(text.matches('\n').count());
            out.push_str(&format!("{quote}...{lines}{quote}"));
        }
        end = literal.end();
    }
    out.push_str(&NUMBER.replace_all(&script[end..], "0"));
    out
}

/// The nearest place at or before `at` where `text` can be cut.
fn boundary(text: &str, mut at: usize) -> usize {
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// The part of the literal `text` that spells a path: `/orders/` of
/// `${base}/orders/${id}`, `users/list` of itself. `None` for what only looks like one:
/// a type like `text/html`, a file, a module, a text with spaces.
fn fixed_path(text: &str) -> Option<&str> {
    const TYPES: [&str; 9] = [
        "application/",
        "audio/",
        "font/",
        "image/",
        "message/",
        "model/",
        "multipart/",
        "text/",
        "video/",
    ];
    if text.len() > MAX_PATH || text.contains(char::is_whitespace) {
        return None;
    }
    // A template that starts with its base.
    let rest = match text.strip_prefix("${") {
        Some(rest) => &rest[rest.find('}')? + 1..],
        None => text,
    };
    let end = rest
        .find("${")
        .into_iter()
        .chain(rest.find(['?', '#']))
        .min()
        .unwrap_or(rest.len());
    let path = &rest[..end];
    let named = path.trim_start_matches('/');
    let plain =
        |c: char| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.' | '~' | ':');
    let file = path
        .rsplit('/')
        .next()
        .and_then(|last| last.rsplit_once('.'))
        .is_some_and(|(_, ending)| {
            !matches!(
                ending,
                "json" | "php" | "do" | "action" | "aspx" | "ashx" | "jsp"
            )
        });
    (path.contains('/')
        && !path.starts_with("//")
        && !path.contains("://")
        && named.len() >= 2
        && named.starts_with(|c: char| c.is_ascii_alphabetic())
        && path.chars().all(plain)
        && !file
        && !TYPES.iter().any(|kind| path.starts_with(kind)))
    .then_some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_is_read_out_of_a_template() {
        assert_eq!(
            [
                fixed_path("/api/orders"),
                fixed_path("${this.base}/orders/${id}/lines"),
                fixed_path("users/list?page=1"),
                fixed_path("/report.json"),
            ],
            [
                Some("/api/orders"),
                Some("/orders/"),
                Some("users/list"),
                Some("/report.json"),
            ]
        );
    }

    #[test]
    fn what_only_looks_like_a_path_is_left_out() {
        for text in [
            "text/html",
            "./lib/a",
            "/img/logo.svg",
            "//cdn.test/x",
            "https://a.test/b",
            "and / or",
            "@scope/kit",
            "12/24",
            "/",
        ] {
            assert_eq!(fixed_path(text), None, "{text}");
        }
    }

    #[test]
    fn only_a_path_nobody_knows_is_a_piece() {
        let body = "class Api {\n  list() { return this.ask('GET', '/api/known') }\n  drop(id) { return this.ask('DELETE', `/api/orders/${id}`) }\n}";
        let found = unread(&[("https://a.test/app.js", body)], &["/api/known"]);
        assert_eq!(
            found
                .iter()
                .map(|piece| (piece.script.as_str(), piece.line))
                .collect::<Vec<_>>(),
            [("https://a.test/app.js", 3)]
        );
    }

    #[test]
    fn a_string_with_an_escaped_quote_is_one_string() {
        let body = r#"say("he said \"/no/path\" there"); a('/api/orders')"#;
        let found = unread(&[("s", body)], &["/api/orders"]);
        assert_eq!(found, []);
    }

    #[test]
    fn the_state_of_the_user_is_not_in_a_page_script_anymore() {
        let script = r#"window.__STATE__ = {"token":"Zk3aa81b","user":{"name":"Kim \"K\" Lee","id":8812345},
"menu":[{"href":"/orders/list"}]};
load(`Hello
Kim`); ask('post', '/api/orders/8812345')"#;
        let expected = r#"window.__STATE__ = {"token":"...","user":{"name":"...","id":0},
"menu":[{"href":"/orders/list"}]};
load(`...
`); ask('post', '/api/orders/8812345')"#;
        assert_eq!(without_values(script), expected);
    }

    #[test]
    fn a_choice_between_two_strings_is_no_field_name() {
        assert_eq!(
            without_values(r#"a = b ? "Kim" : "Lee""#),
            r#"a = b ? "..." : "...""#
        );
    }

    #[test]
    fn paths_that_stand_together_share_a_piece_and_far_ones_do_not() {
        let gap = "x;".repeat(PIECE);
        let body = format!("a('/one');a('/two');{gap}a('/three');");
        let found = unread(&[("s", &body)], &[]);
        assert_eq!(
            found
                .iter()
                .map(|piece| {
                    ["/one", "/two", "/three"]
                        .into_iter()
                        .filter(|path| piece.code.contains(path))
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>(),
            [vec!["/one", "/two"], vec!["/three"]]
        );
    }

    #[test]
    fn a_piece_is_cut_between_characters() {
        let body = format!(
            "{}a('/one'){}",
            "\u{ac00}".repeat(200),
            "\u{ac00}".repeat(200)
        );
        assert_eq!(unread(&[("s", &body)], &[]).len(), 1);
    }
}
