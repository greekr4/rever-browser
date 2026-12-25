//! The regex search that grep runs off
//! the caller's thread, and the error for a search that overran its budget.
//!
//! The TypeScript evaluates a worker script and terminates it on timeout. Here
//! the search is a plain loop over `exec_all`; `script_analysis` runs it on a
//! `std::thread` with the timeout. A thread cannot be terminated, so the search
//! checks a cancel flag between matches instead.

use std::fmt;

use regex::{Match, Regex};

// Running an agent-supplied regex against a multi-megabyte script body on the
// caller's thread is a denial-of-service risk in the TypeScript: one
// catastrophic-backtracking pattern (e.g. /(a+)+$/) blocks the whole browser UI
// indefinitely, because a single RegExp.exec call cannot be interrupted. The
// `regex` crate never backtracks, but a search is still linear in a body of
// megabytes and repeats per match, so the wall-clock budget stays.

/// Wall-clock budget of one search, in milliseconds.
pub const GREP_TIMEOUT_MS: u64 = 5000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrepTimeoutError {
    pub ms: u64,
}

impl fmt::Display for GrepTimeoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "pattern timed out after {}ms (possible catastrophic backtracking)",
            self.ms
        )
    }
}

impl std::error::Error for GrepTimeoutError {}

/// `re.exec(body)` in a loop with the global flag: every match in order, empty
/// ones included, stepping one character past an empty match as the
/// TypeScript's `re.lastIndex++` does.
pub(crate) fn exec_all<'b>(body: &'b str, regex: &'b Regex) -> impl Iterator<Item = Match<'b>> {
    let mut last_index = 0;
    std::iter::from_fn(move || {
        if last_index > body.len() {
            return None;
        }
        let m = regex.find_at(body, last_index)?;
        last_index = m.end();
        if m.is_empty() {
            let next = body.get(m.end()..).and_then(|rest| rest.chars().next());
            last_index += next.map_or(1, char::len_utf8);
        }
        Some(m)
    })
}

/// Turns ascending byte offsets into UTF-16 offsets without recounting the
/// body from the start for every match.
pub(crate) struct Utf16Offsets<'b> {
    body: &'b str,
    byte: usize,
    units: usize,
}

impl<'b> Utf16Offsets<'b> {
    pub(crate) fn new(body: &'b str) -> Self {
        Self {
            body,
            byte: 0,
            units: 0,
        }
    }

    pub(crate) fn at(&mut self, byte: usize) -> usize {
        if let Some(skipped) = self.body.get(self.byte..byte) {
            self.units += crate::utf16_len(skipped);
            self.byte = byte;
        }
        self.units
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every match that is not empty: its UTF-16 offset, its byte offset and its text.
    fn run(body: &str, pattern: &str) -> Vec<(usize, usize, String)> {
        let regex = Regex::new(pattern).unwrap();
        let mut offsets = Utf16Offsets::new(body);
        exec_all(body, &regex)
            .filter(|m| !m.is_empty())
            .map(|m| (offsets.at(m.start()), m.start(), m.as_str().to_owned()))
            .collect()
    }

    fn texts(matches: &[(usize, usize, String)]) -> Vec<&str> {
        matches.iter().map(|(_, _, text)| text.as_str()).collect()
    }

    #[test]
    fn collects_all_matches_in_order() {
        let found = run("abcTOKENdefTOKENghi", "TOKEN");
        assert_eq!(texts(&found), ["TOKEN", "TOKEN"]);
        assert_eq!(found[0].0, 3);
        assert_eq!(found[1].0, 11);
    }

    #[test]
    fn skips_empty_matches_advancing_one_char() {
        // /x*/g matches the empty string at every other position.
        assert_eq!(texts(&run("abxxcx", "x*")), ["xx", "x"]);
        assert_eq!(run("가나다", "x*"), []);
        assert_eq!(run("", "x*"), []);
    }

    #[test]
    fn index_is_utf16_units_and_byte_index_is_bytes() {
        // "가" is one UTF-16 unit and three bytes, "😀" two units and four bytes.
        let found = run("가😀TOKEN나TOKEN", "TOKEN");
        assert_eq!((found[0].0, found[0].1), (3, 7));
        assert_eq!((found[1].0, found[1].1), (9, 15));
    }

    #[test]
    fn patterns_reading_preceding_context_match_correctly_as_position_moves() {
        // \b after the first match must still see the preceding character.
        assert_eq!(
            texts(&run("useA useB xuseC", r"\buse[A-Z]")),
            ["useA", "useB"]
        );
    }

    #[test]
    fn timeout_error_message_includes_time_limit() {
        assert_eq!(
            GrepTimeoutError { ms: 5000 }.to_string(),
            "pattern timed out after 5000ms (possible catastrophic backtracking)"
        );
    }
}
