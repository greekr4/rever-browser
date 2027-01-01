//! Robots Exclusion Protocol (RFC 9309) parsing and matching.
//!
//! This crate answers one question: given the text of a `robots.txt` file, a
//! user agent, and a request target, may the fetch proceed? It performs no
//! I/O. Callers own the robots.txt retrieval.
//!
//! Two deliberate choices are worth naming, because the RFC leaves them to
//! the implementation:
//!
//! * **User-agent matching is a case-insensitive substring test against the
//!   full user-agent string.** Product tokens appear in many positions in real
//!   user agents (`Mozilla/5.0 (compatible; ExampleBot/1.0; ...)`), so
//!   anchoring the comparison to the leading token would silently skip groups
//!   a site wrote for us. A substring test can over-match, which errs toward
//!   obeying more rules rather than fewer: the correct bias for a switch whose
//!   entire purpose is to obey.
//! * **A rule whose path does not begin with `/` or `*` never matches.** This
//!   mirrors Google's reference implementation: patterns are matched from the
//!   start of a request target, and every request target begins with `/`.
//!
//! Vendored from `moli-robots` in the lexmount/moli repository. See
//! `THIRD-PARTY-NOTICE.md` in this crate for origin and license.

mod pattern;
mod robots_txt;

#[cfg(test)]
mod tests;

pub use robots_txt::RobotsTxt;

use url::Url;

/// The path-and-query string that `robots.txt` rules are matched against.
///
/// RFC 9309 §2.2.2 matches rule patterns against the path and query of the
/// request, excluding the fragment.
pub fn robots_request_target(target: &Url) -> String {
    match target.query() {
        Some(query) => format!("{}?{}", target.path(), query),
        None => target.path().to_owned(),
    }
}
