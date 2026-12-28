//! Which parts of the addresses of a site are ids, by what else stood at their place. One code
//! alone can be a word nobody knows: `/things/JC7BSZ`. With `/things/K2PQ9X` beside it both are ids,
//! and so is a code that looks like one that [`is_item_code`] knows. Such codes come from nanoid
//! and from interfaces that put a sign before them, as Stripe does: `/customers/cus_NffrFeUfNV2Hib`.
//!
//! Two names of one length are no codes: `/auth/enable2fa` and `/auth/verify2fa` are two calls. One
//! code beside them has to be one that nobody can spell ([`is_random`]).
//!
//! One random code in three looks like a name by itself: it has one digit, or begins with a `Da_`
//! like a sign. Where several long ones stand it is one of them ([`is_among`]).

use std::collections::{BTreeMap, BTreeSet};

use crate::endpoint_template::{is_counted, is_id, is_item_code};
use crate::unread::is_mostly_words;

/// The shortest and the longest code, and how many are kept of one look at one place.
const SHORT: usize = 5;
const LONG: usize = 64;
const KEPT: usize = 8;

/// The shortest long code, and how many of one length say that such codes stand at a place.
const LONG_CODE: usize = 20;
const SEVERAL: usize = 3;

/// How a code is made: what stands before its sign (`ab_`), its length and the case of its letters.
type Look = (String, usize, (bool, bool));

/// The codes of one place, by their look.
type Codes = BTreeMap<Look, BTreeSet<String>>;

/// The codes that stood at each place, by the path before them.
#[derive(Clone, Debug, Default)]
pub struct ItemPlaces(BTreeMap<String, Codes>);

/// `part` as the sign before a code and the code: `cus` and `NffrFeUfNV2Hib`.
fn signed(part: &str) -> (&str, &str) {
    match part.split_once('_') {
        Some((sign, code)) if (1..=6).contains(&sign.len()) && !code.contains('_') => (sign, code),
        _ => ("", part),
    }
}

/// Whether nobody can spell `part`, so that it is no name: `cus_NffrFeUfNV2Hib`, `JC7BSZ` and
/// `xcwpcx9jtbw2ekmh`, but not `getOauth2Token`, `ENABLE2FA`, `mp3tomp4` and `base64encode`.
pub fn is_random(part: &str) -> bool {
    let (sign, code) = signed(part);
    let kind = |c: &char| (c.is_ascii_digit(), c.is_ascii_uppercase());
    let kinds: Vec<(bool, bool)> = code.chars().map(|c| kind(&c)).collect();
    // How often letters, digits and capital letters take turns.
    let turns = kinds.windows(2).filter(|two| two[0] != two[1]).count();
    let digits = kinds.iter().filter(|(digit, _)| *digit).count();
    let capital = kinds.iter().any(|(_, capital)| *capital);
    let small = code.contains(|c: char| c.is_ascii_lowercase());
    // Letters in a row without a vowel.
    let runs = code.split(|c: char| !c.is_ascii_alphabetic() || "AEIOUYaeiouy".contains(c));
    let longest = runs.map(str::len).max().unwrap_or(0);
    let vowels = code.contains(|c: char| "AEIOUYaeiouy".contains(c));
    match (capital, small) {
        (true, true) => (digits > 0 || !sign.is_empty()) && 2 * turns > code.len(),
        (true, false) => digits > 0 && (!vowels || longest > 4 || turns > 3),
        (false, true) => digits > 1 && turns > 3,
        (false, false) => false,
    }
}

fn is_plain(part: &str) -> bool {
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_');
    part.chars().all(plain)
}

/// The look of `part`, when it can be a code at all: letters and numbers mixed, capital letters
/// alone, or a sign with such a thing behind it. A word that people count with is none.
fn look(part: &str) -> Option<Look> {
    if !(SHORT..=LONG).contains(&part.len()) || !is_plain(part) || is_counted(part) {
        return None;
    }
    let (sign, code) = signed(part);
    let has = |is: fn(&char) -> bool| code.chars().any(|c| is(&c));
    let digits = code.chars().filter(char::is_ascii_digit).count();
    let (capital, small) = (has(char::is_ascii_uppercase), has(char::is_ascii_lowercase));
    // `listV2Items` is the name of a call, and `sort-by-date` has words.
    let both = capital && small && sign.is_empty();
    let mixed = digits > usize::from(both) && (capital || small)
        || capital && !small
        || !sign.is_empty() && capital;
    let words = code.contains('-') && !capital;
    (mixed && !words && code.len() >= SHORT)
        .then(|| (sign.to_owned(), part.len(), (capital, small)))
}

/// Whether `part`, which stands behind `before`, is an id by the other `codes` of its look there:
/// one of them is surely one, and `part` is one that nobody can spell as well, has their sign or is
/// made of capital letters and numbers like them.
fn is_beside_one(before: &str, part: &str, codes: &BTreeSet<String>) -> bool {
    let sure = |code: &String| is_random(code) || is_item_code(before, code);
    let has = |is: fn(&char) -> bool| part.chars().any(|c| is(&c));
    let may = is_random(part)
        || !signed(part).0.is_empty()
        || has(char::is_ascii_digit) && !has(char::is_ascii_lowercase);
    may && codes.iter().any(|code| code != part && sure(code))
}

/// Whether `part` is one of the long codes that stand at its place: [`SEVERAL`] others of its
/// length there are surely some, and it has small and capital letters like them. Words are still
/// a name, also with a digit: `getV2UserOrderSettings`.
fn is_among(part: &str, codes: &Codes) -> bool {
    let has = |is: fn(&char) -> bool| part.chars().any(|c| is(&c));
    if part.len() < LONG_CODE
        || !is_plain(part)
        || !has(char::is_ascii_uppercase)
        || !has(char::is_ascii_lowercase)
        || is_mostly_words(part)
    {
        return false;
    }
    let alike = codes.get(&(String::new(), part.len(), (true, true)));
    let others = alike.into_iter().flatten().filter(|code| *code != part);
    others.filter(|code| is_random(code)).count() >= SEVERAL
}

/// Whether `part`, which stands behind `before`, is an id by the `codes` of its place.
fn is_by_others(before: &str, part: &str, codes: &Codes) -> bool {
    let alike = look(part).and_then(|look| codes.get(&look));
    is_among(part, codes) || alike.is_some_and(|alike| is_beside_one(before, part, alike))
}

impl ItemPlaces {
    /// Keep what stands at each place of `path`. True when a code there is known as an id from now
    /// on and was not before.
    pub fn learn(&mut self, path: &str) -> bool {
        let (mut folder, mut before, mut news) = (String::new(), "", false);
        for part in path.split('/').skip(1) {
            if let Some(look) = look(part) {
                let of_place = self.0.entry(folder.clone()).or_default();
                let ids = |of_place: &Codes| {
                    let alike = of_place.get(&look).into_iter().flatten();
                    let others = alike.filter(|code| *code != part);
                    others
                        .filter(|code| is_by_others(before, code, of_place))
                        .count()
                };
                let known = ids(of_place);
                let codes = of_place.entry(look.clone()).or_default();
                let sure = codes.iter().filter(|code| is_random(code)).count();
                // Those that tell what the others are always have a place.
                if codes.len() < KEPT || is_random(part) && sure < SEVERAL {
                    codes.insert(part.to_owned());
                }
                news |= ids(of_place) > known;
            }
            let id = self.is_item(&folder, before, part);
            folder = format!("{folder}/{}", if id { ":id" } else { part });
            before = part;
        }
        news
    }

    /// Whether `part` is an id behind `folder`, whose last part is `before`.
    fn is_item(&self, folder: &str, before: &str, part: &str) -> bool {
        if part.is_empty() {
            return false;
        }
        if part.starts_with([':', '{']) || is_id(part) || is_item_code(before, part) {
            return true;
        }
        let codes = self.0.get(folder);
        codes.is_some_and(|codes| is_by_others(before, part, codes))
    }

    /// For each part of `path`, whether it is an id by what else stood at its place.
    pub fn by_others(&self, path: &str) -> Vec<bool> {
        let (mut folder, mut before, mut out) = (String::new(), "", vec![false]);
        for part in path.split('/').skip(1) {
            let codes = self.0.get(&folder);
            out.push(codes.is_some_and(|codes| is_by_others(before, part, codes)));
            let id = self.is_item(&folder, before, part);
            folder = format!("{folder}/{}", if id { ":id" } else { part });
            before = part;
        }
        out
    }

    /// `path` with `:id` for each code that stands at a place of ids. `None` when that changes
    /// nothing.
    pub fn fold(&self, path: &str) -> Option<String> {
        let (mut folder, mut before, mut folded) = (String::new(), "", String::new());
        for part in path.split('/').skip(1) {
            let slot = part.starts_with([':', '{']);
            let id = self.is_item(&folder, before, part);
            folder = format!("{folder}/{}", if id { ":id" } else { part });
            folded = format!("{folded}/{}", if id && !slot { ":id" } else { part });
            before = part;
        }
        (path.starts_with('/') && folded != path).then_some(folded)
    }

    /// `path` with another code that stood at the place of one of its own, for each of these.
    pub fn variants(&self, path: &str) -> Vec<String> {
        let parts: Vec<&str> = path.split('/').collect();
        let (mut folder, mut before, mut out) = (String::new(), "", Vec::new());
        for (at, part) in parts.iter().enumerate().skip(1) {
            let codes = look(part).and_then(|look| self.0.get(&folder)?.get(&look));
            let codes = codes.filter(|_| self.is_item(&folder, before, part));
            let others = codes.into_iter().flatten().filter(|code| code != part);
            for other in others.filter(|code| self.is_item(&folder, before, code)) {
                let mut path = parts.clone();
                path[at] = other;
                out.push(path.join("/"));
            }
            let id = self.is_item(&folder, before, part);
            folder = format!("{folder}/{}", if id { ":id" } else { part });
            before = part;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_that_look_alike_at_one_place_are_ids() {
        let mut places = ItemPlaces::default();
        let paths = [
            "/v1/things/ab_38R6J6LXFK/slots",
            "/v1/things/ab_UUJMSKL3VT",
            "/book/JC7BSZ",
            "/book/K2PQ9X/seat",
            "/files/xcwpcx9jtbw2ekmh",
            "/files/qpd7rkzm3wvx8ntb",
        ];
        assert_eq!(places.fold(paths[2]), None);
        let news: Vec<bool> = paths.iter().map(|path| places.learn(path)).collect();
        assert_eq!(news, [false, true, false, true, false, true]);
        assert_eq!(places.variants(paths[3]), ["/book/JC7BSZ/seat"]);
        for (path, folded) in [
            (paths[1], "/v1/things/:id"),
            (paths[2], "/book/:id"),
            (paths[3], "/book/:id/seat"),
            (paths[4], "/files/:id"),
            // By its sign and the others there: it has no number.
            ("/v1/things/ab_QQWWEERRTT/slots", "/v1/things/:id/slots"),
            // `V77` in it is no version.
            ("/v1/things/ab_22SZYQ8V77", "/v1/things/:id"),
        ] {
            assert_eq!(places.fold(path).as_deref(), Some(folded), "{path}");
        }
    }

    #[test]
    fn two_names_of_one_length_are_two_calls() {
        let pairs = [
            ["/auth/enable2fa", "/auth/verify2fa"],
            ["/api/login2fa", "/api/reset2fa"],
            ["/api/export2csv", "/api/import2csv"],
            ["/api/base64encode", "/api/base64decode"],
            ["/x/s3upload", "/x/s3delete"],
            ["/x/mp3tomp4", "/x/mp4tomp3"],
            ["/servlet/LOGIN", "/servlet/ADMIN"],
            ["/servlet/ENABLE2FA", "/servlet/VERIFY2FA"],
            ["/api/getOauth2Token", "/api/setOauth2Token"],
            ["/api/eSignIn2", "/api/eSignUp2"],
            ["/api/api_ENABLE2FA", "/api/api_VERIFY2FA"],
            // One of them beside a code is still a name.
            ["/book/SEARCH", "/book/JC7BSZ"],
            ["/users/enable2fa", "/users/abcd12345"],
        ];
        for paths in pairs {
            let mut places = ItemPlaces::default();
            let news = paths.map(|path| places.learn(path));
            assert_eq!(news, [false; 2], "{paths:?}");
            assert_eq!(places.fold(paths[0]), None, "{paths:?}");
            assert_eq!(places.variants(paths[0]), [""; 0], "{paths:?}");
            // The last two have a code, which is one by itself behind a word for many.
            let code = paths[1].starts_with("/users");
            assert_eq!(places.fold(paths[1]).is_some(), code, "{paths:?}");
        }
    }

    #[test]
    fn a_long_code_is_one_by_the_others_of_its_length() {
        // One digit, none, a start like a sign, and few changes between the kinds of letters.
        let weak = [
            "bQzLmTrWkVnPxHsDyGf4Rj",
            "bQzLmTrWkVnPxHsDyGfCRj",
            "Da_mTrWkVnPx7sDyGf4Rj2",
            "QZLMtrwkVNPX77hsdyGFrj",
        ];
        let sure = [
            "x7KqP2mVt9LwRz4NbYc8Hd",
            "J3nTq8XvB5kWm2ZrPd7GsL",
            "aR6yHc1VbN9tQe4KxU3fMw",
        ];
        let folded = |code: &str, others: &[&str]| {
            let mut places = ItemPlaces::default();
            for code in others.iter().chain([&code]) {
                places.learn(&format!("/graphql/{code}/OpenOrders"));
            }
            places.fold(&format!("/graphql/{code}/OpenOrders"))
        };
        for code in weak {
            let expected = Some("/graphql/:id/OpenOrders");
            assert_eq!(folded(code, &sure).as_deref(), expected, "{code}");
            assert_eq!(folded(code, &sure[..2]), None, "{code}");
        }
        // The one that came first is known by the third of the others.
        let mut places = ItemPlaces::default();
        let paths = [weak[3], sure[0], sure[1], sure[2]].map(|code| format!("/graphql/{code}"));
        let news = paths.map(|path| places.learn(&path));
        assert_eq!(news, [false, false, true, true]);
        // Names of their length, and one of another length.
        for name in [
            "getUserProfileSettings",
            "getV2UserOrderSettings",
            "getTop10ProductsByShop",
            "getOauth2UserProfileSettings",
        ] {
            assert_eq!(folded(name, &sure), None, "{name}");
        }
    }

    #[test]
    fn words_at_the_place_of_ids_stay() {
        let mut places = ItemPlaces::default();
        for path in [
            "/v1/things/ab_38R6J6LXFK",
            "/v1/things/ab_UUJMSKL3VT",
            "/v1/things/stats",
            "/v1/things/notes",
            "/v1/things/step1",
            "/v1/things/step2",
            "/v1/things/sort-by-date",
            "/v1/things/sort-by-name",
            "/v1/orders/base64",
        ] {
            places.learn(path);
        }
        for path in [
            "/v1/things/stats",
            "/v1/things/step1",
            "/v1/things/sort-by-date",
            "/v1/orders/base64",
            "/v1/things/{id}/x",
        ] {
            assert_eq!(places.fold(path), None, "{path}");
        }
    }
}
