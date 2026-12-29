//! Compares answers by the places their values stand at.
//!
//! Two answers of a real site are seldom the same text: an id, a time or a token changes
//! by itself. So an answer is read as places (a key path of a JSON answer, an element of
//! an HTML one) with their values, and a check asks which place changed and whether it
//! changed with what the check did.

use std::collections::BTreeMap;

use rever_tools_http::{SendOutcome, turned_away};
use serde_json::Value;

use crate::common::encode_uri_component;

/// What an answer holds at each place, sorted. A list item and an element count by an
/// empty value at their place, so that a place without a value is a place that is not there.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Answer(BTreeMap<String, Vec<String>>);

impl Answer {
    pub fn of(status: u16, body: &str) -> Self {
        let mut answer = Self::default();
        answer.add("status", &status.to_string());
        match serde_json::from_str::<Value>(body) {
            Ok(json) => answer.add_json("", &json),
            Err(_) => answer.add_html(body),
        }
        for values in answer.0.values_mut() {
            values.sort_unstable();
        }
        answer
    }

    /// The values at `place`: none when the answer does not have it.
    pub fn at(&self, place: &str) -> &[String] {
        self.0.get(place).map_or(&[], Vec::as_slice)
    }

    pub fn places(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }

    /// Whether a person sees the same in both: the attributes of a page (a token, an
    /// address) may differ.
    pub fn shows_the_same(&self, other: &Self) -> bool {
        let shown = |answer: &Self| -> Vec<(String, Vec<String>)> {
            let places = answer.0.iter().filter(|(place, _)| !place.ends_with('@'));
            places.map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        shown(self) == shown(other)
    }

    /// The answer without the values that have a digit: a time, an id and a count change by
    /// themselves, and the words of a refusal do not.
    pub fn words(mut self) -> Self {
        for values in self.0.values_mut() {
            values.retain(|value| !value.contains(|c: char| c.is_ascii_digit()));
        }
        self
    }

    fn add(&mut self, place: &str, value: &str) {
        let values = self.0.entry(place.to_owned()).or_default();
        values.push(value.to_owned());
    }

    fn add_words(&mut self, place: &str, text: &str) {
        for word in text.split(|c: char| c.is_whitespace() || "\"{}[]();".contains(c)) {
            let word = word.trim_matches([',', '.', ':', '!', '?', '\'']);
            if !word.is_empty() {
                self.add(place, word);
            }
        }
    }

    fn add_json(&mut self, place: &str, value: &Value) {
        match value {
            Value::Object(fields) => {
                for (key, value) in fields {
                    self.add_json(&format!("{place}.{key}"), value);
                }
            }
            Value::Array(items) => {
                let place = format!("{place}[]");
                for item in items {
                    self.add(&place, "");
                    self.add_json(&place, item);
                }
            }
            Value::String(text) => {
                self.add(place, "");
                self.add_words(place, text);
            }
            other => self.add(place, &other.to_string()),
        }
    }

    fn add_html(&mut self, body: &str) {
        let mut pieces = body.split('<');
        self.add_words("text", pieces.next().unwrap_or_default());
        for piece in pieces {
            let (tag, text) = piece.split_once('>').unwrap_or((piece, ""));
            let (name, attributes) = tag.split_once(char::is_whitespace).unwrap_or((tag, ""));
            let class = attributes
                .split_once("class=\"")
                .and_then(|(_, rest)| rest.split('"').next());
            let place = match class {
                Some(class) => format!("{name}.{class}"),
                None => name.to_owned(),
            };
            // A closing tag is no element, only the place of the text behind it.
            if !place.starts_with('/') {
                self.add(&place, "");
            }
            self.add_words(&format!("{place}@"), attributes);
            self.add_words(&place, text);
        }
    }
}

/// Whether all of `some` are in `all`, as often as they are there. Both are sorted.
fn within(some: &[String], all: &[String]) -> bool {
    let mut rest = all.iter();
    some.iter().all(|value| rest.any(|other| other == value))
}

/// Whether all answers of `side` have a value at `place` that none of `other` has.
fn own_value(side: &[Answer], other: &[Answer], place: &str) -> bool {
    let has = |answer: &Answer, value| answer.at(place).binary_search(value).is_ok();
    side.first().is_some_and(|first| {
        first.at(place).iter().any(|value| {
            side.iter().all(|answer| has(answer, value))
                && !other.iter().any(|answer| has(answer, value))
        })
    })
}

/// Whether the answers of a side have as many values at `place` as each other and not as many
/// as the other side, with a value of its own on one of them: rows next to a clock, and the
/// clock alone. The value alone proves nothing: a page that picks its cards at random often
/// has one that is only in the answers of one side.
fn count_follows(yes: &[Answer], no: &[Answer], place: &str) -> bool {
    let count = |side: &[Answer]| {
        let first = side.first()?.at(place).len();
        let same = side.iter().all(|answer| answer.at(place).len() == first);
        same.then_some(first)
    };
    matches!((count(yes), count(no)), (Some(yes), Some(no)) if yes != no)
        && (own_value(yes, no, place) || own_value(no, yes, place))
}

/// The first place where the answers follow the condition they were asked under. `yes` and
/// `no` hold the answers to the true and to the false one, in the order they came.
///
/// A place follows it when the answers to the same condition agree there and the two sides
/// differ. They agree when nothing went away since the one before: a list that every call
/// adds to only grows. It also follows when every answer of one side has the place and none
/// of the other, when each side has a value of its own there (`12 results in 0.03 s`), or
/// when the number of values does ([`count_follows`]). A value that changes by itself does
/// none of it.
fn place_that_follows(yes: &[Answer], no: &[Answer]) -> Option<String> {
    let agree = |side: &[Answer], place: &str| {
        side.windows(2)
            .all(|pair| within(pair[0].at(place), pair[1].at(place)))
    };
    let (first_yes, last_yes) = (yes.first()?, yes.last()?);
    let (first_no, last_no) = (no.first()?, no.last()?);
    first_yes
        .places()
        .chain(first_no.places())
        .find(|place| {
            let has = |answer: &Answer| !answer.at(place).is_empty();
            let lacks = |answer: &Answer| answer.at(place).is_empty();
            let only_one_side = (yes.iter().all(has) && no.iter().all(lacks))
                || (no.iter().all(has) && yes.iter().all(lacks));
            only_one_side
                || (own_value(yes, no, place) && own_value(no, yes, place))
                || count_follows(yes, no, place)
                || (agree(yes, place)
                    && agree(no, place)
                    && !(within(first_yes.at(place), last_no.at(place))
                        && within(first_no.at(place), last_yes.at(place))))
        })
        .map(str::to_owned)
}

/// The conditions of a check in the order they are asked, a pair at a time.
///
/// One pair says nothing: a new id differs too. The second pair is turned around, so what
/// changes at every call (a counter, a switch) falls on both sides. The third shows a value
/// that only stood for a while (the last few comments) and a coin that fell the right way
/// twice. Nothing that repeats every two, three or four calls goes along with this order.
const ORDER: [bool; 6] = [true, false, false, true, false, true];

/// The order behind an answer to a false condition that came three calls before. With it
/// each side has three, and nothing that repeats goes along with these either.
const ORDER_AFTER_FALSE: [bool; 5] = [false, true, false, true, true];

/// The answers to a true and a false condition. The first pair is always asked, and more
/// only while the answers follow the condition: at most four requests, and one when the
/// first pair differs by something that changes at every call.
pub struct Rounds {
    order: &'static [bool],
    /// How many of the answers were there before the first condition.
    known: usize,
    asked: Vec<(bool, u16, String)>,
    /// What the requests carried. An answer may repeat it, the one of an earlier call too.
    sent: Vec<String>,
    /// The site had no time for one of them, so nothing is proven any more.
    broken: bool,
}

impl Default for Rounds {
    fn default() -> Self {
        Self {
            order: &ORDER,
            known: 0,
            asked: Vec::new(),
            sent: Vec::new(),
            broken: false,
        }
    }
}

impl Rounds {
    /// Rounds that take `out`, the answer to a call with `text`, for one to a false
    /// condition: a text that nothing in the database is called finds nothing either.
    pub fn after_false(text: &str, out: &SendOutcome) -> Self {
        let mut rounds = Self::default();
        rounds.answered(false, &[text], out);
        rounds.order = &ORDER_AFTER_FALSE;
        rounds.known = 1;
        rounds
    }

    /// How many conditions a proof takes.
    pub fn most(&self) -> usize {
        self.order.len()
    }

    /// The pair and the condition to ask next. `None` when the answers are settled.
    pub fn next(&self) -> Option<(usize, bool)> {
        let asked = self.asked.len() - self.known;
        let truth = *self.order.get(asked)?;
        let goes_on = !self.broken && (asked < 2 || self.difference().is_some());
        goes_on.then_some((asked / 2, truth))
    }

    /// Keeps the answer to the condition [`Self::next`] gave, asked with the texts `sent`.
    pub fn answered(&mut self, truth: bool, sent: &[&str], out: &SendOutcome) {
        // A login that ends on another host says in the address what it found. What stands
        // behind the `?` is mostly the way back, with the text of the check in it.
        let body = match out.redirect() {
            Some(to) => format!("{} {}", out.body, to.split(['?', '#']).next().unwrap_or(to)),
            None => out.body.clone(),
        };
        self.broken |= turned_away(out.status, &out.headers);
        self.asked.push((truth, out.status, body));
        self.sent.extend(sent.iter().map(|text| (*text).to_owned()));
    }

    /// Where the answers follow the condition so far.
    pub fn difference(&self) -> Option<String> {
        let side = |truth: bool| -> Vec<Answer> {
            self.asked
                .iter()
                .filter(|(asked, ..)| *asked == truth)
                .map(|(_, status, body)| Answer::of(*status, &without_echoes(body, &self.sent)))
                .collect()
        };
        place_that_follows(&side(true), &side(false))
    }

    /// Where every answer followed the condition once all pairs were asked.
    pub fn verdict(&self) -> Option<String> {
        (!self.broken && self.asked.len() - self.known == self.order.len())
            .then(|| self.difference())
            .flatten()
    }
}

/// Every encoding a reflected payload may come back in.
fn echo_variants(p: &str) -> [String; 10] {
    [
        p.to_owned(),
        p.replace(' ', "+"),
        encode_uri_component(p),
        p.replace('\'', "%27").replace(' ', "+"),
        p.replace('\'', "&#39;"),
        p.replace('\'', "&#039;"),
        p.replace('\'', "&#x27;"),
        p.replace('\'', "\\u0027"),
        p.replace('\'', "\\'"),
        p.replace('\'', "''"),
    ]
}

/// `body` without the texts the probe sent: a page that only repeats them did nothing with
/// them.
fn without_echoes(body: &str, sent: &[String]) -> String {
    let mut stripped = body.to_owned();
    for echo in sent.iter().flat_map(|text| echo_variants(text)) {
        if stripped.contains(&echo) {
            stripped = stripped.replace(&echo, "");
        }
    }
    stripped
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Asks a site that answers `reply(call, condition, payload)` and gives how many
    /// requests it took and where the answers followed the condition.
    fn asked(mut reply: impl FnMut(usize, bool, &str) -> String) -> (usize, Option<String>) {
        let mut rounds = Rounds::default();
        let mut calls = 0;
        while let Some((pair, truth)) = rounds.next() {
            let product = 7 * (pair + 1) + usize::from(!truth);
            let payload = format!("z{pair}z' OR 7*{}={product}", pair + 1);
            let out = SendOutcome {
                status: 200,
                body: reply(calls, truth, &payload),
                ..SendOutcome::default()
            };
            rounds.answered(truth, &[&payload], &out);
            calls += 1;
        }
        (calls, rounds.verdict())
    }

    /// A site that has no time for every false condition says nothing of the condition.
    #[test]
    fn a_refusal_of_a_busy_site_ends_the_rounds_without_a_verdict() {
        for (status, proof) in [(429, false), (503, true)] {
            let mut rounds = Rounds::default();
            while let Some((_, truth)) = rounds.next() {
                let out = SendOutcome {
                    status: if truth { 200 } else { status },
                    body: if truth { "3 results" } else { "no results" }.to_owned(),
                    ..SendOutcome::default()
                };
                rounds.answered(truth, &[], &out);
            }
            assert_eq!(rounds.verdict().is_some(), proof, "{status}");
        }
    }

    #[test]
    fn a_value_that_changes_by_itself_is_no_answer_to_the_condition() {
        // A new id and a time: one more request settles it.
        let created = |call: usize, _: bool, _: &str| {
            format!(
                r#"{{"id":{},"at":"2026-12-24T08:00:0{call}Z","state":"new"}}"#,
                40 + call
            )
        };
        assert_eq!(asked(created), (3, None));
        // A token in a page, and one the page writes with the payload next to it.
        let page = |call: usize, _: bool, payload: &str| {
            format!("<input name=\"t\" value=\"x{call}\"><p>Nothing for {payload}</p>")
        };
        assert_eq!(asked(page), (3, None));
        // A like that is taken back by the next call.
        let switch =
            |call: usize, _: bool, _: &str| format!(r#"{{"liked":{}}}"#, call.is_multiple_of(2));
        assert_eq!(asked(switch), (3, None));
        // Every call adds a comment, and the page shows all, or the last two.
        let list = |from: usize, to: usize| -> String {
            (from..=to)
                .map(|id| format!("<li>comment {id}</li>"))
                .collect()
        };
        assert_eq!(asked(|call, _, _| list(0, call)), (4, None));
        let (calls, found) = asked(|call, _, _| list(call.saturating_sub(1), call));
        assert_eq!((calls, found), (4, None));
        // The same cards in another order.
        let cards = |call: usize, _: bool, _: &str| {
            ["<i>a</i><i>b</i>", "<i>b</i><i>a</i>"][call % 2].to_owned()
        };
        assert_eq!(asked(cards), (2, None));
    }

    #[test]
    fn a_value_that_stood_for_two_calls_is_settled_by_the_third_pair() {
        // Calls 1 and 2 are the false ones of the first two pairs, 0 and 3 the true ones.
        let window =
            |call: usize, _: bool, _: &str| format!(r#"{{"slot":{}}}"#, call.div_ceil(2) % 2);
        assert_eq!(asked(window), (5, None));
    }

    /// A banner on every third call, one of four servers: whatever repeats after two to
    /// four calls, from any call on.
    #[test]
    fn nothing_that_repeats_goes_along_with_an_order() {
        let after_false: Vec<(usize, bool)> = std::iter::once((1, false))
            .chain((4..).zip(ORDER_AFTER_FALSE))
            .collect();
        for calls in [(0..).zip(ORDER).collect(), after_false] {
            for every in 2..=4 {
                for on in 0..1usize << every {
                    let side = |truth: bool| -> Vec<Answer> {
                        let calls = calls.iter().filter(|(_, asked)| *asked == truth);
                        calls
                            .map(|(call, _)| {
                                Answer::of(200, &((on >> (call % every)) & 1).to_string())
                            })
                            .collect()
                    };
                    let found = place_that_follows(&side(true), &side(false));
                    assert_eq!(found, None, "every {every}: {on:b}");
                }
            }
        }
    }

    /// Behind an answer that came before: a switch that flips every one to eight calls, in
    /// any phase, a value that changes once, and an answer that does follow.
    #[test]
    fn rounds_behind_a_known_answer_follow_no_switch() {
        // The known answer is call 1. Calls 2 and 3 asked something else.
        let ask = |reply: &dyn Fn(usize, bool) -> usize| {
            let out = |call: usize, truth: bool| SendOutcome {
                status: 200,
                body: format!(r#"{{"slot":{}}}"#, reply(call, truth)),
                ..SendOutcome::default()
            };
            let mut rounds = Rounds::after_false("zq", &out(1, false));
            let mut call = 4;
            while let Some((_, truth)) = rounds.next() {
                rounds.answered(truth, &["x"], &out(call, truth));
                call += 1;
            }
            (call - 4, rounds.verdict())
        };
        for every in 1..=8 {
            for phase in 0..every {
                let (_, found) = ask(&|call, _| (call + phase) / every % 2);
                assert_eq!(found, None, "every {every}, phase {phase}");
            }
        }
        for from in 1..=9 {
            assert_eq!(ask(&|call, _| usize::from(call >= from)).1, None, "{from}");
        }
        assert_eq!(ask(&|_, _| 0), (2, None));
        let follows = ask(&|_, truth| usize::from(truth));
        assert_eq!(follows, (5, Some(".slot".to_owned())));
    }

    #[test]
    fn an_answer_that_only_repeats_the_payload_takes_no_further_request() {
        let forms = [
            |p: &str| p.to_owned(),
            |p: &str| p.replace('\'', "&#039;"),
            |p: &str| p.replace('\'', "\\u0027"),
        ];
        for form in forms {
            let echo = |_: usize, _: bool, payload: &str| format!("searched {}", form(payload));
            assert_eq!(asked(echo), (2, None));
        }
    }

    #[test]
    fn an_answer_that_follows_the_condition_counts_next_to_values_that_change() {
        // Rows only for the true one, with a token and a time that change.
        let rows = |call: usize, truth: bool, _: &str| {
            let rows = if truth {
                r#"{"name":"mug"},{"name":"tee"}"#
            } else {
                ""
            };
            format!(r#"{{"trace":"t{call}","rows":[{rows}]}}"#)
        };
        assert_eq!(asked(rows), (6, Some(".rows[]".to_owned())));
        // A login: a new session each time, or the refusal.
        let login = |call: usize, truth: bool, _: &str| {
            if truth {
                format!(r#"{{"session":"s{call}"}}"#)
            } else {
                r#"{"error":"wrong password"}"#.to_owned()
            }
        };
        assert_eq!(asked(login).0, 6);
        assert!(asked(login).1.is_some());
        // A page that says how many it found, and in how much time.
        let page = |call: usize, truth: bool, payload: &str| {
            let found = if truth { 12 } else { 0 };
            format!("<h1>{payload}</h1><p class=\"hits\">{found} hits</p><p>0.0{call} s</p>")
        };
        assert_eq!(asked(page), (6, Some("p.hits".to_owned())));
        // The same in one sentence.
        let sentence = |call: usize, truth: bool, _: &str| {
            let found = if truth { 12 } else { 0 };
            format!("<p>{found} hits (0.003{call} seconds)</p>")
        };
        assert_eq!(asked(sentence), (6, Some("p".to_owned())));
        // The list grows with every call and the true condition still shows more of it.
        let growing = |call: usize, truth: bool, _: &str| {
            let all = if truth { 20 } else { 0 };
            (0..=all + call)
                .map(|id| format!("<li>{id}</li>"))
                .collect()
        };
        assert_eq!(asked(growing), (6, Some("li".to_owned())));
    }

    #[test]
    fn rows_that_follow_the_condition_count_next_to_a_clock_of_the_same_kind() {
        // The true condition shows two rows and the clock, the false one the clock alone.
        let page = |call: usize, truth: bool, _: &str| {
            let rows = if truth {
                "<td>mug</td><td>tee</td>"
            } else {
                ""
            };
            format!("{rows}<td>08:00:0{call}</td>")
        };
        assert_eq!(asked(page), (6, Some("td".to_owned())));
    }

    #[test]
    fn cards_that_a_page_picks_at_random_follow_nothing() {
        // The mug is in each answer to the true condition and in none to the false one, as
        // it happens in one of a hundred pages for each of the cards.
        let picks = [
            "mug tee", "cap pen", "pen bag", "mug pen", "bag cap", "mug bag",
        ];
        let page = |call: usize, _: bool, _: &str| {
            let cards = picks[call].split(' ');
            cards.map(|card| format!("<li>{card}</li>")).collect()
        };
        assert_eq!(asked(page).1, None);
    }

    #[test]
    fn a_status_that_follows_the_condition_counts() {
        let mut rounds = Rounds::default();
        while let Some((_, truth)) = rounds.next() {
            let out = SendOutcome {
                status: if truth { 200 } else { 404 },
                ..SendOutcome::default()
            };
            rounds.answered(truth, &["x"], &out);
        }
        assert_eq!(rounds.verdict().as_deref(), Some("status"));
    }
}
