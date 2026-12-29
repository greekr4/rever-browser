//! `race_probe`: race-condition / TOCTOU probe. Fires N identical copies of a
//! captured state-changing request, all but one as close to simultaneously as the
//! engine allows, then decides whether the action took effect more than once
//! although it has a limit (coupon double-spend, gift-card reuse, balance
//! transfer/withdraw, vote inflation, limited-stock purchase).
//!
//! That calls succeed says nothing: a vote that stays one vote answers every call
//! with a 200, and a double use may answer each with the same words. So the check
//! reads what the action changes (a balance, a count, a list) before and after the
//! burst, and what the answers number. The last copy is sent alone afterwards: what
//! one call can still do has no limit that the burst could have got past.
//!
//! The concurrent burst reuses [`rever_tools_http::fuzz::burst_parallel`], the
//! same parallel-send core as `burst_send`, so no HTTP is reimplemented and
//! every request still funnels through the fence-gated `send`.
//!
//! SAFETY: the active burst is genuinely intrusive (it repeats a state-changing
//! action), so it fires ONLY when the target is loopback or a lab host — the
//! same `aggressive` gate `idor_probe` / `raw_http` use. On any other target the
//! probe sends nothing and only records a candidate note.

use std::collections::BTreeSet;
use std::sync::{Arc, LazyLock, PoisonError};
use std::time::Duration;

use regex::Regex;
use rever_core::traffic::{StoredRequest, TrafficStore};
use rever_scope::fence::{is_lab_host, is_loopback_host};
use rever_tools_api::tool::{BoxFuture, Tool, ToolContext, ToolDef};
use rever_tools_api::utils::{ToolResult, err, ok};
use rever_tools_http::fuzz::burst_parallel;
use rever_tools_http::{
    RequestSpec, SendOutcome, build_request_spec, measured, restore_marker, send,
};
use serde_json::{Value, json};
use url::Url;

use crate::answers::Answer;
use crate::args::{text, validate};
use crate::{pretty, schema};

const BURST_TIMEOUT: Duration = Duration::from_secs(15);
/// Default number of copies: enough to win a typical race window, still a probe
/// and not a load test.
const DEFAULT_N: usize = 15;
/// Hard cap on the copies: a probe never floods even a lab target.
const MAX_N: usize = 20;
/// Two at once and one alone afterwards.
const MIN_N: usize = 3;
/// How many addresses are read for the effect of the action, before and after.
const MAX_READS: usize = 3;

/// Path / body tokens that mark a state-changing action meant to happen at most
/// once per request, where a concurrent double-apply is the bug. Deliberately
/// narrow: `race_probe` must not attach to every POST.
const SENSITIVE: &[&str] = &[
    "redeem", "coupon", "voucher", "giftcard", "promo", "claim", "vote", "upvote", "purchase",
    "checkout", "transfer", "withdraw", "payout", "apply", "referral", "invite",
];

/// Last path segments of a call that only looks something up.
const ONLY_ASKS: &[&str] = &[
    "check", "validate", "preview", "quote", "estimate", "search", "status", "list",
];

/// The word at the end of the path of `url`, when a call there only looks something up.
pub(crate) fn only_asks(url: &Url) -> Option<&'static str> {
    let last = url.path().trim_end_matches('/').rsplit('/').next()?;
    let mut words = ONLY_ASKS.iter().copied();
    words.find(|word| last.eq_ignore_ascii_case(word))
}

fn names_action(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    SENSITIVE.iter().any(|token| text.contains(token))
}

/// A value that can be the name of an action: one word, and no address or sentence that
/// only mentions one.
fn is_action_value(value: &str) -> bool {
    let elsewhere = value.starts_with('/') || value.contains("://");
    !elsewhere && !value.contains(char::is_whitespace) && names_action(value)
}

fn json_names_action(value: &Value) -> bool {
    match value {
        Value::Object(fields) => match fields.get("query").and_then(Value::as_str) {
            // A GraphQL operation changes something only as a mutation.
            Some(operation) if operation.contains('{') => {
                operation.contains("mutation") && names_action(operation)
            }
            _ => fields
                .iter()
                .any(|(key, value)| names_action(key) || json_names_action(value)),
        },
        Value::Array(items) => items.iter().any(json_names_action),
        Value::String(value) => is_action_value(value),
        _ => false,
    }
}

fn pairs_name_action(mut pairs: url::form_urlencoded::Parse<'_>) -> bool {
    pairs.any(|(name, value)| names_action(&name) || is_action_value(&value))
}

/// Whether the fields of a request body name the action.
fn body_names_action(body: &str) -> bool {
    static FIELD: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"\bname="([^"]*)""#).expect("valid"));
    match serde_json::from_str::<Value>(body) {
        Ok(json) => json_names_action(&json),
        // A multipart or an XML body: its field names, and its lines of one word.
        Err(_) if body.trim_start().starts_with(['-', '<']) => {
            FIELD
                .captures_iter(body)
                .any(|field| names_action(&field[1]))
                || body.lines().any(|line| is_action_value(line.trim()))
        }
        Err(_) => pairs_name_action(url::form_urlencoded::parse(body.as_bytes())),
    }
}

/// Whether `race_probe` should attach to this endpoint: a state-changing method whose
/// path, parameters or body fields name an idempotency-sensitive action. The host, an
/// address in a parameter (`?next=/checkout`) and a text that mentions one do not.
pub fn is_race_sensitive(method: &str, url: &str, body: Option<&str>) -> bool {
    if !matches!(
        method.to_ascii_uppercase().as_str(),
        "POST" | "PUT" | "PATCH" | "DELETE"
    ) {
        return false;
    }
    let Ok(url) = Url::parse(url) else {
        return false;
    };
    if only_asks(&url).is_some() {
        return false;
    }
    names_action(url.path())
        || pairs_name_action(url.query_pairs())
        || body.is_some_and(body_names_action)
}

/// One response of a copy, reduced to what the decision reads.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RaceResp {
    status: u16,
    body: String,
    /// The address on another host that a redirect names. It was not followed.
    redirect: Option<String>,
}

impl From<&SendOutcome> for RaceResp {
    fn from(out: &SendOutcome) -> Self {
        Self {
            status: out.status,
            body: out.body.clone(),
            redirect: out.redirect().map(str::to_owned),
        }
    }
}

/// One address read before the burst and after the call that was sent alone. Nothing is
/// read between the two: a page may hand out a new token or fill up a balance when it is
/// opened, and then the call alone says nothing about the burst.
struct Read {
    address: String,
    answers: [Answer; 2],
}

/// What the burst says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    /// The action took effect more than once and a call alone no longer does.
    Race,
    /// Calls succeeded and nothing shows what they did.
    Unclear,
    /// No call got past a limit.
    Held,
}

/// The verdict over the whole burst.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RaceVerdict {
    outcome: Outcome,
    successes: usize,
    rejects: usize,
    distinct_success_bodies: usize,
    note: String,
}

fn is_success(status: u16) -> bool {
    (200..300).contains(&status)
}

fn is_reject(status: u16) -> bool {
    (400..500).contains(&status)
}

/// A refusal that is about the call: not about who asks, how often, or a server in trouble.
fn is_refusal(status: u16) -> bool {
    is_reject(status) && !matches!(status, 401 | 408 | 429)
}

/// A whitespace-stripped head of the body — tells two created resources apart
/// without being fooled by formatting (same idea as `idor`'s fingerprint).
fn fingerprint(body: &str) -> String {
    body.chars()
        .filter(|c| !c.is_whitespace())
        .take(200)
        .collect()
}

/// A number of an answer in hundredths, with its currency sign and its commas taken off.
/// `None` for anything else, a time of the clock (`08:41`) and a duration (`12ms`) too.
fn number(word: &str) -> Option<i64> {
    static NUMBER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(-?)[^\w\-:]{0,3}(-?\d{1,12}(?:\.\d+)?)[^\d:A-Za-z]{0,3}$").expect("valid")
    });
    let word = word.replace(',', "");
    let found = NUMBER.captures(&word)?;
    let value: f64 = found[2].parse().ok()?;
    let hundredths = (value * 100.0).round() as i64;
    Some(if found[1].is_empty() {
        hundredths
    } else {
        -hundredths
    })
}

/// Seconds or milliseconds since 1970 move by themselves.
fn is_time(value: i64) -> bool {
    value.abs() >= 1_000_000_000 * 100
}

/// The one number that stands at a place, if there is only one.
fn only_number(values: &[String]) -> Option<i64> {
    let mut numbers = values.iter().filter_map(|value| number(value));
    let first = numbers.next()?;
    numbers.next().is_none().then_some(first)
}

/// The number that one number at a place turned into, when nothing else changed there.
fn turned_into(before: &[String], after: &[String]) -> Option<(i64, i64)> {
    let without = |all: &[String], other: &[String]| -> Vec<String> {
        let mut rest = other.to_vec();
        all.iter()
            .filter(|value| match rest.iter().position(|had| had == *value) {
                Some(at) => {
                    rest.swap_remove(at);
                    false
                }
                None => true,
            })
            .cloned()
            .collect()
    };
    let (gone, new) = (without(before, after), without(after, before));
    match (gone.as_slice(), new.as_slice()) {
        ([gone], [new]) => Some((number(gone)?, number(new)?)),
        _ => None,
    }
}

/// How often the elements at a place are there, in hundredths as every number here.
fn count(values: &[String]) -> i64 {
    values.iter().filter(|value| value.is_empty()).count() as i64 * 100
}

/// What the call that was sent alone did to a number that the burst moved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Alone {
    /// One step further: the action may be repeated.
    WentOn,
    /// Nothing more.
    Still,
    /// Something else, so the number is not about the action.
    Other,
}

/// A number that the burst moved once for each call that succeeded.
#[derive(Debug)]
struct Effect {
    text: String,
    alone: Alone,
    /// It stands where one more step does not fit, and not below zero.
    used_up: bool,
    /// Its step is an amount of the request, so each call is accounted for.
    accounted: bool,
    below_zero: bool,
}

/// A number of a read that is another one afterwards.
struct Moved {
    text: String,
    from: i64,
    to: i64,
    /// It counts the elements at a place.
    counted: bool,
    about_time: bool,
}

/// What the calls moved in a read.
fn moved(read: &Read) -> Vec<Moved> {
    let [before, after] = &read.answers;
    let places: BTreeSet<&str> = before.places().chain(after.places()).collect();
    let mut moved = Vec::new();
    for place in places {
        let (a, b) = (before.at(place), after.at(place));
        let counted = count(a) != count(b);
        let (from, to) = if counted {
            (count(a), count(b))
        } else if let Some(turned) = turned_into(a, b) {
            turned
        } else {
            continue;
        };
        let what = if counted { "the number of " } else { "" };
        moved.push(Moved {
            text: format!(
                "{what}{place} at {} went from {} to {}",
                read.address,
                shown(from),
                shown(to)
            ),
            from,
            to,
            counted,
            about_time: is_time(to) || ABOUT_TIME.is_match(last_name(place)),
        });
    }
    moved
}

fn shown(hundredths: i64) -> String {
    if hundredths % 100 == 0 {
        (hundredths / 100).to_string()
    } else {
        format!("{:.2}", hundredths as f64 / 100.0)
    }
}

/// How many calls did what a read shows, and whether the one sent alone was refused.
struct Calls {
    /// Those that succeeded and were not answered like a refusal.
    taken: i64,
    successes: i64,
    /// The call alone got a status that refuses it.
    refused: bool,
    /// It got a 2xx with the words of a refusal. That is a guess.
    told_off: bool,
}

/// The numbers of the reads that went one step for each call that was taken, or for each
/// that succeeded and the one alone as well.
fn effects_in_reads(reads: &[Read], calls: &Calls, amounts: &[i64]) -> Vec<Effect> {
    let mut effects = Vec::new();
    for moved in reads.iter().flat_map(moved) {
        let way = moved.to - moved.from;
        // Whole numbers go by whole steps.
        let whole = moved.from % 100 == 0 && moved.to % 100 == 0;
        let unit = if whole { 100 } else { 1 };
        // The amount of the request fewer times is not the effect of each call.
        let fewer = |amount: &i64| way % amount == 0 && way.abs() / amount < calls.taken;
        if moved.about_time || way == 0 || amounts.iter().any(fewer) {
            continue;
        }
        let step = |calls: i64| (way % (calls * unit) == 0).then_some(way / calls);
        // A step that is about the call: an amount of the request, or one for each call.
        let linked = |step: i64| step.abs() == 100 || amounts.contains(&step.abs());
        let went_on = step(calls.successes + 1).filter(|_| !calls.refused);
        let nobody_refused = !calls.refused && !calls.told_off;
        let (step, alone) = match (step(calls.taken), went_on) {
            // Either fits. The request says which one it was, then the words of the answers.
            (Some(step), Some(more)) if linked(step) || (calls.told_off && !linked(more)) => {
                (step, Alone::Still)
            }
            (_, Some(step)) => (step, Alone::WentOn),
            // Many numbers move while nobody was refused, and a list that is cut at some
            // length stands still too.
            (Some(step), None) if nobody_refused && (moved.counted || !linked(step)) => continue,
            (Some(step), None) => (step, Alone::Still),
            (None, None) => continue,
        };
        effects.push(Effect {
            text: moved.text,
            alone,
            used_up: step < 0 && (0..-step).contains(&moved.to),
            accounted: amounts.contains(&step.abs()),
            below_zero: moved.to < 0,
        });
    }
    effects
}

/// The last name of a place: `.order.balanceAfter` gives `balanceAfter`.
fn last_name(place: &str) -> &str {
    place.rsplit(['.', ']']).next().unwrap_or(place)
}

/// Names of numbers that say how long or how late something was.
static ABOUT_TIME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)time(?:stamp)?$|took|elapsed|duration|latency|expires|^(?:ms|iat|exp)$")
        .expect("valid")
});

/// Names of what a call made. The id of a request is no such thing.
static MADE_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|_|-)(?:id|uuid|ID|UUID)$|I[dD]$").expect("valid"));
static ASKED_ID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)request|trace|session|correlation|span|log|event").expect("valid")
});

/// What the answers to the calls number: a value that is another one in each of them, or an
/// amount of the request that they count down or up.
fn effects_in_answers(answers: &[Answer], alone: &Answer, amounts: &[i64]) -> Vec<Effect> {
    let [first, _, ..] = answers else {
        return Vec::new();
    };
    let mut effects = Vec::new();
    for place in first.places().filter(|place| *place != "status") {
        let name = last_name(place);
        let numbers: Option<Vec<i64>> = answers
            .iter()
            .map(|answer| only_number(answer.at(place)))
            .collect();
        if let Some(numbers) = numbers.filter(|all| !all.iter().copied().any(is_time))
            && !ABOUT_TIME.is_match(name)
            && let Some((step, own)) = step_of(&numbers, amounts)
        {
            let (low, high) = numbers.iter().fold((i64::MAX, i64::MIN), |(low, high), n| {
                (low.min(*n), high.max(*n))
            });
            let then = only_number(alone.at(place));
            effects.push(Effect {
                text: format!(
                    "{place} of the answers runs from {} to {} in steps of {}",
                    shown(low),
                    shown(high),
                    shown(step)
                ),
                alone: match then {
                    None => Alone::Still,
                    Some(then) if (low..=high).contains(&then) => Alone::Still,
                    Some(then) if then == low - step || then == high + step => Alone::WentOn,
                    Some(_) => Alone::Other,
                },
                used_up: (0..step).contains(&low),
                accounted: own && amounts.contains(&step),
                below_zero: low < 0,
            });
            continue;
        }
        let made: BTreeSet<&str> = answers
            .iter()
            .filter_map(|answer| only_word(answer.at(place)))
            .collect();
        if MADE_ID.is_match(name) && !ASKED_ID.is_match(name) && made.len() == answers.len() {
            effects.push(Effect {
                text: format!("{place} is another one in each of the answers"),
                alone: match only_word(alone.at(place)) {
                    Some(then) if !made.contains(then) => Alone::WentOn,
                    _ => Alone::Still,
                },
                used_up: false,
                accounted: false,
                below_zero: false,
            });
        }
    }
    effects
}

/// The one word that stands at a place, if there is only one.
fn only_word(values: &[String]) -> Option<&str> {
    let mut words = values.iter().filter(|value| !value.is_empty());
    let first = words.next()?;
    words.next().is_none().then_some(first.as_str())
}

/// Names of a number that says how a call ended.
static SAYS_HOW: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:success|ok|status|state|result|ret|rc|valid|applied|accepted|err\w*|\w*code)$",
    )
    .expect("valid")
});

/// The places where a number tells the calls that were taken from the one alone and from
/// those that were answered like it: one value on each side, as `{"code":0}` and
/// `{"code":1003}`. A time, an id and a balance are no such number: they go on, or they
/// differ by an amount of the request. Without a name that says how a call ended, one call
/// that was answered otherwise is not enough.
// shortcut: refusals with two codes of their own are three values and tell nothing. Read
// the code of each when a site has them.
fn refusal_numbers<'a>(burst: &[Answer], alone: &'a Answer, amounts: &[i64]) -> Vec<&'a str> {
    let at = |answer: &Answer, place: &str| {
        only_word(answer.at(place))
            .and_then(number)
            .filter(|value| !is_time(*value))
    };
    let tells = |place: &&str| {
        let name = last_name(place);
        let values: Option<Vec<i64>> = burst.iter().map(|answer| at(answer, place)).collect();
        let (Some(refused), Some(mut taken)) = (at(alone, place), values) else {
            return false;
        };
        taken.retain(|value| *value != refused);
        let Some(first) = taken.first() else {
            return false;
        };
        let apart = (first - refused).abs();
        let counted = |amount: &i64| apart % amount == 0 && apart / amount < burst.len() as i64;
        taken.iter().all(|value| value == first)
            && !ABOUT_TIME.is_match(name)
            && !MADE_ID.is_match(name)
            && (SAYS_HOW.is_match(name) || (taken.len() > 1 && !amounts.iter().any(counted)))
    };
    alone.places().filter(tells).collect()
}

/// The step between the `numbers` of the answers, and whether each answer has its own.
/// Without an amount of the request they have to be one unbroken run.
fn step_of(numbers: &[i64], amounts: &[i64]) -> Option<(i64, bool)> {
    let distinct: Vec<i64> = numbers
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let (low, high) = (*distinct.first()?, *distinct.last()?);
    if distinct.len() < 2 {
        return None;
    }
    let own = distinct.len() == numbers.len();
    let step = distinct[1] - low;
    let even = distinct.windows(2).all(|pair| pair[1] - pair[0] == step);
    if own && even && (numbers.len() > 2 || step == 100) {
        return Some((step, own));
    }
    let most = numbers.len() as i64 - 1;
    amounts
        .iter()
        .copied()
        .find(|amount| {
            high - low <= most * amount && distinct.iter().all(|n| (n - low) % amount == 0)
        })
        .map(|amount| (amount, own))
}

/// The amounts that the request names: its numbers above one that are no id.
fn amounts_of(url: &str, body: Option<&str>) -> Vec<i64> {
    fn collect(name: &str, value: &Value, found: &mut Vec<i64>) {
        match value {
            Value::Object(fields) => {
                for (key, value) in fields {
                    collect(key, value, found);
                }
            }
            Value::Array(items) => {
                for item in items {
                    collect(name, item, found);
                }
            }
            Value::String(text) => found.extend(amount(name, text)),
            other => found.extend(amount(name, &other.to_string())),
        }
    }
    fn amount(name: &str, text: &str) -> Option<i64> {
        number(text).filter(|n| *n > 100 && !is_time(*n) && !MADE_ID.is_match(name))
    }
    let mut found = Vec::new();
    if let Ok(url) = Url::parse(url) {
        found.extend(
            url.query_pairs()
                .filter_map(|(name, value)| amount(&name, &value)),
        );
    }
    let body = body.unwrap_or_default();
    match serde_json::from_str::<Value>(body) {
        Ok(json) => collect("", &json, &mut found),
        Err(_) => found.extend(
            url::form_urlencoded::parse(body.as_bytes())
                .filter_map(|(name, value)| amount(&name, &value)),
        ),
    }
    found
}

/// A refusal because something ran out.
static RAN_OUT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)sold.?out|out.of.stock|insufficient|not enough|no .{0,20}left|품절|매진|부족|소진",
    )
    .expect("valid")
});
/// A refusal that names a limit, of a quantity or of how often.
static LIMIT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)limit|quota|exceed|maximum|초과|한도").expect("valid"));

/// Decide the race from the answers to the `burst`, the answer to the same call `alone`
/// afterwards (`None` when it was not sent) and the `reads`.
///
/// It is a race when something moved once for each call that succeeded, although a call
/// alone does nothing more. Without that the successes are for a person to look at.
fn race_decision(
    burst: &[RaceResp],
    alone: Option<&RaceResp>,
    reads: &[Read],
    amounts: &[i64],
) -> RaceVerdict {
    let successes = burst.iter().filter(|r| is_success(r.status)).count();
    let rejects = burst.iter().filter(|r| is_reject(r.status)).count();
    let distinct_success_bodies = burst
        .iter()
        .filter(|r| is_success(r.status))
        .map(|r| fingerprint(&r.body))
        .collect::<BTreeSet<_>>()
        .len();
    let verdict = |outcome, note: String| RaceVerdict {
        outcome,
        successes,
        rejects,
        distinct_success_bodies,
        note,
    };

    if burst.len() < 2 {
        return verdict(
            Outcome::Held,
            "Fewer than 2 concurrent requests so a race cannot be judged.".to_owned(),
        );
    }
    if successes == 1 {
        return verdict(
            Outcome::Held,
            "Exactly 1 request succeeded with 2xx. The server serialized the concurrent requests correctly so no race was found.".to_owned(),
        );
    }
    let away: Vec<&str> = burst.iter().filter_map(|r| r.redirect.as_deref()).collect();
    if successes == 0 && away.len() > 1 {
        return verdict(
            Outcome::Unclear,
            format!(
                "{} of {} calls sent at the same time were answered with a redirect to another host: {}. It was not followed because that host is not under test, so nothing shows what the calls did. A site that asks for a sign in answers like this too. Look by hand whether the action took effect more than once.",
                away.len(),
                burst.len(),
                away[0]
            ),
        );
    }
    let Some(alone) = alone.filter(|_| successes > 1) else {
        return verdict(
            Outcome::Held,
            "No request succeeded with 2xx. The replay failed (expired session or wrong requestId) or the endpoint did not perform the action: inconclusive.".to_owned(),
        );
    };

    let refused = is_refusal(alone.status);
    let last = Answer::of(alone.status, &alone.body);
    let succeeded = burst.iter().filter(|r| is_success(r.status));
    let succeeded: Vec<Answer> = succeeded.map(|r| Answer::of(r.status, &r.body)).collect();
    // A site may refuse with a 200 too: then the call alone was answered like the refused, or
    // otherwise than calls that all got the same words.
    let split = |numbers: &[&str]| {
        let said = |answer: &Answer, named: bool| {
            let numbers = numbers
                .iter()
                .filter(|place| !named || SAYS_HOW.is_match(last_name(place)));
            let numbers: Vec<Vec<String>> =
                numbers.map(|place| answer.at(place).to_vec()).collect();
            (answer.clone().words(), numbers)
        };
        let refusal = said(&last, true);
        let words: Vec<_> = succeeded.iter().map(|answer| said(answer, true)).collect();
        let others: Vec<_> = words.iter().filter(|words| **words != refusal).collect();
        let told_off = !others.is_empty()
            && (others.len() < successes || others.iter().all(|words| *words == others[0]));
        // Any number that splits the calls says which were taken. Whether the call alone was
        // refused is not told by one without a name for it.
        let refusal = said(&last, false);
        let mut taken = succeeded.clone();
        taken.retain(|answer| said(answer, false) != refusal);
        if taken.is_empty() {
            taken = succeeded.clone();
        }
        (taken, told_off)
    };
    let (mut taken, mut told_off) = split(&refusal_numbers(&succeeded, &last, amounts));
    // The reads know better: when one went a step for each call that succeeded, the number
    // was about something else (`{"result":1}` for a new row and 2 for a changed one).
    let went_for = |calls: usize| {
        let calls = calls as i64;
        reads.iter().flat_map(moved).any(|moved| {
            let way = (moved.to - moved.from).abs();
            let steps = |step: i64| way == step * calls;
            !moved.about_time && (steps(100) || amounts.iter().copied().any(steps))
        })
    };
    if !went_for(taken.len()) && (went_for(successes) || went_for(successes + 1)) {
        (taken, told_off) = split(&[]);
    }

    let calls = Calls {
        taken: taken.len() as i64,
        successes: successes as i64,
        refused,
        told_off,
    };
    let mut effects = effects_in_reads(reads, &calls, amounts);
    effects.extend(effects_in_answers(&taken, &last, amounts));
    effects.retain(|effect| effect.alone != Alone::Other);

    let sent = format!(
        "{successes} of {} calls sent at the same time succeeded and the same call alone afterwards got HTTP {}.",
        burst.len(),
        alone.status
    );
    let texts = |alone: Alone| -> String {
        let texts: Vec<&str> = effects
            .iter()
            .filter(|effect| effect.alone == alone)
            .map(|effect| effect.text.as_str())
            .take(3)
            .collect();
        texts.join("; ")
    };
    if taken.len() == 1 {
        return verdict(
            Outcome::Held,
            format!(
                "{sent} Only one of them was answered otherwise than the call alone, so the limit held."
            ),
        );
    }
    if effects.iter().any(|effect| effect.alone == Alone::WentOn) {
        return verdict(
            Outcome::Unclear,
            format!(
                "{sent} Each call took effect, the one sent alone too: {}. So the action has no limit that the burst could have got past. Find out whether it may be used more than once.",
                texts(Alone::WentOn)
            ),
        );
    }
    let below_zero = effects.iter().any(|effect| effect.below_zero);
    let used_up = effects.iter().filter(|effect| effect.used_up);
    // Refused for another reason (one for each customer), it is not what held.
    let ran_out = RAN_OUT.is_match(&alone.body);
    if !below_zero && ran_out && used_up.clone().any(|effect| effect.accounted) {
        return verdict(
            Outcome::Held,
            format!(
                "{sent} The limit held: {}, and not below zero.",
                texts(Alone::Still)
            ),
        );
    }
    let some_refused = rejects > 0 || taken.len() < successes;
    let quantity = some_refused && (ran_out || LIMIT.is_match(&alone.body));
    if !below_zero && !effects.is_empty() && (quantity || used_up.count() > 0) {
        return verdict(
            Outcome::Unclear,
            format!(
                "{sent} The action took effect {} times, and its limit may be a quantity: {}. Find out whether that many calls fitted into it, or whether it may be used less often.",
                taken.len(),
                texts(Alone::Still)
            ),
        );
    }
    if (refused || is_success(alone.status)) && !effects.is_empty() {
        return verdict(
            Outcome::Race,
            format!(
                "{sent} The action took effect once for each call that was taken: {}. The call alone did nothing more, so the action has a limit and the burst got past it (TOCTOU).",
                texts(Alone::Still)
            ),
        );
    }
    let changed: Vec<String> = reads
        .iter()
        .flat_map(moved)
        .map(|moved| moved.text)
        .take(3)
        .collect();
    let seen = match (reads.is_empty(), changed.is_empty()) {
        (true, _) => {
            "No captured page or call of this site shows what the action changes.".to_owned()
        }
        (false, true) => format!(
            "Nothing changed at {}.",
            reads
                .iter()
                .map(|read| read.address.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
        (false, false) => format!("Seen: {}.", changed.join("; ")),
    };
    verdict(
        Outcome::Unclear,
        format!(
            "{sent} That alone is no race: a call that may be repeated succeeds each time. {seen} Compare the balance, the count or the list that the action changes with the number of calls."
        ),
    )
}

/// The path of a URL without its query, for a note.
fn path_of(url: &str) -> String {
    Url::parse(url).map_or_else(|_| url.to_owned(), |url| url.path().to_owned())
}

/// Whether the captured call only showed a page with a form that a plain GET shows as well:
/// it changed nothing, so there is nothing to do twice.
fn only_shows_a_form(action: &StoredRequest, gets: &[Arc<StoredRequest>]) -> bool {
    let page = |request: &StoredRequest| {
        let body = request.response_body.as_deref()?;
        body.contains("<form").then(|| Answer::of(200, body))
    };
    let Some(shown) = page(action) else {
        return false;
    };
    gets.iter()
        .filter(|get| get.started_at <= action.started_at)
        .filter_map(|get| page(get))
        .any(|before| before.shows_the_same(&shown))
}

/// Whether the words of an address say that a GET of it does something: `/cart/add`,
/// `?do=logout`, `/wallet/transfer`. A list (`/votes`) and the thing that an action is
/// about (`/giftcard/A1`) only show it, and there its effect is seen.
pub(crate) fn does_something(url: &str) -> bool {
    static WORD: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[A-Z]?[a-z]+|[A-Z]+").expect("valid"));
    const VERBS: &[&str] = &[
        "accept",
        "activate",
        "add",
        "approve",
        "buy",
        "cancel",
        "clear",
        "confirm",
        "create",
        "decline",
        "delete",
        "dislike",
        "download",
        "export",
        "follow",
        "generate",
        "join",
        "leave",
        "like",
        "logoff",
        "logout",
        "off",
        "out",
        "pay",
        "promote",
        "read",
        "refresh",
        "reject",
        "remove",
        "reset",
        "run",
        "save",
        "send",
        "set",
        "signout",
        "start",
        "stop",
        "submit",
        "subscribe",
        "toggle",
        "unfollow",
        "unlike",
        "unsubscribe",
        "update",
        "verify",
    ];
    const THINGS: &[&str] = &["coupon", "voucher", "giftcard", "promo", "referral"];
    let acts = |word: &str| {
        let mut actions = SENSITIVE.iter().filter(|token| !THINGS.contains(token));
        VERBS.contains(&word) || (!word.ends_with('s') && actions.any(|token| word.contains(token)))
    };
    let address = Url::parse(url).map_or_else(
        |_| url.to_owned(),
        |url| format!("{} {}", url.path(), url.query().unwrap_or_default()),
    );
    WORD.find_iter(&address)
        .any(|word| acts(&word.as_str().to_ascii_lowercase()))
}

/// The captured GETs of the site of `action` that were answered with a text.
fn pages(store: &TrafficStore, action: &StoredRequest) -> Vec<Arc<StoredRequest>> {
    let Ok(site) = Url::parse(&action.url).map(|url| url.origin()) else {
        return Vec::new();
    };
    store
        .live_snapshot()
        .into_iter()
        .filter(|get| {
            get.method.eq_ignore_ascii_case("GET")
                && !get.user_held
                && get.status.is_some_and(is_success)
                && get.response_body_base64 != Some(true)
                && get
                    .response_body
                    .as_deref()
                    .is_some_and(|body| body.trim_start().starts_with(['{', '[', '<']))
                && Url::parse(&get.url).is_ok_and(|url| url.origin() == site)
        })
        .collect()
}

/// The addresses that most likely show what `action` changes: the nearest one by its path,
/// the first one the site asked for afterwards, the last one that has a balance or a count,
/// and the page that sent it. One that the site asked for more than once itself comes first.
fn to_read(action: &StoredRequest, gets: &[Arc<StoredRequest>]) -> Vec<Arc<StoredRequest>> {
    static AMOUNT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)balance|credit|points|votes|stock|remaining|quantity|total|count|잔액|잔고|포인트|재고|투표|수량|합계")
            .expect("valid")
    });
    let segments = |url: &str| -> Vec<String> {
        path_of(url)
            .split('/')
            .filter(|part| !part.is_empty() && *part != "api" && !is_version(part))
            .map(str::to_owned)
            .collect()
    };
    let own = segments(&action.url);
    let shared = |get: &StoredRequest| {
        let other = segments(&get.url);
        own.iter().zip(&other).take_while(|(a, b)| a == b).count()
    };
    let referer = action.request_headers.iter().flatten();
    let referer = referer
        .filter(|(name, _)| name.eq_ignore_ascii_case("referer"))
        .map(|(_, value)| value.as_str())
        .next();
    let again = |get: &StoredRequest| gets.iter().filter(|other| other.url == get.url).count() > 1;
    let nearest = gets
        .iter()
        .filter(|get| shared(get) > 0)
        .max_by_key(|get| (again(get), shared(get), get.started_at));
    let next = gets
        .iter()
        .filter(|get| get.started_at > action.started_at)
        .min_by_key(|get| (!again(get), get.started_at));
    let amount = gets
        .iter()
        .filter(|get| {
            let body = get.response_body.as_deref();
            body.is_some_and(|body| AMOUNT.is_match(body))
        })
        .max_by_key(|get| (again(get), get.started_at));
    let page = gets.iter().rfind(|get| Some(get.url.as_str()) == referer);
    let mut picked: Vec<Arc<StoredRequest>> = Vec::new();
    for get in [nearest, next, amount, page].into_iter().flatten() {
        if picked.len() < MAX_READS && picked.iter().all(|other| other.url != get.url) {
            picked.push(get.clone());
        }
    }
    picked
}

/// Whether a path segment is the version of an API (`v2`).
fn is_version(segment: &str) -> bool {
    segment
        .strip_prefix('v')
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

/// Reads each address once. One that does not answer with a 2xx reads as empty.
async fn read_all(specs: &[RequestSpec]) -> Vec<Answer> {
    let mut answers = Vec::with_capacity(specs.len());
    for spec in specs {
        let out = send(spec, BURST_TIMEOUT).await;
        answers.push(if out.answered() && is_success(out.status) {
            Answer::of(out.status, &out.body)
        } else {
            Answer::default()
        });
    }
    answers
}

pub struct RaceProbe;

impl Tool for RaceProbe {
    fn def(&self) -> ToolDef {
        ToolDef::new(
            "race_probe",
            "Confirm a race condition / TOCTOU at a single-use state-changing endpoint (coupon, gift card, transfer/withdraw, vote, limited stock). Sends n identical copies of the captured request: all but one in parallel, the last one alone afterwards. Successes alone prove nothing. A race is confirmed only when something moved once for each call that succeeded (a balance, a count or a list in up to 3 captured GETs of the site that are read before and after, or a number in the answers) and the call alone no longer moves it. When the call alone was not refused, the step has to be an amount of the request or one. Otherwise two or more successes are a candidate that says what to look at. INTRUSIVE: it repeats a state-changing action, so it sends ONLY to loopback / lab hosts and elsewhere records a candidate note.",
            schema(
                json!({
                    "requestId": { "type": "string", "description": "A captured state-changing request (POST/PUT/PATCH/DELETE) for a single-use action" },
                    "n": { "type": "integer", "description": "Copies to send in all (default 15, 3 to 20)" }
                }),
                &["requestId"],
            ),
        )
    }

    fn call<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> BoxFuture<'a, ToolResult> {
        Box::pin(async move {
            if let Err(refusal) = validate(&self.def(), &args) {
                return refusal;
            }
            let request_id = text(&args, "requestId").unwrap_or_default().to_owned();
            let n = args["n"]
                .as_u64()
                .map(|n| (n as usize).clamp(MIN_N, MAX_N))
                .unwrap_or(DEFAULT_N);

            let (spec, reads, shows_a_form) = {
                let store = ctx.traffic.lock().unwrap_or_else(PoisonError::into_inner);
                let spec = match build_request_spec(&store, Some(&request_id), None) {
                    Ok(spec) => restore_marker(spec),
                    Err(error) => return err(error),
                };
                let action = store.get(&request_id);
                let gets = action.map(|action| pages(&store, action));
                let mut gets = gets.unwrap_or_default();
                let shows_a_form = action.is_some_and(|action| only_shows_a_form(action, &gets));
                // Read again are only those that do nothing by themselves.
                gets.retain(|get| !does_something(&get.url));
                let reads: Vec<RequestSpec> = action
                    .map(|action| to_read(action, &gets))
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|get| build_request_spec(&store, Some(&get.request_id), None).ok())
                    .map(restore_marker)
                    .collect();
                (spec, reads, shows_a_form)
            };

            // The fence that makes this safe: fire the burst only at a target we
            // own (loopback or a declared lab host). Elsewhere record a candidate
            // and send nothing — the active double-apply test must not touch a
            // production target.
            if !is_loopback_host(&spec.url) && !is_lab_host(&spec.url) {
                return ok(pretty(&json!({
                    "vulnerable": false,
                    "fired": false,
                    "note": "race condition unverified: concurrent burst skipped on a production target",
                    "target": spec.url,
                })));
            }
            if shows_a_form {
                return ok(pretty(&json!({
                    "vulnerable": false,
                    "fired": false,
                    "note": "the captured call only showed its form again, so it changed nothing that could happen twice. Nothing was sent. Capture a call that the site accepts.",
                    "target": spec.url,
                    "findings": [{
                        "title": "The action was not tested for a race: the captured call only showed its form again",
                        "status": "candidate",
                        "severity": "low",
                    }],
                })));
            }

            // The reads and the copies belong to one moment: a pause of the site comes before it.
            let _measured = measured().await;
            let before = read_all(&reads).await;
            let outcomes = burst_parallel(&spec, n - 1, n - 1, BURST_TIMEOUT).await;
            let burst: Vec<RaceResp> = outcomes.iter().map(|(_, out)| out.into()).collect();
            let successes = burst.iter().filter(|r| is_success(r.status)).count();
            // One success or none is settled, so the last copy is not needed.
            let mut alone = None;
            let mut seen = Vec::new();
            if successes > 1 {
                let out = send(&spec, BURST_TIMEOUT).await;
                alone = Some(RaceResp::from(&out));
                let after = read_all(&reads).await;
                seen = reads
                    .iter()
                    .zip(before.into_iter().zip(after))
                    .map(|(spec, (before, after))| Read {
                        address: format!("GET {}", path_of(&spec.url)),
                        answers: [before, after],
                    })
                    // A read that failed once shows everything gone or new.
                    .filter(|read| read.answers.iter().all(|a| *a != Answer::default()))
                    .collect();
            }
            let amounts = amounts_of(&spec.url, spec.body.as_deref());
            let verdict = race_decision(&burst, alone.as_ref(), &seen, &amounts);

            let results: Vec<Value> = outcomes
                .iter()
                .map(|(offset, out)| {
                    json!({
                        "status": out.status,
                        "length": out.body.len(),
                        "durationMs": out.elapsed_ms,
                        "startedOffsetMs": offset,
                        "error": out.error,
                    })
                })
                .collect();
            let mut result = json!({
                "vulnerable": verdict.outcome == Outcome::Race,
                "fired": true,
                "note": verdict.note,
                "fired_count": burst.len() + usize::from(alone.is_some()),
                "successes": verdict.successes,
                "rejects": verdict.rejects,
                "distinctSuccessBodies": verdict.distinct_success_bodies,
                "aloneAfterwards": alone.map(|resp| resp.status),
                "read": seen.iter().map(|read| read.address.as_str()).collect::<Vec<_>>(),
                // `read` names them without it.
                "readsWithQuery": reads.iter().filter(|spec| spec.url.contains('?')).count(),
                "results": results,
            });
            if verdict.outcome == Outcome::Unclear {
                result["findings"] = json!([{
                    "title": "The action may take effect more than once when it is sent at the same time",
                    "status": "candidate",
                    // Without one success the calls may as well have been refused.
                    "severity": if verdict.successes == 0 { "low" } else { "medium" },
                }]);
            }
            ok(pretty(&result))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(status: u16, body: &str) -> RaceResp {
        RaceResp {
            status,
            body: body.to_owned(),
            redirect: None,
        }
    }

    /// `taken` answers with a 200 and then `refused` ones with a 409.
    fn burst(taken: &[String], refused: usize) -> Vec<RaceResp> {
        let taken = taken.iter().map(|body| resp(200, body));
        taken
            .chain((0..refused).map(|_| resp(409, r#"{"error":"already used"}"#)))
            .collect()
    }

    fn same(body: &str, times: usize) -> Vec<String> {
        vec![body.to_owned(); times]
    }

    /// A read of `/wallet` before the burst and after the call that was sent alone.
    fn read(bodies: [&str; 2]) -> Vec<Read> {
        vec![Read {
            address: "GET /wallet".to_owned(),
            answers: bodies.map(|body| Answer::of(200, body)),
        }]
    }

    fn balances(values: [i64; 2]) -> Vec<Read> {
        let bodies = values.map(|value| format!(r#"{{"balance":{value}}}"#));
        read(bodies.each_ref().map(String::as_str))
    }

    fn list(ids: usize) -> String {
        let rows: Vec<Value> = (0..ids).map(|id| json!({ "id": id })).collect();
        Value::from(rows).to_string()
    }

    const TAKEN: &str = r#"{"applied":true}"#;

    #[test]
    fn sensitive_matches_only_state_changing_single_use_actions() {
        for (method, url, body) in [
            ("POST", "http://x/api/coupon/redeem", None),
            ("PUT", "http://x/api/wallet/transfer", None),
            ("POST", "http://x/api/votes", None),
            // Matched via the parameters or the body when the path is generic.
            ("POST", "http://x/api?do=redeem", None),
            (
                "POST",
                "http://x/api/action",
                Some(r#"{"type":"withdraw","amount":5}"#),
            ),
            ("POST", "http://x/api/action", Some("couponCode=SAVE10")),
            (
                "POST",
                "http://x/api/action",
                Some("--b\r\nContent-Disposition: form-data; name=\"voucher\"\r\n\r\nA1\r\n--b--"),
            ),
            (
                "POST",
                "http://x/graphql",
                Some(r#"{"query":"mutation { redeemCode(code: 1) { ok } }"}"#),
            ),
        ] {
            assert!(is_race_sensitive(method, url, body), "{url} {body:?}");
        }
    }

    #[test]
    fn sensitive_rejects_safe_methods_and_calls_that_only_mention_an_action() {
        for (method, url, body) in [
            // A GET is never state-changing, even on a sensitive path.
            ("GET", "http://x/api/coupon/redeem", None),
            ("POST", "http://x/api/login", None),
            ("POST", "http://x/api/profile", Some("name=bob")),
            // The host, where the page goes next, and a text are not what the call does.
            ("POST", "http://vote.example.test/login", None),
            ("POST", "http://x/login?next=%2Fcheckout", None),
            ("POST", "http://x/login", Some("next=/checkout&user=a")),
            (
                "POST",
                "http://x/comments",
                Some(r#"{"text":"I would vote for this"}"#),
            ),
            // It looks something up.
            ("POST", "http://x/api/coupon/check", None),
            (
                "POST",
                "http://x/graphql",
                Some(r#"{"query":"query { votes { total } }"}"#),
            ),
        ] {
            assert!(!is_race_sensitive(method, url, body), "{url} {body:?}");
        }
    }

    #[test]
    fn a_balance_that_moved_for_each_call_and_no_more_afterwards_is_a_race() {
        let refused = resp(409, r#"{"error":"insufficient funds"}"#);
        let taken = burst(&same(TAKEN, 14), 0);
        let verdict = race_decision(&taken, Some(&refused), &balances([30, -110]), &[1000]);
        assert_eq!(verdict.outcome, Outcome::Race, "{}", verdict.note);
        assert!(verdict.note.contains("went from 30 to -110"));
        assert!(verdict.note.contains("TOCTOU"));
        // A credit whose size the request does not name, with a part of the calls refused.
        let used = resp(409, r#"{"error":"already used"}"#);
        let some = burst(&same(TAKEN, 3), 11);
        let verdict = race_decision(&some, Some(&used), &balances([0, 75]), &[]);
        assert_eq!(verdict.outcome, Outcome::Race, "{}", verdict.note);
        assert_eq!((verdict.successes, verdict.rejects), (3, 11));
        // The call alone is answered with a 200 and does nothing more.
        let verdict = race_decision(
            &taken,
            Some(&resp(200, r#"{"applied":false}"#)),
            &balances([5, 19]),
            &[],
        );
        assert_eq!(verdict.outcome, Outcome::Race, "{}", verdict.note);
    }

    #[test]
    fn a_list_that_grew_by_each_call_is_a_race_only_when_the_call_alone_is_refused() {
        let taken = burst(&same(TAKEN, 14), 0);
        let reads = read([&list(2), &list(16)]);
        let verdict = race_decision(&taken, Some(&resp(409, "{}")), &reads, &[]);
        assert_eq!(verdict.outcome, Outcome::Race, "{}", verdict.note);
        // A list that shows sixteen at most stands still as well.
        let verdict = race_decision(&taken, Some(&resp(200, TAKEN)), &reads, &[]);
        assert_eq!(verdict.outcome, Outcome::Unclear, "{}", verdict.note);
    }

    #[test]
    fn answers_that_number_the_effect_are_a_race_when_the_call_alone_is_refused() {
        // The balances of a wallet that every call took ten from; two answers read the same.
        let balances: Vec<String> = [20, 10, 0, -10, -10, -30]
            .iter()
            .map(|left| format!(r#"{{"status":"ok","balance":{left}}}"#))
            .collect();
        let refused = resp(409, r#"{"error":"insufficient funds","balance":-30}"#);
        let verdict = race_decision(&burst(&balances, 8), Some(&refused), &[], &[1000]);
        assert_eq!(verdict.outcome, Outcome::Race, "{}", verdict.note);
        // Each call made a booking of its own.
        let made: Vec<String> = ["7f1c", "9b02", "c4de"]
            .iter()
            .map(|id| json!({ "redemptionId": id }).to_string())
            .collect();
        let verdict = race_decision(&burst(&made, 11), Some(&resp(409, "{}")), &[], &[]);
        assert_eq!(verdict.outcome, Outcome::Race, "{}", verdict.note);
    }

    #[test]
    fn successes_without_a_sign_of_their_effect_are_only_a_candidate() {
        // A vote that stays one vote and a setting that is written again.
        for alone in [resp(200, TAKEN), resp(409, "{}"), resp(429, "{}")] {
            let taken = burst(&same(TAKEN, 14), 0);
            let verdict = race_decision(&taken, Some(&alone), &balances([42, 42]), &[]);
            assert_eq!(verdict.outcome, Outcome::Unclear, "{}", verdict.note);
            assert!(verdict.note.contains("Nothing changed at GET /wallet"));
        }
        // A request id, a time and a duration are another one in each answer.
        let noise: Vec<String> = (0..14)
            .map(|at| {
                let time = 1_798_070_400_000_i64 + at;
                json!({ "requestId": format!("r{at}"), "at": time, "tookMs": at }).to_string()
            })
            .collect();
        let verdict = race_decision(&burst(&noise, 0), Some(&resp(409, "{}")), &[], &[]);
        assert_eq!(verdict.outcome, Outcome::Unclear, "{}", verdict.note);
        // One call of the two took the amount that the request names.
        let reads = balances([100, 90]);
        let two = burst(&same(TAKEN, 2), 12);
        let verdict = race_decision(&two, Some(&resp(409, "{}")), &reads, &[1000]);
        assert_eq!(verdict.outcome, Outcome::Unclear, "{}", verdict.note);
        assert!(verdict.note.contains("went from 100 to 90"));
    }

    #[test]
    fn an_action_that_may_be_repeated_is_only_a_candidate() {
        // Every call books ten, the one alone too.
        let taken = burst(&same(TAKEN, 14), 0);
        let reads = balances([1000, 850]);
        let verdict = race_decision(&taken, Some(&resp(200, TAKEN)), &reads, &[1000]);
        assert_eq!(verdict.outcome, Outcome::Unclear, "{}", verdict.note);
        assert!(verdict.note.contains("the one sent alone too"));
        // Every call makes a new order.
        let orders: Vec<String> = (41..55).map(|id| json!({ "id": id }).to_string()).collect();
        let alone = resp(200, r#"{"id":55}"#);
        let verdict = race_decision(&burst(&orders, 0), Some(&alone), &[], &[]);
        assert_eq!(verdict.outcome, Outcome::Unclear, "{}", verdict.note);
    }

    #[test]
    fn a_balance_that_is_used_up_and_not_below_zero_held() {
        let refused = resp(409, r#"{"error":"insufficient funds","balance":0}"#);
        let some = burst(&same(TAKEN, 3), 11);
        let verdict = race_decision(&some, Some(&refused), &balances([30, 0]), &[1000]);
        assert_eq!(verdict.outcome, Outcome::Held, "{}", verdict.note);
        let left: Vec<String> = [20, 10, 0]
            .iter()
            .map(|left| json!({ "balance": left }).to_string())
            .collect();
        let verdict = race_decision(&burst(&left, 11), Some(&refused), &[], &[1000]);
        assert_eq!(verdict.outcome, Outcome::Held, "{}", verdict.note);
        // The refusal is about another limit, and three calls got past that one.
        let once = resp(409, r#"{"error":"limit of one per customer"}"#);
        let verdict = race_decision(&some, Some(&once), &balances([30, 0]), &[1000]);
        assert_eq!(verdict.outcome, Outcome::Unclear, "{}", verdict.note);
    }

    #[test]
    fn a_limit_that_is_a_quantity_is_only_a_candidate_while_the_calls_may_have_fitted_into_it() {
        let refused = resp(409, r#"{"error":"sold out"}"#);
        let orders: Vec<String> = ["7f1c", "9b02", "c4de"]
            .iter()
            .map(|id| json!({ "id": id }).to_string())
            .collect();
        let verdict = race_decision(&burst(&orders, 11), Some(&refused), &[], &[]);
        assert_eq!(verdict.outcome, Outcome::Unclear, "{}", verdict.note);
        // Five calls bought for a hundred and the balance went down once. The step that
        // this looks like is not one of the request.
        let bought = burst(&same(TAKEN, 5), 9);
        let refused = resp(409, r#"{"error":"insufficient balance"}"#);
        let verdict = race_decision(&bought, Some(&refused), &balances([100, 0]), &[]);
        assert_eq!(verdict.outcome, Outcome::Unclear, "{}", verdict.note);
        // Below zero nothing fitted.
        let verdict = race_decision(&bought, Some(&refused), &balances([30, -20]), &[]);
        assert_eq!(verdict.outcome, Outcome::Race, "{}", verdict.note);
    }

    #[test]
    fn a_site_that_refuses_with_a_200_is_judged_by_the_answer_to_the_call_alone() {
        let refused = r#"{"success":false,"reason":"already used"}"#;
        let answers = |taken: usize| {
            let mut answers = same(TAKEN, taken);
            answers.extend(same(refused, 14 - taken));
            burst(&answers, 0)
        };
        let alone = resp(200, refused);
        let reads = balances([100, 150]);
        let verdict = race_decision(&answers(5), Some(&alone), &reads, &[]);
        assert_eq!(verdict.outcome, Outcome::Race, "{}", verdict.note);
        let reads = balances([100, 110]);
        let verdict = race_decision(&answers(1), Some(&alone), &reads, &[]);
        assert_eq!(verdict.outcome, Outcome::Held, "{}", verdict.note);
        // Fourteen steps of five hundred are one coupon worth seven thousand.
        let reads = balances([0, 7000]);
        let verdict = race_decision(&answers(1), Some(&alone), &reads, &[]);
        assert_eq!(verdict.outcome, Outcome::Held, "{}", verdict.note);
        // Every call was taken and the one alone was answered otherwise, whatever the step is.
        let reads = balances([0, 210]);
        let verdict = race_decision(&answers(14), Some(&alone), &reads, &[]);
        assert_eq!(verdict.outcome, Outcome::Race, "{}", verdict.note);
        // A wallet that says what is left, to a call that it refuses too.
        let left: Vec<String> = [25, 15, 5, 5, 5, 5]
            .iter()
            .map(|left| json!({ "balance": left }).to_string())
            .collect();
        let alone = resp(200, r#"{"balance":5}"#);
        let verdict = race_decision(&burst(&left, 0), Some(&alone), &[], &[1000]);
        assert_ne!(verdict.outcome, Outcome::Race, "{}", verdict.note);
    }

    #[test]
    fn a_time_in_the_answers_is_no_refusal() {
        // The burst crosses a second, and the call alone comes in the second one.
        let at =
            |second: usize| format!(r#"{{"applied":true,"at":"2026-12-24T08:00:0{second}Z"}}"#);
        let answers = |early: usize| {
            let mut answers = same(&at(1), early);
            answers.extend(same(&at(2), 14 - early));
            burst(&answers, 0)
        };
        // Each of the fifteen calls books ten, so ten of them would have booked fifteen.
        let reads = balances([1000, 850]);
        let verdict = race_decision(&answers(10), Some(&resp(200, &at(2))), &reads, &[]);
        assert_eq!(verdict.outcome, Outcome::Unclear, "{}", verdict.note);
        // Every call counted and the one alone was refused, whatever second the first one had.
        let refused = resp(409, r#"{"error":"already used"}"#);
        for early in [1, 13] {
            let reads = balances([0, 14]);
            let verdict = race_decision(&answers(early), Some(&refused), &reads, &[]);
            assert_eq!(verdict.outcome, Outcome::Race, "{}", verdict.note);
            let verdict = race_decision(&answers(early), Some(&resp(200, &at(2))), &reads, &[]);
            assert_eq!(verdict.outcome, Outcome::Race, "{}", verdict.note);
        }
    }

    #[test]
    fn a_refusal_that_is_only_a_number_is_a_refusal() {
        let split = |taken: usize, yes: &str, no: &str| {
            let mut answers = same(yes, taken);
            answers.extend(same(no, 14 - taken));
            burst(&answers, 0)
        };
        for (yes, no) in [
            (r#"{"code":0}"#, r#"{"code":1003}"#),
            (r#"{"code":"0"}"#, r#"{"code":"1003"}"#),
            (r#"{"success":1}"#, r#"{"success":0}"#),
            (r#"{"success":1,"left":3}"#, r#"{"success":0,"left":3}"#),
        ] {
            let alone = resp(200, no);
            let decide = |taken: usize, balances: &[Read]| {
                race_decision(&split(taken, yes, no), Some(&alone), balances, &[])
            };
            let verdict = decide(5, &balances([100, 150]));
            assert_eq!(verdict.outcome, Outcome::Race, "{yes}: {}", verdict.note);
            let verdict = decide(14, &balances([0, 210]));
            assert_eq!(verdict.outcome, Outcome::Race, "{yes}: {}", verdict.note);
            let verdict = decide(1, &balances([100, 110]));
            assert_eq!(verdict.outcome, Outcome::Held, "{yes}: {}", verdict.note);
        }
        // A name that says nothing: the amount of the request has to bear it out.
        let (yes, no) = (r#"{"r":7}"#, r#"{"r":3}"#);
        for (amounts, outcome) in [(&[1000][..], Outcome::Race), (&[], Outcome::Unclear)] {
            let taken = split(5, yes, no);
            let reads = balances([100, 150]);
            let verdict = race_decision(&taken, Some(&resp(200, no)), &reads, amounts);
            assert_eq!(verdict.outcome, outcome, "{}", verdict.note);
        }
    }

    /// The reads show that every call counted, so the number that splits them is about
    /// something else: a new row and a changed one, or a level.
    #[test]
    fn a_number_does_not_undo_what_the_reads_show() {
        let decide = |first: (u16, &str), times: usize, then: (u16, &str), reads: &[Read]| {
            let answers: Vec<RaceResp> = (0..14)
                .map(|call| if call < times { first } else { then })
                .map(|(status, body)| resp(status, body))
                .collect();
            let alone = resp(then.0, then.1);
            race_decision(&answers, Some(&alone), reads, &[]).outcome
        };
        let ok = r#"{"ok":true}"#;
        let (new, changed) = (r#"{"result":1}"#, r#"{"result":2}"#);
        for (first, then) in [((200, new), (200, changed)), ((201, ok), (200, ok))] {
            let of = |reads: &[Read]| decide(first, 1, then, reads);
            assert_eq!(of(&balances([5, 20])), Outcome::Unclear, "{first:?}");
            assert_eq!(of(&balances([5, 19])), Outcome::Race, "{first:?}");
            assert_eq!(of(&read([&list(5), &list(19)])), Outcome::Unclear);
            // One row for one call: the others changed nothing.
            assert_eq!(of(&balances([5, 6])), Outcome::Held, "{first:?}");
            assert_eq!(of(&[]), Outcome::Held, "{first:?}");
        }
        let level = |level: usize| format!(r#"{{"applied":true,"level":{level}}}"#);
        let levels = decide((200, &level(1)), 10, (200, &level(2)), &balances([5, 19]));
        assert_eq!(levels, Outcome::Race);
    }

    #[test]
    fn a_number_that_splits_the_answers_by_chance_is_no_refusal() {
        // One of two servers answered. Each of the fifteen calls books ten.
        let from = |server: usize| format!(r#"{{"applied":true,"server":{server}}}"#);
        let mut answers = same(&from(1), 10);
        answers.extend(same(&from(2), 4));
        let answers = burst(&answers, 0);
        let alone = resp(200, &from(2));
        let verdict = race_decision(&answers, Some(&alone), &balances([1000, 850]), &[]);
        assert_eq!(verdict.outcome, Outcome::Unclear, "{}", verdict.note);
        // What is left of a wallet, and the last call that was taken read it twice.
        let left: Vec<String> = [15, 5, 5, 5]
            .iter()
            .map(|left| json!({ "balance": left }).to_string())
            .collect();
        let alone = resp(200, r#"{"balance":5}"#);
        let verdict = race_decision(&burst(&left, 0), Some(&alone), &[], &[1000]);
        assert_eq!(verdict.outcome, Outcome::Unclear, "{}", verdict.note);
        // An order of its own for the call alone.
        let alone = resp(200, r#"{"orderId":42}"#);
        let orders = burst(&same(r#"{"orderId":41}"#, 14), 0);
        let verdict = race_decision(&orders, Some(&alone), &balances([0, 210]), &[]);
        assert_eq!(verdict.outcome, Outcome::Unclear, "{}", verdict.note);
    }

    #[test]
    fn a_number_that_moved_for_another_reason_is_no_race_while_nobody_was_refused() {
        let taken = burst(&same(TAKEN, 14), 0);
        let alone = resp(200, TAKEN);
        let rate = |hundredths: u32| format!(r#"{{"rate":1.{hundredths}}}"#);
        for reads in [
            balances([100, 128]),
            read([&rate(10), &rate(24)]),
            // Fourteen steps of fifteen or fifteen of fourteen.
            balances([0, 210]),
        ] {
            let verdict = race_decision(&taken, Some(&alone), &reads, &[]);
            assert_eq!(verdict.outcome, Outcome::Unclear, "{}", verdict.note);
        }
        // One for each call, or the amount that the request names, is about the call.
        let verdict = race_decision(&taken, Some(&alone), &balances([5, 19]), &[]);
        assert_eq!(verdict.outcome, Outcome::Race, "{}", verdict.note);
        let verdict = race_decision(&taken, Some(&alone), &balances([0, 280]), &[2000]);
        assert_eq!(verdict.outcome, Outcome::Race, "{}", verdict.note);
    }

    #[test]
    fn an_address_that_does_something_is_not_read() {
        for url in [
            "http://x/cart/add?id=5",
            "http://x/addToCart",
            "http://x/?do=logout",
            "http://x/sign-out",
            "http://x/posts/1/LIKE",
            "http://x/wallet/transfer?to=ann",
            "http://x/withdraw",
            "http://x/api?do=purchase",
            "http://x/checkout",
            "http://x/payout",
            "http://x/token/refresh",
            "http://x/users/3/promote",
            "http://x/notices/read",
            "http://x/applycoupon",
        ] {
            assert!(does_something(url), "{url}");
        }
        for url in [
            "http://x/api/wallet",
            "http://x/address?settings=1",
            "http://x/likes",
            // Where an action shows: the list of them, and the thing it is about.
            "http://x/api/votes?sort=claims",
            "http://x/transfers",
            "http://x/giftcard/A1",
            "http://add.example.test/votes",
        ] {
            assert!(!does_something(url), "{url}");
        }
    }

    #[test]
    fn no_race_when_exactly_one_succeeds_and_rest_rejected() {
        let verdict = race_decision(&burst(&same(TAKEN, 1), 13), None, &[], &[]);
        assert_eq!(verdict.outcome, Outcome::Held);
        assert_eq!((verdict.successes, verdict.rejects), (1, 13));
    }

    #[test]
    fn inconclusive_when_nothing_succeeds_or_too_little_was_sent() {
        let verdict = race_decision(&vec![resp(401, "unauthorized"); 14], None, &[], &[]);
        assert_eq!((verdict.outcome, verdict.successes), (Outcome::Held, 0));
        assert!(verdict.note.contains("inconclusive"));
        let verdict = race_decision(&[resp(200, "x")], None, &[], &[]);
        assert_eq!(verdict.outcome, Outcome::Held);
        assert!(verdict.note.contains("Fewer than 2"));
    }

    #[test]
    fn distinct_success_bodies_counts_unique_created_resources() {
        let responses = vec![
            resp(201, "{\"id\":\"aaa\"}"),
            resp(201, "{ \"id\": \"aaa\" }"),
            resp(201, "{\"id\":\"bbb\"}"),
        ];
        let verdict = race_decision(&responses, Some(&resp(409, "")), &[], &[]);
        // Whitespace is ignored, so the first two fingerprint the same.
        assert_eq!(verdict.distinct_success_bodies, 2);
    }

    #[test]
    fn a_number_is_read_with_its_currency_and_without_the_time_of_the_clock() {
        for (word, hundredths) in [
            ("30", Some(3_000)),
            ("-110", Some(-11_000)),
            ("$12.50", Some(1_250)),
            ("-$5", Some(-500)),
            ("₩10,000", Some(1_000_000)),
            ("1,250원", Some(125_000)),
            ("#41", Some(4_100)),
            ("08:41", None),
            ("2026-12-24", None),
            ("12ms", None),
            ("t5", None),
            ("7f1c", None),
        ] {
            assert_eq!(number(word), hundredths, "{word}");
        }
        assert_eq!(shown(-11_000), "-110");
        assert_eq!(shown(1_250), "12.50");
    }

    /// The copies are one moment: a limit that they run into is no word about the pace of the scan.
    #[test]
    fn a_burst_waits_for_the_end_of_a_pause_and_begins_none() {
        use std::io::{Read as _, Write as _};
        use std::sync::{Arc, Mutex};
        use std::time::Instant;

        use rever_scope::site_pause::{Answer as Said, SitePause, now_ms};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let site = format!(
            "http://127.0.0.1:{}/",
            listener.local_addr().unwrap().port()
        );
        let came = Arc::new(Mutex::new(Vec::new()));
        let heard = came.clone();
        std::thread::spawn(move || {
            for mut socket in listener.incoming().flatten() {
                heard.lock().unwrap().push(Instant::now());
                let _ = socket.read(&mut [0u8; 2048]);
                let _ = socket.write_all(
                    b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        let pause = Arc::new(SitePause::new(&site));
        pause.answered(Said {
            url: &site,
            sent_ms: now_ms(),
            status: 429,
            retry_after: Some("1"),
            is_page: false,
        });
        let (own, began) = (pause.clone(), Instant::now());
        // The pause holds for as long as the thread lives.
        let ran = std::thread::spawn(move || {
            rever_tools_http::pause_on(own);
            let ctx = ToolContext::for_tests();
            let request = rever_core::traffic::RequestPatch {
                request_id: "r".to_owned(),
                url: Some(format!("{site}coupon")),
                method: Some("POST".to_owned()),
                ..Default::default()
            };
            ctx.traffic.lock().unwrap().upsert(request, 1);
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let args = json!({ "requestId": "r", "n": 5 });
            runtime.block_on(RaceProbe.call(&ctx, args)).is_error
        });
        assert!(!ran.join().unwrap());
        let came = came.lock().unwrap();
        assert_eq!(
            came.len(),
            4,
            "the last copy is not needed without a success"
        );
        assert!(
            (came[0] - began).as_millis() >= 900,
            "the burst did not wait"
        );
        assert_eq!(pause.pauses().count, 1);
    }
}
