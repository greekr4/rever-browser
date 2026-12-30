//! `rever api check`: whether the reads of an exported API still answer as they did.
//!
//! The export holds the last status of a call and the names at the top of its answer, and
//! no value. So that is all this compares. It sends nothing that the export would mark as
//! a write, whatever the file says, and in doubt it does not send either ([`Rule`]).

use std::fmt;

use rever_cli_spec::cli_spec::{CliCommand, CliEffect, Record, counted, effect_of};
use rever_core::call_kind::CallKind;
use serde::Serialize;
use serde_json::{Value, json};
use url::Url;

use crate::bundle::{ApiBundle, ApiEndpoint};
use crate::call::{Answer, CallError, Request, Runner, reads_as};
use crate::openapi::slots;
use crate::pick::one_line;

/// What came of the check of one command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Found {
    Same,
    /// There was nothing but the status to compare.
    SameStatus,
    NamesMissing,
    StatusChanged,
    SignedOut,
    RateLimited,
    NoAnswer,
    /// It answered otherwise, and an input that it knows was not given.
    CannotTell,
    /// Nothing was sent.
    NotChecked,
}

impl fmt::Display for Found {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Self::Same => "same",
            Self::SameStatus => "same status",
            Self::NamesMissing => "names missing",
            Self::StatusChanged => "status changed",
            Self::SignedOut => "signed out",
            Self::RateLimited => "rate limited",
            Self::NoAnswer => "no answer",
            Self::CannotTell => "cannot tell",
            Self::NotChecked => "not checked",
        })
    }
}

/// One command of the export and what came of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Checked {
    pub command: String,
    pub result: Found,
    /// Whether it counts as a change of the API.
    pub changed: bool,
    /// The status it answered with.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// The last status the export knows.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub was: Option<u16>,
    /// The names of the export that are not in this answer.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing: Vec<String>,
    pub why: String,
}

/// The line `rever api check` prints for it.
impl fmt::Display for Checked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:<14}  {}  {}", self.result, self.command, self.why)
    }
}

/// What came of a whole check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub site: String,
    pub commands: Vec<Checked>,
    /// What to do next, a line each.
    pub notes: Vec<String>,
}

impl Report {
    /// 1 when something changed, 2 when nothing did as far as this can tell but a command
    /// gave no verdict or none was asked, and 0 when every one that was asked is as before.
    pub fn code(&self) -> i32 {
        let (asked, changed, open) = self.counts();
        if changed > 0 {
            1
        } else if asked == 0 || open > 0 {
            2
        } else {
            0
        }
    }

    /// How many commands were asked, how many of them changed and how many gave no verdict.
    fn counts(&self) -> (usize, usize, usize) {
        let count = |test: &dyn Fn(&Checked) -> bool| {
            self.commands.iter().filter(|checked| test(checked)).count()
        };
        (
            count(&|checked| checked.result != Found::NotChecked),
            count(&|checked| checked.changed),
            count(&|checked| {
                use Found::{CannotTell, NoAnswer, RateLimited, SignedOut};
                matches!(
                    checked.result,
                    SignedOut | RateLimited | NoAnswer | CannotTell
                )
            }),
        )
    }

    /// The lines after the ones of the commands.
    pub fn summary(&self) -> String {
        let (asked, changed, open) = self.counts();
        let notes: String = self.notes.iter().map(|note| format!("{note}\n")).collect();
        format!(
            "\n{notes}Asked {asked} of {} command(s): {changed} changed, {open} without a verdict, {} as before.\n",
            self.commands.len(),
            asked - changed - open
        )
    }

    /// The whole report for a program.
    pub fn json(&self) -> String {
        let mut report = json!(self);
        report["changed"] = json!(self.commands.iter().any(|checked| checked.changed));
        format!("{report:#}\n")
    }
}

/// Whether a call of `command` with the values `given` only reads, as far as its method and
/// its words tell. A file can call a DELETE a read. `strict`: see [`effect_of`].
fn reads(command: &CliCommand, given: &Record<String>, strict: bool) -> bool {
    is_called_a_read(command) && effect_of(command, given, strict) == CliEffect::Read
}

/// Whether the file calls `command` a read and its method can be one.
fn is_called_a_read(command: &CliCommand) -> bool {
    let method = command.method.to_ascii_uppercase();
    command.effect == CliEffect::Read && matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS")
}

/// Names in a header, a query or an input that make many servers take a GET for the method
/// in the value. A `_` counts as a `-`.
const METHOD_NAMES: &[&str] = &[
    "-method",
    "x-http-method",
    "x-http-method-override",
    "x-method-override",
];

/// What a check sends of one command. It sends many of them on its own and with the sign-in
/// of the user, so in doubt it does not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Rule {
    command: CliCommand,
    /// The user did not name this command.
    strict: bool,
}

impl Rule {
    pub(crate) fn new(command: &CliCommand, named: Option<&str>) -> Self {
        Self {
            command: command.clone(),
            strict: named != Some(command.name.as_str()),
        }
    }

    /// Why `request`, the finished one of a call with `flags`, is not sent, if it may write.
    pub(crate) fn refuses(&self, request: &Request, flags: &Record<String>) -> Option<String> {
        let headers = request.headers.iter().map(|(name, _)| name);
        names_a_method(headers.chain(flags.keys()))
            .or_else(|| self.refuses_at(&request.url, self.strict))
    }

    /// Whether a redirect to `address` is followed. Always strict: the user can name a command
    /// and not the place it leads to.
    pub(crate) fn follows(&self, address: &str) -> bool {
        self.refuses_at(address, true).is_none()
    }

    /// The path of the file and the inputs can hide a word that only shows in the finished
    /// `address`: its parser drops a line break in it and goes back at a `..`.
    fn refuses_at(&self, address: &str, strict: bool) -> Option<String> {
        let Ok(url) = Url::parse(address) else {
            return Some("its address cannot be read".to_owned());
        };
        let query: Vec<String> = url
            .query_pairs()
            .map(|(name, value)| format!("{name}={}", counted(&value, strict)))
            .collect();
        let sent = CliCommand {
            path: format!("{}?{}", url.path(), query.join("&")),
            ..self.command.clone()
        };
        names_a_method(url.query_pairs().map(|(name, _)| name))
            .or_else(|| may_write(&sent, &Record::new(), strict))
    }
}

fn names_a_method(mut names: impl Iterator<Item = impl AsRef<str>>) -> Option<String> {
    let name = names.find(|name| {
        let name = name.as_ref().to_ascii_lowercase().replace('_', "-");
        METHOD_NAMES.contains(&name.as_str())
    })?;
    let name = one_line(name.as_ref());
    Some(format!("it may write: {name} names another method"))
}

/// Why a call of `command` with the values `given` is not sent, if it may write.
fn may_write(command: &CliCommand, given: &Record<String>, strict: bool) -> Option<String> {
    if reads(command, given, strict) {
        return None;
    }
    let word = match is_called_a_read(command) {
        true => ": its address or an input has a word of a write, such as delete",
        false => "",
    };
    let way = match strict && reads(command, given, false) {
        true => ". --only asks it",
        false => "",
    };
    Some(one_line(&format!(
        "it may write ({}){word}{way}",
        command.method
    )))
}

/// Takes everything out of `bundle` that lets a runner send a write next to a read.
pub(crate) fn only_reads(bundle: &mut ApiBundle) {
    bundle.writes = false;
    // The runner makes the call that hands out a CSRF token on its own.
    bundle.csrf = bundle.csrf.take().filter(|csrf| {
        let endpoint = bundle.endpoints.iter().find(|it| it.command.name == *csrf);
        endpoint.is_some_and(|endpoint| reads(&endpoint.command, &Record::new(), true))
    });
}

/// The inputs in `text`, a JSON object that maps a command of `bundle` to its flags and
/// their values. `Err` names what does not fit, and never a value.
pub fn values(text: &str, bundle: &ApiBundle) -> Result<Record<Record<String>>, String> {
    let file: Record<Record<Value>> = serde_json::from_str(text).map_err(|error| {
        // The text of the error can quote a value.
        format!(
            "line {} does not fit. It maps a command to its flags, as {}",
            error.line().max(1),
            example("get-items-id0", &["id0".to_owned()])
        )
    })?;
    file.into_iter()
        .map(|(name, flags)| {
            let endpoint = bundle
                .endpoint(&name)
                .ok_or_else(|| format!("{name:?} is no command of the export"))?;
            let known = rever_cli_spec::cli_spec::command_flag_names(&endpoint.command);
            let flags = flags.into_iter().map(|(flag, value)| {
                if !known.contains(&flag.as_str()) {
                    return Err(format!("{flag:?} is no flag of {name}"));
                }
                let text = match value {
                    Value::String(text) => text,
                    Value::Number(number) => number.to_string(),
                    Value::Bool(it) => it.to_string(),
                    _ => {
                        return Err(format!(
                            "{flag:?} of {name} is no text, no number and no bool"
                        ));
                    }
                };
                Ok((flag, text))
            });
            Ok((name.clone(), flags.collect::<Result<_, String>>()?))
        })
        .collect()
}

/// A values file for the `flags` of `command`.
fn example(command: &str, flags: &[String]) -> String {
    let flags: serde_json::Map<String, Value> = flags
        .iter()
        .map(|flag| (flag.clone(), json!("...")))
        .collect();
    json!({ command: flags }).to_string()
}

/// Asks each read of the export, or only the command `only`, one after the other with its
/// inputs of `values`, and hands each result to `each` as it comes. After a 429 nothing
/// more is sent: every command goes to the one host of the export.
///
/// # Errors
///
/// The export has no command `only`.
pub async fn check(
    runner: Runner,
    values: &Record<Record<String>>,
    only: Option<&str>,
    mut each: impl FnMut(&Checked),
) -> Result<Report, CallError> {
    let runner = runner.only_reads(only);
    let strict = only.is_none();
    let unset = runner.unset();
    let site = runner.bundle().base_url.clone();
    let endpoints: Vec<&ApiEndpoint> = match only {
        Some(name) => vec![runner.command(name)?],
        None => runner.bundle().endpoints.iter().collect(),
    };
    let none = Record::new();
    let mut commands: Vec<Checked> = Vec::new();
    let mut lacking = None;
    for endpoint in endpoints {
        let name = &endpoint.command.name;
        let given = values.get(name).unwrap_or(&none);
        let limited = commands.iter().any(|it| it.result == Found::RateLimited);
        let open = not_given(&endpoint.command, given);
        let checked = match why_not(endpoint, given, &open, strict) {
            Some(why) => not_checked(endpoint, why),
            None if limited => {
                not_checked(endpoint, "the site limits how often it is asked".to_owned())
            }
            None => match runner.call(endpoint, given).await {
                Ok(answer) => judge(&site, endpoint, &answer, &open.optional, &unset),
                Err(error) if error.was_sent() || matches!(error, CallError::NotSent(..)) => {
                    Checked {
                        result: Found::NoAnswer,
                        ..not_checked(endpoint, without_address(&error.to_string()))
                    }
                }
                // The address holds the inputs.
                Err(CallError::OutsideOrigin(_)) => {
                    not_checked(endpoint, "it goes to another site".to_owned())
                }
                Err(error) => not_checked(endpoint, error.to_string()),
            },
        };
        if lacking.is_none() && reads(&endpoint.command, given, strict) {
            let flags = match checked.result {
                Found::NotChecked => open.required,
                Found::CannotTell => open.optional,
                _ => Vec::new(),
            };
            lacking = (!flags.is_empty()).then(|| example(name, &flags));
        }
        each(&checked);
        commands.push(checked);
    }
    let mut notes = Vec::new();
    if commands.iter().any(|it| it.result == Found::SignedOut) {
        notes.push(runner.sign_in_hint());
    } else if !unset.is_empty() {
        notes.push(format!(
            "The commands were asked without {}, which the export names for the sign-in. Set what is missing to check what a signed-in user gets.",
            unset.join(" and ")
        ));
    }
    if let Some(example) = lacking {
        notes.push(format!(
            "Write the inputs into a file and name it with --values, as in {example}. It holds real values, so keep it out of the folder of the export."
        ));
    }
    Ok(Report {
        site,
        commands,
        notes,
    })
}

/// The inputs a command knows and was not given.
struct Open {
    required: Vec<String>,
    optional: Vec<String>,
}

fn not_given(command: &CliCommand, given: &Record<String>) -> Open {
    let open = |name: &String| given.get(name).is_none_or(String::is_empty);
    let (mut required, mut optional) = (Vec::new(), Vec::new());
    required.extend(command.params.keys().filter(|name| open(name)).cloned());
    for (name, param) in command.query.iter().chain(&command.headers) {
        if open(name) {
            match param.required {
                true => required.push(name.clone()),
                false => optional.push(name.clone()),
            }
        }
    }
    Open { required, optional }
}

/// Why nothing is sent for `endpoint` with the values `given`. `None` when it is asked.
fn why_not(
    endpoint: &ApiEndpoint,
    given: &Record<String>,
    open: &Open,
    strict: bool,
) -> Option<String> {
    let command = &endpoint.command;
    if let Some(why) = may_write(command, given, strict) {
        return Some(why);
    }
    if let Some(why) = endpoint.not_callable() {
        return Some(why.to_owned());
    }
    if command.kind == CallKind::Download {
        return Some("it downloads a file".to_owned());
    }
    if !open.required.is_empty() {
        return Some(format!("it needs {}", flags_said(&open.required)));
    }
    if slots(&command.path).any(|slot| !command.params.contains_key(slot)) {
        return Some("a part of its address is a secret that the export does not name".to_owned());
    }
    (endpoint.last_status == 0 && endpoint.answer_names().is_empty())
        .then(|| "the export has no answer of it to compare with".to_owned())
}

fn not_checked(endpoint: &ApiEndpoint, why: String) -> Checked {
    Checked {
        command: endpoint.command.name.clone(),
        result: Found::NotChecked,
        changed: false,
        status: None,
        was: Some(endpoint.last_status).filter(|status| *status != 0),
        missing: Vec::new(),
        why,
    }
}

/// `--id0 and --page`.
fn flags_said(names: &[String]) -> String {
    let flags: Vec<String> = names
        .iter()
        .map(|it| format!("--{}", one_line(it)))
        .collect();
    flags.join(" and ")
}

/// The error of a request without the address, which holds the inputs.
fn without_address(error: &str) -> String {
    match (error.find(" for url ("), error.rfind(')')) {
        (Some(start), Some(end)) if start < end => {
            format!("{}{}", &error[..start], &error[end + 1..])
        }
        _ => error.to_owned(),
    }
}

/// What `answer` says of `endpoint` of `site`, which was asked without its `open` inputs and
/// without the `unset` variables of the sign-in.
fn judge(
    site: &str,
    endpoint: &ApiEndpoint,
    answer: &Answer,
    open: &[String],
    unset: &[String],
) -> Checked {
    let (was, now) = (endpoint.last_status, answer.status);
    let status = match was {
        0 => format!("HTTP {now}"),
        was if was == now => format!("HTTP {now}"),
        was => format!("HTTP {now}, was {was}"),
    };
    let without: Vec<String> = open
        .iter()
        .map(|flag| format!("--{}", one_line(flag)))
        .chain(unset.iter().map(|variable| one_line(variable)))
        .collect();
    let asked_without = format!(
        "It was asked without {}, which can be the reason",
        without.join(" and ")
    );
    let found = |result, changed, more: &str| Checked {
        result,
        changed,
        status: Some(now),
        ..not_checked(endpoint, format!("{status}{more}"))
    };
    let known = endpoint.answer_names();
    let body: Option<Value> = serde_json::from_str(&answer.body).ok();
    let missing: Vec<String> = known
        .iter()
        .filter(|name| body.as_ref().and_then(|body| body.get(**name)).is_none())
        .map(|name| one_line(name))
        .collect();
    if now == 429 {
        return found(Found::RateLimited, false, "");
    }
    // The export can end on a refusal too, after an answer that it has the names of.
    if matches!(now, 401 | 403) && (now != was || !missing.is_empty()) {
        let more = match now {
            403 => ". It can also refuse this program or this account",
            _ => "",
        };
        return found(Found::SignedOut, false, more);
    }
    if asks_to_sign_in(site, endpoint, answer) {
        return found(
            Found::SignedOut,
            false,
            ". It answers with a page to sign in",
        );
    }
    if let Some(place) = stopped_at(site, answer) {
        let result = match same_kind(was, now) {
            true => Found::SameStatus,
            false => Found::CannotTell,
        };
        let more = format!(". It leads to {place}, which may write, so the check stopped there");
        return found(result, false, &more);
    }
    let good = matches!(now, 200..=299);
    // The last call of the export was refused, and now it answers as one before that did.
    let answers_again = was >= 400 && good && !known.is_empty() && missing.is_empty();
    if !same_kind(was, now) && !answers_again {
        // What a site says to a call that lacks an input, or to a stranger.
        let can_be_the_reason = matches!(now, 400 | 422) && !open.is_empty()
            || matches!(now, 300..=499) && !unset.is_empty();
        return match can_be_the_reason {
            true => found(Found::CannotTell, false, &format!(". {asked_without}")),
            false => found(Found::StatusChanged, true, ""),
        };
    }
    // An export up to 0.3.10 has the names of a refusal too. With all of them in this one
    // it is the answer that the export saw.
    let refused = !good && !missing.is_empty();
    if known.is_empty() || answer.cut || refused {
        let why = if refused {
            "A refusal or a redirect is not searched for names"
        } else if answer.cut {
            "The answer is too long to compare its names"
        } else if body.is_none() && !answer.body.trim().is_empty() {
            "The answer is no JSON, and the export has no names of it"
        } else {
            "The export has no names of the answer"
        };
        let more = format!(". {why}, so only its status was compared");
        return found(Found::SameStatus, false, &more);
    }
    if missing.is_empty() {
        return found(Found::Same, false, "");
    }
    let is = match &body {
        Some(Value::Object(_)) => "",
        Some(Value::Array(_)) => " The answer is a list now.",
        Some(_) => " The answer has no names now.",
        None if answer.body.trim().is_empty() => " The answer is empty.",
        None => " The answer is no JSON.",
    };
    let gone = format!(
        ".{is} Not in this answer: {} ({} of {} known names)",
        missing.join(", "),
        missing.len(),
        known.len()
    );
    // One answer often lacks a name that another one had.
    let most = missing.len() * 2 > known.len();
    let checked = match (most, without.is_empty()) {
        (true, false) => found(
            Found::CannotTell,
            false,
            &format!("{gone}. {asked_without}"),
        ),
        (true, true) => found(Found::NamesMissing, true, &gone),
        (false, _) => found(
            Found::NamesMissing,
            false,
            &format!("{gone}. That is too few to count as a change"),
        ),
    };
    Checked { missing, ..checked }
}

/// The place on the site itself that a redirect leads to, without its query, which can name
/// an input. A check follows such a redirect unless its [`Rule`] is against it.
fn stopped_at(site: &str, answer: &Answer) -> Option<String> {
    let to = answer.led_to.as_deref()?;
    let site = Url::parse(site).ok()?;
    let own = matches!(answer.status, 301..=303 | 307 | 308)
        && site.join(to).is_ok_and(|to| to.origin() == site.origin());
    let place = to.split([';', '?', '#']).next().unwrap_or_default();
    own.then(|| one_line(place))
}

/// Whether `now` is an answer of the kind `was` is.
fn same_kind(was: u16, now: u16) -> bool {
    let kind = |status: u16| match status {
        // An export without a status has names, and they come from a good answer. "Not
        // modified" is one too, to a browser that has a copy.
        0 | 304 => 2,
        _ => status / 100,
    };
    // A redirect on the site is mostly followed, so its 3xx in the export answers 2xx here.
    kind(was) == kind(now) || (kind(was) == 3 && kind(now) == 2)
}

/// Whether the site sent its page to sign in instead of an answer: a redirect leads to one,
/// or a page with a password field came.
fn asks_to_sign_in(site: &str, endpoint: &ApiEndpoint, answer: &Answer) -> bool {
    let redirects = |status: u16| matches!(status, 300..=303 | 307 | 308);
    let page = matches!(answer.status, 200..=299)
        && serde_json::from_str::<serde::de::IgnoredAny>(&answer.body).is_err();
    if !(page || redirects(answer.status)) || redirects(endpoint.last_status) {
        return false;
    }
    let own = format!("{site}{}", endpoint.command.path);
    if let Some(address) = &answer.led_to
        && is_sign_in_address(address, &own)
    {
        return true;
    }
    let body = answer.body.to_ascii_lowercase();
    // An address of a sign-in can have had such a page all along.
    page && (!endpoint.answer_names().is_empty() || !is_sign_in_address(&own, ""))
        && body.trim_start().starts_with('<')
        && ["\"password\"", "'password'", "password"]
            .iter()
            .any(|kind| body.contains(&format!("type={kind}")))
}

/// Whether `address` reads as a place to sign in or up at, by a word of its host or its path
/// that the `own` address of the call does not have. Its query often names the way back.
fn is_sign_in_address(address: &str, own: &str) -> bool {
    let words = |address: &str| -> Vec<String> {
        let place = address.split(['?', '#']).next().unwrap_or_default();
        place.split(['/', '.', ':', ';']).map(reads_as).collect()
    };
    let own = words(own);
    words(address).iter().any(|word| {
        let signs_in = word.contains("login")
            || word.contains("signin")
            || matches!(
                word.as_str(),
                "logon"
                    | "signup"
                    | "register"
                    | "registration"
                    | "sso"
                    | "auth"
                    | "oauth"
                    | "oauth2"
                    | "authorize"
                    | "authenticate"
            );
        signs_in && !own.contains(word)
    })
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use rever_cli_spec::cli_spec::build_cli_request;
    use rstest::rstest;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::call::{Credentials, Reply};
    use crate::send::Verified;
    use crate::test_support::{Fake, bundle as fixture, bundle_with, endpoint, flags, ok};

    const SITE: &str = "https://a.test";

    /// `GET path`, whose answer had `names`.
    fn read(name: &str, path: &str, names: &[&str]) -> Value {
        let mut read = endpoint(name, "GET", path);
        let pointers: Vec<String> = names.iter().map(|name| format!("/{name}")).collect();
        read["command"]["responsePointers"] = json!(pointers);
        read
    }

    /// The one endpoint of a bundle with `endpoint`.
    fn only(endpoint: Value) -> ApiEndpoint {
        bundle_with(SITE, vec![endpoint]).endpoints.remove(0)
    }

    fn answer(status: u16, body: &str) -> Answer {
        Answer {
            status,
            body: body.to_owned(),
            ..Answer::default()
        }
    }

    /// What `GET /items`, which had an id, a name and a price with 200, answers now.
    fn items(answer: &Answer) -> Checked {
        let endpoint = only(read("get-items", "/items", &["id", "name", "price"]));
        judge(SITE, &endpoint, answer, &[], &[])
    }

    #[rstest]
    #[case::all_names(r#"{"id":1,"name":"Hat","price":3,"new":true}"#, Found::Same, false, &[])]
    #[case::a_null_is_there(r#"{"id":1,"name":"Hat","price":null}"#, Found::Same, false, &[])]
    #[case::one_of_three(r#"{"id":1,"title":"Hat","price":3}"#, Found::NamesMissing, false, &["name"])]
    #[case::two_of_three(r#"{"id":1}"#, Found::NamesMissing, true, &["name", "price"])]
    #[case::a_list(r#"[{"id":1}]"#, Found::NamesMissing, true, &["id", "name", "price"])]
    #[case::an_error_that_says_200(r#"{"error":"no"}"#, Found::NamesMissing, true, &["id", "name", "price"])]
    #[case::a_page("<p>gone</p>", Found::NamesMissing, true, &["id", "name", "price"])]
    #[case::nothing("", Found::NamesMissing, true, &["id", "name", "price"])]
    fn names_that_are_gone_count_as_a_change_when_they_are_most(
        #[case] body: &str,
        #[case] result: Found,
        #[case] changed: bool,
        #[case] missing: &[&str],
    ) {
        let checked = items(&answer(200, body));
        assert_eq!(
            (checked.result, checked.changed, checked.missing.as_slice()),
            (
                result,
                changed,
                missing
                    .iter()
                    .map(|it| (*it).to_owned())
                    .collect::<Vec<_>>()
                    .as_slice()
            ),
            "{}",
            checked.why
        );
    }

    #[test]
    fn half_of_the_names_are_not_most() {
        let endpoint = only(read("get-items", "/items", &["id", "name"]));
        let checked = judge(SITE, &endpoint, &answer(200, r#"{"id":1}"#), &[], &[]);
        assert_eq!(
            (checked.result, checked.changed),
            (Found::NamesMissing, false)
        );
        assert_eq!(
            checked.why,
            "HTTP 200. Not in this answer: name (1 of 2 known names). That is too few to count as a change"
        );
    }

    #[rstest]
    #[case::the_same(200, 200, Found::Same)]
    #[case::another_good_one(200, 206, Found::Same)]
    #[case::a_browser_had_a_copy(304, 200, Found::Same)]
    #[case::a_redirect_that_is_followed_now(302, 200, Found::Same)]
    #[case::the_export_has_none(0, 200, Found::Same)]
    #[case::the_export_has_the_names_of_a_good_one(0, 500, Found::StatusChanged)]
    #[case::another_refusal(404, 410, Found::Same)]
    #[case::the_refusal_that_the_export_saw(403, 403, Found::Same)]
    #[case::gone(200, 404, Found::StatusChanged)]
    #[case::broken(200, 500, Found::StatusChanged)]
    #[case::it_answers_again(500, 200, Found::Same)]
    #[case::it_was_not_there(404, 200, Found::Same)]
    #[case::sent_away(200, 302, Found::StatusChanged)]
    #[case::unauthorized(200, 401, Found::SignedOut)]
    #[case::forbidden(200, 403, Found::SignedOut)]
    #[case::too_often(200, 429, Found::RateLimited)]
    fn another_kind_of_status_is_a_change(
        #[case] was: u16,
        #[case] now: u16,
        #[case] result: Found,
    ) {
        let mut endpoint = only(read("get-items", "/items", &["id"]));
        endpoint.last_status = was;
        let checked = judge(SITE, &endpoint, &answer(now, r#"{"id":1}"#), &[], &[]);
        assert_eq!(
            (checked.result, checked.changed, checked.status),
            (result, result == Found::StatusChanged, Some(now))
        );
    }

    #[test]
    fn an_export_that_ends_on_a_refusal_is_no_yardstick_for_a_good_answer() {
        let mut endpoint = only(read("get-items", "/items", &["id"]));
        endpoint.last_status = 401;
        let now = |status, body| {
            let checked = judge(SITE, &endpoint, &answer(status, body), &[], &[]);
            (checked.result, checked.changed)
        };
        assert_eq!(now(200, r#"{"id":1}"#), (Found::Same, false));
        assert_eq!(now(200, r#"{"x":1}"#), (Found::StatusChanged, true));
        // It has the names of an answer, so somebody was signed in once.
        assert_eq!(now(401, r#"{"error":"no"}"#), (Found::SignedOut, false));
    }

    #[rstest]
    #[case::not_there(404)]
    #[case::broken(500)]
    #[case::sent_elsewhere(302)]
    fn the_names_of_a_good_answer_are_not_missed_in_a_refusal(#[case] status: u16) {
        let mut endpoint = only(read("get-items", "/items", &["id", "name"]));
        endpoint.last_status = status;
        let checked = judge(
            SITE,
            &endpoint,
            &answer(status, r#"{"error":"no"}"#),
            &[],
            &[],
        );
        assert_eq!(
            (checked.result, checked.changed, checked.why),
            (
                Found::SameStatus,
                false,
                format!(
                    "HTTP {status}. A refusal or a redirect is not searched for names, so only its status was compared"
                )
            )
        );
    }

    #[rstest]
    #[case::less_for_a_stranger(200, "{}", Found::CannotTell)]
    #[case::hidden_from_a_stranger(404, "", Found::CannotTell)]
    #[case::broken_for_all(500, "", Found::StatusChanged)]
    #[case::the_same_for_all(200, r#"{"id":1}"#, Found::Same)]
    fn a_variable_that_is_not_set_can_be_the_reason(
        #[case] status: u16,
        #[case] body: &str,
        #[case] result: Found,
    ) {
        let endpoint = only(read("get-items", "/items", &["id"]));
        let unset = ["REVER_API_COOKIE".to_owned()];
        let checked = judge(SITE, &endpoint, &answer(status, body), &[], &unset);
        assert_eq!(checked.result, result);
        assert_eq!(
            checked.why.contains("asked without REVER_API_COOKIE"),
            result == Found::CannotTell,
            "{}",
            checked.why
        );
    }

    #[test]
    fn an_answer_without_known_names_is_compared_by_its_status() {
        let endpoint = only(read("get-items", "/items", &[]));
        let judged = |body| judge(SITE, &endpoint, &answer(200, body), &[], &[]);
        assert_eq!(judged("[1]").result, Found::SameStatus);
        assert_eq!(
            judged("[1]").why,
            "HTTP 200. The export has no names of the answer, so only its status was compared"
        );
        assert_eq!(
            judged("<p>Hello</p>").why,
            "HTTP 200. The answer is no JSON, and the export has no names of it, so only its status was compared"
        );
        assert_eq!(judged("<input type=password>").result, Found::SignedOut);
        for path in ["/login", "/register"] {
            let page = only(read("get-page", path, &[]));
            let judged = judge(SITE, &page, &answer(200, "<input type=password>"), &[], &[]);
            assert_eq!(judged.result, Found::SameStatus, "{path}");
        }
        // Only the start of a very long answer is read, and that is no JSON.
        let long = Answer {
            cut: true,
            ..answer(200, r#"{"id":1,"#)
        };
        assert_eq!(items(&long).result, Found::SameStatus);
    }

    #[rstest]
    #[case::a_bad_request(400, r#"{"error":"q is missing"}"#, Found::CannotTell)]
    #[case::help_instead_of_an_answer(200, "<p>How to call this</p>", Found::CannotTell)]
    #[case::gone(404, "", Found::StatusChanged)]
    #[case::broken(500, "", Found::StatusChanged)]
    fn an_input_that_was_not_given_can_be_the_reason(
        #[case] status: u16,
        #[case] body: &str,
        #[case] result: Found,
    ) {
        let endpoint = only(read("get-search", "/search", &["hits"]));
        let open = ["q".to_owned(), "lang".to_owned()];
        let checked = judge(SITE, &endpoint, &answer(status, body), &open, &[]);
        assert_eq!(
            (checked.result, checked.changed),
            (result, result == Found::StatusChanged)
        );
        assert_eq!(
            checked.why.contains("asked without --q and --lang"),
            result == Found::CannotTell,
            "{}",
            checked.why
        );
    }

    #[rstest]
    #[case::a_redirect_that_was_followed(
        200,
        "<p>Welcome</p>",
        Some("https://a.test/login?next=/items"),
        true
    )]
    #[case::to_another_host(302, "", Some("https://login.sso.test/start"), true)]
    #[case::by_a_path(302, "", Some("/users/sign_in"), true)]
    #[case::to_sign_up(302, "", Some("https://a.test/signup?next=/items"), true)]
    #[case::to_sign_up_in_two_words(200, "<p>Join us</p>", Some("/users/sign-up"), true)]
    #[case::to_sign_up_with_a_session(302, "", Some("/signup;jsessionid=AB12"), true)]
    #[case::to_register(302, "", Some("https://a.test/register"), true)]
    #[case::to_a_registration(200, "<p>Join us</p>", Some("/registration"), true)]
    #[case::a_word_that_begins_like_it(302, "", Some("https://a.test/registers/7"), false)]
    #[case::a_page_with_a_password(200, "\n<!DOCTYPE html><input TYPE='password'>", None, true)]
    #[case::another_page(200, "<p>Welcome</p>", None, false)]
    #[case::a_redirect_to_another_page(200, "<p>Moved</p>", Some("https://a.test/v2/items"), false)]
    #[case::the_way_back_says_nothing(302, "", Some("https://b.test/?from=/login"), false)]
    #[case::an_answer_from_there(
        200,
        r#"{"id":1,"name":"a","price":2}"#,
        Some("https://a.test/auth/items"),
        false
    )]
    fn a_page_to_sign_in_is_no_change(
        #[case] status: u16,
        #[case] body: &str,
        #[case] led_to: Option<&str>,
        #[case] signed_out: bool,
    ) {
        let answer = Answer {
            led_to: led_to.map(str::to_owned),
            ..answer(status, body)
        };
        let checked = items(&answer);
        assert_eq!(checked.result == Found::SignedOut, signed_out, "{checked}");
        assert!(!(signed_out && checked.changed));
    }

    #[test]
    fn an_address_that_always_named_a_sign_in_says_nothing_of_one() {
        for path in ["/auth/me", "/register"] {
            let endpoint = only(read("get-it", path, &["id"]));
            let answer = Answer {
                led_to: Some(format!("{SITE}{path}/")),
                ..answer(200, "<p>gone</p>")
            };
            assert_eq!(
                judge(SITE, &endpoint, &answer, &[], &[]).result,
                Found::NamesMissing,
                "{path}"
            );
        }
    }

    #[test]
    fn a_call_that_always_led_to_the_sign_in_is_as_before() {
        let mut endpoint = only(read("get-start", "/start", &[]));
        endpoint.last_status = 302;
        let answer = Answer {
            led_to: Some("https://a.test/login".to_owned()),
            ..answer(200, "<p>Hello</p>")
        };
        let checked = judge(SITE, &endpoint, &answer, &[], &[]);
        assert_eq!(checked.result, Found::SameStatus);
    }

    #[test]
    fn nothing_that_writes_is_left_for_the_runner() {
        let mut bundle = bundle_with(SITE, vec![endpoint("get-token", "GET", "/token")]);
        bundle.writes = true;
        for (csrf, left) in [("get-token", Some("get-token")), ("gone", None)] {
            bundle.csrf = Some(csrf.to_owned());
            only_reads(&mut bundle);
            assert_eq!((bundle.writes, bundle.csrf.as_deref()), (false, left));
        }
    }

    #[tokio::test]
    async fn a_command_that_leaves_the_site_is_not_sent_and_its_input_is_not_shown() {
        let mut bundle = fixture();
        bundle.endpoints[0].command.path = "https://evil.test/{id0}".to_owned();
        let given = [("get-api-product-id0", &[("id0", "SECRET")][..])];
        let (sent, report) = checked(bundle, &given, Fake::answering(ok("{}"))).await;
        assert_eq!(sent, []);
        assert_eq!(
            report.commands[0].to_string(),
            "not checked     get-api-product-id0  it goes to another site"
        );
    }

    /// The commands a check of `bundle` sends with `values`, and its report.
    async fn checked(
        bundle: ApiBundle,
        values: &[(&str, &[(&str, &str)])],
        fake: Fake,
    ) -> (Vec<(String, String)>, Report) {
        let fake = Arc::new(fake);
        let runner = Runner::new(bundle, Credentials::None, fake.clone());
        let values = values
            .iter()
            .map(|(name, given)| ((*name).to_owned(), flags(given)))
            .collect();
        let report = check(runner, &values, None, |_| {}).await.expect("runs");
        let sent = fake.sent().into_iter().map(|it| (it.method, it.url));
        (sent.collect(), report)
    }

    #[tokio::test]
    async fn no_write_is_sent_whatever_the_file_says() {
        let mut write = endpoint("post-items", "POST", "/items");
        write["command"]["effect"] = json!("write");
        let mut acts = endpoint("get-items-delete", "GET", "/items/delete");
        acts["command"]["effect"] = json!("write");
        let mut nobody_knows = endpoint("purge-items", "PURGE", "/items");
        nobody_knows["command"]["effect"] = json!("unknown");
        // The helper calls every endpoint a read, as a file made by hand can.
        let lies = endpoint("delete-items", "DELETE", "/items");
        let mut needs_a_token = endpoint("get-items", "GET", "/items");
        needs_a_token["command"]["sessionHeaders"] = json!(["x-csrf-token"]);
        let mut bundle = bundle_with(SITE, vec![write, acts, nobody_knows, lies, needs_a_token]);
        bundle.writes = true;
        bundle.csrf = Some("delete-items".to_owned());
        let kept = Arc::new(crate::call::KeptSignIn::in_file(None));
        let fake = Arc::new(Fake::answering(ok("[]")));
        let runner =
            Runner::new(bundle, Credentials::None, fake.clone()).keeping_sign_in(Some(kept));
        let report = check(runner, &Record::new(), None, |_| {})
            .await
            .expect("runs");
        let sent: Vec<String> = fake.sent().into_iter().map(|it| it.method).collect();
        assert_eq!(sent, ["GET"]);
        let why: Vec<&str> = report.commands.iter().map(|it| it.why.as_str()).collect();
        assert_eq!(
            why[..4],
            [
                "it may write (POST)",
                "it may write (GET)",
                "it may write (PURGE)",
                "it may write (DELETE)"
            ]
        );
        assert_eq!(
            (report.commands[4].result, report.code()),
            (Found::SameStatus, 0)
        );
    }

    #[tokio::test]
    async fn a_call_that_writes_is_not_sent_when_the_file_calls_it_a_read() {
        let mut query = endpoint("get-graphql", "GET", "/graphql");
        query["command"]["query"] = json!({ "query": { "kind": "string", "required": false } });
        let bundle = bundle_with(
            SITE,
            vec![
                endpoint("get-account-delete", "GET", "/account/delete"),
                endpoint("head-account-delete", "HEAD", "/account/delete"),
                endpoint("get-empty", "GET", "/graphql?query=mutation%7Bempty%7D"),
                query,
            ],
        );
        let given = [("get-graphql", &[("query", "mutation{empty}")][..])];
        let (sent, report) = checked(bundle, &given, Fake::answering(ok("[]"))).await;
        assert_eq!(sent, []);
        let why: Vec<&str> = report.commands.iter().map(|it| it.why.as_str()).collect();
        assert_eq!(
            why,
            ["GET", "HEAD", "GET", "GET"].map(|method| format!(
                "it may write ({method}): its address or an input has a word of a write, such as delete"
            ))
        );
    }

    /// The path of the file, the value of its `id0`, and where the call would go.
    #[rstest]
    #[case::a_tab("/account/del\tete", "", "/account/delete")]
    #[case::a_line_break("/account/del\r\nete", "", "/account/delete")]
    #[case::a_tab_in_the_query(
        "/graphql?query=muta\ttion%7Bping%7D",
        "",
        "/graphql?query=mutation%7Bping%7D"
    )]
    #[case::a_broken_escape("/%/%6Cogout", "", "/%/%6Cogout")]
    #[case::two_dots("/sign/x/../out", "", "/sign/out")]
    #[case::two_encoded_dots("/sign/x/%2e%2e/out", "", "/sign/out")]
    #[case::two_slashes("/account//delete", "", "/account//delete")]
    #[case::backslashes("/sign\\x\\..\\out", "", "/sign/out")]
    #[case::an_input_that_ends_the_word("/account/{id0}ete", "del", "/account/delete")]
    #[tokio::test]
    async fn a_write_that_shows_in_the_finished_address_is_not_sent(
        #[case] path: &str,
        #[case] id0: &str,
        #[case] goes_to: &str,
    ) {
        let mut call = endpoint("get-it", "GET", path);
        if !id0.is_empty() {
            call["command"]["params"] = json!({ "id0": { "kind": "string", "required": true } });
        }
        let mut token = endpoint("get-items", "GET", "/items");
        token["command"]["sessionHeaders"] = json!(["x-csrf-token"]);
        let mut bundle = bundle_with(SITE, vec![call, token]);
        // The call for the token goes out on its own, before the one that needs it.
        bundle.csrf = Some("get-it".to_owned());
        let given = match id0 {
            "" => Record::new(),
            _ => flags(&[("id0", id0)]),
        };
        let command = &bundle.endpoints[0].command;
        let finished = build_cli_request(SITE, command, &given)
            .expect("builds")
            .url;
        assert_eq!(finished, format!("{SITE}{goes_to}"));

        let kept = Arc::new(crate::call::KeptSignIn::in_file(None));
        let fake = Arc::new(Fake::answering(ok("[]")));
        let runner =
            Runner::new(bundle, Credentials::None, fake.clone()).keeping_sign_in(Some(kept));
        let values = [("get-it".to_owned(), given)].into_iter().collect();
        let report = check(runner, &values, None, |_| {}).await.expect("runs");
        let sent: Vec<String> = fake.sent().into_iter().map(|it| it.url).collect();
        assert_eq!(sent, [format!("{SITE}/items")]);
        assert_eq!(
            report.commands[0].why,
            "it may write (GET): its address or an input has a word of a write, such as delete"
        );
    }

    /// A command of a file that calls it a read, with one more field of its own.
    fn with(name: &str, path: &str, field: &str, value: Value) -> Value {
        let mut call = endpoint(name, "GET", path);
        call["command"][field] = value;
        call
    }

    #[tokio::test]
    async fn a_check_sends_nothing_in_doubt_and_the_good_reads_beside_it() {
        const LIST: &str = "200 OK\r\n\r\n[]";
        let (address, asked) = site(&[
            ("/items", LIST),
            ("/articles/pinned", LIST),
            ("/cart?page=2", LIST),
            ("/login?_rsc=1a2b3", LIST),
            ("/hop", "302 Found\r\nLocation: /item/delete?id=7\r\n\r\n"),
            ("/old", "301 Moved\r\nLocation: /items\r\n\r\n"),
        ])
        .await;
        let get = |name: &str, path: &str| endpoint(name, "GET", path);
        let optional = |name: &str| json!({ name: { "kind": "string", "required": false } });
        let bundle = bundle_with(
            &address,
            vec![
                get("add", "/cart/add"),
                get("update", "/api/items/update"),
                get("create", "/portfolio/create"),
                get("deleteuser", "/deleteuser"),
                get("clear", "/notifications/clear"),
                get("archive", "/items/archive"),
                endpoint("post", "POST", "/items"),
                with("given", "/items", "headers", optional("x-method-override")),
                with("in-the-query", "/items", "query", optional("_method")),
                get("in-the-path", "/items?%5Fmethod=PUT"),
                get("hop", "/hop"),
                get("items", "/items"),
                get("pinned", "/articles/pinned"),
                with("cart", "/cart", "query", optional("page")),
                with("login", "/login", "query", optional("_rsc")),
                get("old", "/old"),
            ],
        );
        let values = [
            ("given", "x-method-override", "PUT"),
            ("in-the-query", "_method", "PUT"),
            ("cart", "page", "2"),
            ("login", "_rsc", "1a2b3"),
        ]
        .map(|(command, flag, value)| (command.to_owned(), flags(&[(flag, value)])));
        let runner = Runner::new(bundle, Credentials::None, Arc::new(Verified));
        let report = check(runner, &values.into_iter().collect(), None, |_| {})
            .await
            .expect("runs");

        let asked = asked.lock().expect("not poisoned").clone();
        assert_eq!(
            asked,
            [
                "/hop",
                "/items",
                "/articles/pinned",
                "/cart?page=2",
                "/login?_rsc=1a2b3",
                "/old",
                "/items",
            ]
        );
        let clear =
            "it may write (GET): its address or an input has a word of a write, such as delete";
        let doubt = &*format!("{clear}. --only asks it");
        let why: Vec<&str> = report.commands.iter().map(|it| it.why.as_str()).collect();
        assert_eq!(why[..6], [doubt, doubt, doubt, clear, doubt, doubt]);
        assert_eq!(
            why[6..10],
            [
                "it may write (POST)",
                "it may write: x-method-override names another method",
                "it may write: _method names another method",
                "it may write: _method names another method",
            ]
        );
        assert_eq!(
            report.commands[10].to_string(),
            "cannot tell     hop  HTTP 302, was 200. It leads to /item/delete, which may write, so the check stopped there"
        );
        assert_eq!(report.code(), 2);
    }

    #[tokio::test]
    async fn a_header_of_all_calls_that_names_a_method_holds_them_all() {
        let mut bundle = bundle_with(SITE, vec![endpoint("get-items", "GET", "/items")]);
        let header = ("X_HTTP_Method".to_owned(), "DELETE".to_owned());
        bundle.headers = [header].into_iter().collect();
        let (sent, _) = checked(bundle, &[], Fake::answering(ok("[]"))).await;
        assert_eq!(sent, []);
    }

    /// With `--only` the doubt is no reason, and a word that names a write is one.
    #[rstest]
    #[case::a_page_with_a_form("/portfolio/create", true)]
    #[case::a_word_of_the_second_list("/items/archive", true)]
    #[case::a_state("/orders/cancelled", true)]
    #[case::a_state("/removed", true)]
    #[case::a_state_in_spanish("/pedidos/cancelados", true)]
    #[case::a_write("/account/delete", false)]
    #[case::a_write_that_begins_a_word("/deleteuser", false)]
    #[case::a_write_that_ends_a_word("/userdelete", false)]
    #[case::a_write_in_the_middle_of_a_word("/userdeleteall", false)]
    #[case::a_write_behind_the_word_of_a_form("/users/7/edit.delete", false)]
    #[tokio::test]
    async fn a_command_that_the_user_names_is_asked_in_doubt(
        #[case] path: &str,
        #[case] is_asked: bool,
    ) {
        for (only, is_asked) in [(Some("get-it"), is_asked), (None, false)] {
            let fake = Arc::new(Fake::answering(ok("[]")));
            let bundle = bundle_with(SITE, vec![endpoint("get-it", "GET", path)]);
            let runner = Runner::new(bundle, Credentials::None, fake.clone());
            let report = check(runner, &Record::new(), only, |_| {}).await;
            assert_eq!(!fake.sent().is_empty(), is_asked, "{only:?} {report:?}");
        }
    }

    /// The name of an action is one word, so a search text is asked. One that deletes is not.
    #[rstest]
    #[case::a_text("food like mom", true)]
    #[case::a_text_that_deletes("delete account 7", false)]
    #[tokio::test]
    async fn a_search_text_is_asked_only_when_the_user_names_the_command(
        #[case] text: &str,
        #[case] is_asked: bool,
    ) {
        let query = json!({ "q": { "kind": "string", "required": false } });
        for (only, is_asked) in [(Some("search"), is_asked), (None, false)] {
            let fake = Arc::new(Fake::answering(ok("[]")));
            let bundle = bundle_with(
                SITE,
                vec![with("search", "/search", "query", query.clone())],
            );
            let runner = Runner::new(bundle, Credentials::None, fake.clone());
            let values = [("search".to_owned(), flags(&[("q", text)]))];
            let report = check(runner, &values.into_iter().collect(), only, |_| {}).await;
            assert_eq!(!fake.sent().is_empty(), is_asked, "{only:?} {report:?}");
        }
    }

    #[tokio::test]
    async fn a_redirect_of_a_command_that_the_user_names_is_judged_strictly() {
        let (address, asked) = site(&[
            ("/inbox", "302 Found\r\nLocation: /inbox/clear\r\n\r\n"),
            ("/me", "302 Found\r\nLocation: /userdeleteall\r\n\r\n"),
            ("/old", "301 Moved\r\nLocation: /items\r\n\r\n"),
            ("/items", "200 OK\r\n\r\n[]"),
        ])
        .await;
        let mut lines = Vec::new();
        for (only, path) in [
            ("get-inbox", "/inbox"),
            ("get-me", "/me"),
            ("get-old", "/old"),
        ] {
            let bundle = bundle_with(&address, vec![endpoint(only, "GET", path)]);
            let runner = Runner::new(bundle, Credentials::None, Arc::new(Verified));
            let report = check(runner, &Record::new(), Some(only), |_| {}).await;
            lines.push(report.expect("runs").commands[0].to_string());
        }
        assert_eq!(
            *asked.lock().expect("not poisoned"),
            ["/inbox", "/me", "/old", "/items"]
        );
        assert_eq!(
            lines[..2],
            [
                "cannot tell     get-inbox  HTTP 302, was 200. It leads to /inbox/clear, which may write, so the check stopped there",
                "cannot tell     get-me  HTTP 302, was 200. It leads to /userdeleteall, which may write, so the check stopped there",
            ]
        );
    }

    #[tokio::test]
    async fn a_page_of_a_router_is_asked_with_the_mark_of_the_router() {
        let mut page = endpoint("get-login", "GET", "/login");
        page["command"]["query"] = json!({ "_rsc": { "kind": "string", "required": false } });
        let bundle = || bundle_with(SITE, vec![page.clone()]);
        let answered = || Fake::answering(ok("<p>Hello</p>"));
        let (sent, _) = checked(bundle(), &[], answered()).await;
        assert_eq!(sent, []);
        let given = [("get-login", &[("_rsc", "1a2b3")][..])];
        let (sent, _) = checked(bundle(), &given, answered()).await;
        assert_eq!(
            sent,
            [("GET".to_owned(), format!("{SITE}/login?_rsc=1a2b3"))]
        );
    }

    #[tokio::test]
    async fn a_command_that_needs_an_input_takes_it_from_the_values() {
        let answered = || Fake::answering(ok(r#"{"id":7,"name":"Hat","price":3}"#));
        let (sent, report) = checked(fixture(), &[], answered()).await;
        assert_eq!(sent, []);
        assert_eq!(
            report.commands[0].to_string(),
            "not checked     get-api-product-id0  it needs --id0"
        );
        assert_eq!(
            report.notes,
            [
                r#"Write the inputs into a file and name it with --values, as in {"get-api-product-id0":{"id0":"..."}}. It holds real values, so keep it out of the folder of the export."#
            ]
        );
        // Nothing was asked, so nothing is known.
        assert_eq!(report.code(), 2);
        let given = [("get-api-product-id0", &[("id0", "7")][..])];
        let (sent, report) = checked(fixture(), &given, answered()).await;
        assert_eq!(
            sent,
            [(
                "GET".to_owned(),
                "https://api.shop.test/api/product/7".to_owned()
            )]
        );
        assert_eq!((report.commands[0].result, report.code()), (Found::Same, 0));
        assert_eq!(report.notes, Vec::<String>::new());
    }

    #[tokio::test]
    async fn a_site_that_is_not_there_gives_no_verdict() {
        let gone = Reply {
            error: Some("the host was not found".to_owned()),
            unsent: true,
            ..Reply::default()
        };
        let bundle = bundle_with(SITE, vec![read("get-items", "/items", &["id"])]);
        let (_, report) = checked(bundle, &[], Fake::answering(gone)).await;
        assert_eq!(
            (report.commands[0].to_string().as_str(), report.code()),
            (
                "no answer       get-items  the request never reached https://a.test: the host was not found",
                2
            )
        );
    }

    #[test]
    fn what_cannot_be_asked_is_named() {
        let why = |edit: &dyn Fn(&mut Value)| {
            let mut value = read("get-items", "/items", &["id"]);
            edit(&mut value);
            let endpoint = only(value);
            let none = Record::new();
            why_not(&endpoint, &none, &not_given(&endpoint.command, &none), true)
        };
        assert_eq!(why(&|_| {}), None);
        let said = |text: &str| Some(text.to_owned());
        assert_eq!(
            why(&|it| it["command"]["kind"] = json!(CallKind::Download)),
            said("it downloads a file")
        );
        assert_eq!(
            why(&|it| it["command"]["path"] = json!("/items/{token}")),
            said("a part of its address is a secret that the export does not name")
        );
        assert_eq!(
            why(&|it| {
                it["lastStatus"] = json!(0);
                it["command"]["responsePointers"] = json!([]);
            }),
            said("the export has no answer of it to compare with")
        );
    }

    #[test]
    fn a_values_file_is_read_as_text_and_a_misfit_is_named_without_its_value() {
        let read = |text: &str| values(text, &fixture());
        let given = read(r#"{"get-api-product-id0":{"id0":7,"sig":"a+b"}}"#).expect("fits");
        assert_eq!(
            given["get-api-product-id0"],
            flags(&[("id0", "7"), ("sig", "a+b")])
        );
        for (text, said) in [
            (
                r#"{"get-gone":{"id0":"SECRET"}}"#,
                "\"get-gone\" is no command of the export",
            ),
            (
                r#"{"get-api-product-id0":{"x":"SECRET"}}"#,
                "\"x\" is no flag of get-api-product-id0",
            ),
            (
                r#"{"get-api-product-id0":{"id0":["SECRET"]}}"#,
                "\"id0\" of get-api-product-id0 is no text, no number and no bool",
            ),
            (
                r#"{"get-api-product-id0":"SECRET"}"#,
                r#"line 1 does not fit. It maps a command to its flags, as {"get-items-id0":{"id0":"..."}}"#,
            ),
        ] {
            assert_eq!(read(text), Err(said.to_owned()));
        }
    }

    #[tokio::test]
    async fn one_command_can_be_checked_alone() {
        let bundle = || {
            let endpoints = ["a", "b"].map(|it| read(&format!("get-{it}"), &format!("/{it}"), &[]));
            bundle_with(SITE, endpoints.to_vec())
        };
        let fake = Arc::new(Fake::answering(ok("[]")));
        let runner = Runner::new(bundle(), Credentials::None, fake.clone());
        let report = check(runner, &Record::new(), Some("get-b"), |_| {})
            .await
            .expect("runs");
        assert_eq!((report.commands.len(), fake.sent().len()), (1, 1));
        assert!(fake.sent()[0].url.ends_with("/b"));
        let runner = Runner::new(bundle(), Credentials::None, fake);
        let error = check(runner, &Record::new(), Some("get-c"), |_| {})
            .await
            .expect_err("is not there");
        assert!(matches!(error, CallError::UnknownCommand(..)), "{error}");
    }

    /// A site on this computer that answers each path with the text of `pages`, and with
    /// nothing at all where that is empty. Its address, and the paths it was asked for.
    async fn site(
        pages: &'static [(&'static str, &'static str)],
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
        let address = format!("http://{}", listener.local_addr().expect("address"));
        let asked = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&asked);
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.expect("a client");
                let mut got = Vec::new();
                while !got.windows(4).any(|end| end == b"\r\n\r\n") {
                    let mut buffer = [0; 1024];
                    match socket.read(&mut buffer).await {
                        Ok(read) if read > 0 => got.extend_from_slice(&buffer[..read]),
                        _ => break,
                    }
                }
                let text = String::from_utf8_lossy(&got).into_owned();
                let path = text.split(' ').nth(1).unwrap_or_default().to_owned();
                let page = pages.iter().find(|(at, _)| *at == path);
                kept.lock().expect("not poisoned").push(path);
                let page = page.map_or("404 Not Found\r\n\r\n", |(_, page)| page);
                if !page.is_empty() {
                    let answer = format!(
                        "HTTP/1.1 {}",
                        page.replacen("\r\n", "\r\nConnection: close\r\n", 1)
                    );
                    socket.write_all(answer.as_bytes()).await.expect("answers");
                }
            }
        });
        (address, asked)
    }

    #[tokio::test]
    async fn a_whole_check_against_a_site_that_answers_over_a_socket() {
        let (address, asked) = site(&[
            ("/same", "200 OK\r\n\r\n{\"id\":1,\"name\":\"Hat\"}"),
            (
                "/renamed",
                "200 OK\r\n\r\n{\"id\":1,\"title\":\"Hat\",\"price\":3}",
            ),
            ("/other", "200 OK\r\n\r\n{\"error\":\"moved\"}"),
            ("/me", "401 Unauthorized\r\n\r\n{\"error\":\"who are you\"}"),
            ("/broken", "500 Internal Server Error\r\n\r\n"),
            ("/silent", ""),
            (
                "/orders",
                "302 Found\r\nLocation: /login?next=/orders\r\n\r\n",
            ),
            (
                "/login?next=/orders",
                "200 OK\r\nContent-Type: text/html\r\n\r\n<form>Hello</form>",
            ),
            ("/search", "400 Bad Request\r\n\r\n"),
            ("/often", "429 Too Many Requests\r\n\r\n"),
        ])
        .await;
        let mut search = read("get-search", "/search", &["hits"]);
        search["command"]["query"] = json!({ "q": { "kind": "string", "required": false } });
        let bundle = bundle_with(
            &address,
            vec![
                read("get-same", "/same", &["id", "name"]),
                read("get-renamed", "/renamed", &["id", "name", "price"]),
                read("get-other", "/other", &["id", "name"]),
                read("get-me", "/me", &["id"]),
                read("get-broken", "/broken", &["id"]),
                read("get-silent", "/silent", &["id"]),
                read("get-orders", "/orders", &["orders"]),
                search,
                read("get-often", "/often", &["id"]),
                read("get-after", "/same", &["id"]),
            ],
        );
        let runner = Runner::new(bundle, Credentials::None, Arc::new(Verified));
        let mut lines = Vec::new();
        let report = check(runner, &Record::new(), None, |it| {
            lines.push(it.to_string())
        })
        .await
        .expect("runs");
        assert_eq!(
            lines,
            [
                "same            get-same  HTTP 200",
                "names missing   get-renamed  HTTP 200. Not in this answer: name (1 of 3 known names). That is too few to count as a change",
                "names missing   get-other  HTTP 200. Not in this answer: id, name (2 of 2 known names)",
                "signed out      get-me  HTTP 401, was 200",
                "status changed  get-broken  HTTP 500, was 200",
                "no answer       get-silent  error sending request",
                "signed out      get-orders  HTTP 302, was 200. It answers with a page to sign in",
                "cannot tell     get-search  HTTP 400, was 200. It was asked without --q, which can be the reason",
                "rate limited    get-often  HTTP 429, was 200",
                "not checked     get-after  the site limits how often it is asked",
            ]
        );
        assert_eq!(
            report.summary(),
            "\nThe bundle was exported without a sign-in. Export it again and include your sign-in.\n\
             Write the inputs into a file and name it with --values, as in {\"get-search\":{\"q\":\"...\"}}. It holds real values, so keep it out of the folder of the export.\n\
             Asked 9 of 10 command(s): 2 changed, 5 without a verdict, 2 as before.\n"
        );
        assert_eq!(report.code(), 1);
        assert_eq!(
            asked
                .lock()
                .expect("not poisoned")
                .last()
                .map(String::as_str),
            Some("/often")
        );
    }

    #[test]
    fn the_exit_code_tells_a_change_from_a_check_without_a_verdict() {
        let code = |found: &[(Found, bool)]| {
            let one = |(result, changed): &(Found, bool)| Checked {
                result: *result,
                changed: *changed,
                ..items(&answer(200, "{}"))
            };
            Report {
                site: SITE.to_owned(),
                commands: found.iter().map(one).collect(),
                notes: Vec::new(),
            }
            .code()
        };
        use Found::*;
        let same = (Same, false);
        assert_eq!(code(&[same, (NamesMissing, false), (NotChecked, false)]), 0);
        assert_eq!(code(&[same, (SignedOut, false), (StatusChanged, true)]), 1);
        for open in [SignedOut, RateLimited, NoAnswer, CannotTell] {
            assert_eq!(code(&[same, (open, false)]), 2, "{open}");
        }
        assert_eq!(code(&[(NotChecked, false)]), 2);
    }

    #[test]
    fn a_program_reads_the_report_as_json() {
        let report = Report {
            site: SITE.to_owned(),
            commands: vec![
                items(&answer(200, r#"{"id":1}"#)),
                not_checked(&only(endpoint("get-x", "GET", "/x")), "why".to_owned()),
            ],
            notes: Vec::new(),
        };
        let read: Value = serde_json::from_str(&report.json()).expect("JSON");
        assert_eq!(
            read,
            json!({
                "site": SITE,
                "changed": true,
                "notes": [],
                "commands": [
                    {
                        "command": "get-items", "result": "names_missing", "changed": true,
                        "status": 200, "was": 200, "missing": ["name", "price"],
                        "why": "HTTP 200. Not in this answer: name, price (2 of 3 known names)"
                    },
                    { "command": "get-x", "result": "not_checked", "changed": false, "was": 200, "why": "why" }
                ]
            })
        );
    }
}
