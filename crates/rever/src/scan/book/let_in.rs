//! What the sessions of a scan let the second user into: they invite them, add them as a member
//! or accept for them. The thing it was and what lies below it are no longer foreign to that
//! user, so a check for foreign things says nothing there. Everything else is checked. Where the
//! calls do not say what the thing was or who was let into it, or an answer names it without
//! lying below it, the check runs and its finding says that nobody judged it: a real weakness
//! must not vanish. Who signs up or signs in is let into nothing, whatever the address of that
//! call says (`/member/join`), and neither is the second user by what they send about themselves
//! (`/members/me`), unless it takes up an invitation.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use rever_core::traffic::StoredRequest;
use rever_scope::redteam_tenants::{get_alt_authorization, get_alt_session};
use rever_scope::scope::port_key;
use rever_tools_redteam::kept::{asks_to_sign_in, has_error};
use serde_json::Value;

use super::{
    CapturedRequest, Key, captures_of, is_attack, is_signed_in, key_of, path_of, query_pairs,
    words_of,
};
use crate::scan::{ScanRun, is_silent};

/// Words of a call that gives somebody a right to a thing.
const LETS_IN: [&str; 11] = [
    "collaborator",
    "grant",
    "guest",
    "invitation",
    "invite",
    "join",
    "member",
    "participant",
    "permission",
    "share",
    "teammate",
];
/// Those of a call that takes up an invitation, or makes one.
const INVITES: [&str; 3] = ["invitation", "invite", "join"];
/// Words behind one of [`LETS_IN`] that take the right back or refuse it.
const TAKES_BACK: [&str; 8] = [
    "cancel", "decline", "delete", "kick", "leave", "reject", "remove", "revoke",
];
/// Kinds of ids that say who gets the right or gives it, and which one, and not to what.
const PEOPLE: [&str; 13] = [
    "author", "by", "creator", "email", "invitee", "inviter", "owner", "people", "person",
    "profile", "role", "sender", "user",
];
/// Names that an answer has around what it is about.
const WRAPS: [&str; 5] = ["data", "item", "payload", "response", "result"];
/// The last words of the names of an id, and of what else an invitation is known by.
const IDS: [&str; 3] = ["id", "uid", "uuid"];
const MARKS: [&str; 7] = ["code", "hash", "href", "key", "link", "token", "url"];
/// What an address of a sign-up or a sign-in has in it, without its `-` and `_`.
const SIGNS_IN: [&str; 5] = ["login", "logon", "signin", "signup", "register"];
/// Captured requests that are looked at for another thing of the same kind.
const OTHERS: usize = 24;
/// An id this long with a letter and a digit in it is no other thing by chance. One of digits
/// alone can be a counter, and each kind has its own.
const LONG_ID: usize = 8;

/// A thing by the [`stem`] of the word for its kind and its id: `group` and `7`.
type Thing = (String, String);

/// Whether a thing is foreign to the second user.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(in crate::scan) enum Foreign {
    Yes,
    No,
    /// Nobody can tell from the calls.
    Unknown,
}

/// What the second user was let into.
#[derive(Debug, Default, PartialEq)]
pub(in crate::scan) struct LetIn {
    /// And whether it is sure that it was them, and not somebody else.
    things: BTreeMap<Thing, bool>,
    /// They were let into something else too, and its calls do not say into what.
    untold: bool,
}

/// A call that let somebody into something.
#[derive(Default, Clone)]
struct Sharing {
    /// The parts of its path, and whether each is an id.
    parts: Vec<(String, bool)>,
    query: Option<String>,
    body: Option<String>,
    answer: Option<String>,
    /// It was sent with the login of the second user.
    theirs: bool,
    names_them: bool,
}

/// A word without what makes it one for many: `companies` and `company`, `boxes` and `box`,
/// `classes` and `class` are the same.
fn stem(word: &str) -> String {
    let word = match word.strip_suffix("es").unwrap_or(word) {
        one if one.ends_with("ss") => one,
        _ => word.strip_suffix('s').unwrap_or(word),
    };
    let word = word.strip_suffix('e').unwrap_or(word);
    match word.strip_suffix('y') {
        Some(start) => format!("{start}i"),
        None => word.to_owned(),
    }
}

fn is_one_of(words: &[&str], kind: &str) -> bool {
    words.iter().any(|word| stem(word) == kind)
}

/// The kind of thing a name stands for, by its last word: `group` for `work_groups`.
fn kind_of(name: &str) -> String {
    words_of(name)
        .last()
        .map(|word| stem(word))
        .unwrap_or_default()
}

/// Whether the field `name` holds an id, and the kind of thing it says that is: `group` for
/// `groupId` and for `group_ids`, and none for `id`.
fn kind_of_id(name: &str) -> (bool, Option<String>) {
    let words = words_of(name);
    let Some((last, kind)) = words.split_last() else {
        return (false, None);
    };
    let is_id = IDS.contains(&last.strip_suffix('s').unwrap_or(last));
    (is_id, kind.last().filter(|_| is_id).map(|kind| stem(kind)))
}

/// Whether an address or a part of one says that a call to it lets somebody in.
fn lets_in(part: &str) -> bool {
    let words = words_of(part);
    words.iter().any(|word| is_one_of(&LETS_IN, &stem(word)))
}

/// Whether a call to `place`, its folded address, gives somebody a right.
fn gives_a_right(place: &str) -> bool {
    let parts = place.split('/').skip(1);
    // `/removeMember` has both words in one part.
    let mut parts = parts.skip_while(|part| !lets_in(part)).peekable();
    let takes_back = |part: &str| {
        let words = words_of(part);
        words.iter().any(|word| TAKES_BACK.contains(&&**word))
    };
    parts.peek().is_some() && !parts.any(takes_back)
}

/// Whether an answer says that the site did not do what its call asked for.
fn says_no(answer: &Value) -> bool {
    let Value::Object(fields) = answer else {
        return false;
    };
    let no = |(name, value): (&String, &Value)| match value {
        Value::Bool(done) => !done && ["ok", "success"].contains(&&**name),
        Value::String(said) => {
            ["result", "status"].contains(&&**name) && ["error", "fail"].contains(&&**said)
        }
        Value::Object(_) => is_one_of(&WRAPS, &kind_of(name)) && says_no(value),
        _ => false,
    };
    has_error(fields) || fields.iter().any(no)
}

/// Whether an answer with errors lists something else beside them, so a part was done all the
/// same: `{"invited":[{"id":5}],"errors":[{"message":"no"}]}`.
fn did_a_part(answer: &Value) -> bool {
    let Value::Object(fields) = answer else {
        return false;
    };
    let mut rest = fields.clone();
    let errors = rest.remove("errors");
    // `"fields":["email"]` says where the error is.
    let is_done = |(name, value): (&String, &Value)| {
        let mut items = value.as_array().into_iter().flatten();
        items.any(|item| item.is_object() || item.is_number() || kind_of_id(name).0)
    };
    let errors = errors.as_ref().and_then(Value::as_array);
    errors.is_some_and(|errors| !errors.is_empty())
        && rest.iter().any(is_done)
        && !says_no(&Value::Object(rest))
}

fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(text) if !text.is_empty() => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

/// The ids in `value`, each with the kind of thing it names. `of` is the kind of what `value`
/// stands for, and nothing at the top of an answer.
fn ids_in(value: &Value, of: &str, found: &mut BTreeSet<Thing>) {
    match value {
        Value::Object(fields) => {
            for (name, value) in fields {
                let (is_id, kind) = kind_of_id(name);
                let its = kind.unwrap_or_else(|| of.to_owned());
                match value {
                    Value::Array(all) if is_id => {
                        found.extend(all.iter().filter_map(scalar).map(|id| (its.clone(), id)));
                    }
                    Value::Object(_) | Value::Array(_) => ids_in(value, &inner(name, of), found),
                    _ if is_id => found.extend(scalar(value).map(|id| (its, id))),
                    _ => {}
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|item| ids_in(item, of, found)),
        _ => {}
    }
}

/// The things that a body, an answer or a query names by their ids.
fn things_in(text: &str) -> BTreeSet<Thing> {
    let mut ids = BTreeSet::new();
    if let Some(value) = read(text) {
        ids_in(&value, "", &mut ids);
    }
    ids.retain(|(kind, _)| {
        !kind.is_empty() && !is_one_of(&PEOPLE, kind) && !is_one_of(&LETS_IN, kind)
    });
    ids
}

/// The kind of what stands behind the field `name` of an `of`.
fn inner(name: &str, of: &str) -> String {
    let kind = kind_of(name);
    match is_one_of(&WRAPS, &kind) {
        true => of.to_owned(),
        false => kind,
    }
}

/// What the invitation that `value` tells of is known by: its id, its code or its link.
fn marks_in(value: &Value, of: &str, found: &mut BTreeSet<String>) {
    match value {
        Value::Object(fields) => {
            for (name, value) in fields {
                let words = words_of(name);
                let own = |kind: &str| kind.is_empty() || is_one_of(&LETS_IN, kind);
                let known = words.split_last().is_some_and(|(last, before)| {
                    let mark = IDS.contains(&last.as_str())
                        || MARKS.contains(&last.as_str())
                        || is_one_of(&INVITES, &stem(last));
                    mark && own(of) && before.iter().all(|word| own(&stem(word)))
                });
                match value {
                    Value::Object(_) | Value::Array(_) => marks_in(value, &inner(name, of), found),
                    _ if known => found.extend(scalar(value)),
                    _ => {}
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|item| marks_in(item, of, found)),
        _ => {}
    }
}

/// `text` as JSON: a body of a form has its fields as texts.
fn read(text: &str) -> Option<Value> {
    if let Ok(value) = serde_json::from_str::<Value>(text) {
        return (value.is_object() || value.is_array()).then_some(value);
    }
    let form = text.contains('=') && !text.contains(['<', '{', '\n']);
    let fields = url::form_urlencoded::parse(text.as_bytes());
    let fields = fields.map(|(name, value)| (name.into_owned(), Value::String(value.into_owned())));
    form.then(|| Value::Object(fields.collect()))
}

impl Sharing {
    /// The one thing it lets somebody into, when the call says so: the item in front of the word
    /// for it in the address (`/groups/7/invitations`), or the only id of a thing in its body or
    /// in its answer.
    fn thing(&self) -> Option<Thing> {
        let before = self.start();
        for (at, (id, is_id)) in before.iter().enumerate().rev() {
            if !is_id {
                continue;
            }
            let (kind, _) = before.get(at.checked_sub(1)?)?;
            let kind = kind_of(kind);
            if kind.is_empty() {
                return None;
            }
            if !is_one_of(&PEOPLE, &kind) {
                return Some((kind, id.clone()));
            }
        }
        let texts = [&self.body, &self.answer];
        texts.into_iter().flatten().find_map(|text| {
            let mut ids = things_in(text);
            // With two it is not clear which of them it is about.
            ids.pop_first().filter(|_| ids.is_empty())
        })
    }

    /// Every thing that its texts name by an id.
    fn named(&self) -> impl Iterator<Item = Thing> {
        let texts = [&self.body, &self.query, &self.answer];
        let texts = texts.into_iter().flatten();
        texts.flat_map(|text| things_in(text))
    }

    /// Its address up to the first word that says that it lets somebody in, where the thing
    /// stands.
    fn start(&self) -> &[(String, bool)] {
        let first = self.parts.iter().position(|(part, _)| lets_in(part));
        &self.parts[..first.unwrap_or(0)]
    }

    /// Its address from the last word on that says that it lets somebody in: what stands before
    /// that word can be the thing.
    fn end(&self) -> &[(String, bool)] {
        let last = self.parts.iter().rposition(|(part, _)| lets_in(part));
        &self.parts[last.unwrap_or(0)..]
    }

    /// Whether somebody signs up or signs in with it: its address says so, or it carries a
    /// password.
    fn signs_in(&self) -> bool {
        let says = |part: &str| {
            let part = part.to_ascii_lowercase().replace(['-', '_'], "");
            SIGNS_IN.iter().any(|word| part.contains(word))
        };
        // A sign-up asks first whether a name is free: `/member/check-id`, `/member/idcheck`.
        let checks = |part: &str| words_of(part).iter().any(|word| word.ends_with("check"));
        // `/register/7/members`: one with an id in front of what lets somebody in is a thing.
        // `/members/signup/7/join` is a step of a sign-up.
        let is_thing = |at: usize| self.start().get(at + 1).is_some_and(|(_, is_id)| *is_id);
        let mut parts = self.parts.iter().enumerate();
        let mut end = self.end().iter();
        if parts.any(|(at, (part, is_id))| !is_id && says(part) && !is_thing(at))
            || end.any(|(part, is_id)| !is_id && checks(part))
        {
            return true;
        }
        let Some(Value::Object(fields)) = self.body.as_deref().and_then(read) else {
            return false;
        };
        let mut names = fields.keys().map(|name| name.to_ascii_lowercase());
        names.any(|name| {
            let ends = ["pw", "pass"].iter().any(|end| name.ends_with(end));
            ends || name.contains("passw") || name.contains("pwd")
        })
    }

    /// Whether it is about who sent it: `/members/me`, and not `/members/me/invitations`.
    fn is_of_sender(&self) -> bool {
        let next = self.end().get(1);
        next.is_some_and(|(part, _)| ["me", "self"].contains(&&**part))
    }

    /// Whether it names somebody by an id alone, who can be the second user.
    fn names_a_person(&self) -> bool {
        let of_address = self.parts.windows(2).filter(|two| two[1].1);
        let mut of_address = of_address.map(|two| kind_of(&two[0].0));
        let mut ids = BTreeSet::new();
        if let Some(body) = self.body.as_deref().and_then(read) {
            ids_in(&body, "", &mut ids);
        }
        let person = |kind: &str| is_one_of(&PEOPLE, kind) || is_one_of(&LETS_IN, kind);
        ids.iter().any(|(kind, _)| person(kind)) || of_address.any(|kind| is_one_of(&PEOPLE, &kind))
    }

    /// What it can name an invitation by.
    fn marks(&self) -> BTreeSet<String> {
        let ids = self.parts.iter().filter(|(_, is_id)| *is_id);
        let mut own: BTreeSet<String> = ids.map(|(id, _)| id.clone()).collect();
        for text in [&self.body, &self.query].into_iter().flatten() {
            if let Some(fields) = read(text) {
                marks_in(&fields, "", &mut own);
            }
        }
        own
    }

    /// Whether it takes up one of the invitations that `marks` are of.
    fn takes_up(&self, marks: &BTreeSet<String>) -> bool {
        let same = |own: &String, mark: &String| {
            own == mark || own.len() >= LONG_ID && mark.contains(own.as_str())
        };
        self.marks()
            .iter()
            .any(|own| marks.iter().any(|mark| same(own, mark)))
    }

    /// Whether it takes up an invitation, whoever made that.
    fn takes_up_any(&self) -> bool {
        let texts = [&self.body, &self.query].into_iter().flatten();
        let fields = texts.filter_map(|text| match read(text)? {
            Value::Object(fields) => Some(fields.into_iter().map(|(name, _)| name)),
            _ => None,
        });
        let parts = self.parts.iter().filter(|(_, is_id)| !is_id);
        let names = parts.map(|(part, _)| part.clone()).chain(fields.flatten());
        let words: Vec<String> = names.flat_map(|name| words_of(&name)).collect();
        words.iter().any(|word| is_one_of(&INVITES, &stem(word)))
            && (words.iter().any(|word| word == "accept") || !self.marks().is_empty())
    }
}

impl LetIn {
    fn of(calls: &[Sharing]) -> Self {
        let mut found = Self::default();
        // The invitations by what they are known by.
        let mut made: Vec<(BTreeSet<String>, Thing)> = Vec::new();
        let mut open = Vec::new();
        for call in calls.iter().filter(|call| !call.signs_in()) {
            let answer = call.answer.as_deref().and_then(read);
            let in_part = answer.as_ref().is_some_and(did_a_part);
            if !in_part && answer.as_ref().is_some_and(says_no) {
                continue;
            }
            let Some(thing) = call.thing() else {
                // What nobody knows to be done says nothing about the rest of the site, but
                // somebody can be in what it names now.
                if in_part {
                    for thing in call.named() {
                        found.things.entry(thing).or_default();
                    }
                } else {
                    open.push(call);
                }
                continue;
            };
            if let Some(answer) = answer {
                let mut marks = BTreeSet::new();
                marks_in(&answer, "", &mut marks);
                made.push((marks, thing.clone()));
            }
            // Somebody was let in, and the errors can be about the second user.
            *found.things.entry(thing).or_default() |= !in_part && (call.theirs || call.names_them);
        }
        for call in open {
            match made.iter().find(|(marks, _)| call.takes_up(marks)) {
                Some((_, thing)) => {
                    *found.things.entry(thing.clone()).or_default() |=
                        call.theirs || call.names_them;
                }
                // Who sends something gives themselves no right, but can say what they are in.
                None if call.theirs => {
                    for thing in call.named() {
                        found.things.entry(thing).or_default();
                    }
                    found.untold |= call.takes_up_any();
                }
                None if call.is_of_sender() => {}
                None => found.untold |= call.names_them || call.names_a_person(),
            }
        }
        found
    }

    /// Whether what `url` names is foreign to the second user. `answer` reads what the site
    /// answered the first one there.
    fn foreign(&self, url: &str, answer: impl FnOnce() -> Option<String>) -> Foreign {
        if self.things.is_empty() && !self.untold {
            return Foreign::Yes;
        }
        let path = path_of(url);
        let parts: Vec<&str> = path.trim_end_matches('/').split('/').collect();
        let mut named: Vec<Thing> = parts
            .windows(2)
            .map(|two| (kind_of(two[0]), two[1].to_owned()))
            .collect();
        for (name, value) in query_pairs(url) {
            let kind = match kind_of_id(&name) {
                (_, Some(kind)) => kind,
                // `/groups?id=7`
                (true, None) => parts.last().map(|part| kind_of(part)).unwrap_or_default(),
                (false, None) => kind_of(&name),
            };
            named.push((kind, value));
        }
        let long = |id: &str| {
            let has = |is: fn(&char) -> bool| id.chars().any(|c| is(&c));
            id.len() >= LONG_ID && has(char::is_ascii_digit) && has(char::is_ascii_alphabetic)
        };
        // Whether somebody was let into it, and whether that is sure to be the second user.
        let shared = |(kind, id): &Thing| {
            let same = |thing: &Thing| thing.1 == *id && (thing.0 == *kind || long(id));
            let known = self.things.iter().filter(|(thing, _)| same(thing));
            known.map(|(_, sure)| *sure).max()
        };
        match named.iter().filter_map(shared).max() {
            Some(true) => return Foreign::No,
            Some(false) => return Foreign::Unknown,
            None if self.untold => return Foreign::Unknown,
            None => {}
        }
        // `/bills/3` can be a bill of that group, and only its answer says so. A site of plain
        // pages has no such answers, and all of it would be unknown.
        let Some(answer) = answer().as_deref().and_then(read) else {
            let names = query_pairs(url).into_iter().map(|(name, _)| name);
            let mut words = names.chain([path]).flat_map(|name| words_of(&name));
            let is_known = |word: String| self.things.keys().any(|(kind, _)| *kind == stem(&word));
            return match words.any(is_known) {
                true => Foreign::Unknown,
                false => Foreign::Yes,
            };
        };
        let mut ids = BTreeSet::new();
        ids_in(&answer, "", &mut ids);
        match ids.iter().any(|id| shared(id).is_some()) {
            true => Foreign::Unknown,
            false => Foreign::Yes,
        }
    }
}

impl ScanRun {
    /// Has the scan look into the answers of captured requests, by the id of a request.
    pub fn read_answers_with(
        &mut self,
        read: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
    ) {
        self.book.answers = Some(std::sync::Arc::new(read));
    }

    fn answer_of(&self, request_id: &str) -> Option<String> {
        self.book.answers.as_ref().and_then(|read| read(request_id))
    }

    /// What the sessions let the second user into so far, whatever the site says a group is.
    pub(in crate::scan) fn let_in(&self, captured: &[CapturedRequest]) -> LetIn {
        let site = self.site();
        let logins = [get_alt_session(), get_alt_authorization()];
        let is_theirs = |value: &str| {
            let mut logins = logins.iter().flatten();
            logins.any(|login| value.contains(login.as_str()))
        };
        let sharing = |method: &str, url: &str, status: Option<u16>, moved_to: Option<&str>| {
            let (_, place) = key_of(method, url, &self.book.site);
            let done =
                |status| (200..400).contains(&status) && !asks_to_sign_in(status, moved_to, "");
            // Who takes a member out lets nobody in.
            (!matches!(method, "GET" | "HEAD" | "OPTIONS" | "DELETE")
                && status.is_some_and(done)
                && port_key(url).as_deref() == Some(&*site)
                && gives_a_right(&place))
            .then(|| Sharing {
                parts: parts_of(url, &place),
                query: url.split_once('?').map(|(_, query)| query.to_owned()),
                ..Sharing::default()
            })
        };
        let sent = self.book.sent.as_ref().map(|read| read());
        let sent = sent.unwrap_or_default();
        let text = |row: &StoredRequest| {
            let whole = row.response_body_base64 != Some(true);
            row.response_body.clone().filter(|_| whole)
        };
        let sent = sent.iter().filter_map(|row| {
            let mut answered = row.response_headers.iter().flatten();
            let to = answered.find(|(name, _)| name.eq_ignore_ascii_case("location"));
            let to = to.map(|(_, to)| to.as_str());
            let mut call = sharing(&row.method, &row.url, row.status, to)?;
            let headers = row.request_headers.iter().flatten();
            let logins: Vec<&str> = headers
                .filter(|(name, _)| {
                    let name = name.to_ascii_lowercase();
                    ["cookie", "authorization"].contains(&&*name)
                })
                .map(|(_, value)| value.as_str())
                .collect();
            call.body = row.request_text().map(|body| body.into_owned());
            call.answer = text(row);
            call.theirs = logins.iter().any(|value| is_theirs(value));
            call.names_them = self.names_them(&row.url, &call);
            // Who has no login gives nobody a right.
            (!logins.is_empty()).then_some(call)
        });
        let clicked = captured
            .iter()
            .filter(|row| self.book.own.contains(&row.request_id));
        let clicked = clicked.filter_map(|row| {
            let mut call = sharing(&row.method, &row.url, row.status, row.moved_to.as_deref())?;
            call.body = row.body.clone();
            call.answer = self.answer_of(&row.request_id);
            call.names_them = self.names_them(&row.url, &call);
            is_signed_in(row).then_some(call)
        });
        LetIn::of(&sent.chain(clicked).collect::<Vec<_>>())
    }

    /// Whether the address or the body of `call` names the second user as the scan does.
    fn names_them(&self, url: &str, call: &Sharing) -> bool {
        let name = self.second_user.as_str();
        url.contains(name) || call.body.as_ref().is_some_and(|body| body.contains(name))
    }

    /// Whether the thing that `endpoint` (`METHOD URL`) names is foreign to the second user, who
    /// was `let_in`. `request_id` is the captured request that stands for it.
    pub(in crate::scan) fn is_foreign(
        &self,
        let_in: &LetIn,
        endpoint: &str,
        request_id: &str,
    ) -> Foreign {
        let url = endpoint.split_once(' ').map_or(endpoint, |(_, url)| url);
        let_in.foreign(url, || self.answer_of(request_id))
    }

    /// The calls that a check beside the sessions asked for with the second user, before a
    /// session could let them in. One that the site did not answer is asked for again, and that
    /// can be after they were.
    pub(in crate::scan) fn asked_early(&self) -> HashSet<(Key, Vec<String>)> {
        let Some(early) = &self.early else {
            return HashSet::new();
        };
        let probes = early.probes.iter().enumerate();
        let asked = probes.filter(|(at, probe)| {
            probe.check == "idor" && !early.outcomes.get(*at).is_some_and(is_silent)
        });
        asked
            .map(|(_, probe)| self.place_of(&probe.endpoint))
            .collect()
    }

    /// One thing stands for all of its kind in `endpoints`. Where that is one the second user was
    /// or can have been `let_in` to, another one takes its place, when the pages asked for one.
    pub(in crate::scan) fn take_foreign(
        &self,
        endpoints: &mut [String],
        captured: &[CapturedRequest],
        let_in: &LetIn,
    ) {
        if *let_in == LetIn::default() {
            return;
        }
        let early = self.asked_early();
        let rank = |foreign: Foreign| match foreign {
            Foreign::Yes => 0,
            Foreign::Unknown => 1,
            Foreign::No => 2,
        };
        for endpoint in endpoints {
            let place = self.place_of(endpoint);
            if early.contains(&place) {
                continue;
            }
            let (method, url) = endpoint.split_once(' ').unwrap_or(("GET", endpoint));
            let own = captures_of(method, url, captured);
            let own = own.first().map_or("", |row| &row.request_id);
            let own = rank(self.is_foreign(let_in, endpoint, own));
            if own == 0 {
                continue;
            }
            let good = |row: &&CapturedRequest| {
                let read = matches!(row.status, Some(200..300)) && !is_attack(&row.url);
                read && is_signed_in(row) && row.method.eq_ignore_ascii_case(method)
            };
            let others = captured.iter().filter(good).filter_map(|row| {
                let other = format!("{method} {}", row.url);
                (self.place_of(&other) == place).then_some((other, row))
            });
            let others = others.take(OTHERS).map(|(other, row)| {
                let foreign = self.is_foreign(let_in, &other, &row.request_id);
                (rank(foreign), other)
            });
            if let Some((_, other)) = others.min().filter(|(rank, _)| *rank < own) {
                *endpoint = other;
            }
        }
    }
}

/// The parts of the path of `url`, and whether each is an id as `place`, its folded address, has
/// it.
fn parts_of(url: &str, place: &str) -> Vec<(String, bool)> {
    let path = path_of(url);
    let parts = path.trim_matches('/').split('/');
    // The place of a call can go on with its screen.
    let folded = place.split(' ').next().unwrap_or(place);
    let folded = folded.split_once('/').map_or("", |(_, path)| path);
    let folded: Vec<&str> = folded.trim_matches('/').split('/').collect();
    let is_id = |at: usize| folded.get(at).is_some_and(|part| part.starts_with(':'));
    let parts = parts.enumerate();
    parts
        .map(|(at, part)| (part.to_owned(), is_id(at)))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    const LAB: &str = "http://127.0.0.1:8099/";

    /// A call to `path`, where numbers and codes with one are ids.
    fn call(path: &str, body: &str, answer: &str) -> Sharing {
        let text = |text: &str| (!text.is_empty()).then(|| text.to_owned());
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let is_id = |part: &str| part.contains(|c: char| c.is_ascii_digit()) && part != "v1";
        Sharing {
            parts: path
                .split('/')
                .map(|part| (part.to_owned(), is_id(part)))
                .collect(),
            query: text(query),
            body: text(body),
            answer: text(answer),
            theirs: true,
            ..Sharing::default()
        }
    }

    /// Whether the groups 7 and 8 are foreign to the second user after `calls`.
    fn of_groups(calls: &[Sharing]) -> [Foreign; 2] {
        let let_in = LetIn::of(calls);
        [7, 8].map(|id| {
            let answer = format!(r#"{{"id":{id}}}"#);
            let_in.foreign(&format!("{LAB}api/groups/{id}"), || Some(answer))
        })
    }

    #[test]
    fn a_call_that_lets_somebody_in_says_into_what() {
        let group = |id: &str| Some(("group".to_owned(), id.to_owned()));
        for (path, body, answer, thing) in [
            ("api/v1/groups/7/invitations", "", "", group("7")),
            ("api/groups/7/settings/members", "", "", group("7")),
            // Who is let in is no thing.
            ("api/groups/7/users/5/grant", "", "", group("7")),
            (
                "api/users/5/permissions",
                r#"{"groupId":7}"#,
                "",
                group("7"),
            ),
            (
                "api/invitations",
                r#"{"group_id":7,"user_id":5}"#,
                "",
                group("7"),
            ),
            ("api/invite", "group_id=7&role_id=2", "", group("7")),
            (
                "api/join",
                r#"{"code":"k3"}"#,
                r#"{"data":{"id":5,"group":{"id":"7"},"invited_by":{"id":1}}}"#,
                group("7"),
            ),
            // Nothing says it, or two things do.
            ("api/invitations/9/accept", "", r#"{"ok":true}"#, None),
            ("api/invite", r#"{"group_id":7,"bill_id":3}"#, "", None),
            ("api/users/5/permissions", "", "<p>Done</p>", None),
            ("docs/7/8/members", "", "", None),
        ] {
            assert_eq!(call(path, body, answer).thing(), thing, "{path} {body}");
        }
        for (one, many) in [
            ("company", "companies"),
            ("box", "boxes"),
            ("bill", "bills"),
            ("business", "businesses"),
            ("class", "classes"),
            ("address", "addresses"),
            ("process", "processes"),
        ] {
            assert_eq!(stem(one), stem(many));
        }
    }

    #[test]
    fn only_what_belongs_to_the_thing_is_theirs() {
        let invited = call(
            "api/groups/7/invitations",
            "",
            r#"{"id":31,"code":"kX7pQ2mZ"}"#,
        );
        // The second user takes it up, by its code or its id.
        for (path, body) in [
            ("api/invitations/kX7pQ2mZ/accept", ""),
            ("api/invitations/31/accept", ""),
            ("api/join", r#"{"code":"kX7pQ2mZ"}"#),
        ] {
            let calls = [call(path, body, r#"{"ok":true}"#), invited.clone()];
            let let_in = LetIn::of(&calls);
            assert!(!let_in.untold, "{path}");
            for (path, answer, foreign) in [
                ("api/groups/7", None, Foreign::No),
                ("api/groups/7/bills/3", None, Foreign::No),
                ("api/bills?group_id=7", None, Foreign::No),
                ("api/bills?group=7", None, Foreign::No),
                ("api/groups?id=7", None, Foreign::No),
                // The same number of another kind, and another group.
                ("api/bills/7", Some(r#"{"id":7,"total":3}"#), Foreign::Yes),
                ("api/groups/8", Some(r#"{"id":8}"#), Foreign::Yes),
                // Its answer names the group, or nobody has it.
                (
                    "api/bills/3",
                    Some(r#"{"id":3,"group_id":7}"#),
                    Foreign::Unknown,
                ),
                (
                    "api/bills/3",
                    Some(r#"[{"group":{"id":7}}]"#),
                    Foreign::Unknown,
                ),
                // Without an answer that can be read its address has to have a group in it.
                ("api/bills/3", None, Foreign::Yes),
                ("bills/3", Some("<p>A bill</p>"), Foreign::Yes),
                ("api/groups/8", None, Foreign::Unknown),
                ("group/view?no=8", Some("<p>A</p>"), Foreign::Unknown),
                ("bills/3?in_group=y", None, Foreign::Unknown),
            ] {
                let said = let_in.foreign(&format!("{LAB}{path}"), || answer.map(str::to_owned));
                assert_eq!(said, foreign, "{path} {answer:?}");
            }
        }
    }

    #[test]
    fn what_nobody_can_tell_is_unknown_and_who_signs_up_is_let_into_nothing() {
        let of_others = |path: &str, body: &str| Sharing {
            theirs: false,
            ..call(path, body, "")
        };
        let invited = call("api/groups/7/invitations", "", r#"{"id":31}"#);
        for (calls, said) in [
            // An invitation that nobody saw made.
            (
                vec![invited, call("api/invitations/32/accept", "", "")],
                [Foreign::No, Foreign::Unknown],
            ),
            // Somebody was let in, and nobody can tell who, or into what.
            (
                vec![of_others("api/groups/7/members", r#"{"user_id":5}"#)],
                [Foreign::Unknown, Foreign::Yes],
            ),
            (
                vec![of_others("api/members", r#"{"user_id":5}"#)],
                [Foreign::Unknown; 2],
            ),
            // The second user signs up or signs in, and the first one goes about their things.
            (vec![], [Foreign::Yes; 2]),
            (
                vec![
                    call("member/join", "mb_id=ann&mb_password=x&mb_group_id=7", ""),
                    call("api/members", r#"{"name":"ann","password":"x"}"#, ""),
                    call("member/sign-up", "name=ann", ""),
                    of_others("api/members/me", r#"{"nick":"bo"}"#),
                    of_others("guest/checkout", "count=2"),
                ],
                [Foreign::Yes; 2],
            ),
        ] {
            assert_eq!(of_groups(&calls), said);
        }
    }

    #[test]
    fn what_the_second_user_sends_about_themselves_lets_nobody_in() {
        for (path, body) in [
            ("api/members/me", r#"{"nick":"x"}"#),
            ("api/members/12", r#"{"member_id":12,"email":"b@a.test"}"#),
            ("api/users/12/permissions", r#"{"mail":true}"#),
            ("member/logout", ""),
            ("api/guest/cart", r#"{"code":"SPRING"}"#),
            ("api/permissions/notify", r#"{"key":"mail","on":1}"#),
            ("api/invitations", r#"{"email":"c@a.test"}"#),
        ] {
            let said = of_groups(&[call(path, body, r#"{"ok":true}"#)]);
            assert_eq!(said, [Foreign::Yes; 2], "{path} {body}");
        }
        // The other user takes one up that nobody saw made, or is named by somebody else.
        for (path, body) in [
            ("api/invitations/32/accept", ""),
            ("api/invitations/accept", ""),
            ("api/invitations/accept?token=kX7", ""),
            ("api/join", r#"{"code":"k3"}"#),
            ("api/join", r#"{"invite":"k3"}"#),
            ("api/members", r#"{"invite_code":"k3"}"#),
        ] {
            let said = of_groups(&[call(path, body, "")]);
            assert_eq!(said, [Foreign::Unknown; 2], "{path} {body}");
        }
        for (path, body, foreign) in [
            ("api/members", r#"{"email":"b@a.test"}"#, Foreign::Unknown),
            ("api/members/me", r#"{"email":"b@a.test"}"#, Foreign::Yes),
            (
                "api/members/me/contact",
                r#"{"email":"b@a.test"}"#,
                Foreign::Yes,
            ),
            // The sender lets them into something of their own.
            (
                "api/members/me/invitations",
                r#"{"email":"b@a.test"}"#,
                Foreign::Unknown,
            ),
            // The name is still free.
            ("member/check-id", "id=bo", Foreign::Yes),
        ] {
            let by_name = Sharing {
                theirs: false,
                names_them: true,
                ..call(path, body, "")
            };
            assert_eq!(of_groups(&[by_name]), [foreign; 2], "{path} {body}");
        }
        // It names two things, and either can be theirs now.
        let both = call("api/join", r#"{"group_id":7,"plan_id":2}"#, "");
        assert_eq!(of_groups(&[both]), [Foreign::Unknown, Foreign::Yes]);
    }

    #[test]
    fn a_check_whether_a_name_is_free_stands_behind_the_word_for_letting_in() {
        for (path, checks) in [
            ("member/check-id", true),
            ("member/idcheck", true),
            ("member/check/id", true),
            ("api/checklists/3/members", false),
            ("api/background-check/7/collaborators", false),
            ("api/check/7/share", false),
        ] {
            assert_eq!(call(path, "", "").signs_in(), checks, "{path}");
        }
    }

    #[test]
    fn a_cash_register_is_a_thing_and_no_sign_up() {
        for (path, body, signs_in) in [
            ("api/register/7/members", "", false),
            ("api/cash-registers/7/settings/members", "", false),
            ("api/register/7/members", r#"{"password":"x"}"#, true),
            ("api/members/register", "", true),
            ("api/members/register/7", "", true),
            ("api/members/signup/7/join", "", true),
            ("api/register/invitations/7", "", true),
        ] {
            assert_eq!(call(path, body, "").signs_in(), signs_in, "{path} {body}");
        }
        assert!(lets_in_with("api/register/7/members", 200, "", ""));
        assert!(!lets_in_with("api/register/members", 200, "", ""));
    }

    #[test]
    fn a_number_is_the_same_thing_only_for_its_kind() {
        for id in ["10000007", "00000000-0000-0000-0000-000000000007"] {
            let let_in = LetIn::of(&[call(&format!("api/groups/{id}/invitations"), "", "")]);
            for (path, foreign) in [
                (format!("api/groups/{id}"), Foreign::No),
                (format!("api/bills?group_id={id}"), Foreign::No),
                (format!("api/bills/{id}"), Foreign::Yes),
            ] {
                let answer = format!(r#"{{"id":"{id}"}}"#);
                let said = let_in.foreign(&format!("{LAB}{path}"), || Some(answer));
                assert_eq!(said, foreign, "{path}");
            }
        }
    }

    #[test]
    fn a_word_with_two_s_at_its_end_is_one_kind_with_its_plural() {
        let let_in = LetIn::of(&[call("api/businesses/7/members", "", "")]);
        let url = format!("{LAB}api/bills?business_id=7");
        let said = let_in.foreign(&url, || Some(r#"{"total":3}"#.to_owned()));
        assert_eq!(said, Foreign::No);
    }

    /// Whether a session let somebody into something with a POST to `path`, sent by itself or
    /// from a page.
    fn lets_in_with(path: &str, status: u16, to: &str, answer: &'static str) -> bool {
        let headers = |name: &str, value: &str| {
            let header = (name.to_owned(), value.to_owned());
            Some([header].into_iter().collect())
        };
        let row = StoredRequest {
            method: "POST".to_owned(),
            url: format!("{LAB}{path}"),
            request_id: "1".to_owned(),
            status: Some(status),
            request_headers: headers("Cookie", "sid=1"),
            response_headers: headers("Location", to).filter(|_| !to.is_empty()),
            response_body: Some(answer.to_owned()),
            ..StoredRequest::default()
        };
        let mut by_page = ScanRun::new(LAB, 4, "full");
        by_page.book.own.insert("1".to_owned());
        by_page.read_answers_with(move |_| Some(answer.to_owned()));
        let by_page = by_page.let_in(&[CapturedRequest::from(&row)]);
        let mut sent = ScanRun::new(LAB, 4, "full");
        let row = Arc::new(row);
        sent.read_sent_with(move || vec![row.clone()]);
        assert_eq!(sent.let_in(&[]), by_page, "{path} {status} {to} {answer}");
        by_page != LetIn::default()
    }

    #[test]
    fn a_call_that_takes_a_right_back_lets_nobody_in() {
        for path in [
            "api/groups/7/invitations/31/decline",
            "api/groups/7/invitations/31/reject",
            "api/groups/7/invitations/31/cancel",
            "api/groups/7/permissions/revoke",
            "api/groups/7/members/5/remove",
            "api/groups/7/members/5/kick",
            "api/groups/7/members/delete",
            "api/groups/7/members/leave",
            "api/groups/7/removeMember",
        ] {
            assert!(!lets_in_with(path, 200, "", ""), "{path}");
        }
        // The word stands for the thing itself, or there is none.
        for path in ["api/leave/7/participants", "api/groups/7/addMember"] {
            assert!(lets_in_with(path, 200, "", ""), "{path}");
        }
    }

    #[test]
    fn a_call_that_the_site_refused_lets_nobody_in() {
        let path = "api/groups/7/invitations";
        for (status, to, answer, lets_in) in [
            (302, "/login?next=/groups/7", "", false),
            (302, "/groups/7", "", true),
            (200, "", r#"{"error":"not yours"}"#, false),
            (
                200,
                "",
                r#"{"errors":[{"message":"no"}],"data":null}"#,
                false,
            ),
            (200, "", r#"{"success":false,"message":"no"}"#, false),
            (200, "", r#"{"status":"error","message":"no"}"#, false),
            (200, "", r#"{"data":{"ok":false}}"#, false),
            (200, "", r#"{"error":null,"success":true,"id":31}"#, true),
            (200, "", r#"{"id":31,"status":"pending"}"#, true),
        ] {
            let said = lets_in_with(path, status, to, answer);
            assert_eq!(said, lets_in, "{status} {to} {answer}");
        }
    }

    #[test]
    fn a_call_that_was_done_in_part_leaves_it_open_who_was_let_in() {
        let of_group = "api/groups/7/invitations";
        let with_errors = |rest: &str| format!(r#"{{"errors":[{{"message":"no"}}],{rest}}}"#);
        for (path, rest, foreign) in [
            (of_group, r#""invited":[{"id":5}]"#, Foreign::Unknown),
            (of_group, r#""invited":[5]"#, Foreign::Unknown),
            (of_group, r#""member_ids":["k5"]"#, Foreign::Unknown),
            // It says nowhere that something was done, or that it was not.
            (of_group, r#""invited":[]"#, Foreign::Yes),
            (of_group, r#""fields":["email"]"#, Foreign::Yes),
            (of_group, r#""ok":false,"rows":[{"id":5}]"#, Foreign::Yes),
            (of_group, r#""error":"no","rows":[{"id":5}]"#, Foreign::Yes),
            // Nobody knows what somebody was let into.
            ("api/invite", r#""invited":[{"name":"bo"}]"#, Foreign::Yes),
            // It names the group beside the invitation, and says nothing about the others.
            (
                "api/invite",
                r#""invited":[{"id":31,"group_id":7}]"#,
                Foreign::Unknown,
            ),
        ] {
            let said = of_groups(&[call(path, "", &with_errors(rest))]);
            assert_eq!(said, [foreign, Foreign::Yes], "{path} {rest}");
        }
        let refused = call(of_group, "", r#"{"error":"no","fields":["email"]}"#);
        assert_eq!(of_groups(&[refused]), [Foreign::Yes; 2]);
        // The second user takes up what came to them all the same.
        let invited = with_errors(r#""invitations":[{"id":31}]"#);
        let taken_up = [
            call(of_group, "", &invited),
            call("api/invitations/31/accept", "", ""),
        ];
        assert_eq!(of_groups(&taken_up), [Foreign::No, Foreign::Yes]);
    }

    #[test]
    fn a_long_id_is_the_same_thing_wherever_it_stands() {
        let id = "9f8a1b2c-3d4e-5f60-7182-93a4b5c6d7e8";
        let let_in = LetIn::of(&[call(&format!("api/groups/{id}/members"), "", "")]);
        for path in [format!("g/{id}/bills"), format!("bills?of={id}")] {
            let said = let_in.foreign(&format!("{LAB}{path}"), || None);
            assert_eq!(said, Foreign::No, "{path}");
        }
    }
}
